//! Pure-Rust Streaming Session Clip Recorder (`Ctrl+Alt+R`).
//!
//! Captures live remote desktop frames at ~5 FPS on a dedicated background encoder thread,
//! automatically downscaling large 1080p/4K screens to a crisp shareable width (max 960px)
//! and streaming directly to a temporary animated `.gif` file so memory stays tiny even for
//! multi-minute clips. Zero external FFmpeg/OBS dependencies across Windows, Linux, and macOS.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use image::codecs::gif::{GifEncoder, Repeat};
use image::{Delay, Frame, RgbaImage};
use uuid::Uuid;

const MAX_RECORD_WIDTH: u32 = 960;
const CAPTURE_INTERVAL: Duration = Duration::from_millis(200); // ~5 FPS
const MAX_HEARTBEAT_GAP: Duration = Duration::from_secs(1);

struct RawFrame {
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    captured_at: Instant,
}

/// Summary returned when stopping an active session clip recording.
#[derive(Debug, Clone)]
pub struct FinishedRecording {
    pub temp_path: PathBuf,
    pub frame_count: usize,
    pub duration: Duration,
}

/// Live streaming session recorder attached to an `ActiveSession`.
pub struct SessionRecorder {
    started_at: Instant,
    last_push_at: Option<Instant>,
    last_captured_gen: u64,
    tx: Option<SyncSender<RawFrame>>,
    worker: Option<JoinHandle<Result<usize>>>,
    temp_path: PathBuf,
}

impl SessionRecorder {
    /// Starts streaming live frames into a temporary `.gif` file on a background worker thread.
    pub fn start(session_id: Uuid) -> Result<Self> {
        let temp_path = std::env::temp_dir().join(format!(
            "rustop_rec_{}_{}.gif",
            session_id,
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        ));
        let file = File::create(&temp_path)
            .with_context(|| format!("failed to create recording file {}", temp_path.display()))?;
        let (tx, rx) = mpsc::sync_channel::<RawFrame>(10);

        let worker = std::thread::Builder::new()
            .name(format!("rustop-rec-{session_id}"))
            .spawn(move || -> Result<usize> {
                let writer = BufWriter::new(file);
                // Speed 12 balances crisp remote desktop text legibility with fast real-time encoding
                let mut encoder = GifEncoder::new_with_speed(writer, 12);
                encoder
                    .set_repeat(Repeat::Infinite)
                    .context("failed to configure GIF repeat")?;

                let mut prev: Option<RawFrame> = None;
                let mut count = 0usize;

                while let Ok(next) = rx.recv() {
                    if let Some(cur) = prev.replace(next) {
                        let next_ref = prev.as_ref().unwrap();
                        let delta_ms = next_ref
                            .captured_at
                            .saturating_duration_since(cur.captured_at)
                            .as_millis()
                            .clamp(60, 2000) as u32;
                        encode_one_frame(&mut encoder, cur, delta_ms)?;
                        count += 1;
                    }
                }
                if let Some(last) = prev {
                    encode_one_frame(&mut encoder, last, 250)?;
                    count += 1;
                }
                Ok(count)
            })
            .context("failed to spawn recording encoder thread")?;

        Ok(Self {
            started_at: Instant::now(),
            last_push_at: None,
            last_captured_gen: u64::MAX,
            tx: Some(tx),
            worker: Some(worker),
            temp_path,
        })
    }

    pub fn elapsed(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Offers the current framebuffer to the background recorder.
    /// Non-blocking: drops excess frames rather than ever stalling the 60 FPS RDP viewport.
    pub fn maybe_capture(&mut self, frame_gen: u64, width: u16, height: u16, rgba: &[u8]) {
        if width == 0 || height == 0 || rgba.len() != usize::from(width) * usize::from(height) * 4 {
            return;
        }
        let now = Instant::now();
        let should_capture = match self.last_push_at {
            None => true,
            Some(prev) => {
                let elapsed = now.saturating_duration_since(prev);
                (frame_gen != self.last_captured_gen && elapsed >= CAPTURE_INTERVAL)
                    || elapsed >= MAX_HEARTBEAT_GAP
            }
        };
        if !should_capture {
            return;
        }
        if let Some(tx) = &self.tx
            && tx
                .try_send(RawFrame {
                    width,
                    height,
                    rgba: rgba.to_vec(),
                    captured_at: now,
                })
                .is_ok()
        {
            self.last_push_at = Some(now);
            self.last_captured_gen = frame_gen;
        }
    }

    /// Finishes flushing all queued frames and returns the finished temporary `.gif` clip.
    pub fn stop(mut self) -> Result<FinishedRecording> {
        let duration = self.started_at.elapsed();
        self.tx.take(); // closes channel so worker finishes flushing cleanly
        let frame_count = match self.worker.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| anyhow::anyhow!("recording encoder thread panicked"))??,
            None => 0,
        };
        if frame_count == 0 {
            let _ = std::fs::remove_file(&self.temp_path);
            bail!("no frames were captured during recording");
        }
        Ok(FinishedRecording {
            temp_path: self.temp_path.clone(),
            frame_count,
            duration,
        })
    }

    /// Aborts recording and removes the temporary file silently.
    pub fn abort(mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.temp_path);
    }
}

impl Drop for SessionRecorder {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

/// Moves a finished temporary recording to the user's chosen destination path
/// (falls back to copy+remove across filesystems/drives).
pub fn persist_recording(temp_path: &Path, dst_path: &Path) -> Result<()> {
    if std::fs::rename(temp_path, dst_path).is_ok() {
        return Ok(());
    }
    std::fs::copy(temp_path, dst_path)
        .with_context(|| format!("failed to save recording to {}", dst_path.display()))?;
    let _ = std::fs::remove_file(temp_path);
    Ok(())
}

fn encode_one_frame<W: std::io::Write>(
    encoder: &mut GifEncoder<W>,
    raw: RawFrame,
    delay_ms: u32,
) -> Result<()> {
    let src_w = u32::from(raw.width);
    let src_h = u32::from(raw.height);
    let (dst_w, dst_h, rgba_out) = downscale_rgba_if_needed(src_w, src_h, &raw.rgba);
    let img = RgbaImage::from_raw(dst_w, dst_h, rgba_out)
        .context("invalid RGBA buffer dimensions for GIF frame")?;
    let frame = Frame::from_parts(img, 0, 0, Delay::from_numer_denom_ms(delay_ms, 1));
    encoder
        .encode_frame(frame)
        .context("failed to encode GIF frame")
}

/// Fast nearest/box downscale preserving aspect ratio whenever width exceeds `MAX_RECORD_WIDTH`.
fn downscale_rgba_if_needed(src_w: u32, src_h: u32, src: &[u8]) -> (u32, u32, Vec<u8>) {
    if src_w <= MAX_RECORD_WIDTH {
        return (src_w, src_h, src.to_vec());
    }
    let dst_w = MAX_RECORD_WIDTH;
    let dst_h = ((u64::from(src_h) * u64::from(dst_w)) / u64::from(src_w)).max(1) as u32;
    let mut out = vec![0u8; (dst_w * dst_h * 4) as usize];

    for y in 0..dst_h {
        let sy = ((u64::from(y) * u64::from(src_h)) / u64::from(dst_h)) as usize;
        for x in 0..dst_w {
            let sx = ((u64::from(x) * u64::from(src_w)) / u64::from(dst_w)) as usize;
            let s_idx = (sy * src_w as usize + sx) * 4;
            let d_idx = (y as usize * dst_w as usize + x as usize) * 4;
            out[d_idx..d_idx + 4].copy_from_slice(&src[s_idx..s_idx + 4]);
        }
    }
    (dst_w, dst_h, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_synthetic_frames_into_valid_gif89a() {
        let mut rec = SessionRecorder::start(Uuid::new_v4()).expect("start recorder");
        let w = 64u16;
        let h = 48u16;
        let frame1 = vec![200u8; usize::from(w) * usize::from(h) * 4];
        rec.maybe_capture(1, w, h, &frame1);
        std::thread::sleep(Duration::from_millis(220));
        let mut frame2 = vec![40u8; usize::from(w) * usize::from(h) * 4];
        for px in frame2.chunks_exact_mut(4) {
            px[0] = 50;
            px[1] = 160;
            px[2] = 240;
            px[3] = 255;
        }
        rec.maybe_capture(2, w, h, &frame2);

        let finished = rec.stop().expect("stop recorder");
        assert!(finished.frame_count >= 2);
        let bytes = std::fs::read(&finished.temp_path).expect("read temp gif");
        assert!(bytes.starts_with(b"GIF89a"));
        let _ = std::fs::remove_file(&finished.temp_path);
    }
}
