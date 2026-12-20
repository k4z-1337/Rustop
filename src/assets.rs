use egui::{ColorImage, Context, IconData, TextureHandle, TextureOptions};

const ICON_PNG: &[u8] = include_bytes!("../assets/rustop_icon.png");
const BANNER_PNG: &[u8] = include_bytes!("../assets/rustop_banner.png");

fn decode_png(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok()?;
    let rgba = img.into_rgba8();
    let (w, h) = rgba.dimensions();
    Some((w, h, rgba.into_raw()))
}

/// Decodes the embedded Rustop PNG into native OS window/taskbar `IconData`.
pub fn window_icon() -> Option<IconData> {
    let (width, height, rgba) = decode_png(ICON_PNG)?;
    Some(IconData {
        rgba,
        width,
        height,
    })
}

/// Loads the embedded Rustop monitor icon into a GPU texture.
pub fn load_icon_texture(ctx: &Context) -> Option<TextureHandle> {
    let (w, h, rgba) = decode_png(ICON_PNG)?;
    let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    Some(ctx.load_texture("rustop_brand_icon", image, TextureOptions::LINEAR))
}

/// Loads the embedded Fluent header banner artwork into a GPU texture.
pub fn load_banner_texture(ctx: &Context) -> Option<TextureHandle> {
    let (w, h, rgba) = decode_png(BANNER_PNG)?;
    let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    Some(ctx.load_texture("rustop_header_banner", image, TextureOptions::LINEAR))
}
