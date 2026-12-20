fn main() {
    println!("cargo:rerun-if-changed=assets/rustop.ico");
    println!("cargo:rerun-if-changed=Cargo.toml");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/rustop.ico");
        res.set("ProductName", "Rustop");
        res.set("FileDescription", "Rustop — Remote Desktop Connection");
        res.set("OriginalFilename", "rustop.exe");
        res.set("LegalCopyright", "Copyright (c) 2026 Rustop Contributors");
        if let Err(err) = res.compile() {
            println!("cargo:warning=Could not embed Windows resources: {err}");
        }
    }
}
