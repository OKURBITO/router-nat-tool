fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=assets/icon.ico");
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "ASUS Router NAT1 (FullCone) Tool");
        res.set("FileDescription", "ASUS Router SSH FullCone NAT1 & STUN Tester");
        if let Err(e) = res.compile() {
            panic!("Failed to compile Windows icon resource: {e}");
        }
    }
}
