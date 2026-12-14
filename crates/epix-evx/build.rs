fn main() {
    println!("cargo:rustc-check-cfg=cfg(mobile_evx)");
    if matches!(
        std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("android" | "ios")
    ) {
        println!("cargo:rustc-cfg=mobile_evx");
    }
}
