fn main() {
    println!("cargo:rerun-if-changed=src/os_log.c");
    println!("cargo:rerun-if-changed=platform/macos/AppBridge/AdShieldMacBridge.h");
    println!("cargo:rerun-if-changed=platform/macos/AppBridge/AdShieldMacBridge.m");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        #[cfg(target_os = "macos")]
        {
            cc::Build::new()
                .file("src/os_log.c")
                .compile("adshield_os_log");

            cc::Build::new()
                .file("platform/macos/AppBridge/AdShieldMacBridge.m")
                .include("platform/macos/AppBridge")
                .flag("-fobjc-arc")
                .compile("adshield_mac_bridge");

            println!("cargo:rustc-link-lib=framework=Foundation");
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=SystemConfiguration");
        }
    }
}
