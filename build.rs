fn main() {
    println!("cargo:rerun-if-changed=src/os_log.c");
    println!("cargo:rerun-if-changed=platform/macos/AppBridge/AdShieldMacBridge.h");
    println!("cargo:rerun-if-changed=platform/macos/AppBridge/AdShieldMacBridge.m");

    println!("cargo:rerun-if-changed=platform/macos/AppBridge/ProxyPreferences.m");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("ios") {
        let target = std::env::var("TARGET").unwrap();
        let sim = target.ends_with("-sim") || target.starts_with("x86_64");
        let sdk = if sim { "iphonesimulator" } else { "iphoneos" };
        let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        let arch = if target.starts_with("aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        let triple = format!(
            "{arch}-apple-ios15.0{}",
            if sim { "-simulator" } else { "" }
        );
        let xcrun = |args: &[&str]| {
            let result = std::process::Command::new("xcrun")
                .args(["--sdk", sdk])
                .args(args)
                .output()
                .expect("xcrun");
            assert!(
                result.status.success(),
                "xcrun {args:?}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap()
        };
        let sdk_path = xcrun(&["--show-sdk-path"]);
        let compiler = xcrun(&["--find", "swiftc"]);
        let object = out.join("AdShieldHostBridge.o");
        let archive = out.join("libadshield_ios.a");
        for src in [
            "platform/ios/TunnelCommands.swift",
            "platform/ios/AdShieldHostBridge.swift",
            "platform/ios/AdShieldHost.h",
        ] {
            println!("cargo:rerun-if-changed={src}");
        }
        xcrun(&[
            "swiftc",
            "-target",
            &triple,
            "-sdk",
            sdk_path.trim(),
            "-parse-as-library",
            "-import-objc-header",
            "platform/ios/AdShieldHost.h",
            "-O",
            "-whole-module-optimization",
            "-emit-object",
            "platform/ios/TunnelCommands.swift",
            "platform/ios/AdShieldHostBridge.swift",
            "-o",
            object.to_str().unwrap(),
        ]);
        xcrun(&[
            "libtool",
            "-static",
            "-o",
            archive.to_str().unwrap(),
            object.to_str().unwrap(),
        ]);
        println!("cargo:rustc-link-search=native={}", out.display());
        println!("cargo:rustc-link-lib=static=adshield_ios");
        let usr = std::path::Path::new(compiler.trim())
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        println!(
            "cargo:rustc-link-search=native={}/lib/swift/{sdk}",
            usr.display()
        );
        println!(
            "cargo:rustc-link-search=native={}/usr/lib/swift",
            sdk_path.trim()
        );
        println!("cargo:rustc-link-lib=dylib=swiftCore");
        for framework in [
            "Foundation",
            "NetworkExtension",
            "SafariServices",
            "UIKit",
            "UserNotifications",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        #[cfg(target_os = "macos")]
        {
            cc::Build::new()
                .file("src/os_log.c")
                .compile("adshield_os_log");

            cc::Build::new()
                .file("platform/macos/AppBridge/AdShieldMacBridge.m")
                .file("platform/macos/AppBridge/ProxyPreferences.m")
                .include("platform/macos/AppBridge")
                .flag("-fobjc-arc")
                .compile("adshield_mac_bridge");

            println!("cargo:rustc-link-lib=framework=Foundation");
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=SystemConfiguration");
        }
    }
}
