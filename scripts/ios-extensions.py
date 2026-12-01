#!/usr/bin/env python3
"""Build and verify the two app extensions embedded by nsh package."""
import argparse
import json
import os
import plistlib
import platform
import re
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CONFIG = json.loads((ROOT / "nsh.json").read_text())
EXTENSIONS = (
    ("PacketTunnelExtension", "PacketTunnelProvider", "tunnel", "com.apple.networkextension.packet-tunnel"),
    ("SafariContentBlocker", "ContentBlockerRequestHandler", "safari-blocker", "com.apple.Safari.content-blocker"),
)


def build(sdk):
    sim = sdk == "iphonesimulator"
    sdk_path = subprocess.check_output(["xcrun", "--sdk", sdk, "--show-sdk-path"], text=True).strip()
    arch = platform.machine() if sim else "arm64"
    rust_target = {"arm64": "aarch64-apple-ios-sim", "x86_64": "x86_64-apple-ios"}[arch] if sim else "aarch64-apple-ios"
    target = f"{arch}-apple-ios15.0" + ("-simulator" if sim else "")
    subprocess.run(["cargo", "build", "--locked", "--release", "--target", rust_target,
                    "--target-dir", "target", "-p", "adshield-ffi"], cwd=ROOT, check=True,
                   env={**os.environ, "IPHONEOS_DEPLOYMENT_TARGET": "15.0"})
    for module, principal, suffix, _ in EXTENSIONS:
        source = ROOT / "platform/ios" / module
        appex = ROOT / f"target/ios-extensions/{sdk}/{module}.appex"
        appex.mkdir(parents=True, exist_ok=True)
        command = ["xcrun", "--sdk", sdk, "swiftc", "-O", "-sdk", sdk_path, "-target", target,
                   "-application-extension", "-parse-as-library", "-module-name", module,
                   "-Xlinker", "-e", "-Xlinker", "_NSExtensionMain", str(source / f"{principal}.swift")]
        if module == "PacketTunnelExtension":
            command += ["-import-objc-header", "crates/adshield-ffi/include/adshield_ffi.h",
                        f"target/{rust_target}/release/libadshield_ffi.a",
                        "-framework", "Security", "-framework", "CoreFoundation", "-liconv", "-lresolv"]
        subprocess.run(command + ["-o", str(appex / module)], cwd=ROOT, check=True)
        values = {"DEVELOPMENT_LANGUAGE": "en", "EXECUTABLE_NAME": module, "PRODUCT_NAME": module,
                  "PRODUCT_MODULE_NAME": module, "PRODUCT_BUNDLE_PACKAGE_TYPE": "XPC!",
                  "PRODUCT_BUNDLE_IDENTIFIER": f"{CONFIG['id']}.{suffix}",
                  "MARKETING_VERSION": CONFIG["version"], "CURRENT_PROJECT_VERSION": str(CONFIG["build"])}
        template = (source / "Info.plist").read_text()
        for key, value in values.items():
            template = template.replace(f"$({key})", value)
        if "$(" in template:
            raise ValueError(f"Unresolved build setting in {source}/Info.plist")
        info = plistlib.loads(template.encode())
        info.update(MinimumOSVersion="15.0", CFBundleSupportedPlatforms=["iPhoneSimulator" if sim else "iPhoneOS"])
        (appex / "Info.plist").write_bytes(plistlib.dumps(info))
        shutil.copyfile(source / "PrivacyInfo.xcprivacy", appex / "PrivacyInfo.xcprivacy")


def binary_platform(binary):
    output = subprocess.check_output(["xcrun", "vtool", "-show-build", str(binary)], text=True)
    found = set(re.findall(r"^\s*platform\s+(\S+)", output, re.MULTILINE))
    if len(found) != 1 or not found <= {"IOS", "IOSSIMULATOR"}:
        raise ValueError(f"Expected an iOS Mach-O executable at {binary}, got {found}")
    return found


def binary_archs(binary):
    archs = set(subprocess.check_output(["xcrun", "lipo", "-archs", str(binary)], text=True).split())
    if not archs:
        raise ValueError(f"Expected at least one Mach-O architecture at {binary}")
    return archs


def verify(app):
    parent = plistlib.loads((app / "Info.plist").read_bytes())
    executable = app / parent["CFBundleExecutable"]
    app_platform = binary_platform(executable)
    architectures = binary_archs(executable)
    for module, principal, suffix, point in EXTENSIONS:
        bundle = app / "PlugIns" / f"{module}.appex"
        info = plistlib.loads((bundle / "Info.plist").read_bytes())
        expected = {"CFBundleIdentifier": parent["CFBundleIdentifier"] + "." + suffix,
                    "CFBundleVersion": parent["CFBundleVersion"],
                    "CFBundleShortVersionString": parent["CFBundleShortVersionString"],
                    "CFBundlePackageType": "XPC!", "CFBundleExecutable": module,
                    "NSExtension": {"NSExtensionPointIdentifier": point,
                                    "NSExtensionPrincipalClass": f"{module}.{principal}"}}
        if any(info.get(k) != v for k, v in expected.items()):
            raise ValueError(f"Invalid extension metadata in {bundle}")
        if binary_platform(bundle / module) != app_platform:
            raise ValueError(f"Extension platform differs from its containing app in {bundle}")
        ext_archs = binary_archs(bundle / module)
        if not architectures <= ext_archs:
            raise ValueError(
                f"Extension architectures {sorted(ext_archs)} do not cover app architectures "
                f"{sorted(architectures)} in {bundle}"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("build").add_argument("sdk", choices=["iphoneos", "iphonesimulator"])
    sub.add_parser("verify").add_argument("app", type=Path)
    args = parser.parse_args()
    build(args.sdk) if args.action == "build" else verify(args.app)
