//! Entrypoint for the `adshield-nm` Native Messaging host binary.

use std::io;

use adshield_nm::{
    LocalIpcBackend, NativeHostSession, build_chromium_manifest_json, build_firefox_manifest_json,
};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(flag) = args.get(1).map(String::as_str) {
        match flag {
            "--version" => {
                println!("adshield-nm {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--print-chrome-manifest" => {
                let exe = std::env::current_exe().ok().map_or_else(
                    || "/Applications/AdShield.app/Contents/MacOS/adshield-nm".to_owned(),
                    |p| p.display().to_string(),
                );
                let ext_id = args
                    .get(2)
                    .map_or("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", String::as_str);
                println!("{}", build_chromium_manifest_json(&exe, &[ext_id]));
                return;
            }
            "--print-firefox-manifest" => {
                let exe = std::env::current_exe().ok().map_or_else(
                    || "/Applications/AdShield.app/Contents/MacOS/adshield-nm".to_owned(),
                    |p| p.display().to_string(),
                );
                let addon_id = args
                    .get(2)
                    .map_or("assistant@adshield.local", String::as_str);
                println!("{}", build_firefox_manifest_json(&exe, &[addon_id]));
                return;
            }
            _ => {}
        }
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut session = NativeHostSession::new(LocalIpcBackend::from_env());

    if let Err(err) = session.run_stdio_loop(&mut reader, &mut writer) {
        eprintln!("adshield-nm exited with error: {err}");
        std::process::exit(1);
    }
}
