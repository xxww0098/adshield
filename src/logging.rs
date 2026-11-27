//! Structured system logging powered by `tracing`.
//!
//! Installs a single process-wide [`tracing_subscriber::Registry`] (idempotently via [`init`])
//! before NSH's runner installs its fallback `log` logger, bridging third-party `log::*` records
//! via `tracing-log` so every AdShield, `adshield-dns`, and NSH log flows through one pipeline:
//!
//! 1. **`EnvFilter`** — honors `RUST_LOG` (falling back safely with a warning on syntax errors),
//!    defaulting to `adshield=debug,adshield_dns=debug,adshield_filter=info,nsh_engine=info,warn`
//!    in development (`NSH_APP_DIR` or debug builds) and
//!    `adshield=info,adshield_dns=info,adshield_filter=info,warn` in packaged releases.
//! 2. **Daily rolling log file** — writes `adshield.log.YYYY-MM-DD` (capped at 7 files, with a
//!    `latest_symlink` at `adshield.log`) under the OS application support directory via a bounded
//!    non-blocking background writer (`2048` lines, lossy under extreme bursts) and registers the
//!    path with [`nsh_core::log_file::set`].
//! 3. **macOS Unified System Log (`os_log`)** — on macOS, forwards events directly into Apple's
//!    Unified Logging subsystem (`com.adshield.app`) so packaged `.app` bundles launched from
//!    Finder/Dock remain observable in Console.app and `log stream`.
//! 4. **Console (`stderr`)** — compact human-readable output when running in development, with
//!    `RUST_LOG` set, or attached to an interactive terminal.
//! 5. **Panic hook** — captures panics and backtraces into `tracing::error!(target: "adshield::panic", ...)`.

#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;

/// Reverse-DNS subsystem identifier shared by macOS Unified Logging and the OS log directory.
pub const LOG_SUBSYSTEM: &str = "com.adshield.app";

/// Optional environment variable overriding the rolling log directory (useful for tests/diagnostics).
pub const LOG_DIR_ENV: &str = "ADSHIELD_LOG_DIR";

/// Default `RUST_LOG` filter expression used in development runs (`nsh dev` / debug builds).
pub const DEFAULT_DEV_FILTER: &str =
    "adshield=debug,adshield_dns=debug,adshield_filter=info,nsh_engine=info,warn";

/// Default `RUST_LOG` filter expression used in packaged release builds.
pub const DEFAULT_RELEASE_FILTER: &str =
    "adshield=info,adshield_dns=info,adshield_filter=info,warn";

#[cfg(not(target_arch = "wasm32"))]
static INIT_ONCE: OnceLock<()> = OnceLock::new();
#[cfg(not(target_arch = "wasm32"))]
static FILE_GUARD: OnceLock<tracing_appender::non_blocking::WorkerGuard> = OnceLock::new();
#[cfg(not(target_arch = "wasm32"))]
static ACTIVE_LOG_FILE: OnceLock<PathBuf> = OnceLock::new();

/// Initializes AdShield's `tracing`-based system logging pipeline.
///
/// Safe to call multiple times from `#[native_module]`, `main()`, or tests; only the first
/// invocation configures the global subscriber, `log` bridge, rolling file appender, and panic hook.
pub fn init() {
    #[cfg(not(target_arch = "wasm32"))]
    {
        INIT_ONCE.get_or_init(init_native);
    }
}

/// Returns the resolved directory where AdShield stores daily rolling system logs.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn log_directory() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os(LOG_DIR_ENV) {
        let path = PathBuf::from(custom);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }

    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(LOG_SUBSYSTEM)
                .join("logs")
        })
    }

    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata).join(LOG_SUBSYSTEM).join("logs")
        })
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg);
            if !p.as_os_str().is_empty() {
                return Some(p.join(LOG_SUBSYSTEM).join("logs"));
            }
        }
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(LOG_SUBSYSTEM)
                .join("logs")
        })
    }
}

/// Returns the active rolling log file symlink/path if file logging was initialized.
#[cfg(not(target_arch = "wasm32"))]
#[must_use]
pub fn active_log_file() -> Option<&'static Path> {
    ACTIVE_LOG_FILE.get().map(PathBuf::as_path)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_env_filter(
    rust_log: Option<&str>,
    developing: bool,
) -> (tracing_subscriber::EnvFilter, Option<String>) {
    use tracing_subscriber::EnvFilter;

    let fallback = if developing {
        DEFAULT_DEV_FILTER
    } else {
        DEFAULT_RELEASE_FILTER
    };

    if let Some(raw) = rust_log.map(str::trim).filter(|s| !s.is_empty()) {
        match EnvFilter::try_new(raw) {
            Ok(filter) => return (filter, None),
            Err(err) => {
                let default = EnvFilter::try_new(fallback)
                    .unwrap_or_else(|_| EnvFilter::new("info"));
                return (default, Some(err.to_string()));
            }
        }
    }

    let default = EnvFilter::try_new(fallback).unwrap_or_else(|_| EnvFilter::new("info"));
    (default, None)
}

#[cfg(not(target_arch = "wasm32"))]
fn init_native() {
    use std::io::IsTerminal as _;

    use tracing_appender::{
        non_blocking::NonBlockingBuilder,
        rolling::{RollingFileAppender, Rotation},
    };
    use tracing_subscriber::{fmt, layer::SubscriberExt as _};

    let developing = std::env::var_os("NSH_APP_DIR").is_some() || cfg!(debug_assertions);
    let rust_log_env = std::env::var("RUST_LOG").ok();
    let (env_filter, filter_error) = build_env_filter(rust_log_env.as_deref(), developing);

    // Persistent rolling file layer (skipped during `cargo test` unless `ADSHIELD_LOG_DIR` is set).
    let allow_file = !cfg!(test) || std::env::var_os(LOG_DIR_ENV).is_some();
    let mut file_init_error: Option<String> = None;
    let file_layer = if allow_file {
        log_directory().and_then(|dir| {
            if let Err(err) = std::fs::create_dir_all(&dir) {
                file_init_error = Some(format!("create_dir_all({}): {err}", dir.display()));
                return None;
            }
            match RollingFileAppender::builder()
                .rotation(Rotation::DAILY)
                .filename_prefix("adshield.log")
                .max_log_files(7)
                .latest_symlink("adshield.log")
                .build(&dir)
            {
                Ok(appender) => {
                    let (non_blocking, guard) = NonBlockingBuilder::default()
                        .buffered_lines_limit(2048)
                        .lossy(true)
                        .thread_name("adshield-log")
                        .finish(appender);
                    let _ = FILE_GUARD.set(guard);

                    let latest_path = dir.join("adshield.log");
                    let _ = ACTIVE_LOG_FILE.set(latest_path.clone());
                    let _ = nsh_core::log_file::set(latest_path);

                    Some(
                        fmt::layer()
                            .with_writer(non_blocking)
                            .with_ansi(false)
                            .with_target(true)
                            .with_thread_names(true)
                            .compact(),
                    )
                }
                Err(err) => {
                    file_init_error = Some(format!("rolling appender({}): {err}", dir.display()));
                    None
                }
            }
        })
    } else {
        None
    };

    // Console stderr layer for dev terminals, pipes, or explicit `RUST_LOG`.
    let stderr_is_tty = std::io::stderr().is_terminal();
    let enable_stderr = developing || rust_log_env.is_some() || stderr_is_tty;
    let stderr_layer = enable_stderr.then(|| {
        fmt::layer()
            .with_writer(std::io::stderr)
            .with_ansi(stderr_is_tty)
            .with_target(true)
            .compact()
    });

    // macOS Unified Logging (`os_log`) layer for Console.app and `log stream`.
    #[cfg(target_os = "macos")]
    let os_log_layer = (!cfg!(test)).then(macos_os_log::OsLogLayer::new);
    #[cfg(not(target_os = "macos"))]
    let os_log_layer: Option<tracing_subscriber::layer::Identity> = None;

    let subscriber = tracing_subscriber::registry()
        .with(env_filter)
        .with(file_layer)
        .with(stderr_layer)
        .with(os_log_layer);

    // Register the global `tracing` subscriber and bridge `log::*` records (including NSH engine
    // & platform crates) separately so an already-installed `log` logger never hides success.
    let installed = tracing::subscriber::set_global_default(subscriber).is_ok();
    let _ = tracing_log::LogTracer::init();

    if installed {
        install_panic_hook();
        if let Some(err) = filter_error {
            tracing::warn!(
                env_var = "RUST_LOG",
                error = %err,
                "Invalid RUST_LOG filter syntax; falling back to default filter"
            );
        }
        if let Some(err) = file_init_error {
            tracing::warn!(error = %err, "Failed to initialize rolling file log appender");
        }
        tracing::info!(
            subsystem = LOG_SUBSYSTEM,
            developing,
            log_file = ?active_log_file(),
            "AdShield tracing system logger initialized"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn install_panic_hook() {
    use std::backtrace::{Backtrace, BacktraceStatus};

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("<unnamed>");
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("Box<dyn Any>");
        let location = info.location().map_or_else(
            || "<unknown>".to_owned(),
            |loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()),
        );
        let backtrace = Backtrace::capture();
        if backtrace.status() == BacktraceStatus::Captured {
            tracing::error!(
                target: "adshield::panic",
                thread = thread_name,
                location = %location,
                message = %payload,
                backtrace = %backtrace,
                "Unhandled panic"
            );
        } else {
            tracing::error!(
                target: "adshield::panic",
                thread = thread_name,
                location = %location,
                message = %payload,
                "Unhandled panic"
            );
        }
        previous(info);
    }));
}

#[cfg(target_os = "macos")]
mod macos_os_log {
    use std::{
        collections::HashMap,
        ffi::{CString, c_char, c_void},
        fmt::{self, Write as _},
        sync::Mutex,
    };

    use tracing::{
        Event, Level, Subscriber,
        field::{Field, Visit},
    };
    use tracing_subscriber::{Layer, layer::Context};

    use super::LOG_SUBSYSTEM;

    // `<os/log.h>` constants from Apple's SDK.
    const OS_LOG_TYPE_DEFAULT: u8 = 0x00;
    const OS_LOG_TYPE_INFO: u8 = 0x01;
    const OS_LOG_TYPE_DEBUG: u8 = 0x02;
    const OS_LOG_TYPE_ERROR: u8 = 0x10;

    /// Cap cached `os_log_t` category handles so dynamic targets never grow unboundedly.
    const MAX_CACHED_CATEGORIES: usize = 64;
    /// `<os/log.h>` stores ~1 KB of dynamic payload per entry.
    const MAX_MESSAGE_BYTES: usize = 960;

    unsafe extern "C" {
        fn os_log_create(subsystem: *const c_char, category: *const c_char) -> *mut c_void;
        fn adshield_os_log_write(log: *mut c_void, log_type: u8, message: *const c_char);
    }

    pub(super) struct OsLogLayer {
        subsystem: CString,
        fallback_handle: usize,
        handles: Mutex<HashMap<String, usize>>,
    }

    impl OsLogLayer {
        pub(super) fn new() -> Self {
            let subsystem =
                CString::new(LOG_SUBSYSTEM).expect("static reverse-DNS subsystem has no NUL");
            let fallback_cat = CString::new("general").expect("static category has no NUL");
            // SAFETY: `subsystem` and `fallback_cat` are valid NUL-terminated C strings;
            // `os_log_create` returns a process-lived `os_log_t` handle.
            let fallback_handle =
                unsafe { os_log_create(subsystem.as_ptr(), fallback_cat.as_ptr()) } as usize;
            Self {
                subsystem,
                fallback_handle,
                handles: Mutex::new(HashMap::new()),
            }
        }

        fn handle_for(&self, category: &str) -> *mut c_void {
            let Ok(mut map) = self.handles.lock() else {
                return self.fallback_handle as *mut c_void;
            };
            if let Some(&ptr) = map.get(category) {
                return ptr as *mut c_void;
            }
            if map.len() >= MAX_CACHED_CATEGORIES {
                return self.fallback_handle as *mut c_void;
            }
            let Ok(c_cat) = CString::new(category) else {
                return self.fallback_handle as *mut c_void;
            };
            // SAFETY: `self.subsystem` and `c_cat` are valid NUL-terminated C strings.
            let ptr = unsafe { os_log_create(self.subsystem.as_ptr(), c_cat.as_ptr()) } as usize;
            map.insert(category.to_owned(), ptr);
            ptr as *mut c_void
        }
    }

    impl<S: Subscriber> Layer<S> for OsLogLayer {
        fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
            let meta = event.metadata();
            let mut visitor = FieldFormatter::default();
            event.record(&mut visitor);

            let (log_type, prefix) = match *meta.level() {
                Level::ERROR => (OS_LOG_TYPE_ERROR, ""),
                Level::WARN => (OS_LOG_TYPE_DEFAULT, "[WARN] "),
                Level::INFO => (OS_LOG_TYPE_INFO, ""),
                Level::DEBUG | Level::TRACE => (OS_LOG_TYPE_DEBUG, ""),
            };

            let formatted = visitor.finish(prefix, MAX_MESSAGE_BYTES);
            let sanitized = if formatted.as_bytes().contains(&0) {
                formatted.replace('\0', "\\0")
            } else {
                formatted
            };
            let Ok(c_msg) = CString::new(sanitized) else {
                return;
            };

            let handle = self.handle_for(meta.target());
            if handle.is_null() {
                return;
            }
            // SAFETY: `handle` came from `os_log_create` and `c_msg` is a valid C string.
            unsafe {
                adshield_os_log_write(handle, log_type, c_msg.as_ptr());
            }
        }
    }

    #[derive(Default)]
    pub(super) struct FieldFormatter {
        message: Option<String>,
        fields: String,
    }

    impl FieldFormatter {
        pub(super) fn finish(self, prefix: &str, max_bytes: usize) -> String {
            let mut out = String::with_capacity(
                prefix.len()
                    + self.message.as_ref().map_or(0, String::len)
                    + self.fields.len()
                    + 2,
            );
            out.push_str(prefix);
            if let Some(msg) = self.message {
                out.push_str(&msg);
            }
            if !self.fields.is_empty() {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str(&self.fields);
            }
            if out.len() > max_bytes {
                let mut end = max_bytes;
                while end > 0 && !out.is_char_boundary(end) {
                    end -= 1;
                }
                out.truncate(end);
            }
            out
        }

        fn push_field(&mut self, name: &str, value: fmt::Arguments<'_>) {
            if name == "message" {
                let mut msg = String::new();
                let _ = msg.write_fmt(value);
                self.message = Some(msg);
                return;
            }
            // Skip noisy `tracing-log` metadata fields already represented by `target`.
            if name.starts_with("log.") {
                return;
            }
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(&mut self.fields, "{name}={value}");
        }
    }

    impl Visit for FieldFormatter {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.push_field(field.name(), format_args!("{value}"));
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            self.push_field(field.name(), format_args!("{value:?}"));
        }

        fn record_i64(&mut self, field: &Field, value: i64) {
            self.push_field(field.name(), format_args!("{value}"));
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            self.push_field(field.name(), format_args!("{value}"));
        }

        fn record_bool(&mut self, field: &Field, value: bool) {
            self.push_field(field.name(), format_args!("{value}"));
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn env_filter_falls_back_cleanly_on_invalid_syntax() {
        let (_, ok_err) = build_env_filter(Some("adshield=trace,adshield_dns=debug"), false);
        assert!(ok_err.is_none());

        let (_, empty_err) = build_env_filter(Some("   "), true);
        assert!(empty_err.is_none());

        let (_, bad_err) = build_env_filter(Some("adshield=[invalid"), false);
        assert!(bad_err.is_some());
    }

    #[test]
    fn resolves_os_log_directory() {
        let dir = log_directory().expect("log directory should resolve on desktop");
        assert!(dir.ends_with("logs") || std::env::var_os(LOG_DIR_ENV).is_some());
    }
}
