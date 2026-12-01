//! One SystemConfiguration session covers discovery, ownership checks, and all service writes.
use super::*;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, c_char, c_void},
    fs::File,
    net::TcpListener,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    ptr::NonNull,
};

type Fields = Map<String, Value>;
type Patches = BTreeMap<String, Fields>;

unsafe extern "C" {
    fn adshield_proxy_preferences_open(write: bool, file: *const c_char) -> *mut c_void;
    fn adshield_proxy_preferences_close(session: *mut c_void, locked: bool);
    fn adshield_proxy_services(session: *mut c_void) -> *mut c_char;
    fn adshield_proxy_commit(session: *mut c_void, json: *const c_char) -> bool;
    fn adshield_proxy_watch(changed: extern "C" fn()) -> *mut c_void;
    fn adshield_proxy_unwatch(store: *mut c_void);
    fn adshield_effective_proxies() -> *mut c_char;
    fn free(ptr: *mut c_void);
}

trait ProxyStore {
    type Session;

    fn open(&self, write: bool) -> Result<Self::Session, String>;
    fn services(&self, session: &Self::Session) -> Result<Vec<Service>, String>;
    fn commit(&self, session: &Self::Session, patches: &Patches) -> Result<(), String>;
    fn effective_proxies(&self) -> Result<Fields, String>;
}

struct SystemStore;

impl ProxyStore for SystemStore {
    type Session = Preferences;

    fn open(&self, write: bool) -> Result<Self::Session, String> {
        Preferences::open(write)
    }

    fn services(&self, session: &Self::Session) -> Result<Vec<Service>, String> {
        session.services()
    }

    fn commit(&self, session: &Self::Session, patches: &Patches) -> Result<(), String> {
        session.commit(patches)
    }

    fn effective_proxies(&self) -> Result<Fields, String> {
        // SAFETY: the bridge copies the live global dictionary without opening a write session.
        decode_json(unsafe { adshield_effective_proxies() })
    }
}

struct Preferences(NonNull<c_void>, bool);

impl Preferences {
    fn open(write: bool) -> Result<Self, String> {
        // SAFETY: null selects the default preferences file; the returned session is owned.
        NonNull::new(unsafe { adshield_proxy_preferences_open(write, std::ptr::null()) })
            .map(|session| Self(session, write))
            .ok_or_else(|| "Cannot access macOS network preferences".into())
    }

    fn services(&self) -> Result<Vec<Service>, String> {
        // SAFETY: the session is live; a successful read returns an owned NUL-terminated string.
        decode_json(unsafe { adshield_proxy_services(self.0.as_ptr()) })
    }

    fn commit(&self, patches: &Patches) -> Result<(), String> {
        let data = CString::new(serde_json::to_vec(patches).map_err(|e| e.to_string())?).unwrap();
        // SAFETY: locked session and JSON are valid for the entire synchronous call.
        if unsafe { adshield_proxy_commit(self.0.as_ptr(), data.as_ptr()) } {
            Ok(())
        } else {
            Err("Cannot commit and apply macOS proxy settings".into())
        }
    }
}

fn decode_json<T: serde::de::DeserializeOwned>(ptr: *mut c_char) -> Result<T, String> {
    let ptr = NonNull::new(ptr).ok_or("Cannot read macOS proxy settings")?;
    // SAFETY: both native readers return owned, NUL-terminated strdup-compatible storage.
    let value = serde_json::from_slice(unsafe { CStr::from_ptr(ptr.as_ptr()) }.to_bytes());
    // SAFETY: parsing has finished and this is the bridge allocation's sole owner.
    unsafe { free(ptr.as_ptr().cast()) };
    value.map_err(|e| e.to_string())
}

pub(super) struct Observer(NonNull<c_void>);

impl Observer {
    pub(super) fn start() -> Option<Self> {
        // SAFETY: the callback has process lifetime and only signals a watch channel.
        NonNull::new(unsafe { adshield_proxy_watch(super::network_changed) }).map(Self)
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        // SAFETY: this handle owns the subscription and releases it once.
        unsafe { adshield_proxy_unwatch(self.0.as_ptr()) };
    }
}

impl Drop for Preferences {
    fn drop(&mut self) {
        // SAFETY: this object owns the session and releases it once.
        unsafe { adshield_proxy_preferences_close(self.0.as_ptr(), self.1) }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Service {
    id: String,
    name: String,
    active: bool,
    fields: Fields,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Journal {
    Current { port: u16, original: Vec<Service> },
    Legacy(SystemProxyBackup),
}

#[derive(Serialize, Deserialize)]
struct Recovery {
    #[serde(flatten)]
    journal: Journal,
    #[serde(default)]
    pending_bypass: BTreeSet<String>,
    #[serde(default)]
    apply_pending: bool,
}

fn is_on(value: &Value) -> bool {
    value == &Value::Bool(true) || value.as_i64().is_some_and(|n| n != 0)
}

fn endpoint(fields: &Fields, proto: &str) -> ProxyEndpoint {
    ProxyEndpoint {
        enabled: fields.get(&format!("{proto}Enable")).is_some_and(is_on),
        host: fields
            .get(&format!("{proto}Proxy"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .into(),
        port: fields
            .get(&format!("{proto}Port"))
            .and_then(Value::as_u64)
            .and_then(|n| n.try_into().ok())
            .unwrap_or(0),
    }
}

fn bypass_with_local(original: &Fields) -> Option<Value> {
    let mut entries = match original.get("ExceptionsList") {
        None => Vec::new(),
        Some(v) => v.as_array()?.clone(),
    };
    for required in REQUIRED_LOCAL_BYPASS_DOMAINS {
        if !entries
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(required)))
        {
            entries.push(json!(required));
        }
    }
    Some(Value::Array(entries))
}

const EXPORT_HINT: &str = "Use Filters → Export → DNS Rules with your VPN.";

fn has_invalid_proxy_flags(fields: &Fields) -> bool {
    [
        "HTTPEnable",
        "HTTPSEnable",
        "SOCKSEnable",
        "ProxyAutoConfigEnable",
        "ProxyAutoDiscoveryEnable",
    ]
    .iter()
    .filter_map(|key| fields.get(*key))
    .any(|v| !v.is_boolean() && !matches!(v.as_u64(), Some(0 | 1)))
}

fn has_auto_proxy_enabled(fields: &Fields) -> bool {
    ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
        .iter()
        .any(|k| fields.get(*k).is_some_and(is_on))
}

fn inspect_proxy_fields(
    fields: &Fields,
    label: &str,
    self_port: u16,
    ignore_self_port: Option<u16>,
    check_dormant: bool,
    endpoints: &mut Vec<UpstreamProxy>,
    dormant: &mut bool,
) -> Result<(), String> {
    if has_invalid_proxy_flags(fields) {
        return Err(format!(
            "Cannot determine proxy ownership for {label}. {EXPORT_HINT}"
        ));
    }
    if has_auto_proxy_enabled(fields) {
        return Err(format!(
            "Automatic proxy configuration is active. {EXPORT_HINT}"
        ));
    }
    for proto in ["HTTPS", "HTTP", "SOCKS"] {
        let ep = endpoint(fields, proto);
        if ep.enabled {
            if ignore_self_port.is_some_and(|p| ep.points_to_local_port(p)) {
                continue;
            }
            let up = if proto == "SOCKS" {
                ep.as_socks_upstream(self_port)
            } else {
                ep.as_http_upstream(self_port)
            };
            endpoints.push(
                up.ok_or_else(|| format!("Unsupported system proxy endpoint. {EXPORT_HINT}"))?,
            );
        } else if check_dormant
            && proto != "SOCKS"
            && !ep.host.is_empty()
            && ep.port != 0
            && !(is_loopback_host(&ep.host) && ep.port == self_port)
            && !ignore_self_port.is_some_and(|p| is_loopback_host(&ep.host) && ep.port == p)
        {
            *dormant = true;
        }
    }
    Ok(())
}

fn route(
    services: &[Service],
    effective: &Fields,
    port: u16,
    restored_self_port: Option<u16>,
) -> Result<SystemProxyActivation, String> {
    let mut endpoints = Vec::new();
    let mut dormant = false;
    let mut names = Vec::new();
    for svc in services.iter().filter(|s| s.active) {
        names.push(svc.name.clone());
        inspect_proxy_fields(
            &svc.fields,
            &svc.name,
            port,
            None,
            true,
            &mut endpoints,
            &mut dormant,
        )?;
    }
    if names.is_empty() {
        return Err("No active macOS network service found".into());
    }
    inspect_proxy_fields(
        effective,
        "system proxy",
        port,
        restored_self_port,
        true,
        &mut endpoints,
        &mut dormant,
    )?;
    if let Some(scoped) = effective.get("__SCOPED__") {
        let Some(map) = scoped.as_object() else {
            return Err(format!(
                "Cannot determine proxy ownership for system proxy. {EXPORT_HINT}"
            ));
        };
        for (iface, raw) in map {
            let Some(fields) = raw.as_object() else {
                return Err(format!(
                    "Cannot determine proxy ownership for {iface}. {EXPORT_HINT}"
                ));
            };
            inspect_proxy_fields(
                fields,
                iface,
                port,
                restored_self_port,
                false,
                &mut endpoints,
                &mut dormant,
            )?;
        }
    }
    let upstream = endpoints.first().cloned();
    if let Some(first) = &upstream {
        // HTTP and SOCKS on the same VPN listener may share its host and port.
        if endpoints.iter().any(|up| {
            !up.display_addr()
                .eq_ignore_ascii_case(&first.display_addr())
        }) {
            return Err(format!(
                "Multiple system proxy endpoints are active. {EXPORT_HINT}"
            ));
        }
    }
    let os_configured = upstream.is_none() && !dormant;
    Ok(SystemProxyActivation {
        chained_upstream: upstream,
        active_services: if os_configured { names } else { vec![] },
        os_configured,
    })
}

fn routes_to_listener(fields: &Fields, port: u16) -> bool {
    ["HTTP", "HTTPS"].iter().all(|proto| {
        let ep = endpoint(fields, proto);
        ep.enabled && ep.host == "127.0.0.1" && ep.port == port
    }) && [
        "ProxyAutoConfigEnable",
        "ProxyAutoDiscoveryEnable",
        "SOCKSEnable",
    ]
    .iter()
    .all(|key| {
        fields
            .get(*key)
            .is_none_or(|v| v == &json!(0) || v == &Value::Bool(false))
    })
}

fn scoped_routes_cleanly(fields: &Fields, port: u16) -> bool {
    if has_invalid_proxy_flags(fields) || has_auto_proxy_enabled(fields) {
        return false;
    }
    ["HTTP", "HTTPS", "SOCKS"].into_iter().all(|proto| {
        let ep = endpoint(fields, proto);
        !ep.enabled || (ep.host == "127.0.0.1" && ep.port == port)
    })
}

fn effective_routes_to_listener(fields: &Fields, port: u16) -> bool {
    if !routes_to_listener(fields, port) {
        return false;
    }
    let Some(scoped) = fields.get("__SCOPED__") else {
        return true;
    };
    scoped.as_object().is_some_and(|map| {
        map.values().all(|raw| {
            raw.as_object()
                .is_some_and(|scoped_fields| scoped_routes_cleanly(scoped_fields, port))
        })
    })
}

fn collect_live_upstreams(
    fields: &Fields,
    self_port: u16,
    endpoints: &mut Vec<UpstreamProxy>,
) -> bool {
    if has_invalid_proxy_flags(fields) || has_auto_proxy_enabled(fields) {
        return false;
    }
    for proto in ["HTTPS", "HTTP", "SOCKS"] {
        let ep = endpoint(fields, proto);
        if ep.enabled {
            if ep.points_to_local_port(self_port) {
                continue;
            }
            let up = if proto == "SOCKS" {
                ep.as_socks_upstream(self_port)
            } else {
                ep.as_http_upstream(self_port)
            };
            let Some(upstream) = up else {
                return false;
            };
            endpoints.push(upstream);
        }
    }
    true
}

fn unify_upstreams(endpoints: &[UpstreamProxy]) -> Option<UpstreamProxy> {
    let first = endpoints.first()?;
    endpoints
        .iter()
        .all(|up| {
            up.display_addr()
                .eq_ignore_ascii_case(&first.display_addr())
        })
        .then(|| first.clone())
}

fn detect_live_upstream(
    effective: Option<&Fields>,
    services: Option<&[Service]>,
    port: u16,
) -> Option<UpstreamProxy> {
    if let Some(eff) = effective {
        let mut eff_endpoints = Vec::new();
        if !collect_live_upstreams(eff, port, &mut eff_endpoints) {
            return None;
        }
        if let Some(scoped) = eff.get("__SCOPED__") {
            let map = scoped.as_object()?;
            for raw in map.values() {
                let scoped_fields = raw.as_object()?;
                if !collect_live_upstreams(scoped_fields, port, &mut eff_endpoints) {
                    return None;
                }
            }
        }
        if !eff_endpoints.is_empty() {
            return unify_upstreams(&eff_endpoints);
        }
    }

    let svcs = services?;
    let mut svc_endpoints = Vec::new();
    for svc in svcs.iter().filter(|s| s.active) {
        if !collect_live_upstreams(&svc.fields, port, &mut svc_endpoints) {
            return None;
        }
    }
    unify_upstreams(&svc_endpoints)
}

pub(super) fn observe_system_proxy(port: u16) -> ProxyObservation {
    observe_system_proxy_with(&SystemStore, port)
}

fn observe_system_proxy_with<S: ProxyStore>(store: &S, port: u16) -> ProxyObservation {
    let has_lease = OWNER
        .lock()
        .is_ok_and(|owner| owner.as_ref().is_some_and(|(p, _)| *p == port));
    let effective = store.effective_proxies();
    let services = store.open(false).and_then(|prefs| store.services(&prefs));
    let owned = has_lease
        && effective
            .as_ref()
            .is_ok_and(|fields| effective_routes_to_listener(fields, port))
        && services.as_ref().is_ok_and(|svcs| {
            let mut active = svcs.iter().filter(|svc| svc.active).peekable();
            active.peek().is_some() && active.all(|svc| routes_to_listener(&svc.fields, port))
        });
    if owned {
        return ProxyObservation {
            owned: true,
            chained_upstream: None,
        };
    }
    ProxyObservation {
        owned: false,
        chained_upstream: detect_live_upstream(
            effective.as_ref().ok(),
            services.as_deref().ok(),
            port,
        ),
    }
}

fn takeover(original: &[Service], port: u16) -> Patches {
    original
        .iter()
        .map(|s| {
            let mut patch = Fields::new();
            for proto in ["HTTP", "HTTPS"] {
                patch.insert(format!("{proto}Enable"), json!(1));
                patch.insert(format!("{proto}Proxy"), json!("127.0.0.1"));
                patch.insert(format!("{proto}Port"), json!(port));
            }
            if let Some(value) = bypass_with_local(&s.fields) {
                patch.insert("ExceptionsList".into(), value);
            }
            (s.id.clone(), patch)
        })
        .collect()
}

impl Journal {
    fn port(&self) -> u16 {
        match self {
            Self::Current { port, .. } => *port,
            Self::Legacy(b) => b.adshield_port,
        }
    }

    fn restores(&self, current: &[Service], pending_bypass: &BTreeSet<String>) -> Patches {
        let mut patches = Patches::new();
        for cur in current {
            let mut old = Fields::new();
            let (original, restore_socks, bypass_known) = match self {
                Self::Current { original, .. } => {
                    let Some(s) = original.iter().find(|s| s.id == cur.id) else {
                        continue;
                    };
                    (&s.fields, false, true)
                }
                Self::Legacy(backup) => {
                    let Some(s) = backup.services.iter().find(|s| s.service == cur.name) else {
                        continue;
                    };
                    if current.iter().filter(|s| s.name == cur.name).count() != 1 {
                        continue;
                    }
                    for (proto, ep) in [
                        ("HTTP", &s.web),
                        ("HTTPS", &s.secure_web),
                        ("SOCKS", &s.socks),
                    ] {
                        old.insert(format!("{proto}Enable"), json!(u8::from(ep.enabled)));
                        if is_valid_proxy_endpoint(&ep.host, ep.port) {
                            old.insert(format!("{proto}Proxy"), json!(ep.host));
                            old.insert(format!("{proto}Port"), json!(ep.port));
                        }
                    }
                    if let Some(entries) = &s.bypass_domains {
                        old.insert("ExceptionsList".into(), json!(entries));
                    }
                    (&old, s.socks.enabled, s.bypass_domains.is_some())
                }
            };
            let mut patch = Fields::new();
            let mut original_route = true;
            let mut foreign_route = ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
                .iter()
                .any(|key| cur.fields.get(*key).is_some_and(is_on));
            for proto in ["HTTP", "HTTPS", "SOCKS"] {
                let ep = endpoint(&cur.fields, proto);
                let restored = ep.matches_restored(&endpoint(original, proto), self.port());
                original_route &= restored;
                let owned = (proto != "SOCKS" || restore_socks)
                    && ep.enabled
                    && ep.host == "127.0.0.1"
                    && ep.port == self.port();
                if !owned {
                    foreign_route |= ep.enabled && !restored;
                    continue;
                }
                for suffix in ["Enable", "Proxy", "Port"] {
                    let key = format!("{proto}{suffix}");
                    patch.insert(
                        key.clone(),
                        original.get(&key).cloned().unwrap_or(Value::Null),
                    );
                }
            }
            // Older backups may already have restored the endpoints before a bypass write failed.
            let installed = bypass_with_local(original);
            if bypass_known
                && !foreign_route
                && installed.is_some()
                && installed.as_ref() != original.get("ExceptionsList")
                && installed.as_ref() == cur.fields.get("ExceptionsList")
                && (!patch.is_empty() || original_route || pending_bypass.contains(&cur.id))
            {
                patch.insert(
                    "ExceptionsList".into(),
                    original
                        .get("ExceptionsList")
                        .cloned()
                        .unwrap_or(Value::Null),
                );
            }
            if !patch.is_empty() {
                patches.insert(cur.id.clone(), patch);
            }
        }
        patches
    }
}

// Keep the lease until pause or process exit. A second instance must leave the owner's journal alone.
static OWNER: Mutex<Option<(u16, File)>> = Mutex::new(None);

fn lease(path: &Path) -> Result<File, String> {
    let dir = path.parent().ok_or("Missing proxy backup directory")?;
    ensure_not_symlink(dir)
        .and_then(|_| std::fs::create_dir_all(dir))
        .map_err(|e| e.to_string())?;
    let file = File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(0x0100) // O_NOFOLLOW on Darwin
        .open(path.with_extension("lock"))
        .map_err(|e| e.to_string())?;
    file.try_lock()
        .map_err(|e| format!("Another instance owns the system proxy backup: {e}"))?;
    Ok(file)
}

fn reserve_previous_port(
    port: u16,
    owned_port: Option<u16>,
) -> std::io::Result<Option<TcpListener>> {
    if owned_port == Some(port) {
        return Ok(None);
    }
    TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).map(Some)
}

fn recover(
    path: &Path,
    owned: Option<u16>,
    new_port: Option<u16>,
    restore_fields: impl FnOnce(&mut Recovery, bool) -> Result<bool, String>,
) -> Result<Option<u16>, String> {
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let mut recovery: Recovery = read_backup_file(path).ok_or("Cannot read system proxy backup")?;
    let port = recovery.journal.port();
    let reservation = reserve_previous_port(port, owned.filter(|p| *p == port).or(new_port));
    let mut restored_self_port = None;
    match reservation {
        Ok(_held_until_commit) => {
            if restore_fields(&mut recovery, true)? {
                restored_self_port = Some(port);
            }
        }
        // The lease excludes another AdShield owner. A different process has reused this port.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if !recovery.pending_bypass.is_empty() {
                let _ = restore_fields(&mut recovery, false)?;
            }
        }
        Err(e) => return Err(e.to_string()),
    }
    std::fs::remove_file(path).map_err(|e| e.to_string())?;
    Ok(restored_self_port)
}

impl Recovery {
    fn restore(
        &mut self,
        path: &Path,
        services: &[Service],
        restore_endpoints: bool,
        commit: impl FnOnce(&Patches) -> Result<(), String>,
    ) -> Result<bool, String> {
        let mut patches = self.journal.restores(services, &self.pending_bypass);
        if !restore_endpoints {
            // A reused listener belongs to someone else. Only finish a separately journaled bypass.
            patches.retain(|id, fields| {
                self.pending_bypass.contains(id)
                    && fields.len() == 1
                    && fields.contains_key("ExceptionsList")
            });
        }
        if patches.is_empty() && (!restore_endpoints || !self.apply_pending) {
            return Ok(false);
        }
        self.pending_bypass.extend(
            patches
                .iter()
                .filter(|(_, patch)| patch.contains_key("ExceptionsList"))
                .map(|(id, _)| id.clone()),
        );
        // Commit may reach disk before configd reports an apply failure.
        self.apply_pending = true;
        write_backup_file(path, self).map_err(|e| e.to_string())?;
        commit(&patches)?;
        Ok(true)
    }

    fn restore_with<S: ProxyStore>(
        &mut self,
        path: &Path,
        store: &S,
        prefs: &S::Session,
        restore_endpoints: bool,
    ) -> Result<bool, String> {
        self.restore(
            path,
            &store.services(prefs)?,
            restore_endpoints,
            |patches| store.commit(prefs, patches),
        )
    }
}

pub(super) fn enable(
    port: u16,
    detected: impl FnOnce(Option<UpstreamProxy>),
) -> Result<SystemProxyActivation, String> {
    let path = backup_file_path().ok_or("Missing system proxy backup location")?;
    enable_with(&SystemStore, &path, port, detected)
}

fn enable_with<S: ProxyStore>(
    store: &S,
    path: &Path,
    port: u16,
    detected: impl FnOnce(Option<UpstreamProxy>),
) -> Result<SystemProxyActivation, String> {
    let mut owner = OWNER.lock().map_err(|_| "System proxy lock poisoned")?;
    if !path.try_exists().map_err(|e| e.to_string())? {
        let services = store.services(&store.open(false)?)?;
        let effective = store.effective_proxies()?;
        let route = route(&services, &effective, port, None)?;
        if !route.os_configured {
            detected(route.chained_upstream.clone());
            return Ok(route);
        }
    }
    let owned_port = owner.as_ref().map(|(p, _)| *p);
    let fresh_lease = if owner.is_none() {
        Some(lease(path)?)
    } else {
        None
    };
    let prefs = store.open(true)?;
    let restored_self_port = recover(path, owned_port, Some(port), |recovery, endpoints| {
        recovery.restore_with(path, store, &prefs, endpoints)
    })?;
    let file = match owner.take() {
        Some((_, file)) => file,
        None => fresh_lease.expect("lease acquired when OWNER was empty"),
    };
    let services = store.services(&prefs)?;
    let effective = store.effective_proxies()?;
    let route = route(&services, &effective, port, restored_self_port)?;
    detected(route.chained_upstream.clone());
    if route.os_configured {
        let original: Vec<_> = services.into_iter().filter(|s| s.active).collect();
        let patches = takeover(&original, port);
        write_backup_file(path, &Journal::Current { port, original }).map_err(|e| e.to_string())?;
        if let Err(error) = store.commit(&prefs, &patches) {
            // Commit can succeed even when applying fails. Drop uncommitted staged edits first.
            drop(prefs);
            recover(path, Some(port), None, |recovery, endpoints| {
                recovery.restore_with(path, store, &store.open(true)?, endpoints)
            })
            .map_err(|rollback| format!("{error}. Recovery pending: {rollback}"))?;
            return Err(error);
        }
        *owner = Some((port, file));
    }
    Ok(route)
}

pub(super) fn restore() -> Result<(), String> {
    let path = backup_file_path().ok_or("Missing system proxy backup location")?;
    restore_with(&SystemStore, &path)
}

fn restore_with<S: ProxyStore>(store: &S, path: &Path) -> Result<(), String> {
    let mut owner = OWNER.lock().map_err(|_| "System proxy lock poisoned")?;
    if !path.try_exists().map_err(|e| e.to_string())? {
        let _ = owner.take();
        return Ok(());
    }
    let owned = owner.as_ref().map(|(port, _)| *port);
    let _fresh_lease = if owner.is_none() {
        Some(lease(path)?)
    } else {
        None
    };
    let _ = recover(path, owned, None, |recovery, endpoints| {
        let prefs = store.open(true)?;
        recovery.restore_with(path, store, &prefs, endpoints)
    })?;
    let _ = owner.take();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_OWNER_GUARD: Mutex<()> = Mutex::new(());

    struct OwnerTestReset;

    impl OwnerTestReset {
        fn new() -> Self {
            *OWNER.lock().expect("OWNER lock") = None;
            Self
        }
    }

    impl Drop for OwnerTestReset {
        fn drop(&mut self) {
            *OWNER.lock().expect("OWNER lock") = None;
        }
    }

    struct MockState {
        services: Vec<Service>,
        effective: Result<Fields, String>,
        commits: usize,
        effective_reads: usize,
        fail_next_commit: Option<String>,
    }

    struct MockProxyStore {
        state: Mutex<MockState>,
    }

    impl MockProxyStore {
        fn new(services: Vec<Service>, effective: Result<Fields, String>) -> Self {
            Self {
                state: Mutex::new(MockState {
                    services,
                    effective,
                    commits: 0,
                    effective_reads: 0,
                    fail_next_commit: None,
                }),
            }
        }
    }

    impl ProxyStore for MockProxyStore {
        type Session = bool;

        fn open(&self, write: bool) -> Result<Self::Session, String> {
            Ok(write)
        }

        fn services(&self, _session: &Self::Session) -> Result<Vec<Service>, String> {
            Ok(self.state.lock().expect("mock state").services.clone())
        }

        fn commit(&self, _session: &Self::Session, patches: &Patches) -> Result<(), String> {
            let mut state = self.state.lock().expect("mock state");
            state.commits += 1;
            if let Some(err) = state.fail_next_commit.take() {
                return Err(err);
            }
            for (sid, patch) in patches {
                let svc = state
                    .services
                    .iter_mut()
                    .find(|s| &s.id == sid)
                    .ok_or_else(|| format!("missing service {sid}"))?;
                for (k, v) in patch {
                    if v.is_null() {
                        svc.fields.remove(k);
                    } else {
                        svc.fields.insert(k.clone(), v.clone());
                    }
                }
            }
            Ok(())
        }

        fn effective_proxies(&self) -> Result<Fields, String> {
            let mut state = self.state.lock().expect("mock state");
            state.effective_reads += 1;
            state.effective.clone()
        }
    }

    struct TempDirGuard(std::path::PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir =
                std::env::temp_dir().join(format!("{prefix}-{}-{n}-{nanos}", std::process::id()));
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn service(fields: Value) -> Service {
        Service {
            id: "abcd".into(),
            name: "Wi-Fi".into(),
            active: true,
            fields: fields.as_object().unwrap().clone(),
        }
    }

    fn empty_fields() -> Fields {
        Fields::new()
    }

    #[test]
    fn vpn_ownership_survives_both_start_orders_and_partial_takeover() {
        for flag in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
            assert!(route(&[service(json!({flag:1}))], &empty_fields(), 17890, None).is_err());
        }
        let mut wifi = service(json!({"HTTPProxy":"vpn.local","HTTPPort":7890}));
        assert!(
            !route(&[wifi.clone()], &empty_fields(), 17890, None)
                .unwrap()
                .os_configured
        );
        wifi.fields.insert("HTTPEnable".into(), json!(1));
        assert_eq!(
            route(&[wifi.clone()], &empty_fields(), 17890, None)
                .unwrap()
                .chained_upstream
                .unwrap()
                .display_addr(),
            "vpn.local:7890"
        );
        wifi.fields
            .extend(service(json!({"HTTPSEnable":1,"HTTPSProxy":"other","HTTPSPort":7891})).fields);
        assert!(route(&[wifi], &empty_fields(), 17890, None).is_err());
        let original = service(json!({"ExceptionsList":["*.corp.test"]}));
        let mut current = original.clone();
        current.fields.extend(
            takeover(std::slice::from_ref(&original), 17890)
                .remove("abcd")
                .unwrap(),
        );
        let journal = Journal::Current {
            port: 17890,
            original: vec![original],
        };
        current
            .fields
            .extend(service(json!({"HTTPPort":7891,"ExceptionsList":["vpn.internal"]})).fields);
        let patch = &journal.restores(&[current], &BTreeSet::new())["abcd"];
        assert_eq!(
            *patch,
            service(json!({"HTTPSEnable":null,"HTTPSProxy":null,"HTTPSPort":null})).fields
        );
    }

    #[test]
    fn recovery_respects_service_ids_and_does_not_touch_a_vpn_owned_field() {
        let mut first = service(json!({"HTTPEnable":0,"ExceptionsList":["*.corp"]}));
        let mut second = service(json!({}));
        second.id = "second".into();
        second.name = "Ethernet".into();
        let original = vec![first.clone(), second.clone()];
        let patches = takeover(&original, 17890);
        assert_eq!(patches.len(), 2);
        first.fields.extend(patches[&first.id].clone());
        second.fields.extend(patches[&second.id].clone());
        first.name = "Renamed".into();
        second.fields.insert("HTTPSPort".into(), json!(7890));
        let journal = Journal::Current {
            port: 17890,
            original,
        };
        let restored = journal.restores(&[first, second], &BTreeSet::new());
        assert_eq!(restored["abcd"]["ExceptionsList"], json!(["*.corp"]));
        assert_eq!(restored["abcd"]["HTTPEnable"], json!(0));
        assert!(!restored["second"].contains_key("HTTPSPort"));
        assert!(
            route(
                &[service(json!({"HTTPEnable":"unknown"}))],
                &empty_fields(),
                17890,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn bypass_recovery_retries_after_read_write_and_apply_failures() {
        let dir =
            std::env::temp_dir().join(format!("adshield-restore-retry-{}", std::process::id()));
        let path = dir.join(BACKUP_FILE_NAME);
        let port = TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let original = service(json!({"ExceptionsList":["*.corp.test"]}));
        let mut current = original.clone();
        current.fields.extend(
            takeover(std::slice::from_ref(&original), port)
                .remove("abcd")
                .unwrap(),
        );
        write_backup_file(
            &path,
            &Journal::Current {
                port,
                original: vec![original.clone()],
            },
        )
        .unwrap();
        let retry = |r: &mut Recovery, endpoints| {
            r.restore(&path, std::slice::from_ref(&current), endpoints, |_| {
                Err("write failed".into())
            })
        };
        assert!(recover(&path, Some(port), None, |_, _| Err("read failed".into())).is_err());
        assert!(recover(&path, Some(port), None, retry).is_err());
        let journal: Recovery = read_backup_file(&path).unwrap();
        assert!(journal.pending_bypass.contains("abcd"));
        let installed = current.fields["ExceptionsList"].clone();
        current.fields = original.fields.clone();
        current.fields.insert("ExceptionsList".into(), installed);
        let mut edited = current.clone();
        edited
            .fields
            .insert("ExceptionsList".into(), json!(["vpn.internal"]));
        assert!(
            journal
                .journal
                .restores(&[edited], &journal.pending_bypass)
                .is_empty()
        );
        assert!(
            recover(&path, Some(port), None, |r, endpoints| r.restore(
                &path,
                &[current],
                endpoints,
                |patches| {
                    assert_eq!(patches["abcd"], original.fields);
                    Err("commit succeeded, apply failed".into())
                }
            ))
            .is_err()
        );
        recover(&path, Some(port), None, |r, endpoints| {
            r.restore(&path, &[original], endpoints, |patches| {
                assert!(patches.is_empty());
                Ok(())
            })
        })
        .unwrap();
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn older_partial_restore_and_live_ownership_are_checked_independently() {
        let port = 17890;
        let original = service(json!({"ExceptionsList":["*.corp"]}));
        let mut current = original.clone();
        current.fields.extend(
            takeover(std::slice::from_ref(&original), port)
                .remove("abcd")
                .unwrap(),
        );
        assert!(routes_to_listener(&current.fields, port));
        for (key, value) in [
            ("HTTPPort", json!(7892)),
            ("ProxyAutoConfigEnable", json!(1)),
            ("HTTPSEnable", json!(0)),
        ] {
            let mut edited = current.fields.clone();
            edited.insert(key.into(), value);
            assert!(!routes_to_listener(&edited, port));
        }
        let legacy: Journal = serde_json::from_value(json!({
            "adshield_port": port, "services": [{"service":"Wi-Fi", "web": ProxyEndpoint::default(),
            "secure_web": ProxyEndpoint::default(), "socks": ProxyEndpoint::default(), "bypass_domains":["*.corp"]}]
        })).unwrap();
        let mut foreign = current.clone();
        foreign.fields.insert("HTTPPort".into(), json!(7892));
        foreign.fields.insert("HTTPSPort".into(), json!(7892));
        assert!(
            legacy
                .restores(std::slice::from_ref(&foreign), &BTreeSet::new())
                .is_empty()
        );
        assert!(
            legacy
                .restores(&[foreign], &BTreeSet::from(["abcd".into()]))
                .is_empty()
        );
        current.fields.retain(|key, _| key == "ExceptionsList");
        assert_eq!(
            legacy.restores(&[current], &BTreeSet::new())["abcd"],
            original.fields
        );
    }

    #[test]
    fn reused_listener_permits_only_the_independent_pending_bypass() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let original = service(json!({"ExceptionsList":["*.corp"]}));
        let mut other = original.clone();
        other.id = "lan".into();
        let services = vec![original.clone(), other.clone()];
        let takeover = takeover(&services, port);
        let mut restored = original.clone();
        restored.fields.insert(
            "ExceptionsList".into(),
            takeover["abcd"]["ExceptionsList"].clone(),
        );
        other.fields.extend(takeover["lan"].clone());
        let dir = std::env::temp_dir().join(format!("adshield-bypass-port-{}", std::process::id()));
        let path = dir.join(BACKUP_FILE_NAME);
        write_backup_file(
            &path,
            &Recovery {
                journal: Journal::Current {
                    port,
                    original: services,
                },
                pending_bypass: BTreeSet::from(["abcd".into(), "lan".into()]),
                apply_pending: true,
            },
        )
        .unwrap();
        recover(&path, None, None, |r, endpoints| {
            r.restore(&path, &[restored, other], endpoints, |patches| {
                assert_eq!(patches, &Patches::from([("abcd".into(), original.fields)]));
                Ok(())
            })
        })
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn occupied_crash_port_and_live_journal_are_never_reclaimed() {
        let other = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let old = other.local_addr().unwrap().port();
        assert_eq!(
            reserve_previous_port(old, None).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        drop(other);
        let held = reserve_previous_port(old, None).unwrap().unwrap();
        assert!(TcpListener::bind(("127.0.0.1", old)).is_err());
        drop(held);
        let dir = std::env::temp_dir().join(format!("adshield-lease-{}", std::process::id()));
        let path = dir.join(BACKUP_FILE_NAME);
        let first = lease(&path).unwrap();
        assert!(lease(&path).is_err());
        let live = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = live.local_addr().unwrap().port();
        let backup = Journal::Current {
            port,
            original: vec![],
        };
        write_backup_file(&path, &backup).unwrap();
        recover(&path, None, None, |_, _| panic!("reused VPN port")).unwrap();
        assert!(!path.exists());
        drop(live);
        write_backup_file(&path, &backup).unwrap();
        let failure = recover(&path, None, None, |_, _| {
            assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
            Err("transient failure".into())
        });
        assert!(failure.is_err() && path.exists());
        recover(&path, None, None, |_, _| Ok(false)).unwrap();
        assert!(!path.exists());
        drop(first);
        assert!(lease(&path).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enable_preserves_dynamic_and_scoped_proxies_when_persistent_services_are_empty() {
        let _guard = TEST_OWNER_GUARD.lock().expect("test owner lock");
        let _reset = OwnerTestReset::new();

        // 1. Dynamic store PAC active while persistent Wi-Fi has no proxy.
        let dir1 = TempDirGuard::new("adshield-dyn-pac");
        let path1 = dir1.path().join(BACKUP_FILE_NAME);
        let store1 = MockProxyStore::new(
            vec![service(json!({}))],
            Ok(service(json!({"ProxyAutoConfigEnable": 1})).fields),
        );
        let mut cb1 = None;
        let err1 = enable_with(&store1, &path1, 17890, |up| cb1 = Some(up)).unwrap_err();
        assert!(err1.contains("Automatic proxy configuration"), "{err1}");
        assert!(cb1.is_none());
        assert!(!path1.exists());
        let s1 = store1.state.lock().expect("mock state");
        assert!(s1.effective_reads >= 1);
        assert_eq!(s1.commits, 0);

        // 2. Scoped interface PAC active while top-level and persistent services are empty.
        let dir2 = TempDirGuard::new("adshield-scoped-pac");
        let path2 = dir2.path().join(BACKUP_FILE_NAME);
        let scoped_pac = json!({
            "__SCOPED__": {
                "utun3": { "ProxyAutoConfigEnable": 1 }
            }
        });
        let store2 = MockProxyStore::new(
            vec![service(json!({}))],
            Ok(scoped_pac.as_object().unwrap().clone()),
        );
        let err2 = enable_with(&store2, &path2, 17890, |_| {}).unwrap_err();
        assert!(err2.contains("Automatic proxy configuration"), "{err2}");
        assert_eq!(store2.state.lock().expect("mock state").commits, 0);

        // 3. Dynamic store static VPN HTTP proxy while persistent Wi-Fi is empty.
        let dir3 = TempDirGuard::new("adshield-dyn-http");
        let path3 = dir3.path().join(BACKUP_FILE_NAME);
        let store3 = MockProxyStore::new(
            vec![service(json!({}))],
            Ok(
                service(json!({"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7890}))
                    .fields,
            ),
        );
        let mut detected = None;
        let act3 = enable_with(&store3, &path3, 17890, |up| detected = Some(up)).unwrap();
        assert!(!act3.os_configured);
        assert_eq!(
            act3.chained_upstream
                .as_ref()
                .map(UpstreamProxy::display_addr),
            Some("127.0.0.1:7890".into())
        );
        assert_eq!(detected, Some(act3.chained_upstream));
        assert!(!path3.exists());
        assert_eq!(store3.state.lock().expect("mock state").commits, 0);

        // 4. Unreadable effective proxy fails closed with 0 commits.
        let dir4 = TempDirGuard::new("adshield-dyn-err");
        let path4 = dir4.path().join(BACKUP_FILE_NAME);
        let store4 = MockProxyStore::new(
            vec![service(json!({}))],
            Err("Cannot read macOS proxy settings".into()),
        );
        assert!(enable_with(&store4, &path4, 17890, |_| {}).is_err());
        assert_eq!(store4.state.lock().expect("mock state").commits, 0);
        assert!(!path4.exists());
    }

    #[test]
    fn restore_failure_preserves_owner_and_allows_retry_while_listener_is_open() {
        let _guard = TEST_OWNER_GUARD.lock().expect("test owner lock");
        let _reset = OwnerTestReset::new();
        let dir = TempDirGuard::new("adshield-restore-owner");
        let path = dir.path().join(BACKUP_FILE_NAME);
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let store = MockProxyStore::new(
            vec![service(json!({"ExceptionsList": ["*.corp.test"]}))],
            Ok(empty_fields()),
        );

        let act = enable_with(&store, &path, port, |_| {}).unwrap();
        assert!(act.os_configured);
        assert!(path.exists());
        assert_eq!(
            OWNER.lock().expect("OWNER").as_ref().map(|(p, _)| *p),
            Some(port)
        );
        assert!(routes_to_listener(
            &store.state.lock().expect("mock").services[0].fields,
            port
        ));

        store.state.lock().expect("mock").fail_next_commit =
            Some("Cannot commit and apply macOS proxy settings".into());
        let err = restore_with(&store, &path).unwrap_err();
        assert!(err.contains("Cannot commit"), "{err}");
        assert!(path.exists());
        assert_eq!(
            OWNER.lock().expect("OWNER").as_ref().map(|(p, _)| *p),
            Some(port)
        );

        // Listener is still bound to `port`; retrying restore must use OWNER lease rather than AddrInUse.
        restore_with(&store, &path).unwrap();
        assert!(!path.exists());
        assert!(OWNER.lock().expect("OWNER").is_none());
        let fields = &store.state.lock().expect("mock").services[0].fields;
        assert!(!routes_to_listener(fields, port));
        assert_eq!(fields["ExceptionsList"], json!(["*.corp.test"]));
        drop(listener);
    }

    #[test]
    fn observe_system_proxy_tracks_vpn_port_changes_protocol_switches_and_teardown() {
        let _guard = TEST_OWNER_GUARD.lock().expect("test owner lock");
        let _reset = OwnerTestReset::new();
        let dir = TempDirGuard::new("adshield-observe-upstream");
        let path = dir.path().join(BACKUP_FILE_NAME);
        let port = 17890;

        // 1. Owned by AdShield initially.
        let store = MockProxyStore::new(vec![service(json!({}))], Ok(empty_fields()));
        let act = enable_with(&store, &path, port, |_| {}).unwrap();
        assert!(act.os_configured);
        let self_fields = store.state.lock().expect("mock").services[0].fields.clone();
        store.state.lock().expect("mock").effective = Ok(self_fields);
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: true,
                chained_upstream: None,
            }
        );

        // 2. VPN takes over dynamic store on 7891 while persistent service still points at self port.
        store.state.lock().expect("mock").effective = Ok(service(
            json!({"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7891}),
        )
        .fields);
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: false,
                chained_upstream: Some(UpstreamProxy::Http {
                    host: "127.0.0.1".into(),
                    port: 7891,
                }),
            }
        );

        // 3. VPN changes port to 7892 in dynamic store.
        store.state.lock().expect("mock").effective = Ok(service(
            json!({"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7892}),
        )
        .fields);
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: false,
                chained_upstream: Some(UpstreamProxy::Http {
                    host: "127.0.0.1".into(),
                    port: 7892,
                }),
            }
        );

        // 4. VPN switches to SOCKS5 on 1080.
        store.state.lock().expect("mock").effective = Ok(service(
            json!({"SOCKSEnable": 1, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 1080}),
        )
        .fields);
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: false,
                chained_upstream: Some(UpstreamProxy::Socks5 {
                    host: "127.0.0.1".into(),
                    port: 1080,
                }),
            }
        );

        // 5. VPN switches to PAC: no static upstream to chain.
        store.state.lock().expect("mock").effective =
            Ok(service(json!({"ProxyAutoConfigEnable": 1})).fields);
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: false,
                chained_upstream: None,
            }
        );

        // 6. VPN clears proxies completely: falls back to direct (None).
        store.state.lock().expect("mock").effective = Ok(empty_fields());
        store.state.lock().expect("mock").services = vec![service(json!({}))];
        assert_eq!(
            observe_system_proxy_with(&store, port),
            ProxyObservation {
                owned: false,
                chained_upstream: None,
            }
        );
    }
}
