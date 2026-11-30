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

fn route(services: &[Service], port: u16) -> Result<SystemProxyActivation, String> {
    const EXPORT: &str = "Use Filters → Export → DNS Rules with your VPN.";
    let mut endpoints = Vec::new();
    let mut dormant = false;
    let mut names = Vec::new();
    for svc in services.iter().filter(|s| s.active) {
        names.push(svc.name.clone());
        if [
            "HTTPEnable",
            "HTTPSEnable",
            "SOCKSEnable",
            "ProxyAutoConfigEnable",
            "ProxyAutoDiscoveryEnable",
        ]
        .iter()
        .filter_map(|key| svc.fields.get(*key))
        .any(|v| !v.is_boolean() && !matches!(v.as_u64(), Some(0 | 1)))
        {
            return Err(format!(
                "Cannot determine proxy ownership for {}. {EXPORT}",
                svc.name
            ));
        }
        if ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
            .iter()
            .any(|k| svc.fields.get(*k).is_some_and(is_on))
        {
            return Err(format!("Automatic proxy configuration is active. {EXPORT}"));
        }
        for proto in ["HTTPS", "HTTP", "SOCKS"] {
            let ep = endpoint(&svc.fields, proto);
            if ep.enabled {
                let up = if proto == "SOCKS" {
                    ep.as_socks_upstream(port)
                } else {
                    ep.as_http_upstream(port)
                };
                endpoints.push(
                    up.ok_or_else(|| format!("Unsupported system proxy endpoint. {EXPORT}"))?,
                );
            } else if proto != "SOCKS"
                && !ep.host.is_empty()
                && ep.port != 0
                && !(is_loopback_host(&ep.host) && ep.port == port)
            {
                dormant = true;
            }
        }
    }
    if names.is_empty() {
        return Err("No active macOS network service found".into());
    }
    let upstream = endpoints.first().cloned();
    if let Some(first) = &upstream {
        // HTTP and SOCKS on the same VPN listener may share its host and port.
        if endpoints.iter().any(|up| {
            !up.display_addr()
                .eq_ignore_ascii_case(&first.display_addr())
        }) {
            return Err(format!(
                "Multiple system proxy endpoints are active. {EXPORT}"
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

pub(super) fn owns_system_proxy(port: u16) -> bool {
    if !OWNER
        .lock()
        .is_ok_and(|owner| owner.as_ref().is_some_and(|(p, _)| *p == port))
    {
        return false;
    }
    // SAFETY: the bridge copies the live global dictionary without opening a write session.
    let effective: Result<Fields, _> = decode_json(unsafe { adshield_effective_proxies() });
    if !effective.is_ok_and(|fields| routes_to_listener(&fields, port)) {
        return false;
    }
    Preferences::open(false)
        .and_then(|prefs| prefs.services())
        .is_ok_and(|services| {
            let mut active = services.iter().filter(|svc| svc.active).peekable();
            active.peek().is_some() && active.all(|svc| routes_to_listener(&svc.fields, port))
        })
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
    restore_fields: impl FnOnce(&mut Recovery, bool) -> Result<(), String>,
) -> Result<(), String> {
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let mut recovery: Recovery = read_backup_file(path).ok_or("Cannot read system proxy backup")?;
    let port = recovery.journal.port();
    let reservation = reserve_previous_port(port, owned.filter(|p| *p == port).or(new_port));
    match reservation {
        Ok(_held_until_commit) => restore_fields(&mut recovery, true)?,
        // The lease excludes another AdShield owner. A different process has reused this port.
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            if !recovery.pending_bypass.is_empty() {
                restore_fields(&mut recovery, false)?;
            }
        }
        Err(e) => return Err(e.to_string()),
    }
    std::fs::remove_file(path).map_err(|e| e.to_string())
}

impl Recovery {
    fn restore(
        &mut self,
        path: &Path,
        services: &[Service],
        restore_endpoints: bool,
        commit: impl FnOnce(&Patches) -> Result<(), String>,
    ) -> Result<(), String> {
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
            return Ok(());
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
        commit(&patches)
    }

    fn restore_preferences(
        &mut self,
        path: &Path,
        prefs: &Preferences,
        restore_endpoints: bool,
    ) -> Result<(), String> {
        self.restore(path, &prefs.services()?, restore_endpoints, |patches| {
            prefs.commit(patches)
        })
    }
}

pub(super) fn enable(
    port: u16,
    detected: impl FnOnce(Option<UpstreamProxy>),
) -> Result<SystemProxyActivation, String> {
    let path = backup_file_path().ok_or("Missing system proxy backup location")?;
    let mut owner = OWNER.lock().map_err(|_| "System proxy lock poisoned")?;
    if !path.try_exists().map_err(|e| e.to_string())? {
        let route = route(&Preferences::open(false)?.services()?, port)?;
        if !route.os_configured {
            detected(route.chained_upstream.clone());
            return Ok(route);
        }
    }
    let previous = owner.take();
    let owned_port = previous.as_ref().map(|(p, _)| *p);
    let file = match previous {
        Some((_, file)) => file,
        None => lease(&path)?,
    };
    let prefs = Preferences::open(true)?;
    recover(&path, owned_port, Some(port), |recovery, endpoints| {
        recovery.restore_preferences(&path, &prefs, endpoints)
    })?;
    let services = prefs.services()?;
    let route = route(&services, port)?;
    detected(route.chained_upstream.clone());
    if route.os_configured {
        let original: Vec<_> = services.into_iter().filter(|s| s.active).collect();
        let patches = takeover(&original, port);
        write_backup_file(&path, &Journal::Current { port, original })
            .map_err(|e| e.to_string())?;
        if let Err(error) = prefs.commit(&patches) {
            // Commit can succeed even when applying fails. Drop uncommitted staged edits first.
            drop(prefs);
            recover(&path, Some(port), None, |recovery, endpoints| {
                recovery.restore_preferences(&path, &Preferences::open(true)?, endpoints)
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
    let mut owner = OWNER.lock().map_err(|_| "System proxy lock poisoned")?;
    let previous = owner.take();
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let owned = previous.as_ref().map(|(port, _)| *port);
    let _lease = match previous {
        Some((_, file)) => file,
        None => lease(&path)?,
    };
    recover(&path, owned, None, |recovery, endpoints| {
        recovery.restore_preferences(&path, &Preferences::open(true)?, endpoints)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(fields: Value) -> Service {
        Service {
            id: "abcd".into(),
            name: "Wi-Fi".into(),
            active: true,
            fields: fields.as_object().unwrap().clone(),
        }
    }

    #[test]
    fn vpn_ownership_survives_both_start_orders_and_partial_takeover() {
        for flag in ["ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"] {
            assert!(route(&[service(json!({flag:1}))], 17890).is_err());
        }
        let mut wifi = service(json!({"HTTPProxy":"vpn.local","HTTPPort":7890}));
        assert!(!route(&[wifi.clone()], 17890).unwrap().os_configured);
        wifi.fields.insert("HTTPEnable".into(), json!(1));
        assert_eq!(
            route(&[wifi.clone()], 17890)
                .unwrap()
                .chained_upstream
                .unwrap()
                .display_addr(),
            "vpn.local:7890"
        );
        wifi.fields
            .extend(service(json!({"HTTPSEnable":1,"HTTPSProxy":"other","HTTPSPort":7891})).fields);
        assert!(route(&[wifi], 17890).is_err());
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
        assert!(route(&[service(json!({"HTTPEnable":"unknown"}))], 17890).is_err());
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
        recover(&path, None, None, |_, _| Ok(())).unwrap();
        assert!(!path.exists());
        drop(first);
        assert!(lease(&path).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
