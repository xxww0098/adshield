//! Read-only `sysctl(net.inet.tcp/udp.pcblist_n)` socket-to-PID resolver replacing AdGuard's
//! setuid `adguard-connresolver` binary (zero setuid, bounds-checked kernel buffer walk).

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Transport protocol for socket-owner lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketTransport {
    Tcp,
    Udp,
}

/// Process owning a local TCP or UDP socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSocketOwner {
    pub pid: i32,
    pub executable_path: Option<String>,
}

/// Resolves the local process `(pid, executable_path)` owning `(transport, local, remote)`
/// on macOS via read-only `sysctlbyname("net.inet.tcp.pcblist_n" / "net.inet.udp.pcblist_n")`
/// + `proc_pidpath`. Returns `None` cleanly on non-macOS platforms (keeping Linux CI green).
#[must_use]
pub fn resolve_socket_owner(
    transport: SocketTransport,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ResolvedSocketOwner> {
    #[cfg(target_os = "macos")]
    {
        macos_impl::resolve_socket_owner_macos(transport, local, remote)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (transport, local, remote);
        None
    }
}

/// Validates a raw macOS `xinpgen` framing header (`xig_len` >= 24 and <= buffer size),
/// shared across runtime parsing and cross-platform unit tests.
#[must_use]
pub fn parse_xinpgen_header_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 24 {
        return None;
    }
    let xig_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if xig_len < 24 || xig_len > buf.len() {
        return None;
    }
    Some(xig_len)
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::{ffi::CString, net::SocketAddr};

    use super::{ResolvedSocketOwner, SocketTransport, parse_xinpgen_header_len};

    const XSO_SOCKET: u32 = 0x001;
    const XSO_INPCB: u32 = 0x010;
    const INP_IPV4: u8 = 0x01;
    const INP_IPV6: u8 = 0x02;

    /// Queries macOS `proc_pidpath` safely into a stack buffer.
    fn lookup_proc_pidpath(pid: i32) -> Option<String> {
        if pid <= 0 {
            return None;
        }
        unsafe extern "C" {
            fn proc_pidpath(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> i32;
        }
        let mut buf = [0u8; 4096];
        // SAFETY: `buf` is a valid writable 4096-byte buffer; `proc_pidpath` writes at most
        // `buf.len()` bytes and returns the positive byte length written (or <= 0 on failure).
        let n = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let slice = &buf[..(n as usize).min(buf.len())];
        std::str::from_utf8(slice).ok().map(str::to_owned)
    }

    pub fn resolve_socket_owner_macos(
        transport: SocketTransport,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> Option<ResolvedSocketOwner> {
        let name = match transport {
            SocketTransport::Tcp => CString::new("net.inet.tcp.pcblist_n").ok()?,
            SocketTransport::Udp => CString::new("net.inet.udp.pcblist_n").ok()?,
        };

        let mut size: libc::size_t = 0;
        // SAFETY: Querying required buffer length with null oldp per POSIX/Darwin `sysctlbyname`.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || !(48..=64 * 1024 * 1024).contains(&size) {
            return None;
        }

        // Add slight headroom for concurrent socket creation between the two sysctl calls.
        let alloc_size = size.saturating_add(size / 8).min(64 * 1024 * 1024);
        let mut buf = vec![0u8; alloc_size];
        let mut actual_size = alloc_size;
        // SAFETY: `buf` has capacity `actual_size` bytes and `sysctlbyname` writes <= `actual_size`.
        let rc2 = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut actual_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc2 != 0 || actual_size < 48 {
            return None;
        }
        buf.truncate(actual_size);

        let start = parse_xinpgen_header_len(&buf)?;
        let mut offset = start;
        let mut current_pid: Option<i32> = None;
        let mut matched_local_port = false;

        let target_lport = local.port().to_be();
        let target_rport = remote.map(|r| r.port().to_be());
        let want_v4 = local.is_ipv4();

        while offset + 8 <= buf.len() {
            let xgn_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
            let xgn_kind = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().ok()?);
            if xgn_len < 8 || offset + xgn_len > buf.len() {
                break;
            }
            // Trailing `xinpgen` terminator has `xgn_len == 24` and `xgn_kind == 0` or ends buffer.
            if xgn_len == 24 && offset + xgn_len >= buf.len() {
                break;
            }

            let record = &buf[offset..offset + xgn_len];
            if xgn_kind == XSO_SOCKET && record.len() >= 72 {
                // In Darwin `xsocket_n`, `so_last_pid` is an i32 stored after header/flags fields
                // (exact ABI offset 68 on arm64/x86_64 macOS 12–15).
                let pid = i32::from_ne_bytes(record[68..72].try_into().ok()?);
                if pid > 0 {
                    current_pid = Some(pid);
                }
            } else if xgn_kind == XSO_INPCB && record.len() >= 48 {
                // In Darwin `xinpcb_n`, `inp_fport` is u16 at offset 16, `inp_lport` at offset 18,
                // and `inp_vflag` is u8 at offset 44.
                let fport = u16::from_ne_bytes([record[16], record[17]]);
                let lport = u16::from_ne_bytes([record[18], record[19]]);
                let vflag = record[44];
                let family_ok = if want_v4 {
                    (vflag & INP_IPV4) != 0
                } else {
                    (vflag & INP_IPV6) != 0
                };
                if family_ok && lport == target_lport {
                    let remote_ok = target_rport.is_none_or(|rp| fport == rp || fport == 0);
                    if remote_ok {
                        matched_local_port = true;
                    }
                }
            }

            if matched_local_port
                && let Some(pid) = current_pid
            {
                return Some(ResolvedSocketOwner {
                    pid,
                    executable_path: lookup_proc_pidpath(pid),
                });
            }

            // Advance 8-byte aligned per Darwin `ROUNDUP64`.
            let step = (xgn_len + 7) & !7;
            if step == 0 {
                break;
            }
            offset = offset.saturating_add(step);
        }

        None
    }
}
