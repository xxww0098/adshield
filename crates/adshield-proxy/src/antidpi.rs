//! Upstream outer `AntiDpiWriter` implementing TLS ClientHello record splitting (all 5 SNI
//! placement strategies + optional delay) and plain-HTTP first-packet obfuscation.
//!
//! Mounted on the *outer* upstream transport socket in the `Peel -> Filter -> Wrap` pipeline so
//! it cleanly splits the outbound `rustls` ClientHello record (even when fragmented across
//! multiple `poll_write` calls or carrying >1.6 KiB post-quantum `X25519MLKEM768` extensions),
//! while sharing a per-session `Arc<AtomicBool>` (`anti_dpi_exempt`) with `StealthModeFilter`
//! for `$stealth` exceptions.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use adshield_proto::{AntiDpiConfig, AntiDpiSplitStrategy};
use adshield_tls::parse_client_hello_preview;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Sleep, sleep},
};

/// Maximum buffered first-packet bytes (5-byte TLS record header + max 16 KiB RFC 8446 fragment).
pub const MAX_ANTIDPI_BUFFER_BYTES: usize = 16 * 1024 + 5;

const PLAIN_HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

struct DrainingState {
    first: Vec<u8>,
    first_pos: usize,
    second: Vec<u8>,
    second_pos: usize,
    delay: Option<Pin<Box<Sleep>>>,
    /// Original caller write length owed back on the next `poll_write` after a `Poll::Pending`.
    deferred_return_len: Option<usize>,
}

impl DrainingState {
    fn split(first: Vec<u8>, second: Vec<u8>, deferred_return_len: Option<usize>) -> Self {
        Self {
            first,
            first_pos: 0,
            second,
            second_pos: 0,
            delay: None,
            deferred_return_len,
        }
    }

    fn raw(bytes: Vec<u8>, deferred_return_len: Option<usize>) -> Self {
        Self {
            first: Vec::new(),
            first_pos: 0,
            second: bytes,
            second_pos: 0,
            delay: None,
            deferred_return_len,
        }
    }
}

enum AntiDpiState {
    /// Accumulating the first outbound TLS ClientHello (or plain HTTP request when enabled)
    /// across one or more `poll_write` calls. Invariant: `accum.len() < MAX_ANTIDPI_BUFFER_BYTES`.
    Collecting { accum: Vec<u8> },
    /// Draining split or raw staged bytes to `inner`.
    Draining(DrainingState),
    /// First packet finished; zero-overhead direct passthrough.
    Passthrough,
}

/// Wraps an upstream `AsyncRead + AsyncWrite` transport and applies AntiDPI transformations
/// to the first outbound TLS ClientHello or plain HTTP request packet.
pub struct AntiDpiWriter<S> {
    inner: S,
    config: AntiDpiConfig,
    exempt: Arc<AtomicBool>,
    state: AntiDpiState,
}

impl<S: std::fmt::Debug> std::fmt::Debug for AntiDpiWriter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state_label = match self.state {
            AntiDpiState::Collecting { .. } => "Collecting",
            AntiDpiState::Draining(_) => "Draining",
            AntiDpiState::Passthrough => "Passthrough",
        };
        f.debug_struct("AntiDpiWriter")
            .field("enabled", &self.config.enabled)
            .field("state", &state_label)
            .finish()
    }
}

impl<S> AntiDpiWriter<S> {
    /// Creates a new [`AntiDpiWriter`] wrapping `inner` with shared session exemption flag.
    #[must_use]
    pub fn new(inner: S, config: AntiDpiConfig, exempt: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            config,
            exempt,
            state: AntiDpiState::Collecting { accum: Vec::new() },
        }
    }

    /// Consumes the wrapper and returns the inner stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

/// Splits a single TLS Handshake ClientHello record (`0x16 0x03 ...`) into two syntactically
/// valid TLS Handshake records according to `cfg.split_strategy` and `client_hello_split_fragment_size`.
///
/// Returns `None` if `record` is not a splittable TLS ClientHello record.
#[must_use]
pub fn split_tls_client_hello_record(
    record: &[u8],
    cfg: &AntiDpiConfig,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if record.len() < 12 || record[0] != 0x16 || record[1] != 0x03 {
        return None;
    }
    let ver_maj = record[1];
    let ver_min = record[2];
    let rec_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    if rec_len < 6 || 5 + rec_len > record.len() {
        return None;
    }

    let preview = parse_client_hello_preview(&record[..5 + rec_len])?;
    let payload = &record[5..5 + rec_len];
    let trailing = &record[5 + rec_len..];

    let raw_split_in_record = match cfg.split_strategy {
        AntiDpiSplitStrategy::MiddleOfSni => preview
            .sni_hostname_range
            .map(|(s, e)| s + (e.saturating_sub(s) / 2).max(1))
            .unwrap_or_else(|| 5 + usize::from(cfg.client_hello_split_fragment_size.max(1))),
        AntiDpiSplitStrategy::BeforeSniHeader => preview
            .sni_extension_offset
            .map(|off| off.saturating_sub(1).max(6))
            .unwrap_or_else(|| 5 + usize::from(cfg.client_hello_split_fragment_size.max(1))),
        AntiDpiSplitStrategy::EndOfSni => preview
            .sni_hostname_range
            .map(|(_, e)| e.saturating_sub(1).max(6))
            .unwrap_or_else(|| 5 + usize::from(cfg.client_hello_split_fragment_size.max(1))),
        AntiDpiSplitStrategy::RandomInSni => preview
            .sni_hostname_range
            .map(|(s, e)| {
                let span = e.saturating_sub(s).max(1);
                // Deterministic-per-record jitter derived from ClientHello random byte at offset 11.
                let jitter = usize::from(record.get(11).copied().unwrap_or(1)) % span;
                (s + jitter).max(6)
            })
            .unwrap_or_else(|| 5 + usize::from(cfg.client_hello_split_fragment_size.max(1))),
        AntiDpiSplitStrategy::FixedOffset => {
            5 + usize::from(cfg.client_hello_split_fragment_size.max(1))
        }
    };

    let split_in_payload = raw_split_in_record
        .saturating_sub(5)
        .clamp(1, payload.len() - 1);

    let part1_payload = &payload[..split_in_payload];
    let part2_payload = &payload[split_in_payload..];

    let mut rec1 = Vec::with_capacity(5 + part1_payload.len());
    rec1.extend_from_slice(&[
        0x16,
        ver_maj,
        ver_min,
        ((part1_payload.len() >> 8) & 0xFF) as u8,
        (part1_payload.len() & 0xFF) as u8,
    ]);
    rec1.extend_from_slice(part1_payload);

    let mut rec2 = Vec::with_capacity(5 + part2_payload.len() + trailing.len());
    rec2.extend_from_slice(&[
        0x16,
        ver_maj,
        ver_min,
        ((part2_payload.len() >> 8) & 0xFF) as u8,
        (part2_payload.len() & 0xFF) as u8,
    ]);
    rec2.extend_from_slice(part2_payload);
    rec2.extend_from_slice(trailing);

    Some((rec1, rec2))
}

/// Applies plain-HTTP first-packet AntiDPI obfuscation (space juggling / benign header padding
/// / fragment split) while keeping the request RFC 9112 compliant.
#[must_use]
pub fn obfuscate_plain_http_first_packet(
    buf: &[u8],
    cfg: &AntiDpiConfig,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if !looks_like_plain_http_request(buf) {
        return None;
    }
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let mut transformed = buf.to_vec();

    if cfg.http_space_juggling {
        // RFC 9112 allows OWS after `Host:` colon; insert extra OWS after `Host:` if present.
        if let Some(pos) = find_ascii_case_insensitive(&transformed[..header_end], b"\r\nhost: ") {
            transformed.insert(pos + 7, b' ');
        }
    }
    if cfg.increase_first_packet_size
        && let Some(end_now) = transformed.windows(4).position(|w| w == b"\r\n\r\n")
    {
        let pad = b"\r\nX-AdShield-Pad: 0123456789abcdef0123456789abcdef";
        transformed.splice(end_now..end_now, pad.iter().copied());
    }

    let split_at = if cfg.http_split_fragment_size > 0 {
        usize::from(cfg.http_split_fragment_size).clamp(1, transformed.len().saturating_sub(1))
    } else if transformed != buf {
        transformed.len()
    } else {
        return None;
    };

    let p1 = transformed[..split_at].to_vec();
    let p2 = transformed[split_at..].to_vec();
    Some((p1, p2))
}

const fn http_obfuscation_enabled(cfg: &AntiDpiConfig) -> bool {
    cfg.http_space_juggling || cfg.increase_first_packet_size || cfg.http_split_fragment_size > 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixStatus {
    NotMatch,
    NeedMore,
    Complete,
}

fn tls_client_hello_status(buf: &[u8]) -> PrefixStatus {
    if buf.is_empty() {
        return PrefixStatus::NeedMore;
    }
    if buf[0] != 0x16 {
        return PrefixStatus::NotMatch;
    }
    if buf.len() == 1 {
        return PrefixStatus::NeedMore;
    }
    if buf[1] != 0x03 {
        return PrefixStatus::NotMatch;
    }
    if buf.len() < 5 {
        return PrefixStatus::NeedMore;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let target = 5 + rec_len;
    if rec_len < 6 || target > MAX_ANTIDPI_BUFFER_BYTES {
        return PrefixStatus::NotMatch;
    }
    if buf.len() >= 6 && buf[5] != 0x01 {
        return PrefixStatus::NotMatch;
    }
    if buf.len() >= target {
        PrefixStatus::Complete
    } else {
        PrefixStatus::NeedMore
    }
}

fn plain_http_status(buf: &[u8]) -> PrefixStatus {
    if buf.is_empty() {
        return PrefixStatus::NeedMore;
    }
    let matches_method_prefix = PLAIN_HTTP_METHODS.iter().any(|m| {
        let len = m.len().min(buf.len());
        buf[..len] == m[..len]
    });
    if !matches_method_prefix {
        return PrefixStatus::NotMatch;
    }
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return PrefixStatus::Complete;
    }
    if !buf
        .iter()
        .all(|&b| b == b'\r' || b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return PrefixStatus::NotMatch;
    }
    PrefixStatus::NeedMore
}

fn looks_like_plain_http_request(buf: &[u8]) -> bool {
    PLAIN_HTTP_METHODS.iter().any(|m| buf.starts_with(m))
}

fn find_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Peeks the `i`-th byte across `accum` followed by `input`.
fn combined_byte(accum: &[u8], input: &[u8], idx: usize) -> Option<u8> {
    if idx < accum.len() {
        Some(accum[idx])
    } else {
        input.get(idx - accum.len()).copied()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AntiDpiWriter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AntiDpiWriter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;

        loop {
            match std::mem::replace(&mut this.state, AntiDpiState::Passthrough) {
                AntiDpiState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                AntiDpiState::Draining(mut st) => {
                    match drain_staged_state(&mut this.inner, &this.config, &mut st, cx) {
                        Poll::Pending => {
                            this.state = AntiDpiState::Draining(st);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            this.state = AntiDpiState::Draining(st);
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let reported = st.deferred_return_len.take();
                            this.state = AntiDpiState::Passthrough;
                            if let Some(n) = reported {
                                return Poll::Ready(Ok(n));
                            }
                            // No write return owed; continue loop into Passthrough for `buf`.
                        }
                    }
                }
                AntiDpiState::Collecting { mut accum } => {
                    if buf.is_empty() {
                        this.state = AntiDpiState::Collecting { accum };
                        return Poll::Ready(Ok(0));
                    }

                    let disabled_or_exempt =
                        !this.config.enabled || this.exempt.load(Ordering::Relaxed);
                    if disabled_or_exempt {
                        if accum.is_empty() {
                            this.state = AntiDpiState::Passthrough;
                            return Pin::new(&mut this.inner).poll_write(cx, buf);
                        }
                        let room = MAX_ANTIDPI_BUFFER_BYTES.saturating_sub(accum.len());
                        let take = buf.len().min(room).max(1);
                        accum.extend_from_slice(&buf[..take]);
                        this.state = AntiDpiState::Draining(DrainingState::raw(accum, Some(take)));
                        continue;
                    }

                    let http_obfs = http_obfuscation_enabled(&this.config);

                    // Fast zero-copy passthrough if buffer is empty and incoming bytes cannot
                    // possibly be a TLS ClientHello (or plain HTTP when HTTP obfuscation is on).
                    if accum.is_empty() {
                        let tls_st = tls_client_hello_status(buf);
                        let http_st = if http_obfs {
                            plain_http_status(buf)
                        } else {
                            PrefixStatus::NotMatch
                        };
                        if tls_st == PrefixStatus::NotMatch && http_st == PrefixStatus::NotMatch {
                            this.state = AntiDpiState::Passthrough;
                            return Pin::new(&mut this.inner).poll_write(cx, buf);
                        }
                    }

                    // Determine how many bytes to accept from `buf` without over-reading past a
                    // known TLS ClientHello record boundary or exceeding MAX_ANTIDPI_BUFFER_BYTES.
                    let room = MAX_ANTIDPI_BUFFER_BYTES.saturating_sub(accum.len());
                    let desired_take = if accum.len() + buf.len() >= 5
                        && combined_byte(&accum, buf, 0) == Some(0x16)
                        && combined_byte(&accum, buf, 1) == Some(0x03)
                    {
                        let b3 = combined_byte(&accum, buf, 3).unwrap_or(0);
                        let b4 = combined_byte(&accum, buf, 4).unwrap_or(0);
                        let rec_len = usize::from(u16::from_be_bytes([b3, b4]));
                        let target = 5 + rec_len;
                        if rec_len >= 6 && target <= MAX_ANTIDPI_BUFFER_BYTES {
                            target.saturating_sub(accum.len()).max(1)
                        } else {
                            buf.len()
                        }
                    } else {
                        buf.len()
                    };
                    let take = buf.len().min(desired_take).min(room);
                    accum.extend_from_slice(&buf[..take]);

                    let tls_st = tls_client_hello_status(&accum);
                    let http_st = if http_obfs {
                        plain_http_status(&accum)
                    } else {
                        PrefixStatus::NotMatch
                    };

                    if tls_st == PrefixStatus::Complete {
                        let draining = match split_tls_client_hello_record(&accum, &this.config) {
                            Some((first, second)) => {
                                DrainingState::split(first, second, Some(take))
                            }
                            None => DrainingState::raw(accum, Some(take)),
                        };
                        this.state = AntiDpiState::Draining(draining);
                        continue;
                    }

                    if http_st == PrefixStatus::Complete {
                        let draining = match obfuscate_plain_http_first_packet(&accum, &this.config)
                        {
                            Some((first, second)) => {
                                DrainingState::split(first, second, Some(take))
                            }
                            None => DrainingState::raw(accum, Some(take)),
                        };
                        this.state = AntiDpiState::Draining(draining);
                        continue;
                    }

                    let still_collecting = (tls_st == PrefixStatus::NeedMore
                        || http_st == PrefixStatus::NeedMore)
                        && accum.len() < MAX_ANTIDPI_BUFFER_BYTES;

                    if still_collecting {
                        this.state = AntiDpiState::Collecting { accum };
                        return Poll::Ready(Ok(take));
                    }

                    // Not a splittable target or hit buffer cap: flush buffered bytes raw.
                    this.state = AntiDpiState::Draining(DrainingState::raw(accum, Some(take)));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match &mut this.state {
            AntiDpiState::Passthrough | AntiDpiState::Collecting { .. } => {
                // Keep any incomplete ClientHello in `Collecting` intact across caller flushes
                // (e.g., `tokio::io::copy_bidirectional` calls `poll_flush` between TCP chunks).
                Pin::new(&mut this.inner).poll_flush(cx)
            }
            AntiDpiState::Draining(st) => {
                match drain_staged_state(&mut this.inner, &this.config, st, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        // Do NOT clear `deferred_return_len` here! If a prior `poll_write`
                        // returned `Poll::Pending`, the caller will retry `poll_write` and
                        // must receive `deferred_return_len` rather than re-sending `buf`.
                        if st.deferred_return_len.is_none() {
                            this.state = AntiDpiState::Passthrough;
                        }
                    }
                }
                Pin::new(&mut this.inner).poll_flush(cx)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match std::mem::replace(&mut this.state, AntiDpiState::Passthrough) {
                AntiDpiState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_shutdown(cx);
                }
                AntiDpiState::Collecting { accum } => {
                    if accum.is_empty() {
                        return Pin::new(&mut this.inner).poll_shutdown(cx);
                    }
                    this.state = AntiDpiState::Draining(DrainingState::raw(accum, None));
                }
                AntiDpiState::Draining(mut st) => {
                    match drain_staged_state(&mut this.inner, &this.config, &mut st, cx) {
                        Poll::Pending => {
                            this.state = AntiDpiState::Draining(st);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            this.state = AntiDpiState::Passthrough;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => match Pin::new(&mut this.inner).poll_flush(cx) {
                            Poll::Pending => {
                                this.state = AntiDpiState::Draining(st);
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => {
                                this.state = AntiDpiState::Passthrough;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {
                                this.state = AntiDpiState::Passthrough;
                            }
                        },
                    }
                }
            }
        }
    }
}

fn drain_staged_state<S: AsyncWrite + Unpin>(
    inner: &mut S,
    config: &AntiDpiConfig,
    st: &mut DrainingState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while st.first_pos < st.first.len() {
        let slice = &st.first[st.first_pos..];
        match Pin::new(&mut *inner).poll_write(cx, slice) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream closed during AntiDPI fragment 1",
                )));
            }
            Poll::Ready(Ok(n)) => st.first_pos += n,
        }
    }

    if !st.first.is_empty() {
        match Pin::new(&mut *inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                st.first.clear();
                st.first_pos = 0;
                if config.split_delay_ms > 0 && !st.second.is_empty() {
                    st.delay = Some(Box::pin(sleep(Duration::from_millis(u64::from(
                        config.split_delay_ms,
                    )))));
                }
            }
        }
    }

    if let Some(delay) = st.delay.as_mut() {
        match delay.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => st.delay = None,
        }
    }

    while st.second_pos < st.second.len() {
        let slice = &st.second[st.second_pos..];
        match Pin::new(&mut *inner).poll_write(cx, slice) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream closed during AntiDPI fragment 2",
                )));
            }
            Poll::Ready(Ok(n)) => st.second_pos += n,
        }
    }
    st.second.clear();
    st.second_pos = 0;
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};

    fn build_synthetic_client_hello(sni: &str, padding_ext_bytes: usize) -> Vec<u8> {
        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch_body.extend_from_slice(&[0x22; 32]); // random
        ch_body.push(0); // session id len
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        ch_body.extend_from_slice(&[0x01, 0x00]); // compression

        let mut exts = Vec::new();
        if padding_ext_bytes > 0 {
            // Simulate PQ X25519MLKEM768 key_share extension (0x0033) placed BEFORE SNI.
            exts.extend_from_slice(&[0x00, 0x33]);
            exts.extend_from_slice(&(padding_ext_bytes as u16).to_be_bytes());
            exts.resize(exts.len() + padding_ext_bytes, 0xAB);
        }
        let host = sni.as_bytes();
        exts.extend_from_slice(&[0x00, 0x00]); // SNI
        exts.extend_from_slice(&((5 + host.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);

        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = vec![
            0x01,
            ((ch_body.len() >> 16) & 0xFF) as u8,
            ((ch_body.len() >> 8) & 0xFF) as u8,
            (ch_body.len() & 0xFF) as u8,
        ];
        hs.extend_from_slice(&ch_body);

        let mut rec = vec![
            0x16,
            0x03,
            0x01,
            ((hs.len() >> 8) & 0xFF) as u8,
            (hs.len() & 0xFF) as u8,
        ];
        rec.extend_from_slice(&hs);
        rec
    }

    /// Recording sink that counts individual `poll_write` chunks and supports forcing `Pending`.
    struct ChunkRecorder {
        writes: Vec<Vec<u8>>,
        pending_once_after_first_write: bool,
        pending_fired: bool,
    }

    impl ChunkRecorder {
        fn new(pending_after_first: bool) -> Self {
            Self {
                writes: Vec::new(),
                pending_once_after_first_write: pending_after_first,
                pending_fired: false,
            }
        }

        fn all_bytes(&self) -> Vec<u8> {
            self.writes.iter().flatten().copied().collect()
        }
    }

    impl AsyncWrite for ChunkRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending_once_after_first_write && !self.writes.is_empty() && !self.pending_fired
            {
                self.pending_fired = true;
                return Poll::Pending;
            }
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn parse_two_tls_records(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert!(
            raw.len() >= 10,
            "expected two TLS records, got {} bytes",
            raw.len()
        );
        assert_eq!(&raw[0..3], &[0x16, 0x03, 0x01]);
        let l1 = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
        let r1 = raw[..5 + l1].to_vec();
        let rest = &raw[5 + l1..];
        assert!(rest.len() >= 5, "missing second TLS record");
        assert_eq!(&rest[0..3], &[0x16, 0x03, 0x01]);
        let l2 = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        assert_eq!(rest.len(), 5 + l2);
        (r1, rest.to_vec())
    }

    #[tokio::test]
    async fn fragmented_multi_write_pq_client_hello_is_buffered_and_split() {
        let ch = build_synthetic_client_hello("pq-sni.example.test", 1600);
        assert!(
            ch.len() > 1650,
            "must test post-quantum >1.6 KiB ClientHello"
        );
        let cfg = AntiDpiConfig {
            enabled: true,
            split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
            ..AntiDpiConfig::default()
        };
        let sink = ChunkRecorder::new(false);
        let mut writer = AntiDpiWriter::new(sink, cfg, Arc::new(AtomicBool::new(false)));

        // Feed the ClientHello in fragmented writes: 1 byte, 4 bytes, 100 bytes, 500 bytes, rest.
        writer.write_all(&ch[..1]).await.unwrap();
        writer.write_all(&ch[1..5]).await.unwrap();
        writer.write_all(&ch[5..105]).await.unwrap();
        writer.write_all(&ch[105..605]).await.unwrap();
        writer.write_all(&ch[605..]).await.unwrap();
        writer.flush().await.unwrap();

        let rec = writer.into_inner();
        assert_eq!(rec.writes.len(), 2, "must emit exactly 2 split TLS records");
        let (r1, r2) = parse_two_tls_records(&rec.all_bytes());
        let mut recombined = Vec::new();
        recombined.extend_from_slice(&r1[5..]);
        recombined.extend_from_slice(&r2[5..]);
        assert_eq!(
            recombined,
            &ch[5..],
            "recombined handshake payload must match verbatim"
        );
    }

    #[test]
    fn poll_flush_after_pending_poll_write_never_duplicates_client_hello() {
        let ch = build_synthetic_client_hello("flush-safety.example.test", 200);
        let cfg = AntiDpiConfig {
            enabled: true,
            split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
            ..AntiDpiConfig::default()
        };
        let sink = ChunkRecorder::new(true);
        let mut writer = AntiDpiWriter::new(sink, cfg, Arc::new(AtomicBool::new(false)));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. First poll_write writes fragment 1, then hits Poll::Pending on fragment 2!
        let p1 = Pin::new(&mut writer).poll_write(&mut cx, &ch);
        assert!(
            matches!(p1, Poll::Pending),
            "expected Pending on fragment 2"
        );

        // 2. Caller calls poll_flush before retrying poll_write — drains fragment 2!
        let pf = Pin::new(&mut writer).poll_flush(&mut cx);
        assert!(matches!(pf, Poll::Ready(Ok(()))));

        // 3. Caller retries poll_write with the same `ch` buffer — MUST report ch.len()
        //    WITHOUT writing `ch` a second time!
        let p2 = Pin::new(&mut writer).poll_write(&mut cx, &ch);
        assert!(matches!(p2, Poll::Ready(Ok(n)) if n == ch.len()));

        // 4. Subsequent write goes straight through as passthrough.
        let p3 = Pin::new(&mut writer).poll_write(&mut cx, b"TAIL");
        assert!(matches!(p3, Poll::Ready(Ok(4))));

        let rec = writer.into_inner();
        let all = rec.all_bytes();
        assert_eq!(&all[all.len() - 4..], b"TAIL");
        let (r1, r2) = parse_two_tls_records(&all[..all.len() - 4]);
        let mut recombined = Vec::new();
        recombined.extend_from_slice(&r1[5..]);
        recombined.extend_from_slice(&r2[5..]);
        assert_eq!(
            recombined,
            &ch[5..],
            "ClientHello must be written once (split), never duplicated"
        );
    }

    #[tokio::test]
    async fn copy_bidirectional_buffers_delayed_chunks_and_splits_cleanly() {
        let ch = build_synthetic_client_hello("copy-bidir.example.test", 1500);
        let cfg = AntiDpiConfig {
            enabled: true,
            split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
            split_delay_ms: 5,
            ..AntiDpiConfig::default()
        };

        let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
        let (up_tx, mut up_rx) = tokio::io::duplex(4096);
        let mut wrapped_up = AntiDpiWriter::new(up_tx, cfg, Arc::new(AtomicBool::new(false)));

        let copy_task =
            tokio::spawn(async move { copy_bidirectional(&mut client_rx, &mut wrapped_up).await });

        // Client sends 1 byte, pauses (causing copy_bidirectional to call poll_flush!),
        // then sends the rest, then reads server echo.
        client_tx.write_all(&ch[..1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client_tx.write_all(&ch[1..200]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        client_tx.write_all(&ch[200..]).await.unwrap();

        // Upstream reads two separate TLS records and replies "OK".
        let mut rec1_hdr = [0u8; 5];
        up_rx.read_exact(&mut rec1_hdr).await.unwrap();
        assert_eq!(&rec1_hdr[0..3], &[0x16, 0x03, 0x01]);
        let l1 = usize::from(u16::from_be_bytes([rec1_hdr[3], rec1_hdr[4]]));
        assert!(l1 < ch.len() - 5, "first record must be a split fragment");
        let mut p1 = vec![0u8; l1];
        up_rx.read_exact(&mut p1).await.unwrap();

        let mut rec2_hdr = [0u8; 5];
        up_rx.read_exact(&mut rec2_hdr).await.unwrap();
        assert_eq!(&rec2_hdr[0..3], &[0x16, 0x03, 0x01]);
        let l2 = usize::from(u16::from_be_bytes([rec2_hdr[3], rec2_hdr[4]]));
        let mut p2 = vec![0u8; l2];
        up_rx.read_exact(&mut p2).await.unwrap();

        let mut recombined = Vec::new();
        recombined.extend_from_slice(&p1);
        recombined.extend_from_slice(&p2);
        assert_eq!(recombined, &ch[5..]);

        up_rx.write_all(b"OK").await.unwrap();
        up_rx.shutdown().await.unwrap();

        let mut reply = [0u8; 2];
        client_tx.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"OK");
        client_tx.shutdown().await.unwrap();

        copy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn non_tls_traffic_passes_through_without_stalling_and_exempt_skips_split() {
        let cfg = AntiDpiConfig {
            enabled: true,
            split_strategy: AntiDpiSplitStrategy::MiddleOfSni,
            ..AntiDpiConfig::default()
        };

        // 1. Non-TLS passes through immediately in one chunk.
        let sink = ChunkRecorder::new(false);
        let mut w = AntiDpiWriter::new(sink, cfg.clone(), Arc::new(AtomicBool::new(false)));
        w.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        let rec = w.into_inner();
        assert_eq!(rec.writes, vec![b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()]);

        // 2. Exempt flag bypasses ClientHello splitting completely.
        let ch = build_synthetic_client_hello("exempt.example.test", 100);
        let sink2 = ChunkRecorder::new(false);
        let mut w2 = AntiDpiWriter::new(sink2, cfg, Arc::new(AtomicBool::new(true)));
        w2.write_all(&ch).await.unwrap();
        let rec2 = w2.into_inner();
        assert_eq!(
            rec2.writes.len(),
            1,
            "exempt stream must NOT split ClientHello"
        );
        assert_eq!(rec2.writes[0], ch);
    }
}
