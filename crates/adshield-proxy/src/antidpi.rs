//! Upstream outer `AntiDpiWriter` implementing TLS ClientHello record splitting (all 5 SNI
//! placement strategies + optional delay) and plain-HTTP first-packet obfuscation.
//!
//! Mounted on the *outer* upstream transport socket in the `Peel -> Filter -> Wrap` pipeline so
//! it cleanly splits the outbound `rustls` ClientHello record, while sharing a per-session
//! `Arc<AtomicBool>` (`anti_dpi_exempt`) with `StealthModeFilter` for `$stealth` exceptions.

use std::{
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

/// Wraps an upstream `AsyncRead + AsyncWrite` transport and applies AntiDPI transformations
/// to the first outbound TLS ClientHello or plain HTTP request packet.
pub struct AntiDpiWriter<S> {
    inner: S,
    config: AntiDpiConfig,
    exempt: Arc<AtomicBool>,
    first_packet_done: bool,
    pending_first: Vec<u8>,
    pending_first_pos: usize,
    pending_second: Vec<u8>,
    pending_second_pos: usize,
    delay: Option<Pin<Box<Sleep>>>,
    /// Original caller write length to report back once split buffers are committed.
    deferred_return_len: Option<usize>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for AntiDpiWriter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiDpiWriter")
            .field("enabled", &self.config.enabled)
            .field("first_packet_done", &self.first_packet_done)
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
            first_packet_done: false,
            pending_first: Vec::new(),
            pending_first_pos: 0,
            pending_second: Vec::new(),
            pending_second_pos: 0,
            delay: None,
            deferred_return_len: None,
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

fn looks_like_plain_http_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn find_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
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

        // Drain any staged AntiDPI fragments before accepting fresh writes.
        if this.deferred_return_len.is_some() {
            match drain_staged(this, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let reported = this.deferred_return_len.take().unwrap_or(buf.len());
                    return Poll::Ready(Ok(reported));
                }
            }
        }

        if !this.first_packet_done {
            this.first_packet_done = true;
            if this.config.enabled && !this.exempt.load(Ordering::Relaxed) && !buf.is_empty() {
                let split = split_tls_client_hello_record(buf, &this.config)
                    .or_else(|| obfuscate_plain_http_first_packet(buf, &this.config));
                if let Some((first, second)) = split {
                    this.pending_first = first;
                    this.pending_first_pos = 0;
                    this.pending_second = second;
                    this.pending_second_pos = 0;
                    this.deferred_return_len = Some(buf.len());
                    match drain_staged(this, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let reported = this.deferred_return_len.take().unwrap_or(buf.len());
                            return Poll::Ready(Ok(reported));
                        }
                    }
                }
            }
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.deferred_return_len.is_some() {
            match drain_staged(this, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    this.deferred_return_len = None;
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn drain_staged<S: AsyncWrite + Unpin>(
    this: &mut AntiDpiWriter<S>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while this.pending_first_pos < this.pending_first.len() {
        let slice = &this.pending_first[this.pending_first_pos..];
        match Pin::new(&mut this.inner).poll_write(cx, slice) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream closed during AntiDPI fragment 1",
                )));
            }
            Poll::Ready(Ok(n)) => this.pending_first_pos += n,
        }
    }

    if !this.pending_first.is_empty() {
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                this.pending_first.clear();
                this.pending_first_pos = 0;
                if this.config.split_delay_ms > 0 && !this.pending_second.is_empty() {
                    this.delay = Some(Box::pin(sleep(Duration::from_millis(u64::from(
                        this.config.split_delay_ms,
                    )))));
                }
            }
        }
    }

    if let Some(delay) = this.delay.as_mut() {
        match delay.as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => this.delay = None,
        }
    }

    while this.pending_second_pos < this.pending_second.len() {
        let slice = &this.pending_second[this.pending_second_pos..];
        match Pin::new(&mut this.inner).poll_write(cx, slice) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream closed during AntiDPI fragment 2",
                )));
            }
            Poll::Ready(Ok(n)) => this.pending_second_pos += n,
        }
    }
    this.pending_second.clear();
    this.pending_second_pos = 0;
    Poll::Ready(Ok(()))
}
