//! Read-only, device-local Mihomo rule subscription. The VPN owns the durable cache.

use std::{
    fmt::Write as _,
    io,
    net::{Ipv4Addr, TcpListener as StdListener},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use adshield_filter::mihomo::{GROUPS, RoutingRules};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn new_key() -> io::Result<String> {
    let mut bytes = [0; 24];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("OS random source unavailable"))?;
    Ok(hex(&bytes))
}

struct Revision {
    groups: [(String, String); GROUPS.len()],
    fetched: AtomicU16,
}

const ALL_GROUPS: u16 = (1 << GROUPS.len()) - 1;

impl Revision {
    fn new(rules: RoutingRules) -> Self {
        Self {
            groups: rules.groups.map(|mut body| {
                if body.is_empty() {
                    body.push_str("# No rules\n");
                }
                let hash = digest::digest(&digest::SHA256, body.as_bytes());
                (body, format!("\"{}\"", hex(hash.as_ref())))
            }),
            fetched: AtomicU16::new(0),
        }
    }
}

type Current = Arc<RwLock<Option<Arc<Revision>>>>;

pub(crate) struct RuleFeed {
    current: Current,
    // Dropping the sender releases the listener and outstanding requests.
    _stop: oneshot::Sender<()>,
    pub delivered: watch::Receiver<()>,
    pub port: u16,
}

impl RuleFeed {
    pub fn bind(
        port: u16,
        key: &str,
    ) -> io::Result<(Self, impl Future<Output = ()> + Send + 'static)> {
        let listener = StdListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let host = format!("127.0.0.1:{port}");
        let prefix = format!("/{key}/");
        let current = Current::default();
        let published = Arc::clone(&current);
        let (stop, mut stopped) = oneshot::channel();
        let (delivery, delivered) = watch::channel(());
        let run = async move {
            let listener = match TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(e) => {
                    tracing::warn!(error = %e, "Could not run local rule subscription");
                    return;
                }
            };
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = clients.join_next(), if !clients.is_empty() => {},
                    accepted = listener.accept(), if clients.len() < 16 => {
                        let (stream, _) = match accepted {
                            Ok(client) => client,
                            Err(e) => {
                                tracing::warn!(error = %e, "Local rule subscription could not accept a request");
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                continue;
                            }
                        };
                        let (host, prefix, current, delivery) = (host.clone(), prefix.clone(), Arc::clone(&published), delivery.clone());
                        clients.spawn(async move {
                            let _ = timeout(Duration::from_secs(10), serve(stream, &host, &prefix, current, delivery)).await;
                        });
                    }
                }
            }
        };
        Ok((
            Self {
                current,
                _stop: stop,
                delivered,
                port,
            },
            run,
        ))
    }

    pub fn publish(&self, rules: RoutingRules) {
        let revision = Arc::new(Revision::new(rules));
        *self.current.write().expect("rule feed write lock") = Some(revision);
    }

    pub fn fetched(&self) -> bool {
        self.current
            .read()
            .expect("rule feed read lock")
            .as_ref()
            .is_some_and(|r| r.fetched.load(Ordering::Acquire) == ALL_GROUPS)
    }
}

async fn serve(
    mut stream: TcpStream,
    host: &str,
    prefix: &str,
    current: Current,
    delivery: watch::Sender<()>,
) -> io::Result<()> {
    let mut buf = [0; 8192];
    let mut used = 0;
    let (idx, head, etag) = loop {
        let n = stream.read(&mut buf[used..]).await?;
        if n == 0 {
            return Ok(());
        }
        used += n;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf[..used]) {
            Ok(httparse::Status::Partial) if used < buf.len() => continue,
            Ok(httparse::Status::Complete(_)) => {}
            _ => return short_reply(&mut stream, "400 Bad Request").await,
        }
        let mut hosts = req
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let local_host =
            hosts.next().is_some_and(|h| h.value == host.as_bytes()) && hosts.next().is_none();
        let group = req
            .path
            .and_then(|p| p.strip_prefix(prefix))
            .and_then(|n| GROUPS.iter().position(|g| *g == n));
        let Some(idx) = group.filter(|_| local_host && matches!(req.method, Some("GET" | "HEAD")))
        else {
            return short_reply(&mut stream, "404 Not Found").await;
        };
        let etag = req
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("if-none-match"))
            .map(|h| h.value.to_vec());
        break (idx, req.method == Some("HEAD"), etag);
    };
    let revision = current.read().expect("rule feed read lock").clone();
    let Some(revision) = revision else {
        return short_reply(&mut stream, "503 Service Unavailable").await;
    };
    let (body, tag) = &revision.groups[idx];
    if etag.as_deref() == Some(tag.as_bytes()) {
        stream
            .write_all(
                format!("HTTP/1.1 304 Not Modified\r\nETag: {tag}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
    } else {
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nETag: {tag}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await?;
        if !head {
            stream.write_all(body.as_bytes()).await?;
        }
    }
    stream.shutdown().await?;
    if !head {
        let bit = 1 << idx;
        let before = revision.fetched.fetch_or(bit, Ordering::AcqRel);
        if before != ALL_GROUPS && (before | bit) == ALL_GROUPS {
            delivery.send_replace(());
        }
    }
    Ok(())
}

async fn short_reply(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    stream
        .write_all(
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn get(port: u16, path: &str, host: &str, method: &str) -> String {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        client
            .write_all(format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn serves_only_paired_local_reads_and_replaces_the_same_subscription() {
        let key = new_key().unwrap();
        let (feed, run) = RuleFeed::bind(0, &key).unwrap();
        let mut delivered = feed.delivered.clone();
        let port = feed.port;
        let task = tokio::spawn(run);
        let host = format!("127.0.0.1:{port}");
        let path = format!("/{key}/{}", GROUPS[0]);
        assert!(RuleFeed::bind(port, &key).is_err());
        assert!(
            get(port, &path, &host, "GET")
                .await
                .starts_with("HTTP/1.1 503")
        );
        let mut rules = RoutingRules::default();
        rules.groups[0] = "+.ads.test\n".into();
        feed.publish(rules);
        for (p, h, method) in [
            ("/bad/list-block", host.as_str(), "GET"),
            (&path, "elsewhere.test", "GET"),
            (&path, host.as_str(), "POST"),
        ] {
            assert!(get(port, p, h, method).await.starts_with("HTTP/1.1 404"));
        }
        let head = get(port, &path, &host, "HEAD").await;
        assert!(!head.contains("ads.test"));
        let etag = head.lines().find_map(|h| h.strip_prefix("ETag: ")).unwrap();
        let conditional = get(
            port,
            &path,
            &format!("{host}\r\nIf-None-Match: {etag}"),
            "GET",
        )
        .await;
        assert!(conditional.starts_with("HTTP/1.1 304"));
        assert!(
            get(port, &path, &host, "GET")
                .await
                .ends_with("+.ads.test\n")
        );
        assert!(!feed.fetched());
        for group in &GROUPS[1..] {
            assert!(
                get(port, &format!("/{key}/{group}"), &host, "GET")
                    .await
                    .starts_with("HTTP/1.1 200")
            );
        }
        timeout(Duration::from_secs(2), delivered.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(feed.fetched());
        feed.publish(RoutingRules::default());
        assert!(!feed.fetched());
        assert!(
            get(port, &path, &host, "GET")
                .await
                .ends_with("# No rules\n")
        );
        drop(feed);
        task.await.unwrap();
        let (_rebound, _run) = RuleFeed::bind(port, &key).unwrap();
    }
}
