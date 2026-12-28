//! Dev/LAN certificate pin discovery. Use a trusted network for plaintext HTTP.
use crate::{SelfSignedIdentity, WebTransportError};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    runtime::Handle,
    sync::watch,
    task::JoinSet,
    time::timeout,
};

const RESPONSE_204: &[u8] = b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
const RESPONSE_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const RESPONSE_431: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

fn build_ok_response(json: &str) -> Arc<[u8]> {
    format!(
        "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{json}",
        json.len()
    )
    .into_bytes()
    .into()
}

/// HTTP server for browser WebTransport pin discovery. Dropping the handle stops
/// the listener and cancels in-flight requests. The JSON valid_days field is the
/// browser's 14-day ceiling. Generated identities have a shorter lifetime for skew.
pub struct CertBootstrapServer {
    local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl CertBootstrapServer {
    /// Binds synchronously and serves on a Tokio runtime with I/O and time enabled.
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &SelfSignedIdentity,
        rt: &Handle,
    ) -> Result<Self, WebTransportError> {
        let socket = std::net::TcpListener::bind(bind_addr).map_err(WebTransportError::Io)?;
        socket
            .set_nonblocking(true)
            .map_err(WebTransportError::Io)?;
        let local_addr = socket.local_addr().map_err(WebTransportError::Io)?;
        let _guard = rt.enter();
        let listener = TcpListener::from_std(socket).map_err(WebTransportError::Io)?;
        let (shutdown, mut stop) = watch::channel(false);
        let ok_response = build_ok_response(&cert_json(identity.cert_sha256()));
        rt.spawn(async move {
            let mut requests = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    _ = requests.join_next(), if !requests.is_empty() => {},
                    accepted = listener.accept(), if requests.len() < 64 => {
                        match accepted {
                            Ok((stream, _)) => {
                                let ok_response = Arc::clone(&ok_response);
                                requests.spawn(async move {
                                    let _ = timeout(Duration::from_secs(2), serve(stream, &ok_response)).await;
                                });
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::Interrupted
                                        | io::ErrorKind::WouldBlock
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        }
                    }
                }
            }
        });
        Ok(Self {
            local_addr,
            shutdown,
        })
    }

    /// Listening address, including the port chosen for a port-zero bind.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for CertBootstrapServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

fn cert_json(hash: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in hash {
        let _ = write!(hex, "{byte:02x}");
    }
    let mut base64 = String::with_capacity(44);
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for chunk in hash.chunks(3) {
        let mut word = [0u8; 4];
        for (dst, src) in word.iter_mut().skip(1).zip(chunk) {
            *dst = *src;
        }
        let value = u32::from_be_bytes(word);
        for shift in [18, 12, 6, 0] {
            if shift == 0 && chunk.len() == 2 {
                base64.push('=');
            } else if let Some(&c) = ALPHABET.get(((value >> shift) & 63) as usize) {
                base64.push(char::from(c));
            }
        }
    }
    format!(
        r#"{{"sha256_hex":"{hex}","sha256_base64":"{base64}","sha256_bytes":{hash:?},"valid_days":14}}"#
    )
}

async fn serve(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ok_response: &[u8],
) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    let mut used = 0;
    let response: &[u8] = loop {
        let Some(dst) = buffer.get_mut(used..).filter(|s| !s.is_empty()) else {
            break RESPONSE_431;
        };
        let n = stream.read(dst).await?;
        if n == 0 {
            return Ok(());
        }
        let start = used.saturating_sub(3);
        used += n;
        if buffer
            .get(start..used)
            .is_some_and(|s| s.windows(4).any(|w| w == b"\r\n\r\n"))
        {
            let head = buffer.get(..used).unwrap_or(&[]);
            let line = head
                .windows(2)
                .position(|w| w == b"\r\n")
                .and_then(|idx| head.get(..idx))
                .filter(|line| !line.contains(&b'\r') && !line.contains(&b'\n'));
            break match line {
                Some(b"GET /cert-hash HTTP/1.1" | b"GET /cert-hash HTTP/1.0") => ok_response,
                Some(b"OPTIONS /cert-hash HTTP/1.1" | b"OPTIONS /cert-hash HTTP/1.0") => {
                    RESPONSE_204
                }
                _ => RESPONSE_404,
            };
        }
    };
    stream.write_all(response).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;
    async fn request(addr: SocketAddr, request: &[u8]) -> std::io::Result<String> {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(request).await?;
        let mut text = String::new();
        stream.read_to_string(&mut text).await?;
        Ok(text)
    }

    #[tokio::test]
    async fn loopback_serves_identity_and_preflight() -> Result<(), Box<dyn std::error::Error>> {
        let identity = SelfSignedIdentity::build_dev_lan(["localhost"], 13)?;
        let server =
            CertBootstrapServer::bind(([127, 0, 0, 1], 0).into(), &identity, &Handle::current())?;
        let addr = server.local_addr();
        let _stalled = TcpStream::connect(addr).await?;
        let response = request(addr, b"GET /cert-hash HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
        verify_identity(&response, &identity)?;
        let preflight = request(addr, b"OPTIONS /cert-hash HTTP/1.1\r\n\r\n").await?;
        assert!(preflight.starts_with("HTTP/1.1 204"));
        assert!(preflight.contains("Access-Control-Allow-Origin: *"));
        Ok(())
    }

    #[tokio::test]
    async fn in_memory_http_contract_and_header_limit() -> Result<(), Box<dyn std::error::Error>> {
        let identity = SelfSignedIdentity::build_dev_lan(["localhost"], 13)?;
        let ok_response = build_ok_response(&cert_json(identity.cert_sha256()));
        for (request, expected) in [
            (b"GET /cert-hash HTTP/1.1\r\n\r\n".as_slice(), "200 OK"),
            (b"OPTIONS /cert-hash HTTP/1.1\r\n\r\n", "204 No Content"),
            (b"GET /cert-hashx HTTP/1.1\r\n\r\n", "404"),
            (&[b'x'; 4096], "431"),
        ] {
            let (mut client, server) = tokio::io::duplex(128);
            let exchange = async {
                client.write_all(request).await?;
                let mut text = String::new();
                client.read_to_string(&mut text).await?;
                Ok::<_, std::io::Error>(text)
            };
            let (result, response) = tokio::join!(serve(server, &ok_response), exchange);
            result?;
            let response = response?;
            assert!(response.starts_with(&format!("HTTP/1.1 {expected}")));
            assert!(response.contains("Access-Control-Allow-Origin: *"));
            if expected == "200 OK" {
                verify_identity(&response, &identity)?;
            }
        }
        Ok(())
    }

    fn verify_identity(response: &str, identity: &SelfSignedIdentity) -> Result<(), &'static str> {
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("Cache-Control: no-store"));
        let hash = identity.cert_sha256();
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert!(response.contains(&format!(r#""sha256_hex":"{hex}""#)));
        assert!(response.contains(&format!(r#""sha256_bytes":{hash:?},"valid_days":14"#)));
        let encoded = response
            .split_once(r#""sha256_base64":""#)
            .ok_or("missing hash")?
            .1
            .split('"')
            .next()
            .ok_or("missing encoded digest")?;
        assert_eq!(encoded.len(), 44);
        assert!(encoded.ends_with('='));
        let mut bits = 0u32;
        let mut count = 0;
        let mut decoded = Vec::new();
        for ch in encoded.trim_end_matches('=').bytes() {
            let digit = match ch {
                b'A'..=b'Z' => ch - b'A',
                b'a'..=b'z' => ch - b'a' + 26,
                b'0'..=b'9' => ch - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err("invalid base64"),
            };
            bits = (bits << 6) | u32::from(digit);
            count += 6;
            if count >= 8 {
                count -= 8;
                decoded.push((bits >> count) as u8);
            }
        }
        assert_eq!(decoded, hash);
        Ok(())
    }
}
