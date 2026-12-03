use crate::config::CryptoConfig;
use crate::error::{CryptoError, Result};
use crate::network::{ALPN_CHAT, ALPN_FILE, ALPN_INBOX, ALPN_MLS};
use iroh::{Endpoint, SecretKey, Watcher};
use std::path::Path;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// iroh ↔ application address conversions.
//
// The application talks in `crate::p2p::PeerAddr`; only iroh-aware code
// (this file) materialises `iroh::NodeAddr`. These helpers will move to
// `crate::p2p::backend::iroh` once that module is introduced (step 3).
// ---------------------------------------------------------------------------

/// The experimental v4+HQC ALPNs this build serves: all six with the
/// `experimental-hqc` feature, none without.
fn experimental_hqc_protocols() -> Vec<crate::p2p::P2pProtocol> {
    #[cfg(feature = "experimental-hqc")]
    {
        crate::network::HANDSHAKE_ALPN_HQC
            .iter()
            .map(|(_, h)| crate::p2p::P2pProtocol(h))
            .collect()
    }
    #[cfg(not(feature = "experimental-hqc"))]
    {
        Vec::new()
    }
}

fn peer_addr_from_iroh(addr: &iroh::EndpointAddr) -> crate::p2p::PeerAddr {
    // iroh 1.0 collapses relay URL + direct socket addrs into a single
    // `addrs: BTreeSet<TransportAddr>`; split them back out for `PeerAddr`.
    let mut relay_url = None;
    let mut direct_addrs = Vec::new();
    for a in &addr.addrs {
        match a {
            iroh::TransportAddr::Relay(u) => relay_url = Some(u.to_string()),
            iroh::TransportAddr::Ip(s) => direct_addrs.push(*s),
            _ => {}
        }
    }
    crate::p2p::PeerAddr {
        peer_id: crate::p2p::PeerId::new(*addr.id.as_bytes()),
        relay_url,
        direct_addrs,
    }
}

fn iroh_node_addr_from_peer(
    addr: &crate::p2p::PeerAddr,
    configured_relay: Option<&iroh::RelayUrl>,
) -> Result<iroh::EndpointAddr> {
    let id = iroh::EndpointId::from_bytes(addr.peer_id.as_bytes())
        .map_err(|e| CryptoError::Parameter(format!("Invalid EndpointId: {}", e)))?;
    let mut addrs: Vec<iroh::TransportAddr> = Vec::new();
    if let Some(s) = addr.relay_url.as_ref() {
        // The relay URL is a free-text field of a ticket the peer wrote, and
        // the ticket's CRC is no barrier (the sender computes it). Dialing it
        // unchecked turns "paste/scan a ticket" into "open a connection to any
        // host:port the ticket names" — see `validate_peer_relay_url`.
        let relay_url = validate_peer_relay_url(s, configured_relay)?;
        addrs.push(iroh::TransportAddr::Relay(relay_url));
    }
    for s in &addr.direct_addrs {
        addrs.push(iroh::TransportAddr::Ip(*s));
    }
    Ok(iroh::EndpointAddr::from_parts(id, addrs))
}

/// Longest slice of a rejected relay URL quoted back to the operator. The
/// string came out of a ticket body, so it is peer-authored text and goes
/// through the same sanitize-and-bound filter as every other peer-authored
/// diagnostic in the tree.
const MAX_RELAY_URL_CHARS_SHOWN: usize = 128;

fn refuse_relay_url(raw: &str, reason: &str) -> CryptoError {
    CryptoError::Parameter(format!(
        "refusing the relay URL in this ticket ({reason}): {}",
        crate::utils::sanitize_for_terminal_bounded(raw, MAX_RELAY_URL_CHARS_SHOWN)
    ))
}

/// Decide whether a relay URL that arrived in a peer's ticket may be dialed.
///
/// iroh treats the relay URL as a dial target: `iroh_relay`'s client rewrites
/// the scheme (`http`/`ws` → `ws`, anything else → `wss`), connects to the
/// host and port, and sends a WebSocket upgrade. Nothing about that is
/// authenticated against the ticket's node id first, so an unchecked relay URL
/// is a "connect anywhere" primitive driven by whoever wrote the ticket — a
/// blind SSRF / internal-port probe reachable from a scanned QR code, and, on
/// an `http`/`ws` scheme, one that puts bytes on the wire in the clear.
///
/// The policy, in the order applied:
///
/// 1. A URL identical to the relay this node was configured with
///    (`--relay-url`) is accepted whatever it looks like. Self-hosting a relay
///    is a documented, privacy-motivated workflow (README §"リレー",
///    `docs/guides/CHAT_USAGE_GUIDE.md`, `docs/reports/ZTNA_AVAILABILITY.md`),
///    and a LAN or lab relay lives at exactly the kind of address — or bears
///    exactly the kind of name (`relay.home.arpa`, `relay.internal`) — that
///    rule 3 refuses. The operator already named this URL on their own command
///    line, so it is their decision, not the peer's — this is the explicit
///    opt-in that keeps the local-relay case reachable instead of silently
///    broken.
/// 2. The scheme must be `https` or `wss`. `http`/`ws` are refused because they
///    dial in plaintext; everything else is refused because iroh would silently
///    promote it to `wss` and dial anyway.
/// 3. The host itself. Three separate claims, deliberately not merged because
///    they are not equally strong. All are decided on the literal string;
///    nothing is resolved.
///
///    - A literal IP address must be globally routable.
///    - A name in one of the namespaces of `NON_PUBLIC_HOST_SUFFIXES` is
///      refused. All but one are reserved — by an RFC, or by ICANN — for
///      loopback, link-local, private, testing, documentation or
///      never-resolved use; `.localdomain` rests on long-standing convention
///      rather than on a reservation. Either way, none of them can denote a
///      host on the public internet.
///    - A single-label (dotless) name is refused. This is a weaker claim than
///      the one above and does not rest on a reservation: ICANN prohibits
///      dotless TLDs by contract (2013 board resolution, following SSAC's
///      SAC053), so no dotless name is resolvable on the public internet
///      today, and a resolver instead completes such a name through the
///      querying host's own DNS search domains, which makes it an intranet
///      name in practice. The cost of resting on a contractual prohibition
///      rather than a reservation: were it ever lifted, a dotless public relay
///      would be refused here — and rule 1 is the operator's escape hatch for
///      that, as it is for every other refusal in this function.
///
/// Residual, deliberately not closed here: this checks the *literal* host, and
/// performs no DNS resolution. Rule 3 can therefore refuse only what the
/// string itself gives away; a dotted name outside those namespaces that
/// nevertheless resolves to 127.0.0.1 or an RFC1918 address — a wildcard-DNS
/// name such as `127.0.0.1.nip.io`, or an ordinary public A record its owner
/// points inward — still passes. Resolving instead would mean performing an
/// attacker-directed DNS lookup during validation and would still be a
/// time-of-check/time-of-use gap against the resolution iroh performs when it
/// dials, so it would buy an appearance of safety rather than safety — this is
/// not a DNS-rebinding-proof check and must not be described as one. Ports are
/// likewise unrestricted, so a probe of an arbitrary port on a *public* host
/// remains possible; restricting to 443 would break self-hosted relays on
/// alternate ports, which rule 1 alone does not cover (a third party's relay
/// may legitimately be one).
///
/// This is *not* a general validator for everything a ticket names, and must
/// not be read as one: the same ticket's `direct_addrs` are equally
/// attacker-chosen. How many of them there can be is bounded — `Ticket::from_str`
/// keeps at most `MAX_DIRECT_ADDRS` — but *what* they are is not checked here at
/// all, and every one that survives that bound is pushed into the `EndpointAddr`
/// above. They are `SocketAddr` targets for iroh's QUIC/UDP holepunching, a
/// weaker primitive than the TCP connection plus WebSocket upgrade a relay URL
/// buys, and loopback and RFC1918 among them are load-bearing: LAN
/// holepunching needs them, and the loopback smoke tests in this file's own
/// `mod tests` reach a peer over `127.0.0.1` direct addresses with the relay
/// disabled.
///
/// Refusing a *kind* of address here — unspecified, multicast, IPv4 broadcast,
/// none of which any honest peer publishes — was implemented, verified twice,
/// and then declined on 2026-08-26, for a reason worth recording so it is not
/// simply retried: refusing the ticket hands an attacker a way to make the
/// victim unreachable. Nothing validates the addresses a node advertises about
/// *itself*. A LAN-adjacent host that wins the SSDP race and answers as a fake
/// IGD, or the operator of the relay in use, can put such an address into the
/// victim's own set (`portmapper`'s `upnp.rs` checks only that it is v4; iroh's
/// `update_direct_addresses` does not check at all), and `peer_addr_from_iroh`
/// below copies it into the victim's tickets unconditionally. A peer that
/// refuses the whole ticket then drops the relay address with it — the `Err`
/// returns before `addrs` is assembled — so the victim becomes unreachable even
/// by relay, where before it merely carried one dead dial target.
/// `group::processor::put_member_addr` persists the re-serialised ticket, so the
/// poisoning outlives the attacker. Whoever constrains these next should filter
/// on the emitting side in `peer_addr_from_iroh`, or drop the offending entry
/// rather than the ticket, so the relay survives.
fn validate_peer_relay_url(
    raw: &str,
    configured_relay: Option<&iroh::RelayUrl>,
) -> Result<iroh::RelayUrl> {
    let url = iroh::RelayUrl::from_str(raw)
        .map_err(|e| CryptoError::Parameter(format!("Invalid RelayUrl: {}", e)))?;

    // (1) The operator's own relay, named on their own command line.
    // `RelayUrl` compares as the parsed `Url`, so the trailing-slash and
    // default-port normalisation that separates a typed `--relay-url` from the
    // form a ticket carries does not cause a spurious mismatch.
    if configured_relay == Some(&url) {
        return Ok(url);
    }

    // (2) Scheme.
    match url.scheme() {
        "https" | "wss" => {}
        "http" | "ws" => {
            return Err(refuse_relay_url(
                raw,
                "plaintext scheme; a relay must be reached over https/wss",
            ));
        }
        _ => {
            return Err(refuse_relay_url(
                raw,
                "unsupported scheme; a relay must be reached over https/wss",
            ));
        }
    }

    // (3) Host.
    let Some(host) = url.host_str() else {
        return Err(refuse_relay_url(raw, "no host"));
    };
    // `url` brackets IPv6 literals; strip them before parsing.
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = std::net::IpAddr::from_str(bare) {
        if !ip_is_globally_routable(ip) {
            return Err(refuse_relay_url(
                raw,
                "the host is a loopback, private, link-local or otherwise \
                 non-routable address",
            ));
        }
    } else {
        let name = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = non_public_host_suffix(&name) {
            return Err(refuse_relay_url(
                raw,
                &format!(
                    "the host is in `.{suffix}`, a namespace set aside for \
                     loopback, link-local, private, testing, documentation or \
                     never-resolved use, so it cannot name a relay on the \
                     public internet"
                ),
            ));
        }
        if !name.contains('.') {
            return Err(refuse_relay_url(
                raw,
                "the host is a dotless name; ICANN prohibits dotless TLDs, so \
                 no such name resolves on the public internet — a resolver \
                 completes it through this machine's own DNS search domains",
            ));
        }
    }

    Ok(url)
}

/// Namespaces that cannot name a host on the public internet. Every entry but
/// `localdomain` is reserved by an RFC or by ICANN for loopback, link-local,
/// private, testing, documentation or never-resolved use; `localdomain` is the
/// historical `/etc/hosts` companion of `localhost` and rests on convention,
/// not on a reservation. A relay URL naming any of them is either a probe of
/// the victim's own host/LAN or a name that can never resolve publicly.
///
/// This is a fixed table of literal strings, matched against the literal
/// hostname. It performs no lookup of any kind and is deliberately not a
/// substitute for one: see the residual paragraph on `validate_peer_relay_url`.
///
/// - `localhost`   RFC 6761 §6.3 — the loopback
/// - `local`       RFC 6762 — mDNS; "this link only"
/// - `home.arpa`   RFC 8375 — residential home networks
/// - `internal`    ICANN-reserved for private use (2024)
/// - `localdomain` the historical `/etc/hosts` companion of `localhost`
/// - `invalid`     RFC 6761 §6.4 — guaranteed not to resolve
/// - `test`        RFC 6761 §6.2 — testing only
/// - `example`     RFC 6761 §6.5 — documentation only
/// - `alt`         RFC 9476 — non-DNS namespaces
const NON_PUBLIC_HOST_SUFFIXES: [&str; 9] = [
    "localhost",
    "local",
    "home.arpa",
    "internal",
    "localdomain",
    "invalid",
    "test",
    "example",
    "alt",
];

/// The entry of [`NON_PUBLIC_HOST_SUFFIXES`] that `name` sits under, if any.
/// `name` must already be lowercased with any trailing dot stripped, matching
/// the idiom at the call site. An entry matches the whole name (`local`) or a
/// label-aligned suffix of it (`printer.local`), never a bare substring: a name
/// that merely contains one of these labels — `local.example.com`,
/// `internal-relay.example.com` — is an ordinary public name and is not
/// matched.
fn non_public_host_suffix(name: &str) -> Option<&'static str> {
    NON_PUBLIC_HOST_SUFFIXES.iter().copied().find(|suffix| {
        name == *suffix
            || name
                .strip_suffix(suffix)
                .is_some_and(|head| head.ends_with('.'))
    })
}

/// Whether `ip` is an address that belongs on the public internet, i.e. not one
/// that only means something inside the victim's own host or network. Written
/// out rather than using `IpAddr::is_global` so it does not depend on an
/// unstable API, and so each refused range is visible next to its reason.
fn ip_is_globally_routable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()            // 127.0.0.0/8
                || v4.is_private()        // 10/8, 172.16/12, 192.168/16
                || v4.is_link_local()     // 169.254.0.0/16 (incl. cloud metadata)
                || v4.is_unspecified()    // 0.0.0.0
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                // 100.64.0.0/10, RFC 6598 carrier-grade NAT: routable inside a
                // provider or lab network, never globally.
                || (o[0] == 100 && (o[1] & 0xc0) == 0x40))
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            // ::ffff:a.b.c.d carries an IPv4 address; judge that address, or
            // `::ffff:127.0.0.1` would walk straight past the checks above.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_is_globally_routable(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // ::/96 — the deprecated IPv4-compatible form (`::a.b.c.d`). Never
            // a legitimate relay, and some stacks still map it onto IPv4.
            if seg[..6] == [0, 0, 0, 0, 0, 0] {
                return false;
            }
            if (seg[0] & 0xfe00) == 0xfc00 {
                return false; // fc00::/7 unique local
            }
            if (seg[0] & 0xffc0) == 0xfe80 {
                return false; // fe80::/10 link-local
            }
            true
        }
    }
}

/// Load the persistent iroh node secret key from `path`, or create one
/// (0600, parent dirs made as needed) on first use. The key is a raw
/// 32-byte ed25519 seed — the same wire form `SecretKey::to_bytes`
/// produces — so the file is forward/backward compatible with iroh's own
/// key encoding. Returning a stable key keeps our NodeId fixed across runs.
fn load_or_create_node_secret(path: &Path) -> Result<SecretKey> {
    use zeroize::Zeroizing;
    if path.exists() {
        let bytes = Zeroizing::new(
            std::fs::read(path)
                .map_err(|e| CryptoError::Parameter(format!("read node key {path:?}: {e}")))?,
        );
        let seed: &[u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            CryptoError::Parameter(format!(
                "node key {path:?} is {} bytes, expected 32",
                bytes.len()
            ))
        })?;
        return Ok(SecretKey::from_bytes(seed));
    }

    // First run: mint a fresh seed and persist it 0600 before returning.
    let mut seed = Zeroizing::new([0u8; 32]);
    {
        use rand_core::RngCore;
        rand_core::OsRng.fill_bytes(seed.as_mut());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                CryptoError::Parameter(format!("create node key dir {parent:?}: {e}"))
            })?;
        }
    }
    // Create owner-only from the start so the seed is never briefly world-
    // readable between write and chmod.
    write_owner_only(path, seed.as_ref())
        .map_err(|e| CryptoError::Parameter(format!("write node key {path:?}: {e}")))?;
    Ok(SecretKey::from_bytes(&seed))
}

/// Write `bytes` to `path`, creating it exclusively (`O_EXCL`) so we never
/// follow a symlink an attacker raced into place between the existence check
/// and here, and never clobber a file that appeared concurrently. Owner-only
/// on unix (0600) and windows (owner-only DACL) alike — see
/// [`crate::secure_fs`].
fn write_owner_only(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::secure_fs::write_owner_only_new(path, bytes)
}

// ---------------------------------------------------------------------------
// IrohEndpoint — full `crate::p2p::P2pEndpoint` implementation backed by an
// `iroh::Endpoint`. Coexists with the legacy `NetworkProcessor` in this file:
// the trait surface is what the mock backend (step 5) and any future
// alternative transport (e.g. libp2p) need to match; `NetworkProcessor`
// still uses iroh directly via its own `create_endpoint`.
//
// A `MigrationContext` migration of `NetworkProcessor` to consume
// `IrohEndpoint` through the trait is intentionally deferred — it touches
// ~1000 lines of NKCT protocol code and benefits from its own focused PR.
// ---------------------------------------------------------------------------

/// `AsyncRead + AsyncWrite` adapter joining iroh's split bi-stream halves
/// (`SendStream` + `RecvStream`) into a single object so it satisfies
/// the application's `crate::p2p::P2pStream` trait.
pub struct IrohBiStream {
    send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
}

// iroh's SendStream / RecvStream expose inherent `poll_*` methods whose
// error type is iroh's own (quinn-derived) WriteError/ReadError. tokio's
// AsyncRead/AsyncWrite traits require `io::Error`, so we convert at the
// boundary via `Poll::map`.
fn map_io<T, E: std::error::Error + Send + Sync + 'static>(
    p: std::task::Poll<std::result::Result<T, E>>,
) -> std::task::Poll<std::io::Result<T>> {
    p.map(|r| r.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e)))
}

impl tokio::io::AsyncRead for IrohBiStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for IrohBiStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        map_io(std::pin::Pin::new(&mut self.send).poll_write(cx, buf))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        map_io(std::pin::Pin::new(&mut self.send).poll_flush(cx))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        map_io(std::pin::Pin::new(&mut self.send).poll_shutdown(cx))
    }
}

/// `P2pEndpoint` implementation backed by an `iroh::Endpoint`.
///
/// The set of supported application protocols (ALPNs) is fixed at
/// construction; the same set MUST also have been registered on the
/// wrapped `iroh::Endpoint` via `Endpoint::builder().alpns(...)` so the
/// QUIC layer can negotiate them. `accept` rejects any peer whose
/// negotiated ALPN is not in this set so the caller never sees an
/// unknown protocol.
/// A half-open incoming iroh connection: the `Accepting` future plus the
/// endpoint's registered protocols, so `establish` can negotiate the ALPN and
/// open the stream off the accept loop under a timeout.
struct IrohPending {
    accepting: iroh::endpoint::Accepting,
    protocols: Vec<crate::p2p::P2pProtocol>,
}

#[async_trait::async_trait]
impl crate::p2p::P2pPending for IrohPending {
    async fn establish(
        self: Box<Self>,
        timeout: std::time::Duration,
    ) -> std::result::Result<crate::p2p::P2pIncoming, crate::p2p::EstablishError> {
        use crate::p2p::{EstablishError, P2pError};
        let IrohPending {
            mut accepting,
            protocols,
        } = *self;
        // A single deadline spans both phases, so the overall bound is exactly
        // the `timeout` the caller asked for. The split is purely about
        // attribution: iroh authenticates the remote's NodeId as part of the
        // QUIC/TLS handshake, so only failures *after* that point can be blamed
        // on a specific peer (see `EstablishError`).
        let deadline = tokio::time::Instant::now() + timeout;

        // Phase 1 — negotiate the ALPN and complete the transport handshake.
        // No authenticated identity exists yet, so failures here are anonymous.
        let phase1 = tokio::time::timeout_at(deadline, async move {
            let alpn_bytes = accepting
                .alpn()
                .await
                .map_err(|e| P2pError::Accept(format!("ALPN detection: {}", e)))?;
            let protocol = protocols
                .iter()
                .find(|p| p.0 == alpn_bytes.as_slice())
                .copied()
                .ok_or_else(|| {
                    P2pError::Accept(format!(
                        "Unknown ALPN: {:?}",
                        String::from_utf8_lossy(alpn_bytes.as_slice())
                    ))
                })?;
            let connection = accepting
                .await
                .map_err(|e| P2pError::Accept(e.to_string()))?;
            Ok::<_, P2pError>((protocol, connection))
        })
        .await;
        let (protocol, connection) = match phase1 {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err(EstablishError::anonymous(e)),
            Err(_) => {
                return Err(EstablishError::anonymous(P2pError::Accept(
                    "connection setup timed out".to_string(),
                )))
            }
        };

        // Phase 2 — open the bidirectional stream. The NodeId is proven now, so
        // a peer that completes the handshake and then never opens a stream (it
        // would otherwise hold an accept slot for the full timeout, for free) is
        // attributable and gets recorded against the accept throttle.
        let peer_id = crate::p2p::PeerId::new(*connection.remote_id().as_bytes());
        match tokio::time::timeout_at(deadline, connection.accept_bi()).await {
            Ok(Ok((send, recv))) => Ok(crate::p2p::P2pIncoming {
                peer_id,
                protocol,
                stream: Box::new(IrohBiStream { send, recv }),
            }),
            Ok(Err(e)) => Err(EstablishError::attributed(
                peer_id,
                P2pError::Accept(format!("accept_bi: {}", e)),
            )),
            Err(_) => Err(EstablishError::attributed(
                peer_id,
                P2pError::Accept("connection setup timed out".to_string()),
            )),
        }
    }
}

pub struct IrohEndpoint {
    endpoint: iroh::Endpoint,
    local_id: crate::p2p::PeerId,
    protocols: Vec<crate::p2p::P2pProtocol>,
    /// Whether this endpoint was built with a relay (n0 default or a custom
    /// `--relay-url`). When true, `local_addr` waits for the home relay to be
    /// assigned before producing the ticket address, so the relay URL — the
    /// NAT-traversal fallback a cross-network peer needs — is embedded in the
    /// ticket. When false (`--no-relay` / test mode) there is no relay to wait
    /// for, so `local_addr` returns as soon as any direct address is known.
    relay_enabled: bool,
    /// The relay this node was built with via `--relay-url`, if any. Consulted
    /// only as an allowance in `validate_peer_relay_url`: a ticket naming the
    /// operator's own (possibly LAN / self-hosted) relay is accepted, while any
    /// other peer-supplied relay must clear the public-address policy.
    configured_relay: Option<iroh::RelayUrl>,
    /// Live metrics for the most recent outgoing `connect` (selected-path
    /// relay/direct + RTT), exposed via `last_connect_metrics` for the status bar.
    last_metrics: std::sync::Mutex<Option<std::sync::Arc<dyn crate::p2p::ConnMetrics>>>,
}

/// [`crate::p2p::ConnMetrics`] over a live iroh `Connection`: reads the selected
/// path's relay flag and RTT from a fresh `paths()` snapshot on each poll.
struct IrohConnMetrics {
    conn: iroh::endpoint::Connection,
}

impl crate::p2p::ConnMetrics for IrohConnMetrics {
    fn snapshot(&self) -> Option<crate::p2p::ConnSnapshot> {
        let paths = self.conn.paths();
        // Prefer the path QUIC has selected for transmission; fall back to the
        // first known path so a just-established connection still reports.
        let chosen = paths.iter().find(|p| p.is_selected()).or_else(|| paths.iter().next())?;
        Some(crate::p2p::ConnSnapshot {
            relay: chosen.is_relay(),
            rtt_ms: Some(chosen.rtt().as_millis().min(u32::MAX as u128) as u32),
        })
    }
}

impl IrohEndpoint {
    /// Wrap an already-built `iroh::Endpoint`. `protocols` must match
    /// the ALPNs the endpoint was built with.
    pub fn from_endpoint(
        endpoint: iroh::Endpoint,
        protocols: Vec<crate::p2p::P2pProtocol>,
    ) -> Self {
        let local_id = crate::p2p::PeerId::new(*endpoint.id().as_bytes());
        Self {
            endpoint,
            local_id,
            protocols,
            // Safe default for callers that build their own endpoint: assume a
            // relay may be in use and wait for it (bounded by a timeout). `new`
            // overrides this with the exact relay configuration.
            relay_enabled: true,
            // No `--relay-url` is known for an endpoint we did not configure, so
            // no peer-supplied relay gets the operator-trusted exemption. `new`
            // fills this in when the operator named a relay.
            configured_relay: None,
            last_metrics: std::sync::Mutex::new(None),
        }
    }

    /// Convenience constructor: builds an `iroh::Endpoint` configured
    /// from `config` (relay mode honours `no_relay` / `relay_url`),
    /// registers the application's ALPNs (`ALPN_CHAT`, `ALPN_FILE`,
    /// `ALPN_MLS`), and wraps the result.
    ///
    /// `is_test=true` forces `RelayMode::Disabled` regardless of config
    /// so the integration test suite does not depend on the public
    /// relay network.
    pub async fn new(config: &CryptoConfig, is_test: bool) -> Result<Self> {
        // Discovery selects the endpoint preset:
        //   `None`  → `Minimal` (crypto provider only): ticket-only reachability,
        //             no presence published — the private default.
        //   `N0`    → `N0` (adds a pkarr publisher + n0 DNS lookup): publishes to
        //             and resolves via n0's public DNS. Required for reachability
        //             across real NATs / cloud firewalls — relay and hole-punch
        //             coordination need the node discoverable, which ticket-only
        //             `None` does not provide beyond a shared LAN (verified: an
        //             OCI VPS is unreachable under `None`, connects with a direct
        //             hole-punch under `N0`). Costs a third-party (n0 DNS)
        //             observation point.
        //   `Local` → mDNS, not yet available on iroh 1.0 (see DiscoveryMode).
        // The relay mode a preset may set is overridden unconditionally below.
        let preset_builder = match config.discovery {
            crate::config::DiscoveryMode::None => {
                Endpoint::builder(iroh::endpoint::presets::Minimal)
            }
            crate::config::DiscoveryMode::N0 => {
                if !is_test {
                    eprintln!(
                        "[nkct] privacy: --discovery n0 publishes this node's address to \
                         n0's public DNS/pkarr, a third-party observation point. Use \
                         --discovery none (out-of-band ticket) if you don't need cross-NAT \
                         discovery."
                    );
                }
                Endpoint::builder(iroh::endpoint::presets::N0)
            }
            crate::config::DiscoveryMode::Local => {
                return Err(CryptoError::Parameter(
                    "--discovery local (mDNS) is not yet supported on the iroh 1.0 \
                     transport. Use --discovery none (ticket-only, LAN / out-of-band) \
                     or --discovery n0 (n0 DNS/pkarr, cross-NAT) for now."
                        .to_string(),
                ));
            }
        };
        // v4 handshake ALPNs first: the accepting side picks the first of its
        // ALPNs that the client offered, so a new client (which offers v4 and
        // v3) gets v4 and an old one (v3 only) still gets v3.
        // Experimental v4+HQC variants first, so two experimental builds pick
        // them; everyone else never offers them and falls through to v4 / v3.
        let mut alpns: Vec<Vec<u8>> =
            experimental_hqc_protocols().iter().map(|p| p.0.to_vec()).collect();
        alpns.extend([
            crate::network::ALPN_CHAT_V4.to_vec(),
            crate::network::ALPN_FILE_V4.to_vec(),
            crate::network::ALPN_SHELL_V4.to_vec(),
            crate::network::ALPN_FWD_V4.to_vec(),
            crate::network::ALPN_SCP_V4.to_vec(),
            crate::network::ALPN_PAIRING_V4.to_vec(),
            ALPN_CHAT.to_vec(),
            ALPN_FILE.to_vec(),
            ALPN_MLS.to_vec(),
            ALPN_INBOX.to_vec(),
            crate::network::ALPN_SHELL.to_vec(),
            crate::network::ALPN_FWD.to_vec(),
            crate::network::ALPN_SCP.to_vec(),
            crate::network::ALPN_PAIRING.to_vec(),
        ]);
        let mut builder = preset_builder.alpns(alpns);

        // QUIC per-stream flow control. iroh's default stream receive window
        // (1.25 MB) is tuned for ~100 Mbit/s at 100 ms RTT; a higher-bandwidth or
        // higher-latency (high-BDP) link throttles a single stream to window/RTT.
        // Raising it (with a matching send window) lets one scp stream fill a
        // fat/far pipe. Pure flow control — no crypto / nonce impact. The window
        // is a ceiling on in-flight data, not a reservation, so a small transfer
        // (chat/shell) pays nothing; only a bulk transfer buffers up to it.
        //
        // Default 8 MiB (measured: on an emulated RTT-50ms / 800-Mbit link, a
        // single scp stream went from 20 MB/s at the 1.25 MB default to ~62 MB/s
        // at 8 MiB — ~3x; a sweep peaked ~16 MiB and regressed by 64 MiB via
        // buffer-bloat, so 8 MiB is the conservative sweet spot). Loopback / LAN
        // (BDP≈0) is unaffected — the window is never the limiter there.
        // Override with NKCT_QUIC_STREAM_WINDOW_MB (0 = keep iroh's default).
        {
            let mb: u32 = std::env::var("NKCT_QUIC_STREAM_WINDOW_MB")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(8);
            if mb > 0 {
                let bytes = mb.saturating_mul(1024 * 1024);
                let mut tc = iroh::endpoint::QuicTransportConfig::builder();
                tc = tc.stream_receive_window(bytes.into());
                tc = tc.send_window(bytes as u64 * 2);
                builder = builder.transport_config(tc.build());
            }
        }

        // A persistent node key gives us a stable NodeId across runs, which
        // the asynchronous inbox/prekey flow needs (PUBLISH in one run, POLL
        // in another, both addressing the same recipient slot). Without it
        // iroh mints a fresh ephemeral key on every `bind()`.
        if let Some(path) = config.node_key_path.as_deref() {
            builder = builder.secret_key(load_or_create_node_secret(path)?);
        }

        // Remembered so a ticket naming this very relay is accepted even when it
        // points at a LAN / self-hosted address the peer-relay policy refuses;
        // see `validate_peer_relay_url`.
        let mut configured_relay: Option<iroh::RelayUrl> = None;
        if is_test || config.no_relay {
            builder = builder.relay_mode(iroh::RelayMode::Disabled);
        } else if let Some(ref url) = config.relay_url {
            let relay_url = iroh::RelayUrl::from_str(url)
                .map_err(|e| CryptoError::Parameter(format!("Invalid RelayUrl: {}", e)))?;
            configured_relay = Some(relay_url.clone());
            builder = builder.relay_mode(iroh::RelayMode::Custom(
                iroh_relay::RelayMap::from(relay_url),
            ));
        } else {
            // Set the relay mode explicitly regardless of preset (`Minimal` sets
            // none; `N0` already sets this): the historical default is n0 public
            // relays when neither `--no-relay` nor `--relay-url` is given.
            // Warn: this routes through a third party that can observe the
            // connection metadata (not content). Only reached outside tests.
            eprintln!(
                "[nkct] privacy: routing through n0's public relay infrastructure. A third \
                 party can observe your IP, the peer NodeId, and connection timing/volume \
                 (content stays end-to-end encrypted). Avoid with --no-relay (direct/LAN \
                 only) or --relay-url <your own relay>."
            );
            builder = builder.relay_mode(iroh::endpoint::default_relay_mode());
        }


        let endpoint = builder
            .bind()
            .await
            .map_err(|e| CryptoError::Parameter(e.to_string()))?;

        let mut protocols: Vec<crate::p2p::P2pProtocol> = experimental_hqc_protocols();
        protocols.extend([
            crate::p2p::P2pProtocol(crate::network::ALPN_CHAT_V4),
            crate::p2p::P2pProtocol(crate::network::ALPN_FILE_V4),
            crate::p2p::P2pProtocol(crate::network::ALPN_SHELL_V4),
            crate::p2p::P2pProtocol(crate::network::ALPN_FWD_V4),
            crate::p2p::P2pProtocol(crate::network::ALPN_SCP_V4),
            crate::p2p::P2pProtocol(crate::network::ALPN_PAIRING_V4),
            crate::p2p::P2pProtocol(ALPN_CHAT),
            crate::p2p::P2pProtocol(ALPN_FILE),
            crate::p2p::P2pProtocol(ALPN_MLS),
            crate::p2p::P2pProtocol(ALPN_INBOX),
            crate::p2p::P2pProtocol(crate::network::ALPN_SHELL),
            crate::p2p::P2pProtocol(crate::network::ALPN_FWD),
            crate::p2p::P2pProtocol(crate::network::ALPN_SCP),
            crate::p2p::P2pProtocol(crate::network::ALPN_PAIRING),
        ]);
        let mut ep = Self::from_endpoint(endpoint, protocols);
        // Relay is in use unless explicitly disabled (test mode or `--no-relay`).
        // A custom `--relay-url` and the n0 default both count as enabled.
        ep.relay_enabled = !(is_test || config.no_relay);
        ep.configured_relay = configured_relay;
        Ok(ep)
    }

    /// Direct access to the underlying iroh endpoint. Intended for the
    /// transitional period only — application code should reach for the
    /// trait, not this method.
    pub fn raw(&self) -> &iroh::Endpoint {
        &self.endpoint
    }
}

#[async_trait::async_trait]
impl crate::p2p::P2pEndpoint for IrohEndpoint {
    fn local_id(&self) -> crate::p2p::PeerId {
        self.local_id
    }

    async fn local_addr(
        &self,
    ) -> std::result::Result<crate::p2p::PeerAddr, crate::p2p::P2pError> {
        // iroh 1.0's `watch_addr()` yields an `EndpointAddr` (not an `Option`),
        // so there is no `initialized()`; we poll it until the address set is
        // "ready enough" to put in a ticket.
        //
        // Readiness is NOT simply "any address known": iroh discovers local
        // direct addresses almost immediately but assigns the home *relay* a
        // beat later (it needs a round-trip to the relay server). If we returned
        // on the first direct address we would publish a ticket with only
        // LAN-private addresses and `relay_url = None` — unreachable from
        // another network, which is exactly why callers previously had to pass
        // `--relay-url` by hand. So when a relay is in use we wait for the relay
        // address to appear (bounded by `RELAY_READY_TIMEOUT` so a relay outage
        // can't hang us — we then ship whatever we have). With `--no-relay`
        // there is no relay to wait for, so any direct address is enough.
        const RELAY_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        let want_relay = self.relay_enabled;
        let mut watcher = self.endpoint.watch_addr();
        let wait = async {
            loop {
                let addr = watcher.get();
                let has_relay = addr
                    .addrs
                    .iter()
                    .any(|a| matches!(a, iroh::TransportAddr::Relay(_)));
                let ready = if want_relay {
                    has_relay
                } else {
                    !addr.addrs.is_empty()
                };
                if ready {
                    break addr;
                }
                if watcher.updated().await.is_err() {
                    break watcher.get();
                }
            }
        };
        let node_addr = match tokio::time::timeout(RELAY_READY_TIMEOUT, wait).await {
            Ok(addr) => addr,
            // Relay never came up within the budget; fall back to whatever
            // addresses are known so we still produce a (best-effort) ticket.
            Err(_) => watcher.get(),
        };
        Ok(peer_addr_from_iroh(&node_addr))
    }

    async fn connect(
        &self,
        addr: &crate::p2p::PeerAddr,
        protocol: crate::p2p::P2pProtocol,
    ) -> std::result::Result<Box<dyn crate::p2p::P2pStream>, crate::p2p::P2pError> {
        let node_addr = iroh_node_addr_from_peer(addr, self.configured_relay.as_ref())
            .map_err(|e| crate::p2p::P2pError::Backend(e.to_string()))?;
        let connection = self
            .endpoint
            .connect(node_addr, protocol.0)
            .await
            .map_err(|e| crate::p2p::P2pError::Connect(e.to_string()))?;
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| crate::p2p::P2pError::Connect(format!("open_bi: {}", e)))?;
        // Retain a clone of the connection for live status metrics. iroh's
        // `Connection` is an internal handle (cheap to clone) and stays alive as
        // long as the streams do, so this does not extend its lifetime.
        if let Ok(mut slot) = self.last_metrics.lock() {
            *slot = Some(std::sync::Arc::new(IrohConnMetrics { conn: connection.clone() }));
        }
        Ok(Box::new(IrohBiStream { send, recv }))
    }

    async fn connect_offering(
        &self,
        addr: &crate::p2p::PeerAddr,
        protocols: &[crate::p2p::P2pProtocol],
    ) -> std::result::Result<(Box<dyn crate::p2p::P2pStream>, crate::p2p::P2pProtocol), crate::p2p::P2pError>
    {
        let (first, rest) = protocols
            .split_first()
            .ok_or_else(|| crate::p2p::P2pError::Connect("no protocol offered".to_string()))?;
        let node_addr = iroh_node_addr_from_peer(addr, self.configured_relay.as_ref())
            .map_err(|e| crate::p2p::P2pError::Backend(e.to_string()))?;
        let opts = iroh::endpoint::ConnectOptions::new()
            .with_additional_alpns(rest.iter().map(|p| p.0.to_vec()).collect());
        let connection = self
            .endpoint
            .connect_with_opts(node_addr, first.0, opts)
            .await
            .map_err(|e| crate::p2p::P2pError::Connect(e.to_string()))?
            .await
            .map_err(|e| crate::p2p::P2pError::Connect(e.to_string()))?;
        // The server chose; it can only choose something we offered (TLS
        // rejects anything else), but map it back rather than assume.
        let selected = protocols
            .iter()
            .copied()
            .find(|p| p.0 == connection.alpn())
            .ok_or_else(|| {
                crate::p2p::P2pError::Connect(format!(
                    "peer selected an ALPN we did not offer: {:?}",
                    String::from_utf8_lossy(connection.alpn())
                ))
            })?;
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| crate::p2p::P2pError::Connect(format!("open_bi: {}", e)))?;
        if let Ok(mut slot) = self.last_metrics.lock() {
            *slot = Some(std::sync::Arc::new(IrohConnMetrics { conn: connection.clone() }));
        }
        Ok((Box::new(IrohBiStream { send, recv }), selected))
    }

    fn last_connect_metrics(&self) -> Option<std::sync::Arc<dyn crate::p2p::ConnMetrics>> {
        self.last_metrics.lock().ok().and_then(|m| m.clone())
    }

    async fn accept(
        &self,
    ) -> std::result::Result<Box<dyn crate::p2p::P2pPending>, crate::p2p::P2pError> {
        // Only the cheap, peer-independent steps run here: wait for a QUIC
        // incoming and turn it into an `Accepting`. Protocol negotiation and
        // `accept_bi` — the steps a malicious peer can stall — are deferred to
        // `IrohPending::establish`, run off the accept loop under a timeout.
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or(crate::p2p::P2pError::Closed)?;
        let accepting = incoming
            .accept()
            .map_err(|e| crate::p2p::P2pError::Accept(e.to_string()))?;
        Ok(Box::new(IrohPending {
            accepting,
            protocols: self.protocols.clone(),
        }))
    }

    async fn close(&self) -> std::result::Result<(), crate::p2p::P2pError> {
        self.endpoint.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;
    use crate::utils;
    use std::sync::atomic::Ordering;
    use serial_test::serial;
    use crate::network::{TestIOProvider, CHAT_ACTIVE, PEER_COOLDOWNS};
    use crate::p2p::NetworkProcessor;
    use std::sync::Arc;
    use std::time::Duration;
    use crate::ticket::Ticket;
    use sha3::{Digest, Sha3_256};
    use crate::backend;

    async fn new_iroh_with_io_for_test(
        config: CryptoConfig,
        io_provider: Arc<dyn crate::network::IOProvider>,
    ) -> NetworkProcessor {
        // These tests drive the handshake over the chat/file ALPNs, which are
        // gated on `serve_chat` exactly like shell/scp/forward are gated on
        // their own flags. Declare the role the tests are exercising; the gate
        // itself is covered by `chat_and_file_alpns_are_refused_without_serve_chat`.
        let mut config = config;
        config.serve_chat = true;
        let endpoint = Arc::new(IrohEndpoint::new(&config, true).await.unwrap());
        NetworkProcessor::new(config, endpoint, io_provider)
    }

    /// Same helper without the chat/file role, for testing the gate.
    async fn new_iroh_without_chat_role(
        config: CryptoConfig,
        io_provider: Arc<dyn crate::network::IOProvider>,
    ) -> NetworkProcessor {
        let endpoint = Arc::new(IrohEndpoint::new(&config, true).await.unwrap());
        NetworkProcessor::new(config, endpoint, io_provider)
    }

    fn reset_state() {
        CHAT_ACTIVE.store(false, Ordering::SeqCst);
        PEER_COOLDOWNS.lock().clear();
    }

    /// The persistent node key is created on first use and reloaded
    /// verbatim afterwards, so our NodeId is stable across runs.
    #[test]
    fn node_key_is_created_then_reloaded_stably() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sub").join("node.key");

        // First call mints + persists; the file appears 0600.
        let k1 = load_or_create_node_secret(&path).unwrap();
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "node key must be owner-only");
        }

        // Second call reloads the same bytes → identical public NodeId.
        let k2 = load_or_create_node_secret(&path).unwrap();
        assert_eq!(k1.to_bytes(), k2.to_bytes());
        assert_eq!(k1.public(), k2.public());
    }

    /// A truncated/corrupt key file is rejected loudly rather than
    /// silently producing a different identity.
    #[test]
    fn node_key_wrong_length_is_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("node.key");
        fs::write(&path, [0u8; 16]).unwrap();
        assert!(load_or_create_node_secret(&path).is_err());
    }

    /// `--discovery local` (mDNS) is temporarily unsupported on the iroh 1.0
    /// transport: 1.0 removed local-network discovery from core and no iroh-1.0
    /// mDNS adapter exists yet (re-implementation over swarm-discovery is tracked
    /// separately). Until then `Local` must fail loudly rather than silently
    /// downgrade to `None`, while the default `None` still builds.
    #[tokio::test]
    #[serial]
    async fn local_discovery_is_rejected_on_iroh_1_0() {
        let mut config = CryptoConfig::default();
        config.transport = crate::config::TransportKind::Iroh;
        config.discovery = crate::config::DiscoveryMode::Local;
        config.no_relay = true;
        assert!(
            IrohEndpoint::new(&config, true).await.is_err(),
            "--discovery local must fail loudly until mDNS is re-implemented on iroh 1.0"
        );
        // None is the historical default and must still build (no discovery).
        let mut plain = CryptoConfig::default();
        plain.transport = crate::config::TransportKind::Iroh;
        plain.no_relay = true;
        assert!(IrohEndpoint::new(&plain, true).await.is_ok());
    }

    fn modify_ticket(ticket_str: &str, sign_fp: Option<[u8; 32]>, enc_fp: Option<[u8; 32]>) -> String {
        let mut ticket = Ticket::from_str(ticket_str).unwrap();
        let mut algo = 0u8;
        if let Some(fp) = sign_fp {
            algo |= 1;
            ticket.pqc_sign_fp = fp;
        } else {
            ticket.pqc_sign_fp = [0u8; 32];
        }
        if let Some(fp) = enc_fp {
            algo |= 2;
            ticket.pqc_enc_fp = fp;
        } else {
            ticket.pqc_enc_fp = [0u8; 32];
        }
        ticket.pqc_fp_algo = algo;
        ticket.to_string()
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_unauth() {
        reset_state();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = true;
        server_config.handshake_timeout = 30;
        let server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx).await.unwrap().unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        server_task.abort();
        assert!(client_res.unwrap().is_ok());
    }

    /// A node that was not started as a chat/file server must refuse those
    /// ALPNs, exactly as it refuses shell/scp/forward/pairing without their
    /// flags. Otherwise the peer, which picks the ALPN, decides which service a
    /// listener runs: a `--serve-shell` node would additionally hand out an
    /// interactive chat session reading the server's own stdin.
    #[tokio::test]
    #[serial]
    async fn chat_and_file_alpns_are_refused_without_serve_chat() {
        reset_state();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = true;
        server_config.handshake_timeout = 30;
        // Deliberately NOT a chat/file server.
        assert!(!server_config.serve_chat);
        let server_task = tokio::spawn(async move {
            let mut processor =
                new_iroh_without_chat_role(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor
                .start_with_ticket_callback(|ticket| {
                    let _ = ticket_tx.send(ticket.to_string());
                })
                .await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx)
            .await
            .unwrap()
            .unwrap();

        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor =
                new_iroh_without_chat_role(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        })
        .await;
        server_task.abort();

        // The server drops the connection at the ALPN gate, before the
        // handshake, so the client cannot complete it.
        assert!(
            client_res.is_err() || client_res.unwrap().is_err(),
            "chat/file ALPN was served by a node that is not a chat/file server"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_auth_success() {
        reset_state();
        let dir = tempdir().unwrap();
        let s_key_path = dir.path().join("s.priv.pem");
        let s_pub_path = dir.path().join("s.pub.pem");
        let c_key_path = dir.path().join("c.priv.pem");
        let c_pub_path = dir.path().join("c.pub.pem");
        let (s_priv, s_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (c_priv, c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&s_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&s_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&s_pub_path, utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(&s_pub, "ML-DSA-65").unwrap(), "PUBLIC KEY")).unwrap();
        fs::write(&c_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&c_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&c_pub_path, utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(&c_pub, "ML-DSA-65").unwrap(), "PUBLIC KEY")).unwrap();
        let s_fp = Sha3_256::digest(&s_pub).into();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = false;
        server_config.signing_privkey = Some(s_key_path.to_str().unwrap().to_string());
        server_config.signing_pubkey = Some(c_pub_path.to_str().unwrap().to_string());
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, Some(s_fp), None));
        client_config.chat_mode = false;
        client_config.allow_unauth = false;
        client_config.signing_privkey = Some(c_key_path.to_str().unwrap().to_string());
        client_config.signing_pubkey = Some(s_pub_path.to_str().unwrap().to_string());
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_ok());
    }

    /// Real iroh, handshake v4: a server that refuses v3 and publishes a
    /// static ML-KEM-1024 key (#12) while its `--kem-algo` stays at the
    /// ML-KEM-768 default. The client offers v4 and v3, so success needs TLS
    /// to pick v4, both v4 signatures to verify under the v4 context, #12's
    /// level to come from the key, and the ticket's enc fingerprint (which
    /// the client pins) to be computed from the 1024 key.
    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_v4_with_static_mlkem1024() {
        reset_state();
        let dir = tempdir().unwrap();
        let p = |n: &str| dir.path().join(n).to_str().unwrap().to_string();
        let (s_priv, s_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (c_priv, c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (k_priv, k_pub, _) = backend::pqc_keygen_kem("ML-KEM-1024").unwrap();
        let pem_priv = |raw: &[u8], a: &str| utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(raw, a).unwrap(), "PRIVATE KEY");
        let pem_pub = |raw: &[u8], a: &str| utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(raw, a).unwrap(), "PUBLIC KEY");
        fs::write(p("s.priv"), pem_priv(&s_priv, "ML-DSA-65")).unwrap();
        fs::write(p("s.pub"), pem_pub(&s_pub, "ML-DSA-65")).unwrap();
        fs::write(p("c.priv"), pem_priv(&c_priv, "ML-DSA-65")).unwrap();
        fs::write(p("c.pub"), pem_pub(&c_pub, "ML-DSA-65")).unwrap();
        fs::write(p("k.priv"), pem_priv(&k_priv, "ML-KEM-1024")).unwrap();
        let s_fp: [u8; 32] = Sha3_256::digest(&s_pub).into();
        let k_fp: [u8; 32] = Sha3_256::digest(&k_pub).into();

        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.signing_privkey = Some(p("s.priv"));
        server_config.signing_pubkey = Some(p("c.pub"));
        server_config.user_privkey = Some(p("k.priv"));
        server_config.no_legacy_handshake = true;
        server_config.handshake_timeout = 30;
        assert_eq!(server_config.pqc_kem_algo, "ML-KEM-768");
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        // The ticket the server made must already carry the 1024 key's fp.
        let t = crate::ticket::Ticket::from_str(&ticket_str).unwrap();
        assert_eq!((t.pqc_fp_algo & 2, t.pqc_enc_fp), (2, k_fp));

        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, Some(s_fp), Some(k_fp)));
        client_config.signing_privkey = Some(p("c.priv"));
        client_config.signing_pubkey = Some(p("s.pub"));
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        })
        .await;
        assert!(client_res.unwrap().is_ok());
    }

    // A-init (server side): the server pins client C via signing_pubkey; a different
    // client A (valid self-signature, wrong identity) must be REJECTED. Locks in that
    // the server binds the wire #6 to the pinned key before trusting sig_I — a
    // regression guard for the pin-before-verify ordering (symmetric with the
    // initiator's A-init).
    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_server_pins_client_rejects_other() {
        reset_state();
        let dir = tempdir().unwrap();
        let s_key_path = dir.path().join("s.priv.pem");
        let c_pub_path = dir.path().join("c.pub.pem");
        let a_key_path = dir.path().join("a.priv.pem");
        let (s_priv, _s_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (_c_priv, c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (a_priv, _a_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&s_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&s_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&c_pub_path, utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(&c_pub, "ML-DSA-65").unwrap(), "PUBLIC KEY")).unwrap();
        fs::write(&a_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&a_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = false;
        server_config.signing_privkey = Some(s_key_path.to_str().unwrap().to_string());
        server_config.signing_pubkey = Some(c_pub_path.to_str().unwrap().to_string()); // pins client C
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true; // A self-authenticates but does not pin the server
        client_config.signing_privkey = Some(a_key_path.to_str().unwrap().to_string()); // WRONG identity (not C)
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_err(), "server must reject a client whose identity != the pinned key");
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_auth_fail_fingerprint_mismatch() {
        reset_state();
        let dir = tempdir().unwrap();
        let s_key_path = dir.path().join("s.priv.pem");
        let c_pub_path = dir.path().join("c.pub.pem");
        let (s_priv, _, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap_or_else(|_| panic!("keygen failed"));
        let (_, c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&s_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&s_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&c_pub_path, utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(&c_pub, "ML-DSA-65").unwrap(), "PUBLIC KEY")).unwrap();
        let wrong_fp = [0u8; 32];
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = true;
        server_config.signing_privkey = Some(s_key_path.to_str().unwrap().to_string());
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, Some(wrong_fp), None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_err());
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_auth_fail_invalid_sig() {
        reset_state();
        let dir = tempdir().unwrap();
        let s_key_path = dir.path().join("s.priv.pem");
        let c_pub_path = dir.path().join("c.pub.pem");
        let (s_priv, _, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap_or_else(|_| panic!("keygen failed"));
        let (_, _, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap_or_else(|_| panic!("keygen failed"));
        let (_, wrong_c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&s_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&s_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&c_pub_path, utils::wrap_to_pem(&utils::wrap_pqc_pub_to_spki(&wrong_c_pub, "ML-DSA-65").unwrap(), "PUBLIC KEY")).unwrap();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = false;
        server_config.signing_privkey = Some(s_key_path.to_str().unwrap().to_string());
        server_config.signing_pubkey = Some(c_pub_path.to_str().unwrap().to_string());
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_err());
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_allowlist_reject() {
        reset_state();
        let dir = tempdir().unwrap();
        let keyring_path = dir.path().join("keyring.db");
        {
            let store = crate::keyring::KeyringStore::open(&keyring_path).unwrap();
            store.authorize(&[0u8; 32], crate::keyring::GRANT_ALL).unwrap();
        }
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = true;
        server_config.keyring_db = Some(keyring_path.to_str().unwrap().to_string());
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_err());
    }

    /// Authentication is not authorization. A chat/file server with NO source of
    /// authorization — no keyring allowlist, no pinned client key — and without
    /// the explicit `--allow-unauth` opt-in must refuse a peer that merely signs
    /// with a key it minted itself: holding the ticket is not permission to read
    /// the operator's stdin. Previously the allowlist/grant block was skipped
    /// entirely when no keyring was configured, so such a peer was admitted.
    #[tokio::test]
    #[serial]
    async fn chat_without_any_authorization_source_rejects_self_signed_peer() {
        reset_state();
        let dir = tempdir().unwrap();
        let c_key_path = dir.path().join("c.priv.pem");
        let (c_priv, _c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&c_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&c_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = true;
        // The vulnerable shape: a bare `--serve-chat` — no keyring_db, no
        // signing_pubkey pin, and allow_unauth left at its default (false).
        server_config.allow_unauth = false;
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx).await.unwrap().unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = true;
        // Self-authenticates with a key of its own making, and does not pin the
        // server (anonymous-server mode, as in the multi-client test below).
        client_config.allow_unauth = true;
        client_config.signing_privkey = Some(c_key_path.to_str().unwrap().to_string());
        client_config.handshake_timeout = 30;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(
            client_res.unwrap().is_err(),
            "an authenticated but unknown peer must not get a chat session on a node with no allowlist and no pinned key"
        );
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_handshake_multi_client_auth_success() {
        reset_state();
        let dir = tempdir().unwrap();
        let s_key_path = dir.path().join("s.priv.pem");
        let c_key_path = dir.path().join("c.priv.pem");
        let keyring_path = dir.path().join("keyring.db");
        let (s_priv, _, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let (c_priv, c_pub, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(&s_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&s_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        fs::write(&c_key_path, utils::wrap_to_pem(&utils::wrap_pqc_priv_to_pkcs8(&c_priv, "ML-DSA-65").unwrap(), "PRIVATE KEY")).unwrap();
        {
            let store = crate::keyring::KeyringStore::open(&keyring_path).unwrap();
            let c_fp: [u8; 32] = Sha3_256::digest(&c_pub).into();
            store.authorize(&c_fp, crate::keyring::GRANT_ALL).unwrap();
        }
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = false;
        server_config.signing_privkey = Some(s_key_path.to_str().unwrap().to_string());
        server_config.keyring_db = Some(keyring_path.to_str().unwrap().to_string());
        server_config.handshake_timeout = 30;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = ticket_rx.await.unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        // This test exercises CLIENT auth (the server allowlists the client); the
        // client does not pin the server's identity. Under KEY_EXCHANGE_DESIGN.md
        // §4.4, requiring responder auth (allow_unauth=false) without a server pin is
        // refused — so the honest setting for a client that self-authenticates but
        // does not pin the server is allow_unauth=true (anonymous-server mode).
        // (Mutual auth with a server pin / #7 pre-commit is covered by
        // test_iroh_handshake_auth_success.)
        client_config.allow_unauth = true;
        client_config.signing_privkey = Some(c_key_path.to_str().unwrap().to_string());
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_ok());
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_chat_loop_smoke() {
        reset_state();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = true;
        server_config.allow_unauth = true;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx).await.unwrap().unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = true;
        client_config.allow_unauth = true;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        match client_res {
            Ok(res) => assert!(res.is_ok(), "Chat loop should exit cleanly on stdin EOF"),
            Err(_) => panic!("Chat loop timed out unexpectedly"),
        }
    }

    #[tokio::test]
    #[serial]
    async fn test_iroh_file_transfer_smoke() {
        reset_state();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        let mut server_config = CryptoConfig::default();
        server_config.transport = crate::config::TransportKind::Iroh;
        server_config.chat_mode = false;
        server_config.allow_unauth = true;
        let _server_task = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx).await.unwrap().unwrap();
        let mut client_config = CryptoConfig::default();
        client_config.transport = crate::config::TransportKind::Iroh;
        client_config.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        client_config.chat_mode = false;
        client_config.allow_unauth = true;
        let client_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(client_config, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(client_res.unwrap().is_ok());
    }

    /// F12: the GUI "Generate Ticket and Wait" listener has no keyring and, in
    /// the default flow, no pinned sender — the ticket is the entire
    /// capability. It previously hardcoded `allow_unauth = true`, so a peer
    /// that set no `INITIATOR_SELF_AUTH` flag completed the handshake and its
    /// bytes were written to the user's chosen destination with no identity
    /// ever established, displayed or recorded.
    ///
    /// Both directions are asserted against the config the button actually
    /// builds (`gui::build_file_receive_config`, so the test cannot drift from
    /// the UI):
    ///   1. an anonymous dialer is refused, and
    ///   2. an ordinary sender that signs the handshake is still served, with
    ///      the handshake-done callback naming its fingerprint — which is the
    ///      point, since requiring a signature keeps nobody who holds the
    ///      ticket out (an attacker mints a key); it makes the session
    ///      *attributable* so the user can compare it out of band.
    #[cfg(feature = "gui")]
    #[tokio::test]
    #[serial]
    async fn gui_file_receive_listener_requires_a_sender_identity() {
        // ---- direction 1: the anonymous sender must be refused ----
        reset_state();
        let (ticket_tx, ticket_rx) = tokio::sync::oneshot::channel();
        // Exactly the default GUI flow: no private key, and the "Public Key
        // Path (expected sender, optional)" field left empty.
        let mut server_config = crate::gui::build_file_receive_config("", "");
        server_config.handshake_timeout = 30;
        assert!(server_config.signing_pubkey.is_none(), "default flow pins no sender");
        let anon_server = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let _ = processor.start_with_ticket_callback(|ticket| {
                let _ = ticket_tx.send(ticket.to_string());
            }).await;
        });
        let ticket_str = tokio::time::timeout(Duration::from_secs(60), ticket_rx).await.unwrap().unwrap();
        let mut anon_client = CryptoConfig::default();
        anon_client.transport = crate::config::TransportKind::Iroh;
        anon_client.connect_addr = Some(modify_ticket(&ticket_str, None, None));
        anon_client.chat_mode = false; // ALPN_FILE, as the GUI listener serves
        anon_client.allow_unauth = true; // presents no key, pins nothing
        anon_client.handshake_timeout = 30;
        let anon_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(anon_client, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        anon_server.abort();
        assert!(
            anon_res.unwrap().is_err(),
            "a peer that presents no ML-DSA identity must not be able to write a file \
             to the GUI receiver's chosen destination"
        );

        // ---- direction 2: a self-authenticating sender is still served, and
        // the listener learns its fingerprint ----
        reset_state();
        let dir = tempdir().unwrap();
        let sender_key = dir.path().join("sender.priv.pem");
        let (priv_raw, pub_raw, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        fs::write(
            &sender_key,
            utils::wrap_to_pem(
                &utils::wrap_pqc_priv_to_pkcs8(&priv_raw, "ML-DSA-65").unwrap(),
                "PRIVATE KEY",
            ),
        ).unwrap();
        let expected_fp: [u8; 32] = Sha3_256::digest(&pub_raw).into();

        let (ticket_tx2, ticket_rx2) = tokio::sync::oneshot::channel();
        let (fp_tx, fp_rx) = tokio::sync::oneshot::channel();
        let mut server_config2 = crate::gui::build_file_receive_config("", "");
        server_config2.handshake_timeout = 30;
        let signed_server = tokio::spawn(async move {
            let mut processor = new_iroh_with_io_for_test(server_config2, Arc::new(TestIOProvider)).await;
            processor.preload_allowlist().await.unwrap();
            let mut fp_tx = Some(fp_tx);
            // Single-shot, like the GUI listener, so the handshake-done
            // callback that carries the peer identity to the UI is the one
            // under test.
            let _ = processor.run_listen_once_with_progress(
                |ticket| { let _ = ticket_tx2.send(ticket.to_string()); },
                move |peer_fp| { let _ = fp_tx.take().unwrap().send(peer_fp); },
                None,
            ).await;
        });
        let ticket_str2 = tokio::time::timeout(Duration::from_secs(60), ticket_rx2).await.unwrap().unwrap();
        let mut signed_client = CryptoConfig::default();
        signed_client.transport = crate::config::TransportKind::Iroh;
        signed_client.connect_addr = Some(modify_ticket(&ticket_str2, None, None));
        signed_client.chat_mode = false;
        signed_client.allow_unauth = true; // the receiver is anonymous; pin nothing
        signed_client.signing_privkey = Some(sender_key.to_str().unwrap().to_string());
        signed_client.handshake_timeout = 30;
        let signed_res = tokio::time::timeout(Duration::from_secs(60), async {
            let processor = new_iroh_with_io_for_test(signed_client, Arc::new(TestIOProvider)).await;
            processor.run_connect().await
        }).await;
        assert!(
            signed_res.unwrap().is_ok(),
            "the honest flow must survive: a sender that signs the handshake is still served \
             without the receiver configuring a keyring or pasting a public key"
        );
        let seen_fp = tokio::time::timeout(Duration::from_secs(60), fp_rx).await.unwrap().unwrap();
        assert_eq!(
            seen_fp,
            Some(expected_fp),
            "the listener must be handed the sender's fingerprint so the UI can display it"
        );
        signed_server.abort();
    }

    // -----------------------------------------------------------------------
    // Peer-supplied relay URL policy (`validate_peer_relay_url`).
    //
    // The relay URL is free text in a ticket body whose CRC the writer computes,
    // so each of these is a string an attacker can put in a QR code. Before the
    // policy existed every one of them was handed to iroh as a dial target.
    // -----------------------------------------------------------------------

    fn refused(url: &str) -> String {
        match validate_peer_relay_url(url, None) {
            Ok(_) => panic!("relay URL {url:?} must be refused, but was accepted for dialing"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn peer_relay_url_refuses_loopback_and_private_literals() {
        // The blind-SSRF / internal-port-probe core of the finding.
        for url in [
            "https://127.0.0.1",
            "https://127.0.0.1:8080",
            "https://127.9.9.9:22",
            "https://0.0.0.0:443",
            "https://10.0.0.1",
            "https://192.168.0.5:3340",
            "https://172.16.4.4",
            "https://169.254.169.254",   // cloud instance metadata
            "https://100.64.0.1",        // RFC 6598 CGNAT
            "https://[::1]:443",
            "https://[::ffff:127.0.0.1]", // IPv4-mapped loopback
            "https://[::ffff:192.168.1.1]",
            "https://[::127.0.0.1]",     // deprecated IPv4-compatible form
            "https://[fc00::1]",         // unique local
            "https://[fe80::1]",         // link-local
        ] {
            let msg = refused(url);
            assert!(
                msg.contains("refusing the relay URL in this ticket"),
                "{url}: refusal must say what was refused, got {msg:?}"
            );
        }
    }

    #[test]
    fn peer_relay_url_refuses_localhost_by_name() {
        for url in [
            "https://localhost",
            "https://localhost:9000",
            "https://LOCALHOST",
            "https://localhost.",
            "https://anything.localhost",
        ] {
            refused(url);
        }
    }

    /// The intranet half of the same primitive: a name that *cannot by
    /// definition* denote a public host. Each of these namespaces is reserved
    /// — by an RFC or by ICANN — for loopback, link-local, private or
    /// never-resolved use, so a ticket naming one is pointing the victim's node
    /// at the victim's own machine or LAN. Decided on the literal string; no
    /// name here is resolved.
    #[test]
    fn peer_relay_url_refuses_namespaces_that_cannot_be_public() {
        for url in [
            "https://local",                 // RFC 6762 mDNS
            "https://printer.local",
            "https://home.arpa",             // RFC 8375
            "https://relay.home.arpa",
            "https://internal",              // ICANN private-use, 2024
            "https://vault.internal",
            "https://localdomain",           // /etc/hosts companion of localhost
            "https://host.localdomain",
            "https://invalid",               // RFC 6761 §6.4
            "https://whatever.invalid",
            "https://test",                  // RFC 6761 §6.2
            "https://relay.test",
            "https://example",               // RFC 6761 §6.5
            "https://relay.example",
            "https://alt",                   // RFC 9476
            "https://something.alt",
            // Case folding and the DNS root's trailing dot must not slip past,
            // exactly as they do not for `localhost`.
            "https://Printer.LOCAL",
            "https://relay.home.arpa.",
            "https://VAULT.Internal.",
        ] {
            let msg = refused(url);
            assert!(
                msg.contains("refusing the relay URL in this ticket"),
                "{url}: refusal must say what was refused, got {msg:?}"
            );
        }
    }

    /// A dotless name. ICANN prohibits dotless TLDs by contract, so no such
    /// name resolves on the public internet today, and a resolver completes it
    /// through the querying host's own DNS search domains instead — an
    /// intranet name in practice. Weaker than the reserved-namespace table
    /// above, which is why rule 3 states the two separately.
    #[test]
    fn peer_relay_url_refuses_single_label_names() {
        for url in [
            "https://intranet",
            "https://wiki:8080",
            "https://git",
            "https://JENKINS",
            "https://router.", // trailing dot only — still a single label
        ] {
            refused(url);
        }
    }

    /// Rule 1 still comes first and is untouched: a relay the operator named on
    /// their own command line stays dialable even when its *name* is one rule 3
    /// now refuses. Self-hosting `relay.home.arpa` must keep working.
    #[test]
    fn configured_relay_is_the_operators_opt_in_for_a_reserved_name() {
        for (configured, from_ticket) in [
            ("https://relay.home.arpa", "https://relay.home.arpa"),
            // Ticket text comes out of `RelayUrl::to_string()` (trailing slash);
            // what the operator typed usually has none.
            ("https://relay.internal", "https://relay.internal/"),
            ("https://nas.local:3340", "https://nas.local:3340"),
            ("https://relay", "https://relay"), // single label
        ] {
            let cfg = iroh::RelayUrl::from_str(configured).unwrap();
            assert!(
                validate_peer_relay_url(from_ticket, Some(&cfg)).is_ok(),
                "{from_ticket}: the operator's own relay must still be dialable"
            );
            assert!(
                validate_peer_relay_url("https://someone-else.home.arpa", Some(&cfg)).is_err(),
                "{configured}: the exemption is that one URL, not the namespace"
            );
        }
    }

    /// The table matches whole labels at the end of the name, never a bare
    /// substring, so ordinary public FQDNs that merely contain one of the
    /// reserved words are untouched.
    #[test]
    fn peer_relay_url_accepts_public_names_containing_a_reserved_word() {
        for url in [
            "https://local.example.com",
            "https://internal-relay.example.com",
            "https://test.relay.example.net",
            "https://home.arpa.example.com",
            "https://mylocal.example.com",
            "https://relay.alternate.example.com",
        ] {
            assert!(
                validate_peer_relay_url(url, None).is_ok(),
                "{url} is an ordinary public relay and must still be dialable"
            );
        }
        // The left edge of the match is a label boundary, not a character
        // offset: a last label that merely *ends with* a reserved word is not
        // that namespace. (Said of the matching rule, not of this name's
        // merits as a relay.)
        assert!(
            validate_peer_relay_url("https://relay.notlocal", None).is_ok(),
            "`.notlocal` is not `.local`; the suffix match must be label-aligned"
        );
    }

    #[test]
    fn peer_relay_url_refuses_plaintext_and_exotic_schemes() {
        // http/ws dial in the clear; anything else iroh silently promotes to
        // wss and dials anyway, so neither may reach the endpoint.
        for url in [
            "http://relay.example.com",
            "ws://relay.example.com",
            "ftp://relay.example.com",
            "file://relay.example.com",
            "gopher://relay.example.com:70",
        ] {
            refused(url);
        }
    }

    #[test]
    fn peer_relay_url_accepts_ordinary_public_relays() {
        // The honest flow, including the n0 default and a third party's
        // self-hosted relay on a non-standard port, is untouched.
        for url in [
            "https://relay.example.com",
            "https://use1-1.relay.iroh.network./",
            "https://relay.example.com:8443",
            "wss://relay.example.com",
            "https://93.184.216.34",
            "https://[2001:db8::1]:443",
        ] {
            assert!(
                validate_peer_relay_url(url, None).is_ok(),
                "{url} is an ordinary public relay and must still be dialable"
            );
        }
    }

    #[test]
    fn configured_relay_is_the_operators_opt_in_for_a_private_relay() {
        // Self-hosting a relay on a LAN is documented (README, CHAT_USAGE_GUIDE,
        // ZTNA_AVAILABILITY). The operator names it on their own command line;
        // a ticket pointing at that same relay is then their decision, not the
        // peer's, so it is accepted where rule 3 would otherwise refuse it.
        let configured = iroh::RelayUrl::from_str("http://192.168.0.5:3340").unwrap();
        assert!(
            validate_peer_relay_url("http://192.168.0.5:3340", Some(&configured)).is_ok(),
            "a ticket naming the operator's own relay must still work"
        );
        // Normalisation must not defeat the match: what a ticket carries comes
        // out of `RelayUrl::to_string()` (trailing slash), what the operator
        // typed usually does not have one.
        assert!(
            validate_peer_relay_url("http://192.168.0.5:3340/", Some(&configured)).is_ok(),
            "the trailing-slash form of the same relay must match too"
        );
        // The exemption is that one URL and nothing else on the same host.
        assert!(
            validate_peer_relay_url("http://192.168.0.5:22", Some(&configured)).is_err(),
            "a different port on the operator's relay host is still a probe"
        );
        assert!(
            validate_peer_relay_url("http://192.168.0.6:3340", Some(&configured)).is_err(),
            "a different host is still a probe"
        );
    }

    #[test]
    fn relay_refusal_does_not_carry_peer_control_characters() {
        // `url` strips raw newlines/tabs while parsing, so the *parsed* URL is
        // clean but the string the peer wrote is not — and it is that string
        // which is quoted back to the operator.
        let hostile = "https://192.168.0.1/\n\u{1b}]0;pwned\u{7}";
        let msg = refused(hostile);
        assert!(!msg.contains('\n'), "refusal must not carry a newline: {msg:?}");
        assert!(!msg.contains('\u{1b}'), "refusal must not carry ESC: {msg:?}");
        assert!(!msg.contains('\u{7}'), "refusal must not carry BEL: {msg:?}");
    }

    #[test]
    fn ticket_relay_url_is_checked_on_the_dial_path() {
        // End of the actual chain: ticket text -> Ticket -> PeerAddr -> the one
        // function that turns a PeerAddr into something iroh dials.
        let node_id = SecretKey::from_bytes(&[7u8; 32]).public();
        let hostile = Ticket {
            version: 1,
            node_id: *node_id.as_bytes(),
            relay_url: Some("http://127.0.0.1:9200".to_string()),
            direct_addrs: vec![],
            pqc_fp_algo: 0,
            pqc_sign_fp: [0u8; 32],
            pqc_enc_fp: [0u8; 32],
        };
        // Round-trips through the wire form, so this is exactly what a scanned
        // QR code or a pasted ticket produces.
        let parsed = Ticket::from_str(&hostile.to_string()).expect("ticket parses");
        assert!(
            iroh_node_addr_from_peer(&parsed.peer_addr(), None).is_err(),
            "a ticket naming a loopback relay must not become a dial target"
        );

        // …and a ticket that names no relay at all is unaffected.
        let plain = Ticket {
            relay_url: None,
            ..hostile
        };
        let parsed = Ticket::from_str(&plain.to_string()).expect("ticket parses");
        assert!(iroh_node_addr_from_peer(&parsed.peer_addr(), None).is_ok());
    }

    #[test]
    fn globally_routable_classification() {
        use std::net::IpAddr;
        for ip in ["8.8.8.8", "93.184.216.34", "2001:db8::1", "2606:4700::1111"] {
            assert!(
                ip_is_globally_routable(ip.parse::<IpAddr>().unwrap()),
                "{ip} must count as globally routable"
            );
        }
        for ip in [
            "127.0.0.1", "10.1.2.3", "192.168.1.1", "172.31.255.255", "169.254.1.1",
            "0.0.0.0", "255.255.255.255", "224.0.0.1", "100.100.0.1", "192.0.2.1",
            "::1", "::", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1",
        ] {
            assert!(
                !ip_is_globally_routable(ip.parse::<IpAddr>().unwrap()),
                "{ip} must not count as globally routable"
            );
        }
    }
}
