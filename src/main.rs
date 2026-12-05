/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

use clap::Parser;
use nkct::config::{CryptoConfig, CryptoMode, Operation};
use nkct::key::create_best_provider;
use nkct::processor::CryptoProcessor;
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(long, value_enum)]
    mode: Option<CryptoMode>,

    #[arg(long)]
    encrypt: bool,

    #[arg(long)]
    decrypt: bool,

    #[arg(long)]
    sign: bool,

    /// Let `--mode ecc` encrypt or sign. Without it those are refused: their
    /// output is protected by P-256 alone, with no post-quantum layer, and
    /// readable (or forgeable) the day elliptic-curve cryptography falls.
    /// Decrypting and verifying existing ECC files never need it.
    #[arg(long)]
    allow_classical_only: bool,

    #[arg(long)]
    verify: bool,

    #[arg(long, help = "Calculate and display the SHA3-256 fingerprint of a public key")]
    fingerprint: bool,

    #[arg(long)]
    gen_enc_key: bool,

    #[arg(long)]
    gen_sign_key: bool,

    #[arg(long)]
    key_dir: Option<String>,

    #[arg(long)]
    recipient_pubkey: Option<String>,

    #[arg(long)]
    recipient_mlkem_pubkey: Option<String>,

    #[arg(long)]
    recipient_ecdh_pubkey: Option<String>,

    /// Signed NKKB KeyBundle file (for `--encrypt`). The recipient's
    /// encryption key(s) are taken from the *verified* bundle instead of a raw
    /// pubkey flag; requires `--recipient-fingerprint` to pin the owner
    /// identity out-of-band. Produced by the recipient's `--gen-keybundle`.
    #[arg(long)]
    recipient_keybundle: Option<String>,

    /// Build a signed NKKB KeyBundle from this identity's encryption public
    /// key(s) (owner side). Needs `--signing-privkey`, `--keybundle-handle`,
    /// and `--keybundle-output`; `--mode` selects which enc keys are bound.
    #[arg(long)]
    gen_keybundle: bool,

    /// Bundle-level handle (a human label) written into every keybind of a
    /// `--gen-keybundle` bundle.
    #[arg(long)]
    keybundle_handle: Option<String>,

    /// Optional lifetime, in seconds from now, after which the bound keys in a
    /// `--gen-keybundle` bundle are considered expired (enforced at the
    /// sender's `--encrypt` entry point).
    #[arg(long)]
    keybundle_expiry_secs: Option<u64>,

    /// Output path for the `--gen-keybundle` bundle file.
    #[arg(long)]
    keybundle_output: Option<String>,

    /// KeyBundle format for `--gen-keybundle`. `1` (default) is owned by the
    /// ML-DSA-65 identity; `2` is owned by the keyring's composite identity
    /// (`gen-my-key --key-algo tri-id`) and pins a different fingerprint, so
    /// senders who pinned a v1 bundle need a migration statement or a new pin.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=2))]
    keybundle_version: u8,

    /// Identity migration statement (NKMI): written by `--keyring-cmd
    /// migrate-id`, read by `--keyring-cmd accept-migration`.
    #[arg(long)]
    migration_statement: Option<String>,

    #[arg(long, alias = "my-enc-key")]
    user_privkey: Option<String>,

    #[arg(long)]
    user_mlkem_privkey: Option<String>,

    #[arg(long)]
    user_ecdh_privkey: Option<String>,

    /// `--mode multi` (experimental): your HQC-192 private key. Defaults to
    /// `<key-dir>/private_enc_multi_hqc.key`, like the other two multi keys.
    #[cfg(feature = "experimental-hqc")]
    #[arg(long)]
    user_hqc_privkey: Option<String>,

    #[arg(long, alias = "my-sign-key")]
    signing_privkey: Option<String>,

    #[arg(long)]
    signing_pubkey: Option<String>,

    /// Optional public-key file for `--keyring-cmd import-my-key`: the importer
    /// always re-derives the public half from the private key, and when this is
    /// given it must match (catches pairing the wrong files).
    #[arg(long)]
    user_pubkey: Option<String>,

    /// Key role for `--keyring-cmd import-my-key|remove-my-key`: `enc` or
    /// `sign`. Inferred automatically for ML-KEM (enc) / ML-DSA (sign);
    /// required for P-256, which serves both roles.
    #[arg(long)]
    key_role: Option<String>,

    /// Key algorithm for `--keyring-cmd remove-my-key` (e.g. `ML-KEM-768`,
    /// `ML-DSA-65`, `P-256`) — names the exact keyring slot to remove.
    #[arg(long)]
    key_algo: Option<String>,

    /// After a successful `import-my-key`, best-effort zero-overwrite and
    /// delete the original private-key file (its bytes now live in the
    /// keyring).
    #[arg(long)]
    shred_original: bool,

    #[arg(long)]
    signature: Option<String>,

    /// Signature container for `--sign`. `2` (default) signs with the ML-DSA
    /// key of `--mode`; `3` signs with the keyring's composite identity
    /// (`gen-my-key --key-algo tri-id`, picked by `--keybundle-handle`, default
    /// `me`), and every one of Ed25519, ML-DSA-87 and SLH-DSA must verify.
    /// `--verify` reads the version from the signature file.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(2..=3))]
    sig_version: u8,

    /// `--verify` of a v3 signature: the composite fingerprint (64 hex) of
    /// the signer you trust. Or use `--signer <handle>` for a keyring contact.
    #[arg(long)]
    signer_fingerprint: Option<String>,

    /// `--verify` of a v3 signature: a keyring contact whose pinned identity
    /// is a composite one (added from a v2 KeyBundle or by accept-migration).
    #[arg(long)]
    signer: Option<String>,

    /// Run a P2P chat / file-transfer server and print a ticket; pair with a
    /// client's `--connect <ticket>`. Combine with `--chat` for chat.
    /// `--listen` is accepted as a deprecated alias.
    #[arg(long, alias = "listen")]
    serve_chat: bool,

    #[arg(long)]
    connect: Option<String>,

    #[arg(long)]
    chat: bool,

    /// Run a P2P shell server (Phase 0: echo) on ALPN `nkct/shell/2`.
    /// Prints a ticket; pair with a client's `--shell --connect <ticket>`.
    #[arg(long)]
    serve_shell: bool,

    /// Connect as a P2P shell client. Use together with `--connect <ticket>`.
    #[arg(long)]
    shell: bool,

    /// Run a single command on the remote shell and exit (ssh-style), instead of
    /// an interactive login shell. Implies `--shell`.
    #[arg(long)]
    shell_cmd: Option<String>,

    /// Show a status bar under the interactive shell (connection / cipher / NodeId).
    #[arg(long)]
    tui: bool,

    /// Connection-metrics probe: as a shell client (`--shell --connect <ticket>`),
    /// connect, complete the handshake, let the path settle, print the selected
    /// path kind (direct/relay) and RTT, then exit without opening a shell.
    /// For measuring NAT-traversal success / relay-fallback rate / latency.
    #[arg(long)]
    conn_metrics: bool,

    /// Shell server authorization policy file: lines of
    /// `<sha3-256-hex> [user=NAME] [cmd-allow="c1,c2"]`. When set, only listed
    /// fingerprints may obtain a shell.
    #[arg(long)]
    shell_policy: Option<String>,

    /// Shell server audit log path (one line per session/auth event).
    /// Also used by the port-forward server for its allow/deny records.
    #[arg(long)]
    audit_log: Option<String>,

    /// Run a P2P port-forward server on ALPN `nkct/fwd/2`. Prints a ticket; pair
    /// with a client's `--forward ... --connect <ticket>`. Requires
    /// `--forward-policy` (default deny).
    #[arg(long)]
    serve_forward: bool,

    /// Connect as a port-forward client: bind `localport` on 127.0.0.1 and forward
    /// each connection to `host:remoteport` reached from the server. Repeatable.
    /// Format: `localport:host:remoteport`. Use with `--connect <ticket>`.
    #[arg(long = "forward", value_name = "LPORT:HOST:RPORT")]
    forward: Vec<String>,

    /// Remote forward (reverse, ssh `-R`): ask the server to bind `bindport` on its
    /// 127.0.0.1 and forward each connection back to `host:destport` reached from
    /// this client. Repeatable. Format: `bindport:host:destport`. The server must
    /// allow the port via `bind=` in its `--forward-policy`.
    #[arg(long = "remote-forward", value_name = "BPORT:HOST:DPORT")]
    remote_forward: Vec<String>,

    /// Port-forward server authorization policy file: lines of
    /// `<sha3-256-hex>  allow="host:port, host2:*, *:443"`. Default deny.
    #[arg(long)]
    forward_policy: Option<String>,

    /// Run a P2P scp (file-transfer) server on ALPN `nkct/scp/3`. Prints a ticket;
    /// pair with a client's `--scp-put`/`--scp-get --connect <ticket>`. Requires
    /// `--scp-policy` (default deny) and refuses to run as root.
    #[arg(long)]
    serve_scp: bool,

    /// scp client: upload LOCAL to remote absolute path REMOTE. Use with
    /// `--connect <ticket>`. The remote must allow REMOTE's directory via `write=`
    /// in its `--scp-policy`.
    #[arg(long = "scp-put", num_args = 2, value_names = ["LOCAL", "REMOTE"])]
    scp_put: Option<Vec<String>>,

    /// scp client: download remote absolute path REMOTE to LOCAL. Use with
    /// `--connect <ticket>`. The remote must allow REMOTE via `read=` in its
    /// `--scp-policy`.
    #[arg(long = "scp-get", num_args = 2, value_names = ["REMOTE", "LOCAL"])]
    scp_get: Option<Vec<String>>,

    /// scp client: resume an interrupted `--scp-get` (single file). Keeps a
    /// `.<name>.nkct-partial` next to LOCAL across interruptions and, on re-run,
    /// asks the server to continue from where it stopped (verified by a prefix
    /// hash; a changed/shrunk remote falls back to a full download automatically).
    #[arg(long = "scp-resume")]
    scp_resume: bool,

    /// scp server authorization policy file: lines of
    /// `<sha3-256-hex>  read="r1, r2"  write="w1"  [user=NAME]`. Default deny.
    #[arg(long)]
    scp_policy: Option<String>,

    /// Recurse into directories for `--scp-put` / `--scp-get` (like `scp -r`):
    /// the LOCAL/REMOTE argument is a directory tree copied under the destination.
    #[arg(short = 'r', long = "recursive")]
    recursive: bool,

    /// Run a P2P pairing server on ALPN `nkct/pairing/1` (ssh-copy-id equivalent).
    /// Prints a one-time token, ticket, and this node's fingerprint; a client runs
    /// `--copy-bundle --connect <ticket> --token -` to register its KeyBundle.
    /// Registration (authz grants + bundle) is written to the redb keyring at
    /// `<key-dir>/keyring.db` (or `--keyring-db`); refuses to run as root.
    #[arg(long)]
    serve_pairing: bool,

    /// Pairing client: send our signed KeyBundle to a pairing server for
    /// auto-registration. Use with `--connect <ticket>`, `--token -`,
    /// `--signing-privkey` (our identity), `--signing-pubkey` (pin the server),
    /// and `--keybundle-handle` (the name the server saves us under).
    #[arg(long)]
    copy_bundle: bool,

    /// One-time token for `--copy-bundle`, as printed by the pairing server.
    /// The only accepted value is `-`, which reads the OTP from stdin.
    ///
    /// Unlike `--qr`, this is not a courtesy: the OTP is the *sole*
    /// authorization secret for enrolling an identity into the server's
    /// keyring, and a value passed on the command line is world-readable on
    /// Linux via `/proc/<pid>/cmdline` for as long as the process runs — which
    /// includes the passphrase prompt that happens before any network
    /// connection is made. Any local user can read it there and race the
    /// legitimate client to the single-shot pairing server. Passing the OTP
    /// literally is therefore rejected, not warned about. If stdin is a
    /// terminal, `--token -` prompts without echoing.
    #[arg(long)]
    token: Option<String>,

    /// Render TEXT (e.g. a `nkct1...` ticket) as a terminal QR code to stdout and
    /// exit. Self-contained — no external `qrencode`. Use `--qr -` to read the
    /// text from stdin instead of the command line (keeps it out of `ps`).
    #[arg(long, value_name = "TEXT")]
    qr: Option<String>,

    #[arg(
        long,
        help = "Allow unauthenticated connections (SECURITY WARNING: Default is false since v49)"
    )]
    allow_unauth: bool,

    #[arg(long, help = "Force overwrite of existing files")]
    force: bool,

    #[arg(long, help = "Start the graphical user interface (Slint)")]
    gui: bool,

    #[arg(long, default_value = "15", help = "Handshake timeout in seconds")]
    handshake_timeout: u64,

    #[arg(long, default_value = "SHA3-512")]
    digest_algo: String,

    #[arg(long, default_value = "AES-256-GCM")]
    aead_algo: String,

    /// ML-KEM parameter set. Without it: new keys are ML-KEM-1024 (the
    /// highest level, CNSA 2.0); encryption takes the set from the
    /// recipient's key and decryption from the file; a KeyBundle binds the
    /// key it finds; the P2P handshake stays at ML-KEM-768 so it keeps
    /// talking to existing peers (it has no negotiation).
    #[arg(long, value_parser = nkct::backend::ML_KEM_ALGOS)]
    kem_algo: Option<String>,

    #[arg(long, default_value = "ML-DSA-65", value_parser = nkct::backend::ML_DSA_ALGOS)]
    dsa_algo: String,

    #[arg(long, value_enum, default_value = "iroh")]
    transport: nkct::config::TransportKind,

    /// Dynamic peer discovery (iroh). `none` (default) reaches a node only via
    /// the addresses/relay in its ticket — most private, but works across NAT
    /// only on a shared LAN or with out-of-band ticket exchange. `n0` publishes
    /// to / resolves from Number 0's public DNS (pkarr): required for reliable
    /// reachability across real NATs / cloud VPS (relay + hole-punch need the
    /// node discoverable), at the cost of a third-party (n0 DNS) observation
    /// point. `local` (mDNS) is temporarily unsupported on iroh 1.0 and errors
    /// at startup.
    #[arg(long, value_enum, default_value = "none")]
    discovery: nkct::config::DiscoveryMode,

    #[arg(long, help = "Disable Iroh relay (only direct connections)")]
    no_relay: bool,

    /// P2P: authenticate with the keyring's composite identity
    /// (`gen-my-key --key-algo tri-id`, picked by `--keybundle-handle`, default
    /// `me`): Ed25519 AND ML-DSA-87 must both verify. Only the v4 handshake
    /// carries it. A server with it hands out a version-2 ticket that pins the
    /// composite fingerprint (older clients cannot read it); its ML-DSA
    /// identity, if it has one, still answers v1 tickets and v3 peers.
    /// MLS (`--mls-cmd`): the credential binds this composite identity as the
    /// member's transport identity (`NKC2`) instead of `--signing-privkey`.
    #[arg(long)]
    tri_id: bool,

    /// P2P: speak only the v4 handshake (ML-KEM-1024 key exchange). A server
    /// refuses peers that offer only the older v3 handshake (ML-KEM-768 or
    /// --kem-algo); a client does not offer v3. Without it, new peers use v4
    /// and fall back to v3 for peers from before it.
    #[arg(long)]
    no_legacy_handshake: bool,

    #[arg(long, help = "Custom Iroh relay URL")]
    relay_url: Option<String>,

    #[arg(long)]
    use_tpm: bool,

    #[arg(num_args = 1..)]
    input_files: Vec<String>,

    #[arg(long)]
    output_file: Option<String>,

    // -------------------------------------------------------------
    // MLS group chat flags (P7). All gated behind `--features mls`;
    // when the feature is off the flags are accepted but rejected
    // at runtime with a clear error so the binary stays usable in
    // its 1:1 chat / file-transfer form.
    // -------------------------------------------------------------
    /// MLS subcommand selector. Valid values:
    /// `create-group`, `list-groups`, `list-members`,
    /// `export-key-package`, `add-member`, `remove-member`,
    /// `accept-one`, `listen`, `send`, `chat-group`,
    /// `print-local-address`, `resync`.
    #[arg(long, help = "MLS subcommand to run (see --help for the list)")]
    mls_cmd: Option<String>,

    /// Path to the MLS sqlite database. Defaults to
    /// `$HOME/.local/share/nkct/groups.db` (directory auto-created).
    #[arg(long)]
    mls_storage: Option<String>,

    /// Display name placed in the BasicCredential. Only used for UI
    /// — peers verify by fingerprint of the hybrid public key.
    #[arg(long, default_value = "nkct-user")]
    mls_display_name: String,

    /// Group name (for `--mls-cmd create-group`). Stored on the
    /// client side only; not transmitted as part of the MLS state.
    #[arg(long)]
    mls_name: Option<String>,

    /// Hex-encoded 32-byte GroupId (for any command that targets a
    /// specific group).
    #[arg(long)]
    mls_group_id: Option<String>,

    /// Output path for `--mls-cmd export-key-package`.
    #[arg(long)]
    mls_output: Option<String>,

    /// Per-member attribute template for `--mls-cmd project-policy`, appended after
    /// each member's fingerprint (e.g. `user=deploy cmd-allow="systemctl restart app"`
    /// for a shell policy, or `allow="db:5432" bind="8080"` for a forward policy).
    #[arg(long)]
    mls_policy_template: Option<String>,

    /// Input path of a peer's KeyPackage file (for
    /// `--mls-cmd add-member`).
    #[arg(long)]
    mls_key_package: Option<String>,

    /// File to send to the group (for `--mls-cmd send-file`), framed
    /// over MLS application messages.
    #[arg(long)]
    mls_file: Option<String>,

    /// Directory received files are written to (for `--mls-cmd listen`).
    /// Defaults to the current directory.
    #[arg(long)]
    mls_recv_dir: Option<String>,

    /// Recipient ticket(s) — accepts `print-local-address` output.
    /// Pass multiple times to broadcast to several recipients
    /// (e.g. `--mls-recipient-ticket A --mls-recipient-ticket B`).
    #[arg(long)]
    mls_recipient_ticket: Vec<String>,

    /// Existing-member tickets to receive a Commit alongside a Welcome
    /// (for `--mls-cmd add-member` against a group ≥ 2). Pass
    /// multiple times. Use the same flag for every existing member;
    /// the removed/new member is NOT included here.
    #[arg(long)]
    mls_existing_member_ticket: Vec<String>,

    /// Application message body (for `--mls-cmd send`).
    #[arg(long)]
    mls_body: Option<String>,

    /// Leaf index to remove (for `--mls-cmd remove-member`).
    #[arg(long)]
    mls_index: Option<u32>,

    /// Launch the MLS group chat GUI (requires `gui-mls` cargo feature).
    /// Bypasses `--mls-cmd`; the GUI window owns the processor for the
    /// duration of the session.
    #[arg(long, help = "Launch the Slint-based MLS group chat window")]
    mls_gui: bool,

    /// Run as a standalone `nkct/inbox/1` store-and-forward server.
    /// Binds an iroh endpoint, opens an inbox sqlite at `--mls-storage`
    /// (or `~/.local/share/nkct/inbox.db`), prints our ticket, and
    /// serves DEPOSIT/POLL forever. Untrusted: it never reads payloads,
    /// and from a depositor running this build no MLS envelope carries
    /// group content it could read — application messages, Welcomes and
    /// (since this release) Commits and Proposals are encrypted to keys it
    /// does not hold, and a KeyPackage is publishable material by design.
    /// It does see who each envelope is for, how big it is and when it
    /// arrived.
    ///
    /// Read that scoping carefully before hosting this anywhere you would
    /// not host the group itself: the depositors are other people's nodes,
    /// and the wire format is chosen by whoever *builds* the frame. A peer
    /// on a build without `encrypt_control_messages` deposits its Commits
    /// in the clear, an Add among them carrying the joiner's whole
    /// KeyPackage — NKCB credential, iroh NodeId, ML-DSA-65 transport key,
    /// display name — and this server stores payloads without parsing
    /// them, so it neither notices nor refuses. Until every peer that
    /// commits in a group has upgraded, assume an operator here can
    /// reconstruct that group's roster and identity map. See
    /// `KNOWN_ISSUES.md` "Security Audit Residuals" item 11.
    #[arg(long, help = "Run as an MLS inbox (store-and-forward) server")]
    inbox_server: bool,

    /// Ticket of an inbox server to use for store-and-forward fallback.
    /// When set, every `--mls-cmd` outbound send tries the direct
    /// connect first and falls back to the inbox if it fails or times
    /// out. The listen REPL also runs a background poll task.
    ///
    /// The frames handed to that server are encrypted (see
    /// `--inbox-server`), but naming one still tells its operator which
    /// node ids you send to and when. Point it at a relay you are content
    /// to hand your group's traffic pattern to.
    #[arg(long)]
    inbox_url: Option<String>,

    // -------------------------------------------------------------
    // One-Time Prekey flags (PQ-FS for the one-shot / inbox-async
    // path; see PQFS_DESIGN.md). Gated behind `--features mls`.
    // -------------------------------------------------------------
    /// One-Time Prekey subcommand: `generate`, `list`, `revoke`,
    /// `init-identity`, `publish`, `maintain`, `seal`, or `recv`. With
    /// `--tri-id` the prekeys and the recipient bundle are signed by the
    /// keyring's composite identity instead of `--signing-privkey`.
    #[arg(long, help = "One-Time Prekey subcommand (generate|list|revoke|init-identity|publish|maintain|seal|recv)")]
    prekey_cmd: Option<String>,

    /// SQLCipher database holding prekey private keys. Defaults to
    /// `prekeys.db` beside the MLS storage (directory auto-created).
    #[arg(long)]
    prekey_storage: Option<String>,

    /// Number of prekeys to generate (for `--prekey-cmd generate`).
    #[arg(long, default_value_t = 100)]
    prekey_count: u32,

    /// Optional path to write the signed public prekey bundle produced
    /// by `--prekey-cmd generate` (for later upload / PUBLISH).
    #[arg(long)]
    prekey_output: Option<String>,

    /// Prekey id to revoke (for `--prekey-cmd revoke`).
    #[arg(long)]
    prekey_id: Option<u32>,

    /// Revoke every prekey (for `--prekey-cmd revoke`).
    #[arg(long)]
    prekey_all: bool,

    /// Path to the persistent iroh node secret key. A stable NodeId is
    /// required for the asynchronous prekey flow (publish / seal / recv):
    /// the recipient must keep the same inbox address across runs.
    /// Defaults to `node.key` beside the prekey storage. Created 0600 on
    /// first use.
    #[arg(long)]
    node_key: Option<String>,

    /// Signed recipient bundle file (for `--prekey-cmd seal`). Produced by
    /// the recipient's `--prekey-cmd init-identity`; carries the verified
    /// identity, static X-Wing key, NodeId, and inbox ticket.
    #[arg(long)]
    recipient_bundle: Option<String>,

    /// Expected recipient identity fingerprint (64 hex chars) to check the
    /// `--recipient-bundle` against (for `--prekey-cmd seal`). Optional but
    /// recommended: without it the bundle's self-signature only proves
    /// internal consistency, not that the identity is the one you trust.
    #[arg(long)]
    recipient_fingerprint: Option<String>,

    /// Refuse to send without post-quantum forward secrecy (for
    /// `--prekey-cmd seal`). When set, a depleted/throttled prekey pool
    /// makes the send fail rather than fall back to a static-only envelope.
    #[arg(long)]
    strict_pqfs: bool,

    // -------------------------------------------------------------
    // Keyring flags (redb-backed store of known KeyBundles, keyed by
    // handle; populated by pairing and by `--keyring-cmd add/import`).
    // -------------------------------------------------------------
    /// Keyring subcommand: `add`, `list`, `remove`, `import`, `authorize`,
    /// `revoke`, `gen-my-key`, `import-my-key`, `list-my-keys`,
    /// `remove-my-key`, `migrate-id`, or `accept-migration`.
    #[arg(long, help = "Keyring subcommand (add|list|remove|import|authorize|revoke|gen-my-key|import-my-key|list-my-keys|remove-my-key|migrate-id|accept-migration)")]
    keyring_cmd: Option<String>,

    /// Comma-separated transports to grant a peer. One or more of `shell`,
    /// `scp`, `forward`, or `all`. Required by `--serve-pairing` and
    /// `--keyring-cmd authorize` — grants are explicit (least privilege), there
    /// is no default.
    #[arg(long)]
    pairing_grant: Option<String>,

    /// Path to the redb keyring. Defaults to `keyring.db` under `--key-dir`.
    #[arg(long)]
    keyring_db: Option<String>,

    /// Recipient handle for `--encrypt`: look up the recipient's KeyBundle and
    /// its pinned fingerprint in the keyring instead of passing
    /// `--recipient-keybundle` + `--recipient-fingerprint` explicitly.
    #[arg(long)]
    recipient: Option<String>,
}

/// Resolve a key-file argument against `--key-dir`. A bare filename (no
/// path separator) is taken as living in `key_dir`; anything with a `/`
/// or an absolute path is used verbatim. This lets
/// `--key-dir D --user-mlkem-privkey foo.key` find `D/foo.key` without
/// forcing the user to repeat the directory, while leaving explicit
/// relative/absolute paths untouched.
fn resolve_key_path(key_dir: &str, p: Option<String>) -> Option<String> {
    p.map(|v| {
        let path = std::path::Path::new(&v);
        // "Bare filename" = no directory component and not absolute. Using
        // Path (not a manual '/' check) makes this correct on every
        // platform's separator.
        let is_bare = !path.is_absolute()
            && path.parent().is_none_or(|parent| parent.as_os_str().is_empty());
        if is_bare {
            std::path::Path::new(key_dir).join(&v).to_string_lossy().into_owned()
        } else {
            v
        }
    })
}

/// True if `path` points to a PEM file holding a passphrase-encrypted
/// private key (a `BEGIN ENCRYPTED PRIVATE KEY` block), i.e. one that
/// needs a passphrase to load. Missing/unreadable/plaintext keys → false.
fn private_key_file_is_encrypted(path: &Option<String>) -> bool {
    match path {
        Some(p) => nkct::utils::private_key_file_is_encrypted(p),
        None => false,
    }
}

/// Synchronous entry point: everything here runs single-threaded, before the
/// tokio runtime spawns its worker threads.
fn main() -> anyhow::Result<()> {
    // VAES release variant: the avx512 aes backend is fixed at compile time
    // (no runtime fallback), so on a CPU without VAES/AVX-512 this binary
    // would die with an opaque SIGILL somewhere inside the first AES call.
    // Check up front and fail with an actionable message instead. This MUST
    // stay the first statement so no vectorizable code runs before it.
    #[cfg(all(target_arch = "x86_64", aes_backend = "avx512"))]
    {
        if !(std::arch::is_x86_feature_detected!("vaes")
            && std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("vpclmulqdq"))
        {
            eprintln!(
                "error: this is the VAES build of nkct (requires AVX-512 + VAES: \
                 AMD Zen 4+, Intel Ice Lake+ server). This CPU does not support it.\n\
                 Use the portable `nkct` binary instead."
            );
            std::process::exit(1);
        }
    }

    // Internal exec trampoline for confined shell sessions (`__nnp-exec`):
    // sets NO_NEW_PRIVS and execs the real command, or returns immediately
    // for every normal invocation. Must run before any CLI parsing.
    #[cfg(target_os = "linux")]
    nkct::shell::nnp_exec_if_requested();

    nkct::utils::disable_core_dumps();

    // Take NK_PASSPHRASE out of the process environment (latching its value for
    // the readers below) before anything can hand that environment to a child:
    // `--serve-shell` gives an authorized peer a PTY whose environment
    // portable-pty seeds from `std::env::vars_os()`. This must run here, in the
    // synchronous entry point — `remove_var` may not race other threads, and
    // the tokio runtime's workers do not exist yet. It must also stay *after*
    // `disable_core_dumps`, whose PR_SET_DUMPABLE=0 is what keeps a same-uid
    // peer from reading the execve environment residue in /proc/<pid>/environ
    // that `remove_var` cannot erase.
    nkct::utils::scrub_env_passphrase();

    // Sample the process umask. `umask(2)` has no read-only form, so reading it
    // is a process-global read-modify-write that must not race a thread
    // creating a file — hence here, before the runtime exists, and exactly
    // once. scp needs it to cap the peer-chosen file mode it is handed on the
    // wire at what the operator's own umask would have allowed.
    nkct::scp::init_process_umask();

    async_main()
}

#[tokio::main]
async fn async_main() -> anyhow::Result<()> {
    // Diagnostics: when RUST_LOG is set, install a tracing subscriber so iroh's
    // internal logs (magicsock hole-punch, relay fallback, QUIC handshake) and
    // our own tracing reach stderr. Silent by default — normal runs are
    // unaffected. Example: `RUST_LOG=iroh=debug,nkct=debug nkct …`.
    if std::env::var_os("RUST_LOG").is_some() {
        use tracing_subscriber::{fmt, EnvFilter};
        let _ = fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    }

    let args = Args::parse();

    #[cfg(feature = "gui")]
    if args.gui {
        return nkct::gui::run_gui().await.map_err(|e| anyhow::anyhow!(e.to_string()));
    }

    // Standalone QR encoder: render any string (typically a ticket) as a
    // (`read_pairing_token_from_stdin` is defined below, near the other helpers.)
    // terminal QR and exit. Self-contained (uses the bundled `qrcode` crate),
    // so `nkct --serve-… | grep Ticket` can be re-shown as a QR without any
    // external tool, and it works offline.
    if let Some(text) = args.qr.as_deref() {
        // `--qr -` reads the text from stdin so a ticket need not appear in the
        // process argument list (`ps`). Note a ticket is a shareable connection
        // address, not a credential — auth is by pinned key (a file path, never
        // on argv) — so this is a courtesy, not a hard requirement.
        let text: String = if text == "-" {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                .map_err(|e| anyhow::anyhow!("read --qr text from stdin: {e}"))?;
            s.trim().to_string()
        } else {
            text.to_string()
        };
        match nkct::utils::render_qr_unicode(&text) {
            Some(img) => {
                println!("{img}");
                return Ok(());
            }
            None => anyhow::bail!("string is too long to encode as a QR code"),
        }
    }

    // ----------------------------------------------------------------
    // MLS subcommand dispatch (P7). Fires only if `--mls-cmd` is set.
    // Gated by `--features mls`; on the default build the flag is
    // accepted by clap but rejected here so the user sees a clear
    // message rather than a clap-derived "unknown subcommand".
    // ----------------------------------------------------------------
    if args.inbox_server {
        #[cfg(feature = "mls")]
        {
            return run_inbox_server(args).await;
        }
        #[cfg(not(feature = "mls"))]
        {
            anyhow::bail!(
                "--inbox-server requires the `mls` cargo feature; rebuild with `--features mls`"
            );
        }
    }

    if args.mls_cmd.is_some() {
        #[cfg(feature = "mls")]
        {
            return run_mls_command(args).await;
        }
        #[cfg(not(feature = "mls"))]
        {
            anyhow::bail!(
                "--mls-cmd requires the `mls` cargo feature; rebuild with `--features mls`"
            );
        }
    }

    if args.mls_gui {
        #[cfg(feature = "gui-mls")]
        {
            return run_mls_gui(args).await;
        }
        #[cfg(not(feature = "gui-mls"))]
        {
            anyhow::bail!(
                "--mls-gui requires the `gui-mls` cargo feature; rebuild with `--features gui-mls`"
            );
        }
    }

    if args.keybundle_version != 1 && !args.gen_keybundle {
        anyhow::bail!(
            "--keybundle-version applies to --gen-keybundle only (pairing and --copy-bundle \
             still send v1 bundles)"
        );
    }

    if args.sig_version != 2 && !args.sign {
        anyhow::bail!("--sig-version applies to --sign only (--verify reads it from the file)");
    }

    if args.keyring_cmd.is_some() {
        return run_keyring_command(&args);
    }

    // NKCS v3 (composite identity) needs no --mode: the keys come from the
    // keyring (sign) or the signature file plus a pin (verify).
    if args.sign && args.sig_version == 3 {
        return run_sign_v3(&args);
    }
    if args.verify {
        if let Some(sig_path) = args.signature.as_deref() {
            if signature_file_version(sig_path) == Some(nkct::file_sig::VERSION) {
                return run_verify_v3(&args, sig_path);
            }
        }
    }

    if args.prekey_cmd.is_some() {
        #[cfg(feature = "mls")]
        {
            return run_prekey_command(args).await;
        }
        #[cfg(not(feature = "mls"))]
        {
            anyhow::bail!(
                "--prekey-cmd requires the `mls` cargo feature; rebuild with `--features mls`"
            );
        }
    }

    let mode = match args.mode {
        Some(m) => m,
        None => return Err(anyhow::anyhow!("--mode is required for CLI operations")),
    };

    // Owner-side producer: build a signed NKKB KeyBundle from this identity's
    // encryption public key(s). Standalone (uses the keybundle library, not the
    // strategy operation dispatch), so it returns before operation selection.
    if args.gen_keybundle {
        if mode == CryptoMode::ECC {
            eprintln!("{}", ECC_ONLY_KEYBUNDLE_WARNING);
        }
        return run_gen_keybundle(&args, mode);
    }

    let operation = if args.encrypt {
        Operation::Encrypt
    } else if args.decrypt {
        Operation::Decrypt
    } else if args.sign {
        Operation::Sign
    } else if args.verify {
        Operation::Verify
    } else if args.fingerprint {
        Operation::Fingerprint
    } else if args.gen_enc_key {
        Operation::GenerateEncKey
    } else if args.gen_sign_key {
        Operation::GenerateSignKey
    } else if args.serve_shell {
        Operation::Listen
    } else if args.serve_forward {
        Operation::Listen
    } else if args.serve_scp {
        Operation::Listen
    } else if args.serve_pairing {
        Operation::Listen
    } else if args.serve_chat {
        Operation::Listen
    } else if args.connect.is_some() {
        Operation::Connect
    } else {
        anyhow::bail!("No operation specified")
    };

    if let Some(refusal) = ecc_only_refusal(mode, operation, args.allow_classical_only) {
        anyhow::bail!("{refusal}");
    }
    if let Some(w) = ecc_only_warning(mode, operation) {
        eprintln!("{w}");
    }

    // Raw recipient-pubkey abolition (encrypt only): a raw public key carries no
    // identity binding or authenticity — a MITM can swap it — so `--encrypt` now
    // takes the recipient's key(s) only from a signed, identity-anchored NKKB
    // KeyBundle. The flags remain declared (clear domain error, not an
    // unknown-flag error). Scoped to Encrypt so `--fingerprint`, which
    // legitimately reads `--recipient-pubkey`, is unaffected.
    if operation == Operation::Encrypt
        && (args.recipient_pubkey.is_some()
            || args.recipient_mlkem_pubkey.is_some()
            || args.recipient_ecdh_pubkey.is_some())
    {
        anyhow::bail!(
            "--recipient-pubkey / --recipient-mlkem-pubkey / --recipient-ecdh-pubkey are no \
             longer accepted for --encrypt (a raw public key is unauthenticated). Encrypt to a \
             signed, identity-anchored KeyBundle instead:\n  \
             1. the recipient runs `--gen-keybundle` and shares the printed fingerprint out-of-band\n  \
             2. you run `--encrypt --recipient-keybundle <file> --recipient-fingerprint <64-hex>`"
        );
    }
    // Never encrypt to no one: an encrypt with no recipient source is a usage error.
    if operation == Operation::Encrypt
        && args.recipient_keybundle.is_none()
        && args.recipient.is_none()
    {
        anyhow::bail!(
            "--encrypt requires --recipient <handle> (from the keyring) or --recipient-keybundle \
             <file> (with --recipient-fingerprint <64-hex>)"
        );
    }

    // Initial passphrase from CLI args is now removed for security.
    let mut passphrase = if let Some(p) = nkct::utils::env_passphrase() {
        if p.is_empty() {
            None
        } else {
            eprintln!("WARNING: Using passphrase from NK_PASSPHRASE environment variable. This is less secure than interactive entry.");
            Some(p)
        }
    } else {
        None
    };

    // If it's a key generation operation, we should ask for one by default
    // to protect the new private key, UNLESS it's already in the environment.
    if (operation == Operation::GenerateEncKey || operation == Operation::GenerateSignKey)
        && passphrase.is_none()
    {
        passphrase = nkct::utils::get_and_verify_passphrase(
            "Generate new key pair",
        )?;
    }

    let mut config = CryptoConfig::default();
    config.mode = mode;
    config.operation = operation;
    config.input_files = args.input_files;
    config.output_file = args.output_file;
    config.key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
    // Bare key filenames resolve under --key-dir; explicit relative/
    // absolute paths are left as given.
    config.recipient_pubkey = resolve_key_path(&config.key_dir, args.recipient_pubkey);
    config.recipient_mlkem_pubkey = resolve_key_path(&config.key_dir, args.recipient_mlkem_pubkey);
    config.recipient_ecdh_pubkey = resolve_key_path(&config.key_dir, args.recipient_ecdh_pubkey);
    config.user_privkey = resolve_key_path(&config.key_dir, args.user_privkey);
    config.user_mlkem_privkey = resolve_key_path(&config.key_dir, args.user_mlkem_privkey);
    config.user_ecdh_privkey = resolve_key_path(&config.key_dir, args.user_ecdh_privkey);
    #[cfg(feature = "experimental-hqc")]
    {
        config.user_hqc_privkey = resolve_key_path(&config.key_dir, args.user_hqc_privkey);
    }
    config.signing_privkey = resolve_key_path(&config.key_dir, args.signing_privkey);
    config.signing_pubkey = resolve_key_path(&config.key_dir, args.signing_pubkey);
    config.signature_file = args.signature;
    config.digest_algo = args.digest_algo;
    config.aead_algo = args.aead_algo;
    config.pqc_kem_algo_explicit = args.kem_algo.is_some();
    config.pqc_kem_algo = args.kem_algo.clone().unwrap_or_else(|| {
        if args.gen_enc_key { KEYGEN_KEM_DEFAULT } else { P2P_KEM_DEFAULT }.to_string()
    });
    config.pqc_dsa_algo = args.dsa_algo;

    // Keyring auto-match (GPG-style): a `--decrypt` with no explicit private-key
    // path resolves the needed key(s) from the keyring my-identities table via
    // the ciphertext header — see `keyring_automatch_decrypt`.
    // `--mode multi` keys are files only for now (no keyring slot for HQC):
    // default each one to its gen-enc-key name instead of the auto-match.
    #[cfg(feature = "experimental-hqc")]
    if operation == Operation::Decrypt && config.mode == CryptoMode::Multi {
        let dir = config.key_dir.clone();
        for (slot, part) in [
            (&mut config.user_mlkem_privkey, "mlkem"),
            (&mut config.user_ecdh_privkey, "ecdh"),
            (&mut config.user_hqc_privkey, "hqc"),
        ] {
            slot.get_or_insert_with(|| format!("{dir}/private_enc_multi_{part}.key"));
        }
    }
    if operation == Operation::Decrypt
        && config.user_privkey.is_none()
        && config.user_mlkem_privkey.is_none()
        && config.user_ecdh_privkey.is_none()
    {
        keyring_automatch_decrypt(
            args.keyring_db.as_deref(),
            args.keybundle_handle.as_deref(),
            &mut config,
            &mut passphrase,
        )?;
    }

    // Signing twin: a `--sign` with no explicit signing-key path resolves the
    // key from the keyring my-identities table. Unlike decrypt there is no
    // ciphertext header to peek — the slot algo follows the mode/--dsa-algo
    // the caller chose — see `keyring_automatch_sign`.
    if operation == Operation::Sign && config.signing_privkey.is_none() {
        keyring_automatch_sign(
            args.keyring_db.as_deref(),
            args.keybundle_handle.as_deref(),
            &mut config,
            &mut passphrase,
        )?;
    }

    // P2P twin: listen/connect self-authenticate the handshake with the
    // ML-DSA key (`--dsa-algo`). With no `--signing-privkey`, resolve
    // OPPORTUNISTICALLY from the keyring: anonymous operation is legitimate,
    // so a missing keyring or empty slot just leaves the node unauthenticated
    // (existing gates still apply), and `--allow-unauth` skips the lookup —
    // and its passphrase prompt — entirely.
    if matches!(operation, Operation::Listen | Operation::Connect)
        && config.signing_privkey.is_none()
        && !args.allow_unauth
    {
        keyring_automatch_p2p(
            args.keyring_db.as_deref(),
            args.keybundle_handle.as_deref(),
            &mut config,
            &mut passphrase,
        )?;
    }

    if args.tri_id {
        if !matches!(operation, Operation::Listen | Operation::Connect) {
            anyhow::bail!("--tri-id applies to P2P (--serve-* / --connect)");
        }
        load_tri_identity_for_p2p(
            args.keyring_db.as_deref(),
            args.keybundle_handle.as_deref(),
            &mut config,
            &mut passphrase,
        )?;
    }

    // Consume a recipient KeyBundle for encryption: verify it against the pinned
    // owner fingerprint, enforce expiry on the key(s) this mode will use, and
    // stage the raw encryption key bytes for in-memory injection into the
    // strategy (config.recipient_*_key_bytes). Runs after mode/dsa are set. The
    // (bundle bytes, pinned fingerprint) pair comes from either the keyring
    // (`--recipient <handle>`) or explicit flags (`--recipient-keybundle` +
    // `--recipient-fingerprint`). In BOTH cases the pin is an out-of-band trust
    // anchor (the keyring's pin was set at add/pairing time, NOT derived from the
    // bundle now — so a keyring lookup is not a circular self-attestation).
    if operation == Operation::Encrypt {
        let resolved: Option<(Vec<u8>, [u8; 32])> = if let Some(ref handle) = args.recipient {
            let db = keyring_db_path(args.keyring_db.as_deref(), args.key_dir.as_deref());
            let store = nkct::keyring::KeyringStore::open(&db)
                .map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
            let entry = store
                .get(handle)
                .map_err(|e| anyhow::anyhow!("keyring lookup {handle:?}: {e}"))?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "keyring has no contact {handle:?} — add it with `--keyring-cmd add` or pair first"
                    )
                })?;
            Some((entry.bundle, entry.fingerprint))
        } else if let Some(ref bundle_path) = args.recipient_keybundle {
            // Use the path as given (not resolved under --key-dir): a recipient
            // KeyBundle is a received/distributed artifact, not one of your own
            // keys. This keeps it symmetric with `--keybundle-output` (also used
            // as-is), so a bare `alice.nkkb` means the same file on both sides.
            let bytes = std::fs::read(bundle_path)
                .map_err(|e| anyhow::anyhow!("read recipient keybundle {bundle_path}: {e}"))?;
            // Pinning is mandatory: a bundle whose owner fingerprint is not pinned
            // out-of-band is unauthenticated key material (unlike seal's TOFU).
            let fp_hex = args.recipient_fingerprint.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "--recipient-keybundle requires --recipient-fingerprint <64-hex> to pin the owner identity"
                )
            })?;
            Some((bytes, parse_fingerprint_hex(fp_hex)?))
        } else {
            None
        };
        if let Some((bytes, pin)) = resolved {
            // A v1 bundle's identity is definitionally the ML-DSA-65 single
            // anchor (see KEYBUNDLE_IDENTITY_DSA), not the sender-controlled
            // --dsa-algo: the verifier dictates the algorithm so a bundle can
            // never downgrade it. A v2 bundle is checked under the composite
            // Offline profile; the pin decides which version can pass.
            let vb = nkct::keybundle::parse_and_verify_any(&bytes, KEYBUNDLE_IDENTITY_DSA, &pin)
                .map_err(|e| anyhow::anyhow!("recipient keybundle rejected: {e}"))?;
            let (enc, hybrid) = select_bundle_keys_for_mode(&vb, config.mode)?;
            #[cfg(feature = "experimental-hqc")]
            if config.mode == CryptoMode::Multi {
                config.recipient_hqc_key_bytes = Some(select_bundle_hqc_key(&vb)?);
            }
            config.recipient_enc_key_bytes = enc;
            config.recipient_hybrid_key_bytes = hybrid;
        }
    }
    config.transport = args.transport;
    config.no_relay = args.no_relay;
    config.no_legacy_handshake = args.no_legacy_handshake;
    config.relay_url = args.relay_url;
    config.discovery = args.discovery;
    config.passphrase = passphrase;
    config.use_tpm = args.use_tpm;
    config.connect_addr = args.connect;
    config.chat_mode = args.chat;
    // Server gate for chat/file-receive. `chat_mode`/`file_mode` are set
    // per-connection by the ALPN dispatch; this is the operator's decision that
    // this node serves those ALPNs at all.
    config.serve_chat = args.serve_chat;
    config.shell_mode =
        args.serve_shell || args.shell || args.shell_cmd.is_some() || args.conn_metrics;
    config.serve_shell = args.serve_shell;
    config.shell_command = args.shell_cmd;
    config.shell_tui = args.tui;
    config.print_conn_metrics = args.conn_metrics;
    config.shell_policy_path = args.shell_policy;
    config.audit_log_path = args.audit_log;
    config.forward_mode =
        args.serve_forward || !args.forward.is_empty() || !args.remote_forward.is_empty();
    config.serve_forward = args.serve_forward;
    config.forward_specs = args.forward;
    config.remote_forward_specs = args.remote_forward;
    config.forward_policy_path = args.forward_policy;
    // scp (file transfer). `--scp-put LOCAL REMOTE` / `--scp-get REMOTE LOCAL`
    // each arrive as an exactly-2 Vec from clap (`num_args = 2`).
    config.scp_put = args.scp_put.as_ref().map(|v| (std::path::PathBuf::from(&v[0]), v[1].clone()));
    config.scp_get = args.scp_get.as_ref().map(|v| (v[0].clone(), std::path::PathBuf::from(&v[1])));
    config.serve_scp = args.serve_scp;
    config.scp_policy_path = args.scp_policy;
    config.scp_recursive = args.recursive;
    config.scp_resume = args.scp_resume;
    config.scp_mode = args.serve_scp || config.scp_put.is_some() || config.scp_get.is_some();
    if config.scp_put.is_some() && config.scp_get.is_some() {
        anyhow::bail!("--scp-put and --scp-get are mutually exclusive");
    }
    // Pairing (ALPN_PAIRING). `pairing_mode` is set per-connection by the ALPN
    // dispatch; here we only wire the server gate (`serve_pairing`), the client
    // role (`copy_bundle`), and the token.
    config.serve_pairing = args.serve_pairing;
    config.copy_bundle = args.copy_bundle;
    // The OTP is the sole authorization secret for `--copy-bundle`: whoever
    // holds it (plus the ticket, which is not secret) can enrol their own
    // identity into the server's keyring with the operator's configured grants.
    // On Linux argv is world-readable via /proc/<pid>/cmdline for the whole
    // process lifetime — including the passphrase prompt that follows — so a
    // literal `--token <OTP>` hands any local user a window to read it and race
    // us to the single-shot pairing server.
    //
    // A warning was not enough: the documented workflow still put it on the
    // command line, so the exposure survived in practice. Only `-` is accepted
    // now. From a terminal we prompt without echo; otherwise we take one line
    // from stdin, so it can still be piped from a secret store.
    config.pairing_token = match args.token.as_deref() {
        Some("-") => Some(read_pairing_token_from_stdin()?),
        Some(_) => anyhow::bail!(
            "--token no longer accepts the OTP on the command line: argv is readable by \
             any local user via /proc/<pid>/cmdline, which is enough to hijack the \
             pairing. Use `--token -` to be prompted, or pipe it: \
             `printf '%s' \"$OTP\" | nkct --copy-bundle ... --token -`"
        ),
        None => None,
    };
    config.keybundle_handle = args.keybundle_handle.clone();
    // Validate forward client specs early (fail fast on a bad spec) before any
    // network setup.
    for s in &config.forward_specs {
        if let Err(e) = nkct::forward::ForwardSpec::parse_local(s) {
            anyhow::bail!("bad --forward {s:?}: {e}");
        }
    }
    for s in &config.remote_forward_specs {
        if let Err(e) = nkct::forward::ForwardSpec::parse_remote(s) {
            anyhow::bail!("bad --remote-forward {s:?}: {e}");
        }
    }
    // The shell, forward and scp modes drive different post-handshake paths;
    // refuse to combine them in one invocation.
    if config.shell_mode && config.forward_mode {
        anyhow::bail!("--shell/--serve-shell and --forward/--serve-forward are mutually exclusive");
    }
    if config.scp_mode && (config.shell_mode || config.forward_mode) {
        anyhow::bail!("--serve-scp/--scp-put/--scp-get cannot be combined with shell or forward modes");
    }
    // Port forwarding is as authorization-sensitive as a shell (it reaches the
    // server's network): reject `--allow-unauth`, require an allowlist/pinned key
    // on the server, and require a default-deny policy to serve at all.
    if config.forward_mode && args.allow_unauth {
        anyhow::bail!(
            "--allow-unauth is not permitted with --serve-forward/--forward; \
             authenticate the peer (--keyring-db and/or --signing-pubkey)"
        );
    }
    if args.serve_forward {
        if config.signing_pubkey.is_none() && args.keyring_db.is_none() {
            anyhow::bail!(
                "--serve-forward requires --keyring-db <db> and/or \
                 --signing-pubkey <key> to restrict who may forward"
            );
        }
        if config.forward_policy_path.is_none() {
            anyhow::bail!(
                "--serve-forward requires --forward-policy <file> (default deny); without it no \
                 target is reachable"
            );
        }
    }
    // A remote shell is the highest-value attack surface: never run it without
    // peer authentication (see P2P_SHELL_DESIGN.md threat model). `--allow-unauth`
    // is rejected for shell mode; authenticate with --keyring-db grants and/or
    // pinned --signing-pubkey instead.
    if config.shell_mode && args.allow_unauth {
        anyhow::bail!(
            "--allow-unauth is not permitted with --serve-shell/--shell; \
             authenticate the peer (--keyring-db and/or --signing-pubkey)"
        );
    }
    // A shell *server* must also restrict WHO may connect: without a pinned key
    // or an allowlist, any peer that merely presents some valid signature is
    // accepted (authenticated but not authorized). Require an explicit
    // restriction so `--serve-shell` is never an open shell.
    if args.serve_shell
        && config.signing_pubkey.is_none()
        && args.keyring_db.is_none()
    {
        anyhow::bail!(
            "--serve-shell requires --keyring-db <db> and/or \
             --signing-pubkey <key> to restrict who may obtain a shell"
        );
    }
    // A keyring allowlist may hold MANY paired peers, and without a shell
    // policy the PTY server allows an unconfined shell to every authorized
    // fingerprint. That "full shell when no policy" behaviour is only safe for
    // a single explicitly pinned key (--signing-pubkey), so with --keyring-db
    // require the default-deny policy — same discipline as scp/forward.
    if args.serve_shell && args.keyring_db.is_some() && config.shell_policy_path.is_none() {
        anyhow::bail!(
            "--serve-shell with --keyring-db requires --shell-policy <file> (default deny); \
             without one every granted peer would get an unconfined shell"
        );
    }
    // Tier 1 (same-user): the shell runs as the server's own user — there is no
    // in-process privilege drop (the setuid path was removed when the PTY layer
    // unified on portable-pty). So a root shell server is never safe: every
    // allowed session would be a root shell. Refuse to serve as root outright,
    // regardless of policy. For multiple distinct users, run one unprivileged
    // per-user server instance each (see TRUST_BOOTSTRAP_DESIGN.md).
    #[cfg(unix)]
    if args.serve_shell && unsafe { libc::geteuid() == 0 || libc::getuid() == 0 } {
        anyhow::bail!(
            "refusing to run --serve-shell as root: there is no per-user privilege drop \
             (Tier 1 runs the shell as the server's own user). Run as an unprivileged \
             user, or a separate per-user instance for each user."
        );
    }
    // File transfer reaches the server's filesystem, so it is as
    // authorization-sensitive as a shell: reject `--allow-unauth`, require an
    // allowlist/pinned key, and require a default-deny policy to serve at all.
    if config.scp_mode && args.allow_unauth {
        anyhow::bail!(
            "--allow-unauth is not permitted with --serve-scp/--scp-put/--scp-get; \
             authenticate the peer (--keyring-db and/or --signing-pubkey)"
        );
    }
    if args.serve_scp {
        if config.signing_pubkey.is_none() && args.keyring_db.is_none() {
            anyhow::bail!(
                "--serve-scp requires --keyring-db <db> and/or --signing-pubkey <key> \
                 to restrict who may transfer files"
            );
        }
        if config.scp_policy_path.is_none() {
            anyhow::bail!(
                "--serve-scp requires --scp-policy <file> (default deny); without it no \
                 path is readable or writable"
            );
        }
    }
    // The scp server has no per-request privilege drop yet, so every file
    // operation runs as the server's user. Running it as root would let a peer
    // read/write anywhere the policy roots point (which root can always reach),
    // so refuse root outright — run as the intended unprivileged user instead.
    #[cfg(unix)]
    if args.serve_scp && unsafe { libc::geteuid() == 0 || libc::getuid() == 0 } {
        anyhow::bail!(
            "refusing to run --serve-scp as root: file transfer has no per-user privilege \
             drop yet, so run it as the unprivileged user that should own the transferred files."
        );
    }
    // Pairing is its own exclusive server/client role (one role per process).
    if (config.serve_pairing || config.copy_bundle)
        && (config.shell_mode || config.forward_mode || config.scp_mode)
    {
        anyhow::bail!("--serve-pairing/--copy-bundle cannot be combined with shell/forward/scp modes");
    }
    if config.serve_pairing && config.copy_bundle {
        anyhow::bail!("--serve-pairing and --copy-bundle are mutually exclusive (one role per process)");
    }
    if args.serve_pairing {
        // Pairing records the client in the redb keyring (authz grants + bundle)
        // at <key-dir>/keyring.db (or --keyring-db).
        //
        // The client MUST self-authenticate (refinement 1): anonymous pairing would
        // let anyone with the token register an arbitrary bundle.
        if args.allow_unauth {
            anyhow::bail!("--allow-unauth is not permitted with --serve-pairing (the client must self-authenticate)");
        }
        // Writing the allowlist / received bundles into the server user's key dir
        // needs no privilege; refuse root for a consistent posture (like scp).
        #[cfg(unix)]
        if unsafe { libc::geteuid() == 0 || libc::getuid() == 0 } {
            anyhow::bail!(
                "refusing to run --serve-pairing as root: run it as the unprivileged user that \
                 owns the allowlist and key directory."
            );
        }
    }
    if args.copy_bundle {
        // These args are already moved into `config`; validate the config fields.
        if config.connect_addr.is_none() {
            anyhow::bail!("--copy-bundle requires --connect <ticket> (the pairing server's ticket)");
        }
        if config.pairing_token.is_none() {
            anyhow::bail!("--copy-bundle requires `--token -` (the OTP is read from stdin)");
        }
        // No --signing-privkey needed: build_keybundle_bytes falls back to the
        // keyring my-identities table (keyring_bundle_keys), which errors with
        // an import hint if the identity is not there either.
    }
    config.allow_unauth = args.allow_unauth;
    config.force = args.force;
    config.handshake_timeout = args.handshake_timeout;
    config.keyring_db = args.keyring_db.clone();
    // Grants are explicit (least privilege): a pairing server must state what a
    // freshly-paired client may reach — there is no implicit GRANT_ALL.
    config.pairing_grants = match args.pairing_grant.as_deref() {
        Some(spec) => parse_grants(spec)?,
        None if args.serve_pairing => anyhow::bail!(
            "--serve-pairing requires --pairing-grant <shell|scp|forward|all> \
             (grants are explicit; there is no default)"
        ),
        None => 0,
    };

    if config.chat_mode
        && !config.allow_unauth
        && config.signing_privkey.is_none()
        && config.signing_privkey_pem.is_none()
        && config.signing_pubkey.is_none()
        && config.tri_identity.is_none()
    {
        eprintln!("WARNING: --allow-unauth is false (default) and no signing keys are provided.");
        eprintln!(
            "This may prevent connections from succeeding. Use --allow-unauth if you want anonymous chat."
        );
    }

    // If this operation reads a private key, that key is passphrase-
    // encrypted, and no passphrase was supplied via NK_PASSPHRASE, prompt
    // for one now — rather than failing deep in the strategy with
    // "Encrypted private key requires a passphrase". Plaintext keys are
    // left alone (no prompt).
    if config.passphrase.is_none() {
        let reads_private_key = matches!(
            operation,
            Operation::Decrypt | Operation::Sign | Operation::Connect | Operation::Listen
        );
        let encrypted_key_present = [
            &config.user_privkey,
            &config.user_mlkem_privkey,
            &config.user_ecdh_privkey,
            &config.user_hqc_privkey,
            &config.signing_privkey,
        ]
        .into_iter()
        .any(private_key_file_is_encrypted);
        if reads_private_key && encrypted_key_present {
            config.passphrase = Some(
                nkct::utils::get_masked_passphrase()
                    .map_err(|e| anyhow::anyhow!("read private-key passphrase: {e}"))?,
            );
        }
    }

    if operation == Operation::Listen {
        if config.serve_pairing {
            return run_serve_pairing(config).await;
        }
        nkct::network::NetworkProcessor::listen(&config).await?;
        return Ok(());
    } else if operation == Operation::Connect {
        if config.copy_bundle {
            return run_copy_bundle(config, mode).await;
        }
        nkct::network::NetworkProcessor::connect(&config).await?;
        return Ok(());
    }

    // Add paths for regenerate-pubkey (if you decide to expose it in CLI)
    // For now, it's used internally or for interop.

    let mut processor = match config.mode {
        CryptoMode::ECC => CryptoProcessor::new(CryptoMode::ECC),
        CryptoMode::PQC => CryptoProcessor::new(CryptoMode::PQC),
        CryptoMode::Hybrid => CryptoProcessor::new(CryptoMode::Hybrid),
        #[cfg(feature = "experimental-hqc")]
        CryptoMode::Multi => CryptoProcessor::new(CryptoMode::Multi),
    };

    let provider = create_best_provider();
    processor.set_key_provider(provider);

    processor
        .process(
            &config,
            Some(Arc::new(|progress| {
                print!(
                    "\rProgress: [{:<50}] {:.1}%",
                    "#".repeat((progress * 50.0) as usize),
                    progress * 100.0
                );
                use std::io::Write;
                std::io::stdout().flush().unwrap();
                if progress >= 1.0 {
                    println!();
                }
            })),
        )
        .await?;

    println!("Operation completed successfully.");
    Ok(())
}

// -----------------------------------------------------------------------------
// MLS CLI bridge.
//
// This translates argv-style flags into a typed `MlsCommand`, builds an
// `IrohEndpoint` configured per the existing `--transport` / relay
// flags, opens a `GroupStorage` at the user-specified (or default)
// sqlite path, and hands everything to `nkct::group::cli::run`.
// -----------------------------------------------------------------------------

/// Load the raw ML-DSA-65 identity private key from a PEM file, mirroring
/// the P2P handshake's key path (unwrap PEM → decrypt if encrypted →
/// unwrap PKCS#8). `passphrase` decrypts an encrypted key; an empty
/// passphrase is treated as "key is not encrypted".
///
/// Shared by the mls prekey commands and the default `--gen-keybundle`
/// producer, so it is compiled unconditionally.
fn load_raw_dsa_priv(
    path: &str,
    passphrase: &zeroize::Zeroizing<String>,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    use nkct::utils;
    let bytes = zeroize::Zeroizing::new(
        std::fs::read(path).map_err(|e| anyhow::anyhow!("read signing key {path}: {e}"))?,
    );
    let pem = std::str::from_utf8(&bytes)
        .map_err(|_| anyhow::anyhow!("signing key {path} is not UTF-8 PEM"))?;
    let der = utils::unwrap_from_pem(pem, "PRIVATE KEY")?;
    let pass = if passphrase.is_empty() {
        None
    } else {
        Some(passphrase.as_str())
    };
    let decrypted = utils::extract_raw_private_key(&der, pass)?;
    Ok(utils::unwrap_pqc_priv_from_pkcs8(&decrypted, "ML-DSA-65")?)
}

/// The KeyBundle identity is always the ML-DSA-65 single anchor, regardless of
/// the encryption `--mode` or the sender-supplied `--dsa-algo`. Fixing it here
/// keeps the producer, the `load_raw_dsa_priv` loader, and the consumer's
/// `parse_and_verify` in agreement and forecloses any signature-algorithm
/// downgrade on the verify side.
const KEYBUNDLE_IDENTITY_DSA: &str = "ML-DSA-65";

/// Read the pairing one-time token for `--token -`.
///
/// From a terminal this prompts and reads without echo; otherwise it takes one
/// line from stdin so the token can be piped in (`pass show … | nkct --token -`).
/// Either way the secret never appears in `/proc/<pid>/cmdline`, which is what
/// let any local user lift it and race the single-shot pairing server.
///
/// Deliberately *not* an environment variable: on Linux `/proc/<pid>/environ` is
/// owner-readable rather than world-readable, so it is better than argv, but it
/// is still inherited by every child process and visible to anything running as
/// the same user — a weaker boundary than simply not persisting the value.
fn read_pairing_token_from_stdin() -> anyhow::Result<String> {
    use std::io::IsTerminal;

    let token = if std::io::stdin().is_terminal() {
        rpassword::prompt_password("Pairing token: ")
            .map_err(|e| anyhow::anyhow!("read --token from terminal: {e}"))?
    } else {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)
            .map_err(|e| anyhow::anyhow!("read --token from stdin: {e}"))?;
        line
    };
    let token = token.trim().to_string();
    if token.is_empty() {
        anyhow::bail!("--token - was given but no token was supplied on stdin");
    }
    Ok(token)
}

/// Decode a 64-hex fingerprint (`SHA3-256` of a raw pubkey) into 32 bytes.
fn parse_fingerprint_hex(s: &str) -> anyhow::Result<[u8; 32]> {
    let raw = hex::decode(s.trim())
        .map_err(|e| anyhow::anyhow!("--recipient-fingerprint is not valid hex: {e}"))?;
    <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| {
        anyhow::anyhow!(
            "--recipient-fingerprint must be 32 bytes (64 hex chars); got {} bytes",
            raw.len()
        )
    })
}

/// Load a PEM public key file and return the raw algorithm bytes (SPKI
/// unwrapped). Used for ML-KEM ek and the ML-DSA identity pub — the same raw
/// form the KeyBundle stores and the fingerprint hashes.
/// ML-KEM level for new encryption keys when `--kem-algo` is not given.
const KEYGEN_KEM_DEFAULT: &str = "ML-KEM-1024";
/// ML-KEM level everywhere else `--kem-algo` is read without being given:
/// in practice the P2P handshake, which has no negotiation, so it stays at
/// the level existing peers use until the new ALPN (Phase 1 step 5).
const P2P_KEM_DEFAULT: &str = "ML-KEM-768";

/// Load an ML-KEM public key file. With `want`, the key must be that
/// parameter set; without, the set is taken from the key's OID and length.
fn load_mlkem_pub(path: &str, want: Option<&str>) -> anyhow::Result<Vec<u8>> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read public key {path}: {e}"))?;
    let der = nkct::utils::unwrap_from_pem(&pem, "PUBLIC KEY")?;
    let candidates: Vec<&str> = match want {
        Some(a) => vec![a],
        None => nkct::backend::ML_KEM_ALGOS.to_vec(),
    };
    for algo in candidates {
        if let Ok(k) = nkct::utils::unwrap_pqc_pub_from_spki(&der, algo) {
            if nkct::backend::mlkem_ek_len(algo) == Some(k.len()) {
                return Ok(k);
            }
        }
    }
    anyhow::bail!("{path} is not an {} public key", want.unwrap_or("ML-KEM"))
}

fn load_raw_pqc_pub(path: &str, algo: &str) -> anyhow::Result<Vec<u8>> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read public key {path}: {e}"))?;
    let der = nkct::utils::unwrap_from_pem(&pem, "PUBLIC KEY")?;
    Ok(nkct::utils::unwrap_pqc_pub_from_spki(&der, algo)?)
}

/// Load a PEM public key file and return its SubjectPublicKeyInfo DER as-is
/// (P-256: the exact form the ECC strategy consumes and the KeyBundle stores).
fn load_spki_der_pub(path: &str) -> anyhow::Result<Vec<u8>> {
    let pem = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read public key {path}: {e}"))?;
    Ok(nkct::utils::unwrap_from_pem(&pem, "PUBLIC KEY")?.to_vec())
}

/// Pick the recipient encryption key(s) a KeyBundle must supply for `mode`, and
/// enforce expiry on exactly those keys (authenticity was checked by
/// `parse_and_verify`; the clock policy lives here). Returns
/// `(enc_ml_kem_ek, hybrid_p256_spki_der)`.
fn select_bundle_keys_for_mode(
    vb: &nkct::keybundle::VerifiedKeyBundle,
    mode: CryptoMode,
) -> anyhow::Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    use nkct::keybundle::{KEY_USAGE_ENC, KEY_USAGE_HYBRID};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock is before the UNIX epoch: {e}"))?
        .as_secs();
    let need = |usage: u8, label: &str| -> anyhow::Result<Vec<u8>> {
        let k = vb
            .keys
            .iter()
            .find(|k| k.key_usage == usage)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "recipient keybundle has no {label} key (usage {usage:#04x}) required for --mode {mode}"
                )
            })?;
        // Expiry: authenticated by parse_and_verify, enforced here as policy.
        if let Some(exp) = k.expires_at {
            if exp <= now {
                anyhow::bail!(
                    "recipient keybundle {label} key expired at {exp} (now {now}); \
                     ask the recipient for a fresh --gen-keybundle"
                );
            }
        }
        Ok(k.target_pk.clone())
    };
    match mode {
        CryptoMode::PQC => Ok((Some(need(KEY_USAGE_ENC, "ML-KEM")?), None)),
        CryptoMode::ECC => Ok((None, Some(need(KEY_USAGE_HYBRID, "P-256")?))),
        CryptoMode::Hybrid => Ok((
            Some(need(KEY_USAGE_ENC, "ML-KEM")?),
            Some(need(KEY_USAGE_HYBRID, "P-256")?),
        )),
        // The HQC key is picked by `select_bundle_hqc_key`.
        #[cfg(feature = "experimental-hqc")]
        CryptoMode::Multi => Ok((
            Some(need(KEY_USAGE_ENC, "ML-KEM")?),
            Some(need(KEY_USAGE_HYBRID, "P-256")?),
        )),
    }
}

/// `--mode multi`: the bundle's HQC-192 key, with the same expiry policy.
#[cfg(feature = "experimental-hqc")]
fn select_bundle_hqc_key(vb: &nkct::keybundle::VerifiedKeyBundle) -> anyhow::Result<Vec<u8>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock is before the UNIX epoch: {e}"))?
        .as_secs();
    let k = vb
        .keys
        .iter()
        .find(|k| k.key_usage == nkct::keybundle::KEY_USAGE_HQC)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "recipient keybundle has no HQC-192 key (usage 0x03) required for --mode multi \
                 — the recipient makes one with --gen-keybundle --mode multi"
            )
        })?;
    if let Some(exp) = k.expires_at {
        if exp <= now {
            anyhow::bail!("recipient keybundle HQC-192 key expired at {exp} (now {now})");
        }
    }
    Ok(k.target_pk.clone())
}

/// Owner-side producer: build a signed NKKB KeyBundle binding this identity's
/// Resolve the redb keyring path: `--keyring-db` if given, else `keyring.db`
/// under `--key-dir` (default `keys`) — the same location pairing writes to.
/// GPG-style keyring auto-match for `--decrypt`: peek the ciphertext's v3
/// header, look the needed slot(s) up in the my-identities table, unlock them
/// under one passphrase prompt (each unlock re-derives the public half and
/// requires it to match the stored record — a tampered record fails closed),
/// then inject the still-encrypted PEM(s) into the config for in-memory
/// strategy loading. No plaintext key ever touches disk.
fn keyring_automatch_decrypt(
    keyring_db: Option<&str>,
    handle: Option<&str>,
    config: &mut CryptoConfig,
    passphrase: &mut Option<Zeroizing<String>>,
) -> anyhow::Result<()> {
    use nkct::keyring::{self, KeyringStore};

    fn strategy_name(b: u8) -> &'static str {
        match b {
            1 => "ecc",
            2 => "pqc",
            3 => "hybrid",
            4 => "multi",
            _ => "unknown",
        }
    }

    let input = config
        .input_files
        .first()
        .ok_or_else(|| anyhow::anyhow!("--decrypt requires an input file"))?
        .clone();
    let mut head = vec![0u8; 8192];
    let n = {
        use std::io::Read as _;
        let mut f =
            std::fs::File::open(&input).map_err(|e| anyhow::anyhow!("open {input}: {e}"))?;
        f.read(&mut head)
            .map_err(|e| anyhow::anyhow!("read {input}: {e}"))?
    };
    head.truncate(n);
    let peek = keyring::peek_v3_header(&head).map_err(|e| anyhow::anyhow!("{input}: {e}"))?;

    let mode_byte = match config.mode {
        CryptoMode::ECC => 1u8,
        CryptoMode::PQC => 2,
        CryptoMode::Hybrid => 3,
        #[cfg(feature = "experimental-hqc")]
        CryptoMode::Multi => 4,
    };
    if peek.strategy != mode_byte {
        anyhow::bail!(
            "{input} is a {} ciphertext but --mode says {} — fix --mode",
            strategy_name(peek.strategy),
            strategy_name(mode_byte)
        );
    }

    let handle = handle.unwrap_or("me");
    let db = keyring_db_path(keyring_db, Some(&config.key_dir));
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;

    // The slot(s) this ciphertext needs: `(algo, goes_to_hybrid_ecc_half)`.
    let mut slots: Vec<(String, bool)> = Vec::new();
    if let Some(ref kem) = peek.kem_algo {
        slots.push((kem.clone(), false));
    }
    if let Some(ref ecc) = peek.ecc_algo {
        // For a pure-ECC file this is the main slot; for hybrid it is the
        // P-256 half next to the ML-KEM main slot.
        slots.push((ecc.clone(), peek.strategy == 3));
    }

    // Resolve every record before prompting, so a missing slot errors cheaply.
    let mut found = Vec::new();
    for (algo, hybrid_half) in &slots {
        match store
            .get_my_identity(handle, "enc", algo)
            .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            Some(rec) => found.push((algo.clone(), *hybrid_half, rec)),
            None => anyhow::bail!(
                "keyring {} has no key in slot {handle}:enc:{algo} — import it once with:\n  \
                 nkct --keyring-cmd import-my-key --user-privkey <keyfile>{}",
                db.display(),
                if handle == "me" {
                    String::new()
                } else {
                    format!(" --keybundle-handle {handle}")
                }
            ),
        }
    }

    let pass = match passphrase.clone() {
        Some(p) => p,
        None => {
            eprintln!("Keyring passphrase for {handle:?}:");
            nkct::utils::get_masked_passphrase()
                .map_err(|e| anyhow::anyhow!("read passphrase: {e}"))?
        }
    };
    for (algo, hybrid_half, rec) in &found {
        let pem = keyring::unlock_and_verify_identity(rec, algo, &pass)
            .map_err(|e| anyhow::anyhow!("{handle}:enc:{algo}: {e}"))?;
        eprintln!(
            "[nkct] keyring: unlocked {handle}:enc:{algo} ({}…)",
            hex::encode(&rec.fingerprint[..8])
        );
        if *hybrid_half {
            config.user_hybrid_privkey_pem = Some(pem);
        } else {
            config.user_enc_privkey_pem = Some(pem);
        }
    }
    // The strategy must not re-prompt: hand it the passphrase that just
    // unlocked (and binding-checked) the key(s).
    *passphrase = Some(pass);
    Ok(())
}

/// GPG-style keyring auto-match for `--sign`: the signing twin of
/// [`keyring_automatch_decrypt`]. There is no ciphertext header to peek — the
/// slot algo is dictated by the mode the caller chose (ECC signs with the
/// P-256 ECDSA key; PQC/Hybrid sign with the `--dsa-algo` ML-DSA key, hybrid
/// delegating to its PQC half). The unlock re-derives the public half and
/// requires it to match the stored record, then the still-encrypted PEM is
/// injected into the config for in-memory strategy loading.
fn keyring_automatch_sign(
    keyring_db: Option<&str>,
    handle: Option<&str>,
    config: &mut CryptoConfig,
    passphrase: &mut Option<Zeroizing<String>>,
) -> anyhow::Result<()> {
    use nkct::keyring::{self, KeyringStore};

    let algo = match config.mode {
        CryptoMode::ECC => "P-256".to_string(),
        CryptoMode::PQC | CryptoMode::Hybrid => config.pqc_dsa_algo.clone(),
        #[cfg(feature = "experimental-hqc")]
        CryptoMode::Multi => config.pqc_dsa_algo.clone(),
    };

    let handle = handle.unwrap_or("me");
    let db = keyring_db_path(keyring_db, Some(&config.key_dir));
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;

    let rec = match store
        .get_my_identity(handle, "sign", &algo)
        .map_err(|e| anyhow::anyhow!("{e}"))?
    {
        Some(rec) => rec,
        None => {
            // List what sign keys the handle DOES have, so a mode/--dsa-algo
            // mismatch is a one-glance fix.
            let have: Vec<String> = store
                .list_my_identities()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .into_iter()
                .filter(|(h, ro, _, _)| h == handle && ro == "sign")
                .map(|(_, _, al, _)| al)
                .collect();
            anyhow::bail!(
                "keyring {} has no key in slot {handle}:sign:{algo}{} — import it once with:\n  \
                 nkct --keyring-cmd import-my-key --user-privkey <keyfile>{}",
                db.display(),
                if have.is_empty() {
                    String::new()
                } else {
                    format!(" (available sign keys: {})", have.join(", "))
                },
                if handle == "me" {
                    String::new()
                } else {
                    format!(" --keybundle-handle {handle}")
                }
            )
        }
    };

    let pass = match passphrase.clone() {
        Some(p) => p,
        None => {
            eprintln!("Keyring passphrase for {handle:?}:");
            nkct::utils::get_masked_passphrase()
                .map_err(|e| anyhow::anyhow!("read passphrase: {e}"))?
        }
    };
    let pem = keyring::unlock_and_verify_identity(&rec, &algo, &pass)
        .map_err(|e| anyhow::anyhow!("{handle}:sign:{algo}: {e}"))?;
    eprintln!(
        "[nkct] keyring: unlocked {handle}:sign:{algo} ({}…)",
        hex::encode(&rec.fingerprint[..8])
    );
    config.signing_privkey_pem = Some(pem);
    // The strategy must not re-prompt: hand it the passphrase that just
    // unlocked (and binding-checked) the key.
    *passphrase = Some(pass);
    Ok(())
}

/// Opportunistic keyring resolution of the P2P handshake signing identity
/// (`--serve-*` / `--connect` with no `--signing-privkey`). Unlike the
/// sign/decrypt auto-match, a miss is NOT an error: anonymous operation is a
/// legitimate mode (chat with `--allow-unauth`, servers behind their own
/// gates), so a missing keyring or empty slot leaves the config untouched and
/// the node runs exactly as before. When the slot exists it is unlocked
/// (binding-checked, hard error on failure — the user typed a passphrase and
/// meant to use this key) and the still-encrypted PEM is injected like the
/// sign twin. The identity handle is `--keybundle-handle` when that handle
/// holds its own sign key (the copy-bundle case), else `"me"`.
fn keyring_automatch_p2p(
    keyring_db: Option<&str>,
    handle: Option<&str>,
    config: &mut CryptoConfig,
    passphrase: &mut Option<Zeroizing<String>>,
) -> anyhow::Result<()> {
    use nkct::keyring::{self, KeyringStore};

    let db = keyring_db_path(keyring_db, Some(&config.key_dir));
    // No keyring ⇒ nothing to resolve. Do NOT open (open would create the DB
    // file as a side effect of a mere lookup).
    if !db.exists() {
        return Ok(());
    }
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;

    let algo = config.pqc_dsa_algo.clone();
    let label = handle.unwrap_or("me");
    let get = |h: &str| store.get_my_identity(h, "sign", &algo);
    let (identity, rec) = match get(label).map_err(|e| anyhow::anyhow!("{e}"))? {
        Some(rec) => (label, rec),
        None => match get("me").map_err(|e| anyhow::anyhow!("{e}"))? {
            Some(rec) => ("me", rec),
            None => return Ok(()), // no identity in the keyring — stay anonymous
        },
    };

    let pass = match passphrase.clone() {
        Some(p) => p,
        None => {
            eprintln!("Keyring passphrase for {identity:?} (P2P identity):");
            nkct::utils::get_masked_passphrase()
                .map_err(|e| anyhow::anyhow!("read passphrase: {e}"))?
        }
    };
    let pem = keyring::unlock_and_verify_identity(&rec, &algo, &pass)
        .map_err(|e| anyhow::anyhow!("{identity}:sign:{algo}: {e}"))?;
    eprintln!(
        "[nkct] keyring: unlocked {identity}:sign:{algo} as P2P identity ({}…)",
        hex::encode(&rec.fingerprint[..8])
    );
    config.signing_privkey_pem = Some(pem);
    *passphrase = Some(pass);
    Ok(())
}

/// `--tri-id`: unlock the keyring's composite identity for P2P handshakes.
/// Unlike the ML-DSA auto-match this was asked for explicitly, so a missing
/// identity is an error. The identity is `--keybundle-handle` when it holds
/// one, else `"me"`; the passphrase already typed for the ML-DSA identity is
/// reused.
fn load_tri_identity_for_p2p(
    keyring_db: Option<&str>,
    handle: Option<&str>,
    config: &mut CryptoConfig,
    passphrase: &mut Option<Zeroizing<String>>,
) -> anyhow::Result<()> {
    let (sk, pass) =
        unlock_tri_identity(keyring_db, handle, &config.key_dir, passphrase.clone(), "P2P")?;
    config.tri_identity = Some(nkct::composite_sig::SharedTriSecret(std::sync::Arc::new(sk)));
    *passphrase = Some(pass);
    Ok(())
}

/// The transport identity an MLS credential binds: the keyring's composite ID
/// with `--tri-id` (credential `NKC2`; the roster then projects composite
/// fingerprints, the ones a `--tri-id` peer presents in the v4 handshake),
/// else the ML-DSA-65 `--signing-privkey` (`NKCB`, ephemeral when absent).
#[cfg(feature = "mls")]
fn mls_transport_key(
    tri_id: bool,
    keyring_db: Option<&str>,
    handle: Option<&str>,
    key_dir: &str,
    transport_dsa_priv: Option<Zeroizing<Vec<u8>>>,
) -> anyhow::Result<nkct::group::TransportKey> {
    if !tri_id {
        return Ok(nkct::group::TransportKey::MlDsa65(transport_dsa_priv));
    }
    let (sk, _) = unlock_tri_identity(
        keyring_db,
        handle,
        key_dir,
        None,
        "MLS",
    )?;
    Ok(nkct::group::TransportKey::Composite(nkct::composite_sig::SharedTriSecret(
        std::sync::Arc::new(sk),
    )))
}

/// Unlock the keyring's composite ID (`handle`, else "me"). Returns the key
/// and the passphrase that opened it.
fn unlock_tri_identity(
    keyring_db: Option<&str>,
    handle: Option<&str>,
    key_dir: &str,
    passphrase: Option<Zeroizing<String>>,
    purpose: &str,
) -> anyhow::Result<(nkct::composite_sig::TriSecretKey, Zeroizing<String>)> {
    use nkct::keyring::{KeyringStore, TRI_ID_ALGO};
    let db = keyring_db_path(keyring_db, Some(key_dir));
    if !db.exists() {
        anyhow::bail!("--tri-id: no keyring at {}", db.display());
    }
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
    let has = |h: &str| -> anyhow::Result<bool> {
        Ok(store.get_tri_public(h).map_err(|e| anyhow::anyhow!("{e}"))?.is_some())
    };
    let label = handle.unwrap_or("me");
    let identity = if has(label)? {
        label
    } else if has("me")? {
        "me"
    } else {
        anyhow::bail!(
            "--tri-id: keyring {} has no composite identity under {label:?} or \"me\" — create one \
             with --keyring-cmd gen-my-key --key-algo {TRI_ID_ALGO}",
            db.display()
        );
    };
    let pass = match passphrase {
        Some(p) => p,
        None => {
            eprintln!("Keyring passphrase for {identity:?} ({purpose} composite identity):");
            nkct::utils::get_masked_passphrase()
                .map_err(|e| anyhow::anyhow!("read passphrase: {e}"))?
        }
    };
    let sk = store
        .unlock_tri_identity(identity, &pass)
        .map_err(|e| anyhow::anyhow!("{identity}:{TRI_ID_ALGO}: {e}"))?;
    eprintln!(
        "[nkct] keyring: unlocked {identity}:{TRI_ID_ALGO} as {purpose} identity (composite {}…)",
        hex::encode(&sk.public().fingerprint()[..8])
    );
    Ok((sk, pass))
}

/// Everything a KeyBundle build needs, resolved from the keyring my-identities
/// table instead of key files.
struct KeyringBundleKeys {
    /// Raw ML-DSA-65 private key (signs the bundle).
    owner_sk: Zeroizing<Vec<u8>>,
    /// Raw ML-DSA-65 public key (the identity anchor the fingerprint hashes).
    owner_pk: Vec<u8>,
    /// `(usage, key bytes)`: raw ML-KEM ek for ENC, P-256 SPKI DER for HYBRID.
    enc_keys: Vec<(u8, Vec<u8>)>,
}

/// Resolve a KeyBundle's owner identity and encryption key(s) from the keyring
/// (`--gen-keybundle` / `--copy-bundle` with no `--signing-privkey`). The
/// identity handle is the bundle label when that handle holds its own sign
/// key, else the import default `"me"`.
///
/// EVERY slot that enters the bundle — the signer AND the plaintext-stored
/// public halves — is first unlocked and binding-checked under one shared
/// passphrase, so a tampered my-identities record cannot smuggle a foreign
/// public key into a bundle we then sign: it fails closed before
/// `build_signed` runs. (The file-based path has no such check — a swapped
/// pubkey file is signed as-is — so the keyring path is strictly stronger.)
/// Keys imported under different passphrases must be re-imported to share one.
fn keyring_bundle_keys(
    keyring_db: Option<&str>,
    key_dir: &str,
    label: &str,
    mode: CryptoMode,
    kem_algo: Option<&str>,
    passphrase: Option<Zeroizing<String>>,
) -> anyhow::Result<KeyringBundleKeys> {
    use nkct::keyring::KeyringStore;

    let db = keyring_db_path(keyring_db, Some(key_dir));
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;

    // The bundle label doubles as the identity handle when it has its own
    // keys; otherwise "me" (the import-my-key default) is the identity.
    let identity = if store
        .get_my_identity(label, "sign", KEYBUNDLE_IDENTITY_DSA)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .is_some()
    {
        label
    } else {
        "me"
    };

    let sign_rec = need_my_identity(&store, &db, identity, "sign", KEYBUNDLE_IDENTITY_DSA)?;
    // Resolve every record before prompting, so a missing slot errors cheaply.
    let enc_slots = enc_slot_records(&store, &db, identity, mode, kem_algo)?;

    // Reuse a passphrase that already unlocked this identity this run (e.g.
    // the P2P auto-match in copy-bundle) instead of prompting twice.
    let pass = match passphrase {
        Some(p) => p,
        None => prompt_keyring_passphrase(identity)?,
    };

    let (owner_sk, owner_pk) = unlock_raw_dsa_identity(&sign_rec, identity, &pass)?;
    let enc_keys = unlock_enc_keys(&enc_slots, identity, &pass)?;
    Ok(KeyringBundleKeys {
        owner_sk,
        owner_pk,
        enc_keys,
    })
}

/// The composite-identity twin of [`keyring_bundle_keys`], for
/// `--gen-keybundle --keybundle-version 2`: the bundle label is the identity
/// when it holds a composite identity, else `"me"`. The owner and every
/// encryption slot are unlocked and binding-checked under one passphrase.
fn keyring_bundle_keys_tri(
    keyring_db: Option<&str>,
    key_dir: &str,
    label: &str,
    mode: CryptoMode,
    kem_algo: Option<&str>,
    passphrase: Option<Zeroizing<String>>,
) -> anyhow::Result<(nkct::composite_sig::TriSecretKey, Vec<BundleEncKey>)> {
    use nkct::keyring::{KeyringStore, TRI_ID_ALGO};

    let db = keyring_db_path(keyring_db, Some(key_dir));
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
    let has_tri = |h: &str| -> anyhow::Result<bool> {
        Ok(store.get_tri_public(h).map_err(|e| anyhow::anyhow!("{e}"))?.is_some())
    };
    let identity = if has_tri(label)? {
        label
    } else if has_tri("me")? {
        "me"
    } else {
        anyhow::bail!(
            "keyring {} has no composite identity under {label:?} or \"me\" — create one with:\n  \
             nkct --keyring-cmd gen-my-key --key-algo {TRI_ID_ALGO} --keybundle-handle {label}",
            db.display()
        );
    };
    let enc_slots = enc_slot_records(&store, &db, identity, mode, kem_algo)?;
    let pass = match passphrase {
        Some(p) => p,
        None => prompt_keyring_passphrase(identity)?,
    };
    let owner = store
        .unlock_tri_identity(identity, &pass)
        .map_err(|e| anyhow::anyhow!("{identity}:{TRI_ID_ALGO}: {e}"))?;
    eprintln!(
        "[nkct] keyring: unlocked {identity}:{TRI_ID_ALGO} ({}…)",
        hex::encode(&owner.public().fingerprint()[..8])
    );
    let enc_keys = unlock_enc_keys(&enc_slots, identity, &pass)?;
    Ok((owner, enc_keys))
}

fn prompt_keyring_passphrase(identity: &str) -> anyhow::Result<Zeroizing<String>> {
    eprintln!("Keyring passphrase for {identity:?}:");
    nkct::utils::get_masked_passphrase().map_err(|e| anyhow::anyhow!("read passphrase: {e}"))
}

/// The my-identities record in slot `identity:role:algo`, or an error that
/// says how to put a key there.
fn need_my_identity(
    store: &nkct::keyring::KeyringStore,
    db: &std::path::Path,
    identity: &str,
    role: &str,
    algo: &str,
) -> anyhow::Result<nkct::keyring::MyIdentityRecord> {
    if let Some(rec) = store
        .get_my_identity(identity, role, algo)
        .map_err(|e| anyhow::anyhow!("{e}"))?
    {
        return Ok(rec);
    }
    let have: Vec<String> = store
        .list_my_identities()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .filter(|(h, ro, _, _)| h == identity && ro == role)
        .map(|(_, _, al, _)| al)
        .collect();
    anyhow::bail!(
        "keyring {} has no key in slot {identity}:{role}:{algo}{} — import it once \
         with:\n  nkct --keyring-cmd import-my-key --user-privkey <keyfile>{}\n\
         (or pass explicit key files via --signing-privkey)",
        db.display(),
        if have.is_empty() {
            String::new()
        } else {
            format!(" (available {role} keys: {})", have.join(", "))
        },
        if identity == "me" {
            String::new()
        } else {
            format!(" --keybundle-handle {identity}")
        }
    )
}

/// The encryption slots `mode` binds into a bundle, with their records.
fn enc_slot_records(
    store: &nkct::keyring::KeyringStore,
    db: &std::path::Path,
    identity: &str,
    mode: CryptoMode,
    kem_algo: Option<&str>,
) -> anyhow::Result<Vec<(u8, String, nkct::keyring::MyIdentityRecord)>> {
    use nkct::keybundle::{KEY_USAGE_ENC, KEY_USAGE_HYBRID};
    // Without --kem-algo, bind the identity's strongest ML-KEM key.
    let kem_algo: String = match kem_algo {
        Some(a) => a.to_string(),
        None => {
            let mut found = None;
            for a in ["ML-KEM-1024", "ML-KEM-768", "ML-KEM-512"] {
                if store
                    .get_my_identity(identity, "enc", a)
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .is_some()
                {
                    found = Some(a);
                    break;
                }
            }
            found.unwrap_or(KEYGEN_KEM_DEFAULT).to_string()
        }
    };
    let kem_algo = kem_algo.as_str();
    let slots: Vec<(u8, String)> = match mode {
        CryptoMode::PQC => vec![(KEY_USAGE_ENC, kem_algo.to_string())],
        CryptoMode::ECC => vec![(KEY_USAGE_HYBRID, "P-256".to_string())],
        CryptoMode::Hybrid => vec![
            (KEY_USAGE_ENC, kem_algo.to_string()),
            (KEY_USAGE_HYBRID, "P-256".to_string()),
        ],
        #[cfg(feature = "experimental-hqc")]
        CryptoMode::Multi => anyhow::bail!(
            "--mode multi keys are not in the keyring yet; pass --signing-privkey so the \
             bundle is built from the key files (gen-enc-key --mode multi)"
        ),
    };
    slots
        .into_iter()
        .map(|(usage, algo)| {
            let rec = need_my_identity(store, db, identity, "enc", &algo)?;
            Ok((usage, algo, rec))
        })
        .collect()
}

/// `(usage, key bytes)` of one key a bundle binds.
type BundleEncKey = (u8, Vec<u8>);

/// Unlock each encryption slot (binding check) and return the public key
/// a bundle binds: the raw ML-KEM ek for ENC, the P-256 SPKI DER for HYBRID.
fn unlock_enc_keys(
    slots: &[(u8, String, nkct::keyring::MyIdentityRecord)],
    identity: &str,
    pass: &str,
) -> anyhow::Result<Vec<BundleEncKey>> {
    use nkct::keybundle::KEY_USAGE_ENC;
    let mut out = Vec::with_capacity(slots.len());
    for (usage, algo, rec) in slots {
        nkct::keyring::unlock_and_verify_identity(rec, algo, pass)
            .map_err(|e| anyhow::anyhow!("{identity}:enc:{algo}: {e}"))?;
        let key = if *usage == KEY_USAGE_ENC {
            nkct::utils::unwrap_pqc_pub_from_spki(&rec.public_key_der, algo)?
        } else {
            rec.public_key_der.clone()
        };
        out.push((*usage, key));
    }
    Ok(out)
}

/// Unlock the ML-DSA-65 identity in `sign_rec` (binding check), then derive
/// the raw signing key from the just-verified encrypted PEM — the in-memory
/// twin of `load_raw_dsa_priv`. Returns `(raw sk, raw pk)`.
fn unlock_raw_dsa_identity(
    sign_rec: &nkct::keyring::MyIdentityRecord,
    identity: &str,
    pass: &str,
) -> anyhow::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let pem = nkct::keyring::unlock_and_verify_identity(sign_rec, KEYBUNDLE_IDENTITY_DSA, pass)
        .map_err(|e| anyhow::anyhow!("{identity}:sign:{KEYBUNDLE_IDENTITY_DSA}: {e}"))?;
    let der = nkct::utils::unwrap_from_pem(&pem, "PRIVATE KEY")?;
    let plain = Zeroizing::new(nkct::utils::extract_raw_private_key(&der, Some(pass))?);
    let sk = nkct::utils::unwrap_pqc_priv_from_pkcs8(&plain, KEYBUNDLE_IDENTITY_DSA)?;
    let pk = nkct::utils::unwrap_pqc_pub_from_spki(&sign_rec.public_key_der, "any")?;
    eprintln!(
        "[nkct] keyring: unlocked {identity}:sign:{KEYBUNDLE_IDENTITY_DSA} ({}…)",
        hex::encode(&sign_rec.fingerprint[..8])
    );
    Ok((sk, pk))
}

fn keyring_db_path(keyring_db: Option<&str>, key_dir: Option<&str>) -> std::path::PathBuf {
    if let Some(p) = keyring_db {
        std::path::PathBuf::from(p)
    } else {
        std::path::Path::new(key_dir.unwrap_or("keys")).join("keyring.db")
    }
}

/// Parse a comma-separated grant list (`shell,scp,forward` or `all`) into a
/// `keyring::GRANT_*` bitmask. Grants are explicit by design (least privilege):
/// callers that issue grants must require the flag rather than assume a default.
fn parse_grants(spec: &str) -> anyhow::Result<u8> {
    use nkct::keyring::{GRANT_ALL, GRANT_FORWARD, GRANT_SCP, GRANT_SHELL};
    let mut g = 0u8;
    for tok in spec.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        g |= match tok.to_ascii_lowercase().as_str() {
            "shell" => GRANT_SHELL,
            "scp" => GRANT_SCP,
            "forward" => GRANT_FORWARD,
            "all" => GRANT_ALL,
            other => anyhow::bail!("unknown grant {other:?}; expected shell|scp|forward|all"),
        };
    }
    if g == 0 {
        anyhow::bail!("--pairing-grant must name at least one of shell|scp|forward|all");
    }
    Ok(g)
}

/// `--keyring-cmd`: manage the redb keyring of known KeyBundles (the `contacts`
/// half — bundle + pinned fingerprint, keyed by handle).
///   `add`    — store a bundle file, pinned by `--recipient-fingerprint`
///   `list`   — print stored contacts (`<fingerprint>  <handle>`)
///   `remove` — drop a handle (`--keybundle-handle`)
///   `import` — migrate legacy `<key-dir>/received/*.nkkb` files into the keyring
fn run_keyring_command(args: &Args) -> anyhow::Result<()> {
    use nkct::keyring::KeyringStore;

    let cmd = args.keyring_cmd.as_deref().unwrap();
    let db = keyring_db_path(args.keyring_db.as_deref(), args.key_dir.as_deref());
    // gen-my-key is a first-run entry point (it REPLACES --gen-*-key, which
    // creates the key dir itself) — make the keyring's directory like the
    // file-based path would.
    if cmd == "gen-my-key" {
        if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
        }
    }
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    match cmd {
        "add" => {
            let bundle_path = args.recipient_keybundle.as_deref().ok_or_else(|| {
                anyhow::anyhow!("keyring add requires --recipient-keybundle <file>")
            })?;
            let fp_hex = args.recipient_fingerprint.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "keyring add requires --recipient-fingerprint <64-hex> to pin the owner identity"
                )
            })?;
            let pin = parse_fingerprint_hex(fp_hex)?;
            let bytes = std::fs::read(bundle_path)
                .map_err(|e| anyhow::anyhow!("read keybundle {bundle_path}: {e}"))?;
            let vb = nkct::keybundle::parse_and_verify_any(&bytes, KEYBUNDLE_IDENTITY_DSA, &pin)
                .map_err(|e| anyhow::anyhow!("keybundle rejected: {e}"))?;
            let handle = args.keybundle_handle.clone().unwrap_or_else(|| vb.handle.clone());
            store.add(&handle, &pin, &bytes, now).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("Added {handle:?} (fingerprint {}…) to keyring {}", &fp_hex[..16], db.display());
        }
        "list" => {
            let entries = store.list().map_err(|e| anyhow::anyhow!("{e}"))?;
            if entries.is_empty() {
                println!("(keyring {} is empty)", db.display());
            } else {
                for (handle, fp) in entries {
                    // `KeyringStore::add` now rejects handles outside
                    // [A-Za-z0-9._-], so this is belt-and-braces for rows
                    // written by an older build, whose handles were never
                    // charset-checked on ingest.
                    println!("{}  {handle:?}", hex::encode(fp));
                }
            }
        }
        "remove" => {
            let handle = args.keybundle_handle.as_deref().ok_or_else(|| {
                anyhow::anyhow!("keyring remove requires --keybundle-handle <name>")
            })?;
            if store.remove(handle).map_err(|e| anyhow::anyhow!("{e}"))? {
                println!("Removed {handle:?} from keyring {}", db.display());
            } else {
                println!("{handle:?} was not in keyring {}", db.display());
            }
        }
        "import" => {
            // Migrate legacy per-file received bundles into the keyring. These are
            // already-trusted LOCAL artefacts (pairing wrote them after PoP), so we
            // recover the pin from the bundle's claimed owner and then verify.
            let key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
            let dir = std::path::Path::new(&key_dir).join("received");
            let mut n = 0usize;
            match std::fs::read_dir(&dir) {
                Ok(rd) => {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.extension().and_then(|s| s.to_str()) != Some("nkkb") {
                            continue;
                        }
                        let bytes = std::fs::read(&p)
                            .map_err(|e| anyhow::anyhow!("read {p:?}: {e}"))?;
                        let fp = nkct::keybundle::owner_fingerprint(&bytes)
                            .map_err(|e| anyhow::anyhow!("{p:?}: {e}"))?;
                        let vb = nkct::keybundle::parse_and_verify_any(
                            &bytes,
                            KEYBUNDLE_IDENTITY_DSA,
                            &fp,
                        )
                        .map_err(|e| anyhow::anyhow!("{p:?} rejected: {e}"))?;
                        store
                            .add(&vb.handle, &fp, &bytes, now)
                            .map_err(|e| anyhow::anyhow!("import {}: {e}", vb.handle))?;
                        n += 1;
                    }
                }
                Err(e) => {
                    println!("no legacy bundles to import ({}: {e})", dir.display());
                    return Ok(());
                }
            }
            println!("Imported {n} bundle(s) from {} into keyring {}", dir.display(), db.display());
        }
        "authorize" => {
            let fp = resolve_authz_fp(&store, args)?;
            let spec = args.pairing_grant.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "--keyring-cmd authorize requires --pairing-grant <shell|scp|forward|all> \
                     (grants are explicit; there is no default)"
                )
            })?;
            let grants = parse_grants(spec)?;
            store.authorize(&fp, grants).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "Authorized {} grants=0b{grants:03b} in keyring {}",
                hex::encode(fp),
                db.display()
            );
        }
        "revoke" => {
            let fp = resolve_authz_fp(&store, args)?;
            if store.deauthorize(&fp).map_err(|e| anyhow::anyhow!("{e}"))? {
                println!("Revoked {} from keyring {}", hex::encode(fp), db.display());
            } else {
                println!("{} was not authorized", hex::encode(fp));
            }
        }
        "migrate-id" => {
            // Owner side: the v1 ML-DSA-65 identity vouches for the composite
            // identity of the same handle, and the composite identity
            // countersigns. Contacts who pinned the v1 bundle verify this
            // against that pin to move it (accept-migration).
            use sha3::{Digest, Sha3_256};
            use nkct::keyring::TRI_ID_ALGO;
            let identity = args.keybundle_handle.as_deref().unwrap_or("me");
            let out = args.migration_statement.as_deref().ok_or_else(|| {
                anyhow::anyhow!("keyring migrate-id requires --migration-statement <output file>")
            })?;
            let sign_rec =
                need_my_identity(&store, &db, identity, "sign", KEYBUNDLE_IDENTITY_DSA)?;
            if store
                .get_tri_public(identity)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .is_none()
            {
                anyhow::bail!(
                    "keyring {} has no composite identity under {identity:?} — create one with:\n  \
                     nkct --keyring-cmd gen-my-key --key-algo {TRI_ID_ALGO} --keybundle-handle {identity}",
                    db.display()
                );
            }
            let pass = prompt_keyring_passphrase(identity)?;
            let (old_sk, old_pk) = unlock_raw_dsa_identity(&sign_rec, identity, &pass)?;
            let new = store.unlock_tri_identity(identity, &pass).map_err(|e| {
                anyhow::anyhow!(
                    "{identity}:{TRI_ID_ALGO}: {e} (both identities are unlocked with one passphrase)"
                )
            })?;
            let stmt = nkct::id_migration::sign_statement(
                KEYBUNDLE_IDENTITY_DSA,
                &old_sk,
                &old_pk,
                &new,
                identity,
                now,
            )
            .map_err(|e| anyhow::anyhow!("sign migration statement: {e}"))?;
            nkct::utils::secure_write(out, &stmt, args.force)
                .map_err(|e| anyhow::anyhow!("write migration statement {out}: {e}"))?;
            println!(
                "Wrote migration statement for {identity:?} to {out}\n  from {} (ML-DSA-65)\n  to   {} (composite)\n\
                 Send it together with your v2 KeyBundle (--gen-keybundle --keybundle-version 2).\n\
                 Contacts who pinned the first fingerprint run --keyring-cmd accept-migration.",
                hex::encode(Sha3_256::digest(&old_pk)),
                hex::encode(new.public().fingerprint())
            );
        }
        "accept-migration" => {
            // Contact side: the pin already in the keyring is the trust anchor.
            // The statement must verify against it, and the new bundle against
            // the identity the statement names; only then does the pin move,
            // and only if it is still the one the statement was checked against.
            let handle = args.keybundle_handle.as_deref().ok_or_else(|| {
                anyhow::anyhow!("keyring accept-migration requires --keybundle-handle <contact>")
            })?;
            let stmt_path = args.migration_statement.as_deref().ok_or_else(|| {
                anyhow::anyhow!("keyring accept-migration requires --migration-statement <file>")
            })?;
            let bundle_path = args.recipient_keybundle.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "keyring accept-migration requires --recipient-keybundle <the contact's v2 bundle>"
                )
            })?;
            let entry = store
                .get(handle)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .ok_or_else(|| anyhow::anyhow!("keyring has no contact {handle:?}"))?;
            let stmt = std::fs::read(stmt_path)
                .map_err(|e| anyhow::anyhow!("read migration statement {stmt_path}: {e}"))?;
            let vm = nkct::id_migration::verify_statement(&stmt, &entry.fingerprint)
                .map_err(|e| anyhow::anyhow!("migration statement rejected: {e}"))?;
            let new_fp = vm.new_identity.fingerprint();
            let bytes = std::fs::read(bundle_path)
                .map_err(|e| anyhow::anyhow!("read keybundle {bundle_path}: {e}"))?;
            nkct::keybundle::parse_and_verify_tri(&bytes, &new_fp).map_err(|e| {
                anyhow::anyhow!("keybundle rejected (must be the v2 bundle of the migrated identity): {e}")
            })?;
            store
                .repin(handle, &entry.fingerprint, &new_fp, &bytes, now)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "Migrated {handle:?} (statement signed as {:?})\n  from {}\n  to   {}",
                vm.handle,
                hex::encode(entry.fingerprint),
                hex::encode(new_fp)
            );
        }
        "gen-my-key" => {
            // Generate one of the user's OWN key pairs straight into the
            // keyring: the private key exists only as passphrase-encrypted
            // PKCS#8 inside keyring.db and never touches disk as a file
            // (unlike --gen-enc-key/--gen-sign-key + import-my-key, which
            // pass through one).
            let algo = args.key_algo.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "gen-my-key requires --key-algo \
                     <ML-KEM-512|ML-KEM-768|ML-KEM-1024|ML-DSA-44|ML-DSA-65|ML-DSA-87|P-256|tri-id>"
                )
            })?;
            let pass = nkct::utils::get_and_verify_passphrase(
                "Generate keyring key pair",
            )?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "gen-my-key requires a passphrase (the keyring only stores \
                     encrypted private keys)"
                )
            })?;
            if algo == nkct::keyring::TRI_ID_ALGO {
                // The composite identity: Ed25519 + ML-DSA-87 + SLH-DSA under
                // one handle, stored as three rows in one transaction.
                if args.key_role.is_some() {
                    anyhow::bail!("--key-role does not apply to --key-algo tri-id");
                }
                let handle = args.keybundle_handle.as_deref().unwrap_or("me");
                let sk = nkct::composite_sig::TriSecretKey::generate()?;
                let recs = nkct::keyring::tri_identity_records(&sk, &pass, now)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let outcome = store
                    .put_tri_identity(handle, &recs)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                println!(
                    "{} composite identity {handle} (Ed25519 + {} + {}) in keyring {} — no key file written",
                    match outcome {
                        nkct::keyring::AddOutcome::Added => "Generated",
                        nkct::keyring::AddOutcome::Updated => "Regenerated",
                    },
                    nkct::composite_sig::MLDSA_ALGO,
                    nkct::composite_sig::SLHDSA_ALGO,
                    db.display()
                );
                println!("  fingerprint {}", hex::encode(sk.public().fingerprint()));
                return Ok(());
            }
            let enc_der = match algo {
                "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" => {
                    let (raw_priv, _, _) = nkct::backend::pqc_keygen_kem(algo)?;
                    nkct::utils::wrap_pqc_priv_to_pkcs8_encrypted(
                        &raw_priv, algo, &pass,
                    )?
                }
                "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => {
                    let (raw_priv, _, _) = nkct::backend::pqc_keygen_dsa(algo)?;
                    nkct::utils::wrap_pqc_priv_to_pkcs8_encrypted(
                        &raw_priv, algo, &pass,
                    )?
                }
                "P-256" => {
                    let (priv_der, _) =
                        nkct::backend::generate_ecc_key_pair("prime256v1")?;
                    let priv_der = Zeroizing::new(priv_der);
                    nkct::utils::encrypt_pkcs8_der(&priv_der, &pass)?
                }
                other => anyhow::bail!(
                    "unsupported --key-algo {other:?}; expected \
                     ML-KEM-512|ML-KEM-768|ML-KEM-1024|ML-DSA-44|ML-DSA-65|ML-DSA-87|P-256|tri-id"
                ),
            };
            let pem = nkct::utils::wrap_to_pem(&enc_der, "ENCRYPTED PRIVATE KEY");
            // Run the freshly generated key through the SAME validation as an
            // import (decrypt, OID classification, pub re-derivation + binding,
            // ML-KEM encap/decap self-test): what enters the keyring is checked
            // by one code path regardless of where it came from.
            let (algo, inferred_role, rec) = nkct::keyring::build_my_identity_record(
                pem.as_bytes(),
                &pass,
                None,
                now,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let role = resolve_my_key_role(inferred_role, args.key_role.as_deref(), &algo)?;
            let handle = args.keybundle_handle.as_deref().unwrap_or("me");
            let outcome = store
                .put_my_identity(handle, role, &algo, &rec)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "{} {handle}:{role}:{algo} (fingerprint {}) in keyring {} — no key file written",
                match outcome {
                    nkct::keyring::AddOutcome::Added => "Generated",
                    nkct::keyring::AddOutcome::Updated => "Regenerated",
                },
                hex::encode(rec.fingerprint),
                db.display()
            );
        }
        "import-my-key" => {
            // Encapsulate one of the user's OWN key pairs into the keyring
            // (GPG-keyring style): validate, derive + bind the public half,
            // then store the still-encrypted PKCS#8 PEM.
            let priv_path = args.user_privkey.as_deref().ok_or_else(|| {
                anyhow::anyhow!("import-my-key requires --user-privkey <encrypted PKCS#8 PEM>")
            })?;
            // One no-follow handle for the whole import: the read AND the
            // later --shred-original both go through it, so the path cannot be
            // swapped for a link while we sit in the passphrase prompt (a
            // path-based shred would follow the swap and destroy the target).
            let mut priv_file = nkct::secure_fs::open_existing_no_follow(
                std::path::Path::new(priv_path),
                args.shred_original,
            )
            .map_err(|e| anyhow::anyhow!("open {priv_path}: {e}"))?;
            let pem_bytes = {
                use std::io::Read as _;
                let mut v = Vec::new();
                priv_file
                    .read_to_end(&mut v)
                    .map_err(|e| anyhow::anyhow!("read {priv_path}: {e}"))?;
                v
            };
            eprintln!("Passphrase for {priv_path}:");
            let pass = nkct::utils::get_masked_passphrase()
                .map_err(|e| anyhow::anyhow!("read passphrase: {e}"))?;
            let expected_pub = match args.user_pubkey.as_deref() {
                Some(p) => {
                    let pem = std::fs::read_to_string(p)
                        .map_err(|e| anyhow::anyhow!("read {p}: {e}"))?;
                    Some(
                        nkct::utils::unwrap_from_pem(&pem, "PUBLIC KEY")
                            .map_err(|e| anyhow::anyhow!("parse {p}: {e}"))?
                            .to_vec(),
                    )
                }
                None => None,
            };
            let (algo, inferred_role, rec) = nkct::keyring::build_my_identity_record(
                &pem_bytes,
                &pass,
                expected_pub.as_deref(),
                now,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let role = resolve_my_key_role(inferred_role, args.key_role.as_deref(), &algo)?;
            let handle = args.keybundle_handle.as_deref().unwrap_or("me");
            let outcome = store
                .put_my_identity(handle, role, &algo, &rec)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "{} {handle}:{role}:{algo} (fingerprint {}…) in keyring {}",
                match outcome {
                    nkct::keyring::AddOutcome::Added => "Imported",
                    nkct::keyring::AddOutcome::Updated => "Re-imported",
                },
                hex::encode(&rec.fingerprint[..8]),
                db.display()
            );
            if args.shred_original {
                // Zero-overwrite through the handle we already hold (never by
                // path), then unlink. Best-effort caveats as in
                // `utils::secure_erase_file`: CoW filesystems / wear-levelled
                // SSDs may keep old blocks — the goal is not leaving an easy
                // copy, the durable protection is that the key is encrypted.
                {
                    use std::io::{Seek as _, SeekFrom, Write as _};
                    let zeros = vec![0u8; pem_bytes.len()];
                    priv_file
                        .seek(SeekFrom::Start(0))
                        .and_then(|_| priv_file.write_all(&zeros))
                        .and_then(|_| priv_file.sync_all())
                        .map_err(|e| anyhow::anyhow!("shred {priv_path}: {e}"))?;
                }
                drop(priv_file);
                std::fs::remove_file(priv_path)
                    .map_err(|e| anyhow::anyhow!("remove {priv_path}: {e}"))?;
                println!("Shredded original {priv_path}");
            }
        }
        "list-my-keys" => {
            let ids = store.list_my_identities().map_err(|e| anyhow::anyhow!("{e}"))?;
            if ids.is_empty() {
                println!("(no own keys in keyring {})", db.display());
            } else {
                println!("{:<12} {:<12} {:<17} Fingerprint", "Handle", "Role", "Algorithm");
                println!("{}", "-".repeat(108));
                let mut handles: Vec<String> = Vec::new();
                for (h, r, a, rec) in ids {
                    println!("{h:<12} {r:<12} {a:<17} {}", hex::encode(rec.fingerprint));
                    if r == nkct::keyring::ROLE_SIGN_ED25519 {
                        handles.push(h);
                    }
                }
                // A composite identity is identified by its own fingerprint
                // over all three public keys, not by any one row's.
                for h in handles {
                    match store.get_tri_public(&h) {
                        Ok(Some(pk)) => println!(
                            "composite identity {h}: {}",
                            hex::encode(pk.fingerprint())
                        ),
                        Ok(None) => {}
                        Err(e) => println!("composite identity {h}: incomplete ({e})"),
                    }
                }
            }
        }
        "remove-my-key" => {
            let handle = args.keybundle_handle.as_deref().unwrap_or("me");
            if args.key_algo.as_deref() == Some(nkct::keyring::TRI_ID_ALGO) {
                let n = store
                    .remove_tri_identity(handle)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                println!(
                    "Removed {n} of 3 composite identity keys of {handle} from keyring {}",
                    db.display()
                );
                return Ok(());
            }
            let role = args.key_role.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "remove-my-key requires --key-role enc|sign|sign-ed25519|sign-slh \
                     (or --key-algo tri-id for a whole composite identity)"
                )
            })?;
            let algo = args.key_algo.as_deref().ok_or_else(|| {
                anyhow::anyhow!("remove-my-key requires --key-algo (see list-my-keys)")
            })?;
            if store
                .remove_my_identity(handle, role, algo)
                .map_err(|e| anyhow::anyhow!("{e}"))?
            {
                println!("Removed {handle}:{role}:{algo} from keyring {}", db.display());
            } else {
                println!("{handle}:{role}:{algo} was not in keyring {}", db.display());
            }
        }
        other => anyhow::bail!(
            "unknown --keyring-cmd {other:?}; expected one of add|list|remove|import|authorize|revoke|gen-my-key|import-my-key|list-my-keys|remove-my-key|migrate-id|accept-migration"
        ),
    }
    Ok(())
}

/// The my-identities slot role for a key: the classification's inferred role
/// when the algorithm implies one (ML-KEM→enc, ML-DSA→sign; `--key-role` may
/// restate but not contradict it), else the caller-supplied `--key-role`
/// (P-256 serves both, so it must be told). Shared by `import-my-key` and
/// `gen-my-key`.
fn resolve_my_key_role(
    inferred_role: Option<&'static str>,
    given: Option<&str>,
    algo: &str,
) -> anyhow::Result<&'static str> {
    match (inferred_role, given) {
        (Some(r), None) => Ok(r),
        (Some(r), Some(given)) if given == r => Ok(r),
        (Some(r), Some(given)) => anyhow::bail!(
            "--key-role {given} contradicts the key itself ({algo} is a {r} key)"
        ),
        (None, Some("enc")) => Ok("enc"),
        (None, Some("sign")) => Ok("sign"),
        (None, Some(other)) => anyhow::bail!("--key-role must be enc or sign, got {other}"),
        (None, None) => anyhow::bail!(
            "{algo} serves both roles — say which with --key-role enc|sign"
        ),
    }
}

/// Resolve the fingerprint for `keyring authorize|revoke`: from
/// `--keybundle-handle` (looked up in the contacts table) or an explicit
/// `--recipient-fingerprint <64-hex>`.
fn resolve_authz_fp(
    store: &nkct::keyring::KeyringStore,
    args: &Args,
) -> anyhow::Result<[u8; 32]> {
    if let Some(ref handle) = args.keybundle_handle {
        let entry = store
            .get(handle)
            .map_err(|e| anyhow::anyhow!("keyring lookup {handle:?}: {e}"))?
            .ok_or_else(|| anyhow::anyhow!("keyring has no contact {handle:?}"))?;
        // Grants are matched against the identity the peer authenticates
        // with. A v2 contact's pin is its composite fingerprint, which the v4
        // handshake presents when the peer runs with --tri-id. If the peer
        // still connects with its ML-DSA key, that key's fingerprint is a
        // separate grant (--recipient-fingerprint).
        if nkct::keybundle::bundle_version(&entry.bundle).ok()
            == Some(nkct::keybundle::BUNDLE_VERSION_TRI)
        {
            eprintln!(
                "note: {handle:?} is a composite (v2) identity: this applies to v4 handshakes \
                 where the peer uses --tri-id. A grant to its old ML-DSA fingerprint, if any, \
                 is separate (--recipient-fingerprint)."
            );
        }
        Ok(entry.fingerprint)
    } else if let Some(ref fp_hex) = args.recipient_fingerprint {
        parse_fingerprint_hex(fp_hex)
    } else {
        anyhow::bail!(
            "keyring authorize/revoke needs --keybundle-handle <name> or --recipient-fingerprint <64-hex>"
        )
    }
}

/// encryption public key(s) under its ML-DSA-65 signature, then print the owner
/// fingerprint senders pin out-of-band. Default-compiled (keybundle is a
/// default module).
/// The NKCS container version of a signature file, from its first six bytes.
/// `None` when it cannot be read or is not NKCS; the v1/v2 path then reports
/// the error as before.
fn signature_file_version(path: &str) -> Option<u16> {
    use std::io::Read as _;
    let mut head = [0u8; 6];
    std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    nkct::file_sig::container_version(&head)
}

fn single_input(args: &Args, op: &str) -> anyhow::Result<std::path::PathBuf> {
    match args.input_files.as_slice() {
        [one] => Ok(std::path::PathBuf::from(one)),
        _ => anyhow::bail!("{op} takes exactly one input file"),
    }
}

/// `--sign --sig-version 3`: sign with the keyring's composite identity.
fn run_sign_v3(args: &Args) -> anyhow::Result<()> {
    use nkct::keyring::{KeyringStore, TRI_ID_ALGO};
    let input = single_input(args, "--sign")?;
    let out = args
        .signature
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--sign requires --signature <output file>"))?;
    let identity = args.keybundle_handle.as_deref().unwrap_or("me");
    let db = keyring_db_path(args.keyring_db.as_deref(), args.key_dir.as_deref());
    let store =
        KeyringStore::open(&db).map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
    if store.get_tri_public(identity).map_err(|e| anyhow::anyhow!("{e}"))?.is_none() {
        anyhow::bail!(
            "keyring {} has no composite identity {identity:?} — create one with:\n  \
             nkct --keyring-cmd gen-my-key --key-algo {TRI_ID_ALGO} --keybundle-handle {identity}",
            db.display()
        );
    }
    // Hash first: a missing input fails before the passphrase prompt.
    let digest = nkct::file_sig::digest_file(&input)?;
    let pass = prompt_keyring_passphrase(identity)?;
    let sk = store
        .unlock_tri_identity(identity, &pass)
        .map_err(|e| anyhow::anyhow!("{identity}:{TRI_ID_ALGO}: {e}"))?;
    let sig = nkct::file_sig::sign(&sk, &digest)?;
    nkct::utils::secure_write(out, &sig, args.force)
        .map_err(|e| anyhow::anyhow!("write signature {out}: {e}"))?;
    println!(
        "Signed {} as {identity:?} (NKCS v3, composite {}) → {out}",
        input.display(),
        hex::encode(sk.public().fingerprint())
    );
    Ok(())
}

/// `--verify` of an NKCS v3 file: the signer must be the pinned composite
/// identity, and all three component signatures must verify.
fn run_verify_v3(args: &Args, sig_path: &str) -> anyhow::Result<()> {
    use std::io::Read as _;
    let input = single_input(args, "--verify")?;
    let pin: [u8; 32] = match (args.signer_fingerprint.as_deref(), args.signer.as_deref()) {
        (Some(hex), None) => parse_fingerprint_hex(hex)?,
        (None, Some(handle)) => {
            let db = keyring_db_path(args.keyring_db.as_deref(), args.key_dir.as_deref());
            let store = nkct::keyring::KeyringStore::open(&db)
                .map_err(|e| anyhow::anyhow!("open keyring {db:?}: {e}"))?;
            let entry = store
                .get(handle)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .ok_or_else(|| anyhow::anyhow!("keyring has no contact {handle:?}"))?;
            if nkct::keybundle::bundle_version(&entry.bundle).ok()
                != Some(nkct::keybundle::BUNDLE_VERSION_TRI)
            {
                anyhow::bail!(
                    "{handle:?} is pinned to an ML-DSA (v1) identity, which cannot make v3 \
                     signatures — add their v2 KeyBundle, or accept their migration statement"
                );
            }
            entry.fingerprint
        }
        (Some(_), Some(_)) => anyhow::bail!("give --signer-fingerprint or --signer, not both"),
        (None, None) => anyhow::bail!(
            "{sig_path} is an NKCS v3 signature: name the signer you trust with \
             --signer-fingerprint <64-hex> or --signer <keyring contact>"
        ),
    };
    // A v3 file is about 15 KB; read a bounded amount so a huge file named
    // as the signature cannot exhaust memory.
    let mut sig = Vec::new();
    std::fs::File::open(sig_path)
        .map_err(|e| anyhow::anyhow!("read {sig_path}: {e}"))?
        .take(64 * 1024)
        .read_to_end(&mut sig)
        .map_err(|e| anyhow::anyhow!("read {sig_path}: {e}"))?;
    let digest = nkct::file_sig::digest_file(&input)?;
    let signer = nkct::file_sig::verify(&sig, &digest, &pin)?;
    println!(
        "Signature verified successfully (NKCS v3, composite {}).",
        hex::encode(signer.fingerprint())
    );
    Ok(())
}

fn run_gen_keybundle(args: &Args, mode: CryptoMode) -> anyhow::Result<()> {
    use nkct::keybundle::{self, KEY_USAGE_ENC, KEY_USAGE_HYBRID};

    let key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
    let handle = args.keybundle_handle.as_deref().ok_or_else(|| {
        anyhow::anyhow!("--keybundle-handle <label> is required for --gen-keybundle")
    })?;
    let output = args.keybundle_output.as_deref().ok_or_else(|| {
        anyhow::anyhow!("--keybundle-output <file> is required for --gen-keybundle")
    })?;

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock is before the UNIX epoch: {e}"))?
        .as_secs();
    let expires_at = args
        .keybundle_expiry_secs
        .map(|s| created_at.saturating_add(s));

    if args.keybundle_version == 2 {
        // v2 is owned by the composite identity, which lives only in the
        // keyring (gen-my-key --key-algo tri-id writes no key files).
        if args.signing_privkey.is_some() {
            anyhow::bail!(
                "--keybundle-version 2 signs with the keyring's composite identity; \
                 drop --signing-privkey"
            );
        }
        let (owner, enc_keys) = keyring_bundle_keys_tri(
            args.keyring_db.as_deref(),
            &key_dir,
            handle,
            mode,
            args.kem_algo.as_deref(),
            None,
        )?;
        let keys: Vec<_> = enc_keys
            .into_iter()
            .map(|(usage, key)| (usage, key, created_at, expires_at))
            .collect();
        let bundle = keybundle::build_signed_tri(&owner, handle, created_at, &keys)
            .map_err(|e| anyhow::anyhow!("build keybundle: {e}"))?;
        nkct::utils::secure_write(output, &bundle, args.force)
            .map_err(|e| anyhow::anyhow!("write keybundle {output}: {e}"))?;
        println!(
            "Wrote signed KeyBundle v2 ({} key(s), handle {handle:?}) to {output}.\n\
             Share this composite fingerprint out-of-band so senders can pin your identity:\n  {}\n\
             Senders who pinned your v1 bundle can move their pin with a migration statement \
             (--keyring-cmd migrate-id).",
            keys.len(),
            hex::encode(owner.public().fingerprint())
        );
        return Ok(());
    }

    let (owner_sk, owner_pk, keys): (_, _, Vec<(u8, Vec<u8>, u64, Option<u64>)>) =
        match resolve_key_path(&key_dir, args.signing_privkey.clone()) {
            Some(signing_priv) => {
                // Owner ML-DSA identity: private key signs; public key is the
                // self-referential anchor and hashes to the fingerprint senders pin.
                let passphrase = nkct::utils::get_masked_passphrase()
                    .map_err(|e| anyhow::anyhow!("read signing key passphrase: {e}"))?;
                let owner_sk = load_raw_dsa_priv(&signing_priv, &passphrase)?;

                // The KeyBundle identity is ALWAYS the ML-DSA-65 single anchor,
                // independent of the encryption `--mode` (which only selects which enc
                // keys to bind). So `--signing-privkey` must be an ML-DSA-65 key (as
                // made by `--mode pqc` or `--mode hybrid` `--gen-sign-key`), never the
                // ecc-mode ECDSA key. The owner pub defaults to the signing key's
                // sibling file (`private_sign…` → `public_sign…`), so it matches
                // whatever identity was passed regardless of mode; override with
                // `--signing-pubkey`.
                let owner_pub_path = resolve_key_path(&key_dir, args.signing_pubkey.clone())
                    .unwrap_or_else(|| signing_priv.replacen("private_sign", "public_sign", 1));
                // "any": match calculate_fingerprint's unwrap so owner_pk is
                // byte-identical to the value the fingerprint hashes and
                // parse_and_verify re-derives.
                let owner_pk = load_raw_pqc_pub(&owner_pub_path, "any")?;

                let mut keys: Vec<(u8, Vec<u8>, u64, Option<u64>)> = Vec::new();
                match mode {
                    CryptoMode::PQC => {
                        let ek = load_mlkem_pub(
                            &format!("{key_dir}/public_enc_pqc.key"),
                            args.kem_algo.as_deref(),
                        )?;
                        keys.push((KEY_USAGE_ENC, ek, created_at, expires_at));
                    }
                    CryptoMode::ECC => {
                        let der = load_spki_der_pub(&format!("{key_dir}/public_enc_ecc.key"))?;
                        keys.push((KEY_USAGE_HYBRID, der, created_at, expires_at));
                    }
                    CryptoMode::Hybrid => {
                        let ek = load_mlkem_pub(
                            &format!("{key_dir}/public_enc_hybrid_mlkem.key"),
                            args.kem_algo.as_deref(),
                        )?;
                        keys.push((KEY_USAGE_ENC, ek, created_at, expires_at));
                        let der =
                            load_spki_der_pub(&format!("{key_dir}/public_enc_hybrid_ecdh.key"))?;
                        keys.push((KEY_USAGE_HYBRID, der, created_at, expires_at));
                    }
                    #[cfg(feature = "experimental-hqc")]
                    CryptoMode::Multi => {
                        let ek = load_mlkem_pub(
                            &format!("{key_dir}/public_enc_multi_mlkem.key"),
                            args.kem_algo.as_deref(),
                        )?;
                        keys.push((KEY_USAGE_ENC, ek, created_at, expires_at));
                        let der =
                            load_spki_der_pub(&format!("{key_dir}/public_enc_multi_ecdh.key"))?;
                        keys.push((KEY_USAGE_HYBRID, der, created_at, expires_at));
                        let path = format!("{key_dir}/public_enc_multi_hqc.key");
                        let pem = std::fs::read_to_string(&path)
                            .map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
                        let pk = nkct::hqc::public_from_pem(&pem)
                            .map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
                        keys.push((nkct::keybundle::KEY_USAGE_HQC, pk, created_at, expires_at));
                    }
                }
                (owner_sk, owner_pk, keys)
            }
            // No --signing-privkey: resolve identity AND enc keys from the
            // keyring my-identities table (every slot binding-checked).
            None => {
                let kb = keyring_bundle_keys(
                    args.keyring_db.as_deref(),
                    &key_dir,
                    handle,
                    mode,
                    args.kem_algo.as_deref(),
                    None,
                )?;
                let keys = kb
                    .enc_keys
                    .into_iter()
                    .map(|(usage, key)| (usage, key, created_at, expires_at))
                    .collect();
                (kb.owner_sk, kb.owner_pk, keys)
            }
        };

    // Sign under the fixed ML-DSA-65 anchor — same algorithm the loader and the
    // consumer's parse_and_verify use, so producer and verifier always agree.
    let bundle =
        keybundle::build_signed(KEYBUNDLE_IDENTITY_DSA, &owner_sk, &owner_pk, handle, created_at, &keys)
            .map_err(|e| anyhow::anyhow!("build keybundle: {e}"))?;
    nkct::utils::secure_write(output, &bundle, args.force)
        .map_err(|e| anyhow::anyhow!("write keybundle {output}: {e}"))?;

    use sha3::{Digest, Sha3_256};
    let fp = hex::encode(Sha3_256::digest(&owner_pk));
    println!(
        "Wrote signed KeyBundle ({} key(s), handle {handle:?}) to {output}.\n\
         Share this fingerprint out-of-band so senders can pin your identity:\n  {fp}",
        keys.len()
    );
    Ok(())
}

/// Build this identity's signed KeyBundle bytes in memory (the same content
/// `--gen-keybundle` writes) for `--copy-bundle` to send. Returns `(bytes, owner_fp)`.
/// `signing_priv: None` resolves everything from the keyring my-identities
/// table instead of key files (see `keyring_bundle_keys`).
fn build_keybundle_bytes(
    key_dir: &str,
    mode: CryptoMode,
    handle: &str,
    signing_priv: Option<&str>,
    signing_pub: Option<&str>,
    kem_algo: Option<&str>,
    keyring_db: Option<&str>,
    passphrase: Option<Zeroizing<String>>,
) -> anyhow::Result<(Vec<u8>, [u8; 32])> {
    use nkct::keybundle::{self, KEY_USAGE_ENC, KEY_USAGE_HYBRID};
    use sha3::{Digest, Sha3_256};

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow::anyhow!("system clock is before the UNIX epoch: {e}"))?
        .as_secs();

    let (owner_sk, owner_pk, keys): (_, _, Vec<(u8, Vec<u8>, u64, Option<u64>)>) =
        match signing_priv {
            Some(signing_priv) => {
                let passphrase = nkct::utils::get_masked_passphrase()
                    .map_err(|e| anyhow::anyhow!("read signing key passphrase: {e}"))?;
                let owner_sk = load_raw_dsa_priv(signing_priv, &passphrase)?;
                let owner_pub_path = signing_pub
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| signing_priv.replacen("private_sign", "public_sign", 1));
                let owner_pk = load_raw_pqc_pub(&owner_pub_path, "any")?;

                let mut keys: Vec<(u8, Vec<u8>, u64, Option<u64>)> = Vec::new();
                match mode {
                    CryptoMode::PQC => {
                        let ek =
                            load_mlkem_pub(&format!("{key_dir}/public_enc_pqc.key"), kem_algo)?;
                        keys.push((KEY_USAGE_ENC, ek, created_at, None));
                    }
                    CryptoMode::ECC => {
                        let der = load_spki_der_pub(&format!("{key_dir}/public_enc_ecc.key"))?;
                        keys.push((KEY_USAGE_HYBRID, der, created_at, None));
                    }
                    CryptoMode::Hybrid => {
                        let ek = load_mlkem_pub(
                            &format!("{key_dir}/public_enc_hybrid_mlkem.key"),
                            kem_algo,
                        )?;
                        keys.push((KEY_USAGE_ENC, ek, created_at, None));
                        let der =
                            load_spki_der_pub(&format!("{key_dir}/public_enc_hybrid_ecdh.key"))?;
                        keys.push((KEY_USAGE_HYBRID, der, created_at, None));
                    }
                    #[cfg(feature = "experimental-hqc")]
                    CryptoMode::Multi => {
                        anyhow::bail!("pairing does not carry --mode multi bundles yet")
                    }
                }
                (owner_sk, owner_pk, keys)
            }
            None => {
                let kb =
                    keyring_bundle_keys(keyring_db, key_dir, handle, mode, kem_algo, passphrase)?;
                let keys = kb
                    .enc_keys
                    .into_iter()
                    .map(|(usage, key)| (usage, key, created_at, None))
                    .collect();
                (kb.owner_sk, kb.owner_pk, keys)
            }
        };
    let bundle = keybundle::build_signed(KEYBUNDLE_IDENTITY_DSA, &owner_sk, &owner_pk, handle, created_at, &keys)
        .map_err(|e| anyhow::anyhow!("build keybundle: {e}"))?;
    let fp: [u8; 32] = Sha3_256::digest(&owner_pk).into();
    Ok((bundle, fp))
}

/// `--serve-pairing`: single-shot pairing server. Generate a one-time token +
/// deadline, print the ticket / token / fingerprint, and accept one client to
/// register (allowlist + `<key-dir>/received/<handle>.nkkb`).
async fn run_serve_pairing(mut config: CryptoConfig) -> anyhow::Result<()> {
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let token = nkct::pairing::generate_token();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    config.pairing_otp = Some(token.clone());
    config.pairing_deadline_secs = Some(now + 300);

    let endpoint =
        Arc::new(nkct::p2p::backend::iroh::IrohEndpoint::new(&config, false).await?);
    let mut processor = nkct::p2p::NetworkProcessor::new(
        config.clone(),
        endpoint,
        Arc::new(nkct::network::DefaultIOProvider),
    );
    processor.preload_allowlist().await?;

    eprintln!("[pairing] one-time token: {token}   (valid 5 minutes — give it to the client out-of-band)");
    processor
        .run_listen_once(
            move |ticket| {
                eprintln!("[pairing] server fingerprint: {}", hex::encode(ticket.pqc_sign_fp));
                println!("[pairing] ticket: {ticket}");
                // The suggested command uses `--token -`, not the literal OTP:
                // a token on argv is readable by any local user on the client's
                // host for the lifetime of the process, including while it sits
                // at the passphrase prompt before connecting. The token itself
                // was printed above for the operator to carry out-of-band.
                eprintln!(
                    "[pairing] client runs: nkct --copy-bundle --connect <ticket> \
                     --token - --signing-privkey <priv> --keybundle-handle <name> --key-dir <dir>"
                );
                eprintln!("[pairing]   (then paste the one-time token when prompted)");
            },
            || {},
        )
        .await?;
    Ok(())
}

/// `--copy-bundle`: build our KeyBundle and send it to a pairing server for
/// auto-registration. The server is pinned via the ticket's fingerprint.
async fn run_copy_bundle(mut config: CryptoConfig, mode: CryptoMode) -> anyhow::Result<()> {
    let handle = config
        .keybundle_handle
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--copy-bundle requires --keybundle-handle <name>"))?;
    let kem_algo = config.pqc_kem_algo_explicit.then_some(config.pqc_kem_algo.clone());
    let (bytes, fp) = if let Some(tri) = config.tri_identity.clone() {
        // --tri-id: the handshake presents the composite identity, so the
        // bundle is the v2 bundle of that same identity.
        let (owner, enc_keys) = keyring_bundle_keys_tri(
            config.keyring_db.as_deref(),
            &config.key_dir,
            &handle,
            mode,
            kem_algo.as_deref(),
            config.passphrase.clone(),
        )?;
        let fp = owner.public().fingerprint();
        if fp != tri.0.public().fingerprint() {
            anyhow::bail!(
                "--copy-bundle --tri-id: the bundle identity for {handle:?} is not the P2P \
                 composite identity; use the same --keybundle-handle for both"
            );
        }
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let keys: Vec<_> = enc_keys
            .into_iter()
            .map(|(usage, key)| (usage, key, created_at, None))
            .collect();
        let bytes = nkct::keybundle::build_signed_tri(&owner, &handle, created_at, &keys)
            .map_err(|e| anyhow::anyhow!("build keybundle: {e}"))?;
        (bytes, fp)
    } else {
        build_keybundle_bytes(
            &config.key_dir,
            mode,
            &handle,
            config.signing_privkey.as_deref(),
            config.signing_pubkey.as_deref(),
            kem_algo.as_deref(),
            config.keyring_db.as_deref(),
            config.passphrase.clone(),
        )?
    };
    eprintln!(
        "[copy-bundle] sending KeyBundle (handle {handle:?}, fingerprint {})",
        &hex::encode(fp)[..16]
    );
    config.pairing_bundle_bytes = Some(bytes);
    nkct::network::NetworkProcessor::connect(&config).await?;
    Ok(())
}

/// The identity that signs prekeys and the recipient bundle, owned.
#[cfg(feature = "mls")]
enum PrekeySignerOwned {
    MlDsa(Zeroizing<Vec<u8>>),
    Composite(nkct::composite_sig::TriSecretKey),
}

#[cfg(feature = "mls")]
impl PrekeySignerOwned {
    fn as_signer(&self) -> nkct::prekey::PrekeySigner<'_> {
        match self {
            Self::MlDsa(sk) => nkct::prekey::PrekeySigner::MlDsa(sk),
            Self::Composite(sk) => nkct::prekey::PrekeySigner::Composite(sk),
        }
    }
}

/// The prekey signing identity: the keyring's composite identity with
/// `--tri-id` (prekeys get Online composite signatures, the bundle is v2),
/// else the ML-DSA-65 key file `--signing-privkey` as before.
#[cfg(feature = "mls")]
fn load_prekey_signer(
    args: &Args,
    passphrase: &Zeroizing<String>,
    what: &str,
) -> anyhow::Result<PrekeySignerOwned> {
    if args.tri_id {
        let mut config = nkct::config::CryptoConfig::default();
        config.key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
        let mut pass = Some(passphrase.clone());
        load_tri_identity_for_p2p(
            args.keyring_db.as_deref(),
            args.keybundle_handle.as_deref(),
            &mut config,
            &mut pass,
        )?;
        let shared = config.tri_identity.expect("loaded above");
        let sk = std::sync::Arc::try_unwrap(shared.0)
            .map_err(|_| anyhow::anyhow!("composite identity is shared"))?;
        return Ok(PrekeySignerOwned::Composite(sk));
    }
    let path = args
        .signing_privkey
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--signing-privkey (or --tri-id) is required for {what}"))?;
    Ok(PrekeySignerOwned::MlDsa(load_raw_dsa_priv(path, passphrase)?))
}

/// One-Time Prekey maintenance (PQFS_DESIGN.md phase 1): `generate`,
/// `list`, `revoke`. Purely local — no network endpoint needed. The
/// prekey private keys live in their own SQLCipher DB, unlocked by the
/// same PQC at-rest DEK mechanism as the MLS storage.
#[cfg(feature = "mls")]
async fn run_prekey_command(args: Args) -> anyhow::Result<()> {
    use nkct::group::cli::default_storage_path;
    use nkct::group::{resolve_dek, AtRestPaths};
    use nkct::prekey::{self, PrekeyStore};
    use std::path::PathBuf;

    let cmd = args.prekey_cmd.as_deref().unwrap();

    // `seal` is the sender side: it needs no prekey store (no store
    // passphrase), only the recipient bundle and a transport endpoint.
    // Handle it before any store/passphrase work.
    if cmd == "seal" {
        return run_prekey_seal(args).await;
    }

    let store_path: PathBuf = match args.prekey_storage.as_deref() {
        Some(p) => PathBuf::from(p),
        None => default_storage_path()?.with_file_name("prekeys.db"),
    };
    // The persistent node key lives beside the store unless overridden, so a
    // recipient keeps the same inbox NodeId across publish / recv runs.
    let node_key_path: PathBuf = match args.node_key.as_deref() {
        Some(p) => PathBuf::from(p),
        None => store_path.with_file_name("node.key"),
    };

    // The at-rest passphrase unlocks the hybrid key that wraps the DEK
    // protecting the prekey store. `beside_db` keeps a dedicated
    // `prekeys.db.at-rest.key` so it never races the shared `at-rest.key`
    // groups.db uses in the same directory.
    let passphrase = nkct::utils::get_masked_passphrase()
        .map_err(|e| anyhow::anyhow!("read prekey storage passphrase: {e}"))?;
    let at_rest_paths = AtRestPaths::beside_db(&store_path);
    let dek = resolve_dek(&at_rest_paths, &passphrase)
        .map_err(|e| anyhow::anyhow!("resolve prekey at-rest DEK: {e}"))?;
    let store = PrekeyStore::open(&store_path, &dek)
        .map_err(|e| anyhow::anyhow!("open prekey store {store_path:?}: {e}"))?;

    match cmd {
        "generate" => {
            let count = args.prekey_count;
            // A sane upper bound: a huge count would over-allocate and is
            // never operationally useful (each prekey is ~4.5 KB). Reject
            // rather than risk an OOM on a fat-fingered argument.
            const MAX_PREKEY_BATCH: u32 = 100_000;
            if count == 0 || count > MAX_PREKEY_BATCH {
                anyhow::bail!("--prekey-count must be between 1 and {MAX_PREKEY_BATCH}");
            }
            // The at-rest passphrase doubles as the signing-key passphrase,
            // matching this tool's single-secret (NK_PASSPHRASE) convention.
            // An unencrypted key ignores it; a key under a *different*
            // passphrase fails loudly at decrypt rather than silently.
            let signer = load_prekey_signer(&args, &passphrase, "prekey generate")?;
            store.check_signer_kind(signer.as_signer().kind())?;
            // Reserve ids from the persistent monotonic counter so a batch
            // never reuses an id, even after the pool was fully drained.
            let start_id = store.reserve_ids(count)?;
            // Prekeys follow the level of the store's static key.
            let kem = store.static_kem()?.unwrap_or(prekey::PqfsKem::XWing768);
            let batch = prekey::generate_with_kem(count, start_id, &signer.as_signer(), kem)?;
            let mut bundle = Vec::new();
            for g in &batch {
                store.insert(g.signed.prekey_id, g.xwing_priv.as_ref())?;
                bundle.extend_from_slice(&g.signed.to_bytes());
            }
            let last = start_id + count - 1;
            match args.prekey_output.as_deref() {
                Some(out) => {
                    std::fs::write(out, &bundle)
                        .map_err(|e| anyhow::anyhow!("write prekey bundle {out}: {e}"))?;
                    println!(
                        "Generated {count} prekeys (ids {start_id}..={last}); stored privates and wrote signed bundle to {out}."
                    );
                }
                None => println!(
                    "Generated {count} prekeys (ids {start_id}..={last}); stored privates. Pass --prekey-output to write the signed public bundle for upload."
                ),
            }
            println!("Pool now holds {} unused prekey(s).", store.count()?);
        }
        "list" => {
            let ids = store.list_ids()?;
            println!("{} unused prekey(s).", ids.len());
            if !ids.is_empty() {
                let preview: Vec<String> = ids.iter().take(20).map(|i| i.to_string()).collect();
                let more = if ids.len() > 20 {
                    format!(" … (+{} more)", ids.len() - 20)
                } else {
                    String::new()
                };
                println!("ids: {}{}", preview.join(", "), more);
            }
        }
        "revoke" => {
            if args.prekey_all {
                let n = store.delete_all()?;
                println!("Revoked all {n} prekey(s).");
            } else {
                let id = args.prekey_id.ok_or_else(|| {
                    anyhow::anyhow!("--prekey-id <N> or --prekey-all is required for revoke")
                })?;
                if store.delete(id)? {
                    println!("Revoked prekey {id}.");
                } else {
                    println!("No prekey with id {id}.");
                }
            }
        }
        "init-identity" => {
            run_prekey_init_identity(&args, &store, &node_key_path, &passphrase).await?;
        }
        "publish" => {
            run_prekey_publish(&args, &store, &node_key_path, &passphrase).await?;
        }
        "maintain" => {
            run_prekey_maintain(&args, &store, &node_key_path, &passphrase).await?;
        }
        "recv" => {
            run_prekey_recv(&args, &store, &node_key_path).await?;
        }
        other => anyhow::bail!(
            "unknown --prekey-cmd {other:?}; expected one of \
             generate, list, revoke, init-identity, publish, maintain, seal, recv"
        ),
    }
    Ok(())
}

/// Build an iroh endpoint for the asynchronous prekey commands, pinned to a
/// persistent node key so our NodeId (= inbox slot) is stable across runs.
#[cfg(feature = "mls")]
async fn build_prekey_endpoint(
    args: &Args,
    node_key_path: &std::path::Path,
) -> anyhow::Result<std::sync::Arc<dyn nkct::p2p::P2pEndpoint>> {
    use nkct::config::{CryptoConfig, TransportKind};
    use nkct::p2p::P2pEndpoint;
    use std::sync::Arc;
    if args.transport != TransportKind::Iroh {
        anyhow::bail!("prekey async commands require --transport iroh");
    }
    let mut cfg = CryptoConfig::default();
    cfg.transport = args.transport;
    cfg.no_relay = args.no_relay;
    cfg.relay_url = args.relay_url.clone();
    cfg.discovery = args.discovery;
    cfg.node_key_path = Some(node_key_path.to_path_buf());
    let ep = nkct::p2p::backend::iroh::IrohEndpoint::new(&cfg, false).await?;
    Ok(Arc::new(ep) as Arc<dyn P2pEndpoint>)
}

/// Parse the inbox Delivery Service address from `--inbox-url`.
#[cfg(feature = "mls")]
fn require_inbox_addr(args: &Args) -> anyhow::Result<nkct::p2p::PeerAddr> {
    use nkct::ticket::Ticket;
    let url = args
        .inbox_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--inbox-url <ticket> is required for this command"))?;
    let ticket: Ticket = url
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid --inbox-url ticket: {e}"))?;
    Ok(ticket.peer_addr())
}

#[cfg(feature = "mls")]
fn fs_profile(args: &Args) -> nkct::one_shot::FsProfile {
    if args.strict_pqfs {
        nkct::one_shot::FsProfile::StrictPqFs
    } else {
        nkct::one_shot::FsProfile::DefaultFallback
    }
}

/// `init-identity`: one-time recipient setup. Generates the long-term static
/// X-Wing key, stocks an initial prekey batch, publishes the signed bundle to
/// the inbox, and writes a signed recipient bundle for senders to use.
#[cfg(feature = "mls")]
async fn run_prekey_init_identity(
    args: &Args,
    store: &nkct::prekey::PrekeyStore,
    node_key_path: &std::path::Path,
    passphrase: &zeroize::Zeroizing<String>,
) -> anyhow::Result<()> {
    use nkct::network::inbox;
    use nkct::one_shot::{generate_and_store, RecipientBundle};

    let output = args
        .prekey_output
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--prekey-output <file> is required for init-identity"))?;
    let inbox_url = args
        .inbox_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--inbox-url <ticket> is required for init-identity"))?;

    if store.load_identity()?.is_some() {
        anyhow::bail!(
            "this store already holds a static identity; \
             rotating it would orphan existing bundles — start a fresh store to re-init"
        );
    }
    let count = args.prekey_count;
    const MAX_PREKEY_BATCH: u32 = 100_000;
    if count == 0 || count > MAX_PREKEY_BATCH {
        anyhow::bail!("--prekey-count must be between 1 and {MAX_PREKEY_BATCH}");
    }
    let signer = load_prekey_signer(args, passphrase, "this prekey command")?;

    // Generate + persist the long-term static key. With the composite
    // identity it is ML-KEM-1024 (bundle v2 suite 0x02); the ML-DSA identity
    // bundle (v1) carries only an X-Wing key, so it stays X-Wing.
    let kem = match &signer {
        PrekeySignerOwned::Composite(_) => nkct::prekey::PqfsKem::MlKem1024,
        PrekeySignerOwned::MlDsa(_) => nkct::prekey::PqfsKem::XWing768,
    };
    // Record the signer kind on the still-empty store first: once the static
    // key exists, a store without a record is taken to be a pre-composite
    // (ML-DSA) store, and a composite signer would be refused.
    store.check_signer_kind(signer.as_signer().kind())?;
    let static_pk = store.generate_identity_with(kem)?;

    // Endpoint first (it mints/loads the persistent node key → our NodeId).
    let endpoint = build_prekey_endpoint(args, node_key_path).await?;
    let inbox_addr = require_inbox_addr(args)?;
    let node_id = endpoint.local_id().to_bytes();

    // Stock and publish the initial prekey batch.
    let bundle = generate_and_store(store, &signer.as_signer(), count)?;
    inbox::publish_prekeys(endpoint.as_ref(), &inbox_addr, &bundle).await?;

    // Write the signed recipient bundle senders will consume.
    let signed = match &signer {
        PrekeySignerOwned::MlDsa(sk) => RecipientBundle::build_signed(sk, &static_pk, node_id, inbox_url)?,
        PrekeySignerOwned::Composite(sk) => {
            RecipientBundle::build_signed_tri(sk, &static_pk, node_id, inbox_url)?
        }
    };
    std::fs::write(output, &signed)
        .map_err(|e| anyhow::anyhow!("write recipient bundle {output}: {e}"))?;

    let parsed = RecipientBundle::parse_and_verify(&signed)?;
    println!(
        "Initialized recipient identity and published {count} prekey(s).\n\
         Wrote signed bundle to {output}.\n\
         Share this fingerprint out-of-band so senders can pin your identity:\n  {}",
        parsed.fingerprint()
    );
    Ok(())
}

/// `publish`: replenish the prekey pool — generate a fresh batch and PUBLISH
/// it to our inbox slot. Requires an existing identity (run `init-identity`).
#[cfg(feature = "mls")]
async fn run_prekey_publish(
    args: &Args,
    store: &nkct::prekey::PrekeyStore,
    node_key_path: &std::path::Path,
    passphrase: &zeroize::Zeroizing<String>,
) -> anyhow::Result<()> {
    use nkct::network::inbox;
    use nkct::one_shot::generate_and_store;

    if store.load_identity()?.is_none() {
        anyhow::bail!("no identity in this store; run `--prekey-cmd init-identity` first");
    }
    let count = args.prekey_count;
    const MAX_PREKEY_BATCH: u32 = 100_000;
    if count == 0 || count > MAX_PREKEY_BATCH {
        anyhow::bail!("--prekey-count must be between 1 and {MAX_PREKEY_BATCH}");
    }
    let signer = load_prekey_signer(args, passphrase, "this prekey command")?;

    let endpoint = build_prekey_endpoint(args, node_key_path).await?;
    let inbox_addr = require_inbox_addr(args)?;
    let bundle = generate_and_store(store, &signer.as_signer(), count)?;
    inbox::publish_prekeys(endpoint.as_ref(), &inbox_addr, &bundle).await?;
    println!(
        "Published {count} prekey(s); pool now holds {} unused.",
        store.count()?
    );
    Ok(())
}

/// `maintain`: auto-replenish. Ask the inbox how many of our prekeys remain
/// and top the pool back up to `--prekey-count` (the target), generating and
/// PUBLISHing only the deficit. One-shot — run it from a timer/cron for
/// hands-off replenishment. Requires an existing identity (`init-identity`).
#[cfg(feature = "mls")]
async fn run_prekey_maintain(
    args: &Args,
    store: &nkct::prekey::PrekeyStore,
    node_key_path: &std::path::Path,
    passphrase: &zeroize::Zeroizing<String>,
) -> anyhow::Result<()> {
    use nkct::network::inbox::MAX_PREKEYS_STORED;
    use nkct::one_shot::replenish_to_target;

    if store.load_identity()?.is_none() {
        anyhow::bail!("no identity in this store; run `--prekey-cmd init-identity` first");
    }
    let target = args.prekey_count;
    if target == 0 || target as u64 > MAX_PREKEYS_STORED {
        anyhow::bail!(
            "--prekey-count (the maintain target) must be between 1 and {MAX_PREKEYS_STORED}"
        );
    }
    let signer = load_prekey_signer(args, passphrase, "this prekey command")?;

    let endpoint = build_prekey_endpoint(args, node_key_path).await?;
    let inbox_addr = require_inbox_addr(args)?;
    let report =
        replenish_to_target(endpoint.as_ref(), &inbox_addr, store, &signer.as_signer(), target).await?;
    if report.published == 0 {
        println!(
            "Pool already at target: server holds {} prekey(s) (target {}); nothing to do.",
            report.server_before, report.target
        );
    } else {
        println!(
            "Replenished: server had {}, published {} → target {}.",
            report.server_before, report.published, report.target
        );
    }
    Ok(())
}

/// `recv`: poll the inbox and decrypt every envelope addressed to us, writing
/// each plaintext to `<output>.<n>`. Requires an existing identity.
#[cfg(feature = "mls")]
async fn run_prekey_recv(
    args: &Args,
    store: &nkct::prekey::PrekeyStore,
    node_key_path: &std::path::Path,
) -> anyhow::Result<()> {
    use nkct::one_shot::receive;

    let (static_sk, static_pk) = store
        .load_identity()?
        .ok_or_else(|| anyhow::anyhow!("no identity in this store; run `--prekey-cmd init-identity` first"))?;
    let out_base = args
        .output_file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--output-file <prefix> is required for recv"))?;

    let endpoint = build_prekey_endpoint(args, node_key_path).await?;
    let inbox_addr = require_inbox_addr(args)?;
    let profile = fs_profile(args);

    let since = store.inbox_cursor()?;
    let (cursor, received) =
        receive(endpoint.as_ref(), &inbox_addr, &static_sk, &static_pk, store, since, profile)
            .await?;
    store.set_inbox_cursor(cursor)?;

    let mut ok = 0usize;
    let mut failed = 0usize;
    for (i, item) in received.iter().enumerate() {
        match &item.result {
            Ok(plaintext) => {
                // Name by batch cursor + index, not by index alone: the cursor
                // advances every run, so a later `recv` writing its own
                // envelope 0 cannot clobber a previous run's `<out>.0`. Within
                // one batch the cursor is constant, so `i` disambiguates.
                // Re-running after a crash part-way through this loop does not
                // rewrite the batch: every envelope in it was already opened,
                // and `open` refuses a second open of the same envelope — its
                // one-time prekey is gone, or, for static-only, its digest is
                // in the store's seen cache. The files written before the
                // crash therefore stay, and the rest are lost rather than
                // silently reproduced.
                let path = format!("{out_base}.{cursor}.{i}");
                write_plaintext_private(&path, plaintext.as_slice())?;
                println!("Decrypted envelope {i} → {path} ({} bytes)", plaintext.len());
                ok += 1;
            }
            Err(e) => {
                eprintln!("[recv] envelope {i} skipped: {e}");
                failed += 1;
            }
        }
    }
    println!("recv complete: {ok} decrypted, {failed} skipped (cursor now {cursor}).");
    Ok(())
}

/// Write decrypted plaintext owner-only (0600 on unix), refusing to write
/// *through* a symlink. On unix the open carries `O_NOFOLLOW`, so if the
/// final path component is a symlink the open fails atomically — closing the
/// check-then-open TOCTOU window a separate `symlink_metadata` test would
/// leave. A plain regular file is still overwritten (so re-running `recv`
/// stays idempotent), and `set_permissions` forces 0600 even on that
/// overwrite path, where `mode()` (create-only) would not apply.
#[cfg(feature = "mls")]
fn write_plaintext_private(path: &str, bytes: &[u8]) -> anyhow::Result<()> {
    // Owner-only + never-follow-a-link, on unix (0600 + O_NOFOLLOW) and
    // windows (owner-only DACL + reparse-point refusal) alike; overwriting an
    // existing regular file re-locks its permissions.
    nkct::secure_fs::write_owner_only_replace(std::path::Path::new(path), bytes)
        .map_err(|e| anyhow::anyhow!("write output {path}: {e}"))
}

/// `seal`: sender side. Verify a recipient bundle (optionally pinning its
/// fingerprint), then fetch a prekey, seal the input file, and deposit the
/// envelope into the recipient's inbox slot.
#[cfg(feature = "mls")]
async fn run_prekey_seal(args: Args) -> anyhow::Result<()> {
    use nkct::one_shot::{seal_and_deposit, RecipientBundle};
    use std::path::PathBuf;

    let bundle_path = args
        .recipient_bundle
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--recipient-bundle <file> is required for seal"))?;
    if args.input_files.len() != 1 {
        anyhow::bail!("seal takes exactly one input file (the plaintext to send)");
    }
    let input = &args.input_files[0];

    let bundle_bytes = std::fs::read(bundle_path)
        .map_err(|e| anyhow::anyhow!("read recipient bundle {bundle_path}: {e}"))?;
    let bundle = RecipientBundle::parse_and_verify(&bundle_bytes)
        .map_err(|e| anyhow::anyhow!("recipient bundle rejected: {e}"))?;

    // Identity pinning: the self-signature only proves the bundle is
    // internally consistent. Compare the fingerprint against the trusted,
    // out-of-band value when supplied; otherwise show it and proceed (TOFU).
    let got = bundle.fingerprint();
    match args.recipient_fingerprint.as_deref() {
        Some(want) => {
            let want = want.trim().to_ascii_lowercase();
            if want != got {
                anyhow::bail!(
                    "recipient fingerprint mismatch:\n  bundle:   {got}\n  expected: {want}\n\
                     refusing to send — the bundle is not the identity you pinned"
                );
            }
            eprintln!("[seal] recipient fingerprint verified: {got}");
        }
        None => {
            eprintln!(
                "[seal] WARNING: sending without --recipient-fingerprint. Verify this \
                 fingerprint out-of-band before trusting it:\n  {got}"
            );
        }
    }

    let payload = std::fs::read(input)
        .map_err(|e| anyhow::anyhow!("read input {input}: {e}"))?;

    let node_key_path: PathBuf = match args.node_key.as_deref() {
        Some(p) => PathBuf::from(p),
        None => nkct::group::cli::default_storage_path()?.with_file_name("node.key"),
    };
    let endpoint = build_prekey_endpoint(&args, &node_key_path).await?;
    let profile = fs_profile(&args);

    let sealed = seal_and_deposit(endpoint.as_ref(), &bundle, &payload, profile).await?;
    if sealed.mode == nkct::prekey::MODE_FULL {
        println!("Sealed with full PQ-FS and deposited to recipient inbox.");
    } else {
        println!(
            "Sealed STATIC-ONLY (no post-quantum forward secrecy — prekey pool depleted \
             or throttled) and deposited to recipient inbox."
        );
    }
    Ok(())
}

#[cfg(feature = "mls")]
async fn run_mls_command(args: Args) -> anyhow::Result<()> {
    use nkct::config::CryptoConfig;
    use nkct::group::cli::{self, MlsCommand};
    use nkct::group::{open_at_rest_storage, AtRestPaths, GroupChatProcessor, GroupId};
    use nkct::p2p::P2pEndpoint;
    use nkct::ticket::Ticket;
    use std::path::PathBuf;
    use std::str::FromStr;
    use std::sync::Arc;

    // --- helpers --------------------------------------------------------
    let require = |opt: &Option<String>, name: &str| -> anyhow::Result<String> {
        opt.clone()
            .ok_or_else(|| anyhow::anyhow!("--{name} is required for this --mls-cmd"))
    };
    let parse_group_id = |hex: &str| -> anyhow::Result<GroupId> {
        let bytes = hex::decode(hex)
            .map_err(|e| anyhow::anyhow!("invalid --mls-group-id hex: {e}"))?;
        if bytes.len() != 32 {
            anyhow::bail!("--mls-group-id must be 32 bytes (64 hex chars), got {}", bytes.len());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(GroupId::new(arr))
    };
    let parse_tickets = |raws: &[String]| -> anyhow::Result<Vec<Ticket>> {
        raws.iter()
            .map(|s| Ticket::from_str(s).map_err(|e| anyhow::anyhow!("invalid ticket: {e}")))
            .collect()
    };

    // --- build the typed command ---------------------------------------
    let cmd_name = args.mls_cmd.as_deref().unwrap();

    // `rekey` is a purely local maintenance op on the at-rest files — it
    // needs neither the network endpoint nor a GroupChatProcessor, so
    // handle it before any of that is built and return early.
    if cmd_name == "rekey" {
        use nkct::group::{rotate_dek, AtRestPaths};
        let storage_path: PathBuf = match args.mls_storage {
            Some(p) => PathBuf::from(p),
            None => cli::default_storage_path()?,
        };
        let passphrase = nkct::utils::get_masked_passphrase()
            .map_err(|e| anyhow::anyhow!("read MLS storage passphrase: {e}"))?;
        let at_rest_paths = AtRestPaths::from_db_path(&storage_path);
        rotate_dek(&at_rest_paths, &passphrase)
            .map_err(|e| anyhow::anyhow!("rekey MLS storage at {storage_path:?}: {e}"))?;
        println!("Rotated at-rest DEK for {storage_path:?} (groups.db re-encrypted, KEK re-wrapped).");
        return Ok(());
    }

    let cmd = match cmd_name {
        "create-group" => MlsCommand::CreateGroup {
            name: require(&args.mls_name, "mls-name")?,
        },
        "list-groups" => MlsCommand::ListGroups,
        "list-members" => MlsCommand::ListMembers {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
        },
        "project-policy" => MlsCommand::ProjectPolicy {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            template: args.mls_policy_template.clone().unwrap_or_default(),
        },
        "export-key-package" => MlsCommand::ExportKeyPackage {
            output: PathBuf::from(require(&args.mls_output, "mls-output")?),
        },
        "add-member" => {
            let tickets = parse_tickets(&args.mls_recipient_ticket)?;
            let recipient = tickets
                .first()
                .ok_or_else(|| anyhow::anyhow!("--mls-recipient-ticket is required"))?
                .clone();
            let existing = parse_tickets(&args.mls_existing_member_ticket)?;
            MlsCommand::AddMember {
                group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
                key_package_file: PathBuf::from(require(&args.mls_key_package, "mls-key-package")?),
                recipient_ticket: recipient,
                existing_member_tickets: existing,
            }
        }
        "remove-member" => MlsCommand::RemoveMember {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            index: args
                .mls_index
                .ok_or_else(|| anyhow::anyhow!("--mls-index is required for remove-member"))?,
            recipient_tickets: parse_tickets(&args.mls_recipient_ticket)?,
        },
        "accept-one" => MlsCommand::AcceptOne,
        "listen" => {
            let group_id = match args.mls_group_id.as_deref() {
                Some(hex) => Some(parse_group_id(hex)?),
                None => None,
            };
            MlsCommand::Listen {
                group_id,
                recipient_tickets: parse_tickets(&args.mls_recipient_ticket)?,
                recv_dir: args
                    .mls_recv_dir
                    .as_deref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(".")),
            }
        }
        "send" => MlsCommand::Send {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            body: require(&args.mls_body, "mls-body")?,
            recipient_tickets: parse_tickets(&args.mls_recipient_ticket)?,
        },
        "send-file" => MlsCommand::SendFile {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            path: PathBuf::from(require(&args.mls_file, "mls-file")?),
            recipient_tickets: parse_tickets(&args.mls_recipient_ticket)?,
        },
        "chat-group" => MlsCommand::ChatGroup {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            recipient_tickets: parse_tickets(&args.mls_recipient_ticket)?,
        },
        "print-local-address" => MlsCommand::PrintLocalAddress,
        "resync" => MlsCommand::Resync {
            group_id: parse_group_id(&require(&args.mls_group_id, "mls-group-id")?)?,
            // Optional, and at most one — `group::cli::run` refuses a longer
            // list for this subcommand and says why. With no ticket the group's
            // remembered member addresses are asked instead, and all of them
            // are. The flag itself stays a `Vec`; the restriction is `resync`'s.
            peer_tickets: parse_tickets(&args.mls_recipient_ticket)?,
        },
        other => anyhow::bail!(
            "unknown --mls-cmd {other:?}; expected one of \
             create-group, list-groups, list-members, export-key-package, \
             add-member, remove-member, accept-one, listen, send, send-file, \
             chat-group, print-local-address, resync, rekey"
        ),
    };

    // --- open storage + build endpoint ---------------------------------
    let storage_path: PathBuf = match args.mls_storage {
        Some(p) => PathBuf::from(p),
        None => cli::default_storage_path()?,
    };
    // The MLS sqlite DB is SQLCipher-encrypted with a 256-bit DEK that
    // is itself wrapped by an X25519+ML-KEM-768 hybrid KEM (at-rest PQC
    // layer — see `group::at_rest` and SECURITY_PROFILE.md §7.3). The
    // passphrase decrypts the hybrid private key file (`at-rest.key`);
    // from there the DEK is recovered via HPKE open against the KEK
    // file (`groups.db.kek`).
    let mls_passphrase = nkct::utils::get_masked_passphrase()
        .map_err(|e| anyhow::anyhow!("read MLS storage passphrase: {e}"))?;
    let at_rest_paths = AtRestPaths::from_db_path(&storage_path);
    let storage = open_at_rest_storage(&at_rest_paths, &mls_passphrase)
        .map_err(|e| anyhow::anyhow!("open MLS storage at {storage_path:?}: {e}"))?;

    // Build a CryptoConfig with just the transport-relevant bits.
    let mut transport_config = CryptoConfig::default();
    transport_config.transport = args.transport;
    transport_config.no_relay = args.no_relay;
    transport_config.relay_url = args.relay_url;
    transport_config.discovery = args.discovery;
    // Persist the transport node key beside the group store (unless overridden)
    // so this member keeps a STABLE transport NodeId across MLS subcommands.
    // Without this the endpoint mints an ephemeral key per process, so the
    // NodeId embedded in an exported KeyPackage / credential would not match the
    // NodeId a later `listen`/`send` runs under — breaking Welcome delivery, the
    // member address book, and roster→PeerId resolution. Mirrors the prekey path.
    transport_config.node_key_path = Some(match args.node_key.as_deref() {
        Some(p) => PathBuf::from(p),
        None => storage_path.with_file_name("node.key"),
    });

    let endpoint: Arc<dyn P2pEndpoint> = match transport_config.transport {
        nkct::config::TransportKind::Iroh => Arc::new(
            nkct::p2p::backend::iroh::IrohEndpoint::new(&transport_config, false)
                .await?,
        ),
    };

    let key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
    let signing_key_path = resolve_key_path(&key_dir, args.signing_privkey.clone());
    let mut transport_dsa_priv = None;
    if args.tri_id {
        // The composite ID replaces the ML-DSA-65 key as the transport
        // identity the credential binds; no --signing-privkey is read.
    } else if let Some(signing_path) = &signing_key_path {
        if std::path::Path::new(signing_path).exists() {
            let mut dsa_passphrase = zeroize::Zeroizing::new(String::new());
            if nkct::utils::private_key_file_is_encrypted(signing_path) {
                dsa_passphrase = nkct::utils::get_masked_passphrase()
                    .map_err(|e| anyhow::anyhow!("read signing key passphrase: {e}"))?;
            }
            // Keep the secret in Zeroizing end-to-end (no plain-Vec copy that
            // would linger un-wiped in freed heap).
            transport_dsa_priv = Some(load_raw_dsa_priv(signing_path, &dsa_passphrase)?);
        }
    }

    let transport = mls_transport_key(
        args.tri_id,
        args.keyring_db.as_deref(),
        args.keybundle_handle.as_deref(),
        &key_dir,
        transport_dsa_priv,
    )?;
    let mut processor = GroupChatProcessor::new_with_transport(
        &args.mls_display_name,
        endpoint.clone(),
        storage,
        transport,
    )
    .map_err(|e| anyhow::anyhow!("build GroupChatProcessor: {e}"))?;
    if let Some(url) = &args.inbox_url {
        let ticket: Ticket = url
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid --inbox-url ticket: {e}"))?;
        let inbox_addr = ticket.peer_addr();
        // Anti-rollback phase 3: when rollback protection is enabled, report
        // our current at-rest epoch to the (semi-trusted) inbox server. A
        // regression flagged here is an online cross-device hint that local
        // storage was rolled back. Advisory only — warn, never block — since
        // the server could equally lie; the local counter is authoritative.
        match nkct::group::current_rollback_epoch(&at_rest_paths) {
            Ok(Some(epoch)) => {
                match nkct::network::inbox::checkpoint(
                    endpoint.as_ref(),
                    &inbox_addr,
                    epoch,
                )
                .await
                {
                    Ok(nkct::network::inbox::CheckpointStatus::RollbackSuspected) => {
                        eprintln!(
                            "[at-rest] WARNING: inbox checkpoint reports a newer epoch than our \
                             local {epoch} — local storage may have been rolled back to an older \
                             snapshot. Verify before trusting this state."
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("[at-rest] inbox checkpoint skipped: {e}"),
                }
            }
            Ok(None) => {} // rollback policy off — nothing to report
            Err(e) => eprintln!("[at-rest] could not read rollback epoch: {e}"),
        }
        processor.set_inbox(Some(inbox_addr));
    }
    let processor = processor;
    let result = cli::run(cmd, processor).await;
    // Graceful-shutdown linger. Only required for one-shot commands
    // that opened OUTBOUND QUIC streams (add-member, remove-member,
    // send): iroh's `SendStream::shutdown` only ACK's the FIN at the
    // QUIC layer, not at the application layer. If we exit immediately,
    // `Endpoint::drop` resets the connection and the peer can see a
    // spurious "connection lost" before its stream-read finishes
    // draining. The per-frame ACK byte in `send_mls_message` already
    // confirms application-layer delivery, but the QUIC FIN still
    // needs an RTT or two to flush; 200 ms is enough for loopback/LAN.
    //
    // `accept-one` is a RECEIVER — it needs to stay around long enough
    // for the sender to read the ACK byte we just sent, so it keeps a
    // longer 2.5 s linger (matched to the sender's grace period).
    //
    // Commands that didn't open any stream (create-group, list-groups,
    // list-members, export-key-package, print-local-address) need no
    // linger at all; skipping it saves 2.5 s per invocation, which
    // dominates wall-clock time when scripting many one-shot commands.
    //
    // NB: `endpoint.close()` is intentionally NOT called — it tears
    // down still-draining streams, which is the race we're avoiding.
    let linger_ms: u64 = match cmd_name {
        "add-member" | "remove-member" | "send" => 200,
        "accept-one" => 2_500,
        _ => 0,
    };
    if linger_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(linger_ms)).await;
    }
    let _ = &endpoint; // keep endpoint alive for the linger above
    result
}

// -----------------------------------------------------------------------------
// Inbox store-and-forward server. Long-running process that binds an iroh
// endpoint, opens an inbox sqlite, and serves `nkct/inbox/1` forever.
// -----------------------------------------------------------------------------

#[cfg(feature = "mls")]
async fn run_inbox_server(args: Args) -> anyhow::Result<()> {
    use nkct::config::CryptoConfig;
    use nkct::network::inbox::InboxServer;
    use nkct::p2p::P2pEndpoint;
    use nkct::ticket::Ticket;
    use std::path::PathBuf;
    use std::sync::Arc;

    let db_path: PathBuf = match args.mls_storage.as_deref() {
        Some(p) => PathBuf::from(p),
        None => {
            let home = std::env::var("HOME")
                .map_err(|_| anyhow::anyhow!("$HOME not set; pass --mls-storage <path>"))?;
            let dir = PathBuf::from(home).join(".local/share/nkct");
            std::fs::create_dir_all(&dir)
                .map_err(|e| anyhow::anyhow!("create inbox dir {dir:?}: {e}"))?;
            dir.join("inbox.db")
        }
    };
    eprintln!("[inbox] storage: {db_path:?}");

    // The inbox DB is SQLCipher-encrypted (PQC at-rest layer) so envelope
    // metadata (recipient / sender / timestamps) is never plaintext on the
    // relay's disk. The passphrase decrypts `inbox.db.at-rest.key`.
    let inbox_passphrase = nkct::utils::get_masked_passphrase()
        .map_err(|e| anyhow::anyhow!("read inbox storage passphrase: {e}"))?;

    let mut transport_config = CryptoConfig::default();
    transport_config.transport = args.transport;
    transport_config.no_relay = args.no_relay;
    transport_config.relay_url = args.relay_url;
    transport_config.discovery = args.discovery;

    let endpoint: Arc<dyn P2pEndpoint> = match transport_config.transport {
        nkct::config::TransportKind::Iroh => Arc::new(
            nkct::p2p::backend::iroh::IrohEndpoint::new(&transport_config, false).await?,
        ),
    };

    let local = endpoint
        .local_addr()
        .await
        .map_err(|e| anyhow::anyhow!("local_addr: {e}"))?;
    let ticket = Ticket::new(local, None, None);
    println!("Inbox listening at: {ticket}");
    use std::io::Write as _;
    let _ = std::io::stdout().flush();

    let server = Arc::new(
        InboxServer::open(&db_path, &inbox_passphrase)
            .map_err(|e| anyhow::anyhow!("open inbox: {e}"))?,
    );
    server
        .run(endpoint)
        .await
        .map_err(|e| anyhow::anyhow!("inbox run: {e}"))?;
    Ok(())
}

#[cfg(feature = "gui-mls")]
async fn run_mls_gui(args: Args) -> anyhow::Result<()> {
    use nkct::config::CryptoConfig;
    use nkct::group::{cli, open_at_rest_storage, AtRestPaths, GroupChatProcessor};
    use nkct::p2p::P2pEndpoint;
    use std::path::PathBuf;
    use std::sync::Arc;

    let storage_path: PathBuf = match args.mls_storage {
        Some(p) => PathBuf::from(p),
        None => cli::default_storage_path()?,
    };
    // PQC at-rest layer: passphrase → hybrid SK (at-rest.key) → DEK
    // (groups.db.kek) → SQLCipher. See SECURITY_PROFILE.md §7.3.
    let mls_passphrase = nkct::utils::get_masked_passphrase()
        .map_err(|e| anyhow::anyhow!("read MLS storage passphrase: {e}"))?;
    let at_rest_paths = AtRestPaths::from_db_path(&storage_path);
    let storage = open_at_rest_storage(&at_rest_paths, &mls_passphrase)
        .map_err(|e| anyhow::anyhow!("open MLS storage at {storage_path:?}: {e}"))?;

    // Build transport endpoint per --transport / --no-relay / --relay-url.
    let mut transport_config = CryptoConfig::default();
    transport_config.transport = args.transport;
    transport_config.no_relay = args.no_relay;
    transport_config.relay_url = args.relay_url;
    transport_config.discovery = args.discovery;

    let endpoint: Arc<dyn P2pEndpoint> = match transport_config.transport {
        nkct::config::TransportKind::Iroh => Arc::new(
            nkct::p2p::backend::iroh::IrohEndpoint::new(&transport_config, false)
                .await?,
        ),
    };

    let key_dir = args.key_dir.clone().unwrap_or_else(|| "keys".to_string());
    let signing_key_path = resolve_key_path(&key_dir, args.signing_privkey.clone());
    let mut transport_dsa_priv = None;
    if args.tri_id {
        // The composite ID replaces the ML-DSA-65 key as the transport
        // identity the credential binds; no --signing-privkey is read.
    } else if let Some(signing_path) = &signing_key_path {
        if std::path::Path::new(signing_path).exists() {
            let mut dsa_passphrase = zeroize::Zeroizing::new(String::new());
            if nkct::utils::private_key_file_is_encrypted(signing_path) {
                dsa_passphrase = nkct::utils::get_masked_passphrase()
                    .map_err(|e| anyhow::anyhow!("read signing key passphrase: {e}"))?;
            }
            // Keep the secret in Zeroizing end-to-end (no plain-Vec copy that
            // would linger un-wiped in freed heap).
            transport_dsa_priv = Some(load_raw_dsa_priv(signing_path, &dsa_passphrase)?);
        }
    }

    let processor = Arc::new(
        GroupChatProcessor::new_with_transport(
            &args.mls_display_name,
            endpoint,
            storage,
            mls_transport_key(
        args.tri_id,
        args.keyring_db.as_deref(),
        args.keybundle_handle.as_deref(),
        &key_dir,
        transport_dsa_priv,
    )?,
        )
        .map_err(|e| anyhow::anyhow!("build GroupChatProcessor: {e}"))?,
    );

    nkct::gui::group_chat::run_group_gui(processor)
        .await
        .map_err(|e| anyhow::anyhow!("GUI loop: {e}"))
}

/// `--mode ecc` protects new output with elliptic-curve cryptography ALONE:
/// P-256 ECDH for encryption, P-256 ECDSA for signatures. Every other path in
/// nkct pairs ECC with a post-quantum primitive (hybrid files, the P2P
/// handshake, MLS), so this is the one place a break of ECC — by a quantum
/// computer, or by a classical algorithm — exposes data on its own. Encrypted
/// files are the worse case: ciphertext recorded today is readable the day ECC
/// falls, so the warning fires on the operations that CREATE such output.
/// Decrypt and verify stay silent; they are how existing ECC files are read.
fn ecc_only_warning(mode: CryptoMode, operation: Operation) -> Option<&'static str> {
    if mode != CryptoMode::ECC {
        return None;
    }
    match operation {
        Operation::Encrypt => Some(
            "WARNING: --mode ecc encrypts with P-256 ECDH only, with no post-quantum layer. \
             Anyone who records this file can read it once elliptic-curve cryptography is \
             broken. Use --mode hybrid (P-256 + ML-KEM) for anything that must stay \
             confidential. --mode ecc for new output is planned for deprecation.",
        ),
        Operation::Sign => Some(
            "WARNING: --mode ecc signs with P-256 ECDSA only, with no post-quantum signature. \
             Signatures can be forged once elliptic-curve cryptography is broken. Use \
             --mode pqc or --mode hybrid (ML-DSA). --mode ecc for new output is planned \
             for deprecation.",
        ),
        Operation::GenerateEncKey | Operation::GenerateSignKey => Some(
            "WARNING: --mode ecc generates a P-256 key for use without a post-quantum \
             counterpart. Prefer --mode hybrid. --mode ecc for new output is planned for \
             deprecation.",
        ),
        _ => None,
    }
}

/// `--mode ecc` encryption and signing are refused unless the caller opts in
/// with `--allow-classical-only` (2026-12, after NSA's advisory and the
/// reading that 256-bit elliptic curves may be weaker than assumed). Every
/// other mode pairs P-256 with ML-KEM / ML-DSA, so only this one leaves new
/// output with no post-quantum protection at all. Reading existing ECC
/// output (decrypt, verify) is never refused.
fn ecc_only_refusal(mode: CryptoMode, operation: Operation, allowed: bool) -> Option<String> {
    if mode != CryptoMode::ECC || allowed {
        return None;
    }
    let (what, instead) = match operation {
        Operation::Encrypt => ("encrypt", "--mode hybrid (P-256 + ML-KEM)"),
        Operation::Sign => ("sign", "--mode pqc or --mode hybrid (ML-DSA)"),
        _ => return None,
    };
    Some(format!(
        "--mode ecc refuses to {what}: the output would be protected by P-256 alone, with no \
         post-quantum layer. Use {instead}. If you must produce ECC-only output (for example \
         for a peer that cannot use anything else), add --allow-classical-only."
    ))
}

/// `--gen-keybundle --mode ecc` binds only the P-256 key, so senders who encrypt
/// to the bundle get ECC-only files. The bundle itself is still signed with
/// ML-DSA, so its authenticity is not the concern; what it hands out is.
const ECC_ONLY_KEYBUNDLE_WARNING: &str =
    "WARNING: --mode ecc builds a KeyBundle that binds only your P-256 encryption key, so \
     files encrypted to it are protected by elliptic-curve cryptography alone. Use \
     --mode hybrid to bind both P-256 and ML-KEM.";

#[cfg(test)]
mod tests {
    use super::resolve_key_path;
    use super::{ecc_only_refusal, ecc_only_warning, CryptoMode, Operation};

    #[test]
    fn ecc_only_encrypt_and_sign_are_refused_without_the_opt_in() {
        for op in [Operation::Encrypt, Operation::Sign] {
            assert!(ecc_only_refusal(CryptoMode::ECC, op, false).is_some(), "{op:?}");
            assert!(ecc_only_refusal(CryptoMode::ECC, op, true).is_none(), "{op:?} opted in");
            assert!(ecc_only_refusal(CryptoMode::Hybrid, op, false).is_none());
            assert!(ecc_only_refusal(CryptoMode::PQC, op, false).is_none());
        }
        // Reading existing ECC output, and key generation, are not refused.
        for op in [
            Operation::Decrypt,
            Operation::Verify,
            Operation::GenerateEncKey,
            Operation::GenerateSignKey,
            Operation::Fingerprint,
        ] {
            assert!(ecc_only_refusal(CryptoMode::ECC, op, false).is_none(), "{op:?}");
        }
    }

    /// Creating ECC-only output warns; reading existing ECC output never does,
    /// and no other mode warns at all.
    #[test]
    fn ecc_only_warning_fires_only_when_creating_ecc_only_output() {
        for op in [
            Operation::Encrypt,
            Operation::Sign,
            Operation::GenerateEncKey,
            Operation::GenerateSignKey,
        ] {
            assert!(ecc_only_warning(CryptoMode::ECC, op).is_some(), "{op:?} should warn");
            assert!(ecc_only_warning(CryptoMode::Hybrid, op).is_none(), "hybrid {op:?}");
            assert!(ecc_only_warning(CryptoMode::PQC, op).is_none(), "pqc {op:?}");
        }
        for op in [
            Operation::Decrypt,
            Operation::Verify,
            Operation::Fingerprint,
            Operation::Listen,
            Operation::Connect,
        ] {
            assert!(ecc_only_warning(CryptoMode::ECC, op).is_none(), "{op:?} must not warn");
        }
    }

    #[test]
    fn bare_filename_resolves_under_key_dir() {
        assert_eq!(
            resolve_key_path("keys", Some("foo.key".into())),
            Some("keys/foo.key".into())
        );
        // Trailing slash on key_dir is normalised by Path::join.
        assert_eq!(
            resolve_key_path("/a/b/", Some("foo.key".into())),
            Some("/a/b/foo.key".into())
        );
    }

    #[test]
    fn paths_with_a_directory_component_are_left_alone() {
        assert_eq!(
            resolve_key_path("keys", Some("sub/foo.key".into())),
            Some("sub/foo.key".into())
        );
        assert_eq!(
            resolve_key_path("keys", Some("./foo.key".into())),
            Some("./foo.key".into())
        );
    }

    #[test]
    fn absolute_paths_are_left_alone() {
        assert_eq!(
            resolve_key_path("keys", Some("/etc/foo.key".into())),
            Some("/etc/foo.key".into())
        );
    }

    #[test]
    fn none_stays_none() {
        assert_eq!(resolve_key_path("keys", None), None);
    }
}
