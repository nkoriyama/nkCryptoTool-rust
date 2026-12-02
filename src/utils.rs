/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

use crate::error::{CryptoError, Result};
use rpassword::read_password;
use std::io::{self, Write};
use zeroize::{Zeroize, Zeroizing};

use pkcs8::der::Decode;
use std::ops::{Deref, DerefMut};

use std::path::Path;
use std::sync::OnceLock;

/// Neutralize terminal-spoofing characters in a string that may embed
/// remote-supplied bytes (a peer's chat body, an error string a peer
/// influenced, a filename or handle a peer chose).
///
/// Control characters, the format (`Cf`) category — bidi controls, zero-width
/// marks, the tag block — the line/paragraph separators and the invisible
/// Hangul fillers are replaced with a space; see [`TERMINAL_UNSAFE_RANGES`] for
/// the exact set and the reasoning. Everything printable is preserved, so this
/// is safe to apply to text the operator is meant to read; it only removes the
/// characters that let a peer erase, overwrite or reorder lines the operator
/// relies on to make trust decisions.
///
/// A replaced character becomes a space rather than vanishing, so the operator
/// can see that something was there.
///
/// Note this replaces `\n` and `\t` as well: every call site here prints a
/// single-line status or event, so an embedded newline is itself a forged-line
/// primitive. Callers that intend to render multi-line text need a variant that
/// keeps `\n`, not this one.
pub fn sanitize_for_terminal(msg: &str) -> String {
    msg.chars()
        .map(|c| if is_terminal_unsafe(c) { ' ' } else { c })
        .collect()
}

/// Code point ranges neutralized by [`is_terminal_unsafe`] on top of the
/// control characters. **This is the one table in the tree**; no call site may
/// re-derive it — the one that did (the chat body in `network::chat_loop`) had
/// drifted away from it, and is now routed back through here.
///
/// It is the whole `Cf` (format) general category, not a hand-picked subset of
/// it — picking individual code points is exactly what drifted before, leaving
/// U+061C, U+180E, U+2060..U+2064, U+FEFF and the tag block behind. Where
/// Unicode has reserved a run for *future* format characters the range covers
/// the whole run (U+2065, U+FFF0..U+FFF8, the tail of the tag block), so a new
/// assignment there needs no edit here.
///
/// Three additions are not `Cf`, and a category rule alone would miss them:
///
/// * U+2028 LINE SEPARATOR / U+2029 PARAGRAPH SEPARATOR are `Zl`/`Zp`. They are
///   UAX#14 class BK, and the GUI lays text out with `unicode-linebreak`, so in
///   a Slint `Text` they forge a line exactly as `\n` does on a terminal —
///   next to the fingerprint the user is told to compare out of band. These two
///   are the entire membership of `Zl` and `Zp` and always will be.
/// * The Hangul/halfwidth fillers U+115F, U+1160, U+3164 and U+FFA0 are `Lo`,
///   yet render as nothing: they pad a name or a path invisibly.
///
/// Deliberately *not* here: the variation selectors U+FE00..U+FE0F and U+E0100
/// onward, and U+034F COMBINING GRAPHEME JOINER. They are invisible too, but
/// they cannot forge, hide or reorder a line — and dropping them would visibly
/// mangle honest text (`⚠️` is U+26A0 U+FE0F), which is a cost with no matching
/// benefit for the threat this filter exists to stop.
const TERMINAL_UNSAFE_RANGES: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'),   // Cf SOFT HYPHEN
    ('\u{0600}', '\u{0605}'),   // Cf Arabic number signs (span following digits)
    ('\u{061C}', '\u{061C}'),   // Cf ARABIC LETTER MARK — an implicit bidi control
    ('\u{06DD}', '\u{06DD}'),   // Cf ARABIC END OF AYAH
    ('\u{070F}', '\u{070F}'),   // Cf SYRIAC ABBREVIATION MARK
    ('\u{0890}', '\u{0891}'),   // Cf Arabic pound/piastre mark above
    ('\u{08E2}', '\u{08E2}'),   // Cf ARABIC DISPUTED END OF AYAH
    ('\u{115F}', '\u{1160}'),   // Lo Hangul choseong/jungseong filler (invisible)
    ('\u{180E}', '\u{180E}'),   // Cf MONGOLIAN VOWEL SEPARATOR
    ('\u{200B}', '\u{200F}'),   // Cf zero-width marks + LRM/RLM
    ('\u{2028}', '\u{2029}'),   // Zl/Zp line + paragraph separator
    ('\u{202A}', '\u{202E}'),   // Cf bidi embeddings/overrides
    ('\u{2060}', '\u{206F}'),   // Cf word joiner..nominal digit shapes, isolates,
    //                             and the reserved-ignorable U+2065
    ('\u{3164}', '\u{3164}'),   // Lo HANGUL FILLER (invisible)
    ('\u{FEFF}', '\u{FEFF}'),   // Cf ZERO WIDTH NO-BREAK SPACE / BOM
    ('\u{FFA0}', '\u{FFA0}'),   // Lo HALFWIDTH HANGUL FILLER (invisible)
    ('\u{FFF0}', '\u{FFFB}'),   // reserved-ignorable + Cf interlinear annotation
    ('\u{110BD}', '\u{110BD}'), // Cf KAITHI NUMBER SIGN
    ('\u{110CD}', '\u{110CD}'), // Cf KAITHI NUMBER SIGN ABOVE
    ('\u{13430}', '\u{1343F}'), // Cf Egyptian hieroglyph format controls
    ('\u{1BCA0}', '\u{1BCA3}'), // Cf shorthand format controls
    ('\u{1D173}', '\u{1D17A}'), // Cf musical symbol beam/phrase controls
    ('\u{E0000}', '\u{E00FF}'), // Cf tag block (U+E0001, U+E0020..U+E007F) + the
    //                             reserved tail U+E0080..U+E00FF. Stops short of
    //                             U+E0100: those are the variation selectors
    //                             excluded above, not format characters.
];

/// The single predicate behind [`sanitize_for_terminal`]: true when `c` must
/// not reach a terminal or a single-line UI label verbatim.
///
/// Two classes, and why each is here:
///
/// * `Cc`, via `char::is_control()` — ESC drives every cursor-motion and colour
///   escape, and CR / `\n` start a line, which is the forged-line primitive
///   itself.
/// * Everything in [`TERMINAL_UNSAFE_RANGES`] — text that renders as something
///   other than the bytes it is made of: reordered (bidi), hidden (zero-width,
///   tags), or split onto another line (U+2028/U+2029).
fn is_terminal_unsafe(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    // Everything below U+00AD — all of ASCII — is safe once the controls are
    // out, which is the overwhelmingly common case.
    if c < '\u{00AD}' {
        return false;
    }
    TERMINAL_UNSAFE_RANGES
        .iter()
        .any(|&(lo, hi)| c >= lo && c <= hi)
}

/// [`sanitize_for_terminal`], except that `\t` survives.
///
/// For the one sink that renders a peer's *own words* rather than a
/// diagnostic: the chat body in `NetworkProcessor::chat_loop`. A tab only
/// advances the cursor within the line — it cannot erase, overwrite or open a
/// line — and an honest sender can type one, so removing it would corrupt
/// legitimate messages for no gain. Everything else, `\n` included, is
/// neutralized exactly as above: the same [`is_terminal_unsafe`] predicate
/// decides, so this variant cannot drift away from the main one.
pub fn sanitize_for_terminal_keep_tabs(msg: &str) -> String {
    msg.chars()
        .map(|c| {
            if c != '\t' && is_terminal_unsafe(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// `sanitize_for_terminal` plus a hard length bound.
///
/// Peer-supplied strings are length-bounded by their wire format, not by
/// anything the display can absorb — a pairing response carries up to 4 KiB and
/// a forward rejection reason up to the 128 KiB packet cap. Truncating keeps a
/// hostile peer from flooding the operator's scrollback. The marker makes the
/// truncation visible rather than silent.
pub fn sanitize_for_terminal_bounded(msg: &str, max_chars: usize) -> String {
    let clean = sanitize_for_terminal(msg);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let mut out: String = clean.chars().take(max_chars).collect();
    out.push_str("…[truncated]");
    out
}

/// Render `text` as a terminal-friendly QR code (unicode half-blocks), or
/// `None` if `text` is too large to fit in a QR symbol. Colors are inverted
/// (modules light / background dark) so the code scans on a dark terminal.
/// Shared by the server ticket display and the `--qr` command; no external
/// tool (`qrencode` etc.) required.
pub fn render_qr_unicode(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::unicode::Dense1x2>()
            .dark_color(qrcode::render::unicode::Dense1x2::Light)
            .light_color(qrcode::render::unicode::Dense1x2::Dark)
            .build(),
    )
}

/// True if the PEM file at `path` holds a passphrase-encrypted private
/// key (a PKCS#8 `EncryptedPrivateKeyInfo`). Note the encrypted form may
/// still carry the plain `-----BEGIN PRIVATE KEY-----` label, so the
/// label alone is not a reliable signal — we parse the DER. Missing,
/// unreadable, or plaintext keys return `false`. Used to decide whether to
/// prompt for a passphrase before loading the key.
pub fn private_key_file_is_encrypted(path: &str) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(pem) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(der) = unwrap_from_pem(pem, "PRIVATE KEY") else {
        return false;
    };
    pkcs8::EncryptedPrivateKeyInfo::from_der(&der).is_ok()
}

/// Resolve a user's uid by name via `getpwnam_r`. `None` = unknown user (or a
/// name containing a NUL). Used by the shell / scp Tier-1 same-user checks (no
/// supplementary-group lookup — the setuid drop that needed it was removed).
#[cfg(unix)]
pub(crate) fn uid_by_name(name: &str) -> Option<libc::uid_t> {
    use std::ffi::CString;
    let cname = CString::new(name).ok()?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 8192];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(cname.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result)
    };
    if rc != 0 || result.is_null() {
        return None;
    }
    Some(pwd.pw_uid)
}

pub fn extract_raw_private_key(
    priv_der: &[u8],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    use pkcs8::der::Decode;
    if let Ok(pki) = pkcs8::EncryptedPrivateKeyInfo::from_der(priv_der) {
        let pass = passphrase.ok_or_else(|| {
            CryptoError::Parameter("Encrypted private key requires a passphrase".to_string())
        })?;
        let decrypted = pki
            .decrypt(pass)
            .map_err(|e| CryptoError::PrivateKeyLoad(format!("Decryption failed: {}", e)))?;
        return Ok(Zeroizing::new(decrypted.as_bytes().to_vec()));
    }
    // If not encrypted, return as is. Caller (strategy) will handle if it's invalid plain PKCS#8.
    Ok(Zeroizing::new(priv_der.to_vec()))
}

pub fn secure_write<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, contents: C, force: bool) -> Result<()> {
    let path_ref = path.as_ref();
    let dir = path_ref.parent().ok_or_else(|| {
        CryptoError::FileWrite("Failed to determine parent directory".to_string())
    })?;
    // A bare filename (no directory component) has an *empty* parent, not `None`.
    // `NamedTempFile::new_in("")` / `metadata("")` then fail ("path not found") on
    // Windows — and `access("")` fails on unix too — so normalize "" to ".".
    let dir: &Path = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };

    // F-48-10: Check directory writability for better error messages (F-49-2 improved)
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        let writable = unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 };
        if !writable {
            return Err(CryptoError::FileWrite(format!(
                "Directory {} is not writable. Cannot create secure file.",
                dir.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let dir_metadata = std::fs::metadata(dir).map_err(|e| {
            CryptoError::FileWrite(format!("Failed to access directory {}: {}", dir.display(), e))
        })?;
        if dir_metadata.permissions().readonly() {
            return Err(CryptoError::FileWrite(format!(
                "Directory {} is read-only. Cannot create secure file.",
                dir.display()
            )));
        }
    }

    // F-48-2: create the staging file with owner-only permissions applied
    // *atomically at creation* (unix: O_EXCL + 0600; windows: owner-only DACL
    // via SECURITY_ATTRIBUTES, opened with no sharing) — there is no instant in
    // which another local user could open it. (A `NamedTempFile` would be
    // created under the directory's default ACL on windows and hardened only
    // after the fact — a watch-and-open race.) The 128-bit random suffix makes
    // the name unguessable and collision-free against stale temps from a
    // crashed run.
    let base = path_ref
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("secure");
    let mut rand_suffix = [0u8; 16];
    {
        use rand_core::RngCore;
        rand_core::OsRng.fill_bytes(&mut rand_suffix);
    }
    let tmp_path = dir.join(format!(".{base}.{}.tmp", hex::encode(rand_suffix)));
    // TempPath deletes the staging file on drop, so every early-return below
    // (write failure, persist failure) cleans up after itself.
    let tmp = tempfile::TempPath::try_from_path(&tmp_path)
        .map_err(|e| CryptoError::FileWrite(format!("Failed to stage temporary path: {}", e)))?;
    {
        let mut tmp_file = crate::secure_fs::create_owner_only(&tmp_path, false)
            .map_err(|e| CryptoError::FileWrite(format!("Failed to create temporary file: {}", e)))?;
        use std::io::Write;
        tmp_file
            .write_all(contents.as_ref())
            .map_err(|e| CryptoError::FileWrite(e.to_string()))?;
        tmp_file
            .sync_all()
            .map_err(|e| CryptoError::FileWrite(e.to_string()))?;
        // The handle closes here — on windows it was opened with no sharing,
        // which would otherwise block the rename below.
    }

    // F-48-1 Note: O_NOFOLLOW is not explicitly needed here because:
    // 1. NamedTempFile uses a random name with O_EXCL, preventing pre-existing symlink attacks.
    // 2. rename(2) (via persist) atomically replaces a destination symlink rather than following it.
    // 3. persist_noclobber uses linkat() which fails if the destination exists, preventing link following.
    if force {
        // POSIX atomic: rename overwrites existing file atomically
        tmp.persist(path_ref).map_err(|e| {
            CryptoError::FileWrite(format!("Failed to persist secure file {}: {}", path_ref.display(), e))
        })?;
    } else {
        // O_EXCL semantics: fail if destination already exists
        match tmp.persist_noclobber(path_ref) {
            Ok(_) => {}
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CryptoError::FileWrite(format!(
                    "File already exists: {}. Please remove it manually or use --force to overwrite.",
                    path_ref.display()
                )));
            }
            Err(e) => {
                return Err(CryptoError::FileWrite(format!(
                    "Failed to create secure file {}: {}",
                    path_ref.display(),
                    e
                )));
            }
        }
    }
    Ok(())
}

/// Best-effort secure erase of a file's contents: overwrite with zeros
/// in place, then fsync. Intended for short-lived plaintext key material
/// staged in a tempfile — the subsequent unlink alone does not clear
/// SSD/flash cells, so the contents are explicitly zeroed first.
///
/// All errors are swallowed: this is defense-in-depth layered on top of
/// the caller's existing cleanup (e.g. NamedTempFile auto-delete), not
/// a primary guarantee. On copy-on-write filesystems (btrfs, ZFS) and
/// wear-levelled SSDs the overwrite may land on a different physical
/// location than the original write; that limitation is inherent to
/// userspace and cannot be eliminated here.
pub fn secure_erase_file<P: AsRef<std::path::Path>>(path: P) {
    use std::io::Write;
    let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path.as_ref()) else {
        return;
    };
    let Ok(metadata) = file.metadata() else { return };
    let len = metadata.len() as usize;
    if len == 0 {
        return;
    }
    let zero_buf = vec![0u8; len];
    let _ = file.write_all(&zero_buf);
    let _ = file.sync_all();
}

#[derive(Zeroize)]
pub struct SecureBuffer(Vec<u8>);

impl Drop for SecureBuffer {
    fn drop(&mut self) {
        // 1. Zero the live buffer contents before releasing the lock.
        self.0.zeroize();

        // 2. Unlock the full capacity that was mlock'd, so long-lived
        //    processes do not exhaust RLIMIT_MEMLOCK over many
        //    allocate/drop cycles. munlock on a partially-locked range
        //    is a no-op for the unlocked portion, so using capacity
        //    covers ranges locked via new()/with_capacity()/extend.
        unlock_mem(self.0.as_ptr(), self.0.capacity());
    }
}

/// Lock a memory range so secrets are not swapped to disk (best-effort; a
/// failure is ignored — the buffer is still zeroized on drop). unix: `mlock`;
/// windows: `VirtualLock`; other targets: no-op.
#[inline]
fn lock_mem(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(unix)]
    unsafe {
        let _ = libc::mlock(ptr as *const libc::c_void, len);
    }
    #[cfg(windows)]
    unsafe {
        let _ = windows_sys::Win32::System::Memory::VirtualLock(ptr as *const core::ffi::c_void, len);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (ptr, len);
}

/// Paired unlock for [`lock_mem`].
#[inline]
fn unlock_mem(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    #[cfg(unix)]
    unsafe {
        let _ = libc::munlock(ptr as *const libc::c_void, len);
    }
    #[cfg(windows)]
    unsafe {
        let _ = windows_sys::Win32::System::Memory::VirtualUnlock(ptr as *const core::ffi::c_void, len);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (ptr, len);
}

impl SecureBuffer {
    pub fn new(size: usize) -> Result<Self> {
        let buf = vec![0u8; size];

        // Lock memory to prevent swapping (best-effort). Unlocked in Drop.
        lock_mem(buf.as_ptr(), buf.len());

        Ok(SecureBuffer(buf))
    }

    pub fn from_slice(data: &[u8]) -> Result<Self> {
        let mut me = Self::new(data.len())?;
        me.copy_from_slice(data);
        Ok(me)
    }

    pub fn with_capacity(capacity: usize) -> Result<Self> {
        let buf = Vec::with_capacity(capacity);
        lock_mem(buf.as_ptr(), buf.capacity());
        Ok(SecureBuffer(buf))
    }

    pub fn extend_from_slice(&mut self, data: &[u8]) {
        let old_ptr = self.0.as_ptr();
        let old_cap = self.0.capacity();
        self.0.extend_from_slice(data);
        let new_ptr = self.0.as_ptr();
        let new_cap = self.0.capacity();

        if new_ptr != old_ptr || new_cap != old_cap {
            lock_mem(new_ptr, new_cap);
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Deref for SecureBuffer {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SecureBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Process-wide latch holding the `NK_PASSPHRASE` value read at startup.
///
/// `None` covers both "not set" and "not valid UTF-8", exactly like the
/// `std::env::var(..).ok()` this replaces.
static ENV_PASSPHRASE: OnceLock<Option<Zeroizing<String>>> = OnceLock::new();

fn env_passphrase_latch() -> &'static Option<Zeroizing<String>> {
    ENV_PASSPHRASE.get_or_init(|| std::env::var("NK_PASSPHRASE").ok().map(Zeroizing::new))
}

/// Capture `NK_PASSPHRASE` into the process-wide latch, then remove it from the
/// process environment.
///
/// This passphrase unlocks the long-term signing key, every `my-identities`
/// record in `keyring.db` and the MLS/at-rest stores, so it must not survive in
/// the environment: `--serve-shell` hands a PTY to an authorized peer and
/// `portable_pty` seeds that child from `std::env::vars_os()`, which would hand
/// the peer the passphrase (the `tpm2` helper and the `__nnp-exec` trampoline
/// inherit the environment too).
///
/// The latch is populated *before* the removal, so no later reader can observe
/// it empty. Call once at startup, before any thread is spawned and before any
/// endpoint or PTY exists.
pub fn scrub_env_passphrase() {
    let _ = env_passphrase_latch();
    std::env::remove_var("NK_PASSPHRASE");
}

/// The `NK_PASSPHRASE` value captured at startup, if it was set.
///
/// When `scrub_env_passphrase` was never called (library embedding, unit
/// tests) the first call reads the environment itself, so behaviour there is
/// unchanged.
pub fn env_passphrase() -> Option<Zeroizing<String>> {
    env_passphrase_latch().clone()
}

pub fn get_masked_passphrase() -> Result<Zeroizing<String>> {
    if let Some(pass) = env_passphrase() {
        eprintln!("WARNING: Using passphrase from NK_PASSPHRASE environment variable. This is less secure than interactive entry.");
        return Ok(pass);
    }
    print!("Enter passphrase: ");
    io::stdout().flush()?;
    let password = read_password()?;
    Ok(Zeroizing::new(password))
}

pub fn get_and_verify_passphrase(prompt: &str) -> Result<Option<Zeroizing<String>>> {
    if let Some(pass) = env_passphrase() {
        if pass.is_empty() {
            return Ok(None);
        }
        eprintln!("WARNING: Using passphrase from NK_PASSPHRASE environment variable. This is less secure than interactive entry.");
        return Ok(Some(pass));
    }
    println!("{}", prompt);
    println!("(Enter nothing to skip encryption and save key in plaintext)");
    print!("Enter passphrase: ");
    io::stdout().flush()?;
    let p1 = Zeroizing::new(read_password()?);

    if p1.is_empty() {
        return Ok(None);
    }

    print!("Verify passphrase: ");
    io::stdout().flush()?;
    let p2 = Zeroizing::new(read_password()?);

    if *p1 != *p2 {
        return Err(CryptoError::Parameter(
            "Passphrases do not match".to_string(),
        ));
    }

    Ok(Some(p1))
}

pub fn disable_core_dumps() {
    // unix: drop RLIMIT_CORE to 0 (+ PR_SET_DUMPABLE on Linux) so a crash cannot
    // dump key material to disk. Windows has no RLIMIT_CORE; crash-dump
    // suppression there is an OS/WER-level concern outside this process
    // (documented limitation).
    #[cfg(unix)]
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            eprintln!("Warning: Failed to disable core dumps via setrlimit");
        }
        #[cfg(target_os = "linux")]
        if libc::prctl(libc::PR_SET_DUMPABLE, 0) != 0 {
            eprintln!("Warning: Failed to disable core dumps via prctl");
        }
    }
}

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;

pub fn wrap_to_pem(data: &[u8], label: &str) -> String {
    let mut pem = format!("-----BEGIN {}-----\n", label);
    let b64 = BASE64.encode(data);
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {}-----\n", label));
    pem
}

pub fn unwrap_from_pem(pem: &str, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let begin = format!("-----BEGIN {}-----", label);
    let begin_enc = format!("-----BEGIN ENCRYPTED {}-----", label);
    let end = format!("-----END {}-----", label);
    let end_enc = format!("-----END ENCRYPTED {}-----", label);

    let (start_idx, actual_end) = if let Some(idx) = pem.find(&begin) {
        (idx + begin.len(), end)
    } else if let Some(idx) = pem.find(&begin_enc) {
        (idx + begin_enc.len(), end_enc)
    } else {
        return Err(CryptoError::Parameter(format!(
            "Missing PEM header for {}",
            label
        )));
    };

    let end_idx = pem[start_idx..]
        .find(&actual_end)
        .map(|rel| start_idx + rel)
        .ok_or(CryptoError::Parameter(format!(
            "Missing PEM footer for {}",
            label
        )))?;

    let b64_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
        pem[start_idx..end_idx]
            .bytes()
            .filter(|&b| !b.is_ascii_whitespace())
            .collect(),
    );

    Ok(Zeroizing::new(BASE64.decode(&*b64_bytes).map_err(|e| {
        CryptoError::Parameter(format!("Base64 decode error: {}", e))
    })?))
}

pub fn is_encrypted_pem(pem: &str) -> bool {
    pem.contains("ENCRYPTED")
}

fn encode_der_length(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else {
        let mut b = Vec::new();
        let mut l = len;
        while l > 0 {
            b.push((l & 0xff) as u8);
            l >>= 8;
        }
        let mut res = vec![0x80 | (b.len() as u8)];
        res.extend(b.into_iter().rev());
        res
    }
}

fn encode_der_header(tag: u8, len: usize) -> Vec<u8> {
    let mut res = vec![tag];
    res.extend(encode_der_length(len));
    res
}

fn wrap_der_sequence(data: &[u8]) -> Vec<u8> {
    let mut res = encode_der_header(0x30, data.len());
    res.extend_from_slice(data);
    res
}

fn wrap_der_sequence_zeroizing(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut res = Zeroizing::new(encode_der_header(0x30, data.len()));
    res.extend_from_slice(data);
    res
}

fn encode_der_octet_string_zeroizing(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut res = Zeroizing::new(encode_der_header(0x04, data.len()));
    res.extend_from_slice(data);
    res
}

fn encode_der_bit_string(data: &[u8]) -> Vec<u8> {
    // Assuming 0 unused bits at the end
    let mut res = encode_der_header(0x03, data.len() + 1);
    res.push(0x00);
    res.extend_from_slice(data);
    res
}

fn get_pqc_oid(algo: &str) -> Result<Vec<u8>> {
    let oid = match algo {
        "ML-KEM-512" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01],
        "ML-KEM-768" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02],
        "ML-KEM-1024" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03],
        "ML-DSA-44" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        "ML-DSA-65" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        "ML-DSA-87" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
        // id-Ed25519 (RFC 8410) and id-slh-dsa-sha2-128s (NIST CSOR): the
        // classical and hash-based legs of the composite identity.
        "Ed25519" => vec![0x2B, 0x65, 0x70],
        "SLH-DSA-SHA2-128s" => vec![0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14],
        _ => {
            return Err(CryptoError::Parameter(format!(
                "Unsupported PQC algorithm for OID: {}",
                algo
            )))
        }
    };
    let mut res = vec![0x06, oid.len() as u8];
    res.extend(oid);
    Ok(res)
}

pub fn wrap_pqc_priv_to_pkcs8(
    raw_priv: &[u8],
    algo: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let oid = get_pqc_oid(algo)?;
    // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
    let alg_id = wrap_der_sequence(&oid);

    let mut pkcs8 = SecureBuffer::with_capacity(raw_priv.len() + 64)?;
    pkcs8.extend_from_slice(&[0x02, 0x01, 0x00]); // version 0
    pkcs8.extend_from_slice(&alg_id);
    if algo == "Ed25519" {
        // RFC 8410 §7: privateKey is an OCTET STRING holding CurvePrivateKey,
        // itself an OCTET STRING of the 32-byte seed.
        let inner = encode_der_octet_string_zeroizing(raw_priv);
        pkcs8.extend_from_slice(&encode_der_octet_string_zeroizing(&inner));
    } else {
        pkcs8.extend_from_slice(&encode_der_octet_string_zeroizing(raw_priv));
    }

    Ok(wrap_der_sequence_zeroizing(&pkcs8))
}

/// PBKDF2 iteration count for passphrase-encrypted private keys (PBES2).
/// Raised from the legacy 2048 to meet OWASP 2023 guidance (≥600k for
/// PBKDF2-HMAC-SHA256). Decryption reads the iteration count from the PBES2
/// header, so existing keys encrypted with the old value still load.
const PBKDF2_ITERATIONS: u32 = 600_000;

/// Encrypt an existing PKCS#8 `PrivateKeyInfo` DER under `passphrase` using
/// PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) with a random salt/IV. Shared by
/// the ECC and PQC private-key writers so both get the same KDF strength.
pub fn encrypt_pkcs8_der(pkcs8_der: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use pkcs8::pkcs5::pbes2;
    use pkcs8::PrivateKeyInfo;
    use rand_core::{OsRng, RngCore};

    let pki = PrivateKeyInfo::from_der(pkcs8_der)
        .map_err(|e| CryptoError::PrivateKeyLoad(format!("PKCS#8 parse failed: {}", e)))?;

    // PBKDF2-SHA256 + AES-256-CBC for maximum interoperability (scrypt defaults
    // can hit memory limits in some OpenSSL versions).
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);

    let params = pbes2::Parameters {
        kdf: pbes2::Kdf::Pbkdf2(pbes2::Pbkdf2Params {
            salt: &salt,
            iteration_count: PBKDF2_ITERATIONS,
            key_length: Some(32),
            prf: pbes2::Pbkdf2Prf::HmacWithSha256,
        }),
        encryption: pbes2::EncryptionScheme::Aes256Cbc { iv: &iv },
    };

    let encrypted = pki
        .encrypt_with_params(params, passphrase)
        .map_err(|e| CryptoError::PrivateKeyLoad(format!("Encryption failed: {}", e)))?;

    Ok(encrypted.as_bytes().to_vec())
}

pub fn wrap_pqc_priv_to_pkcs8_encrypted(
    raw_priv: &[u8],
    algo: &str,
    passphrase: &str,
) -> Result<Vec<u8>> {
    let pkcs8_der = wrap_pqc_priv_to_pkcs8(raw_priv, algo)?;
    encrypt_pkcs8_der(&pkcs8_der, passphrase)
}

pub fn wrap_to_pem_zeroizing(data: &[u8], label: &str) -> Zeroizing<String> {
    let mut b64_buf = Zeroizing::new(vec![0u8; data.len().div_ceil(3) * 4]);
    let n = BASE64
        .encode_slice(data, &mut b64_buf)
        .map_err(|e| CryptoError::Parameter(format!("Base64 encode error: {}", e)))
        .unwrap();

    // Pre-calculate capacity to avoid reallocations
    let estimated_size = label.len() * 2 + n + (n / 64) + 40;
    let mut pem = String::with_capacity(estimated_size);

    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");

    for chunk in b64_buf[..n].chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }

    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");

    Zeroizing::new(pem)
}

pub fn wrap_pqc_pub_to_spki(raw_pub: &[u8], algo: &str) -> Result<Vec<u8>> {
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let oid = get_pqc_oid(algo)?;
    let alg_id = wrap_der_sequence(&oid);
    let pub_bits = encode_der_bit_string(raw_pub);

    let mut spki = Vec::new();
    spki.extend(alg_id);
    spki.extend(pub_bits);

    Ok(wrap_der_sequence(&spki))
}

pub fn unwrap_pqc_pub_from_spki(der: &[u8], algo: &str) -> Result<Vec<u8>> {
    if der.is_empty() || der[0] != 0x30 {
        return Ok(der.to_vec());
    }

    use spki::SubjectPublicKeyInfoRef;
    let spki = SubjectPublicKeyInfoRef::try_from(der)
        .map_err(|e| CryptoError::Parameter(format!("Invalid SPKI: {}", e)))?;

    if algo != "any" {
        let expected_oid = get_pqc_oid_str(algo)?;
        if spki.algorithm.oid.to_string() != expected_oid {
            return Err(CryptoError::Parameter(format!(
                "OID mismatch: expected {}, got {}",
                expected_oid, spki.algorithm.oid
            )));
        }
    }

    Ok(spki.subject_public_key.raw_bytes().to_vec())
}

pub fn unwrap_pqc_priv_from_pkcs8(der: &[u8], algo: &str) -> Result<Zeroizing<Vec<u8>>> {
    if der.is_empty() || der[0] != 0x30 {
        return Ok(Zeroizing::new(der.to_vec()));
    }

    use pkcs8::PrivateKeyInfo;
    let pki = PrivateKeyInfo::try_from(der)
        .map_err(|e| CryptoError::Parameter(format!("Invalid PKCS#8: {}", e)))?;

    if algo != "any" {
        let expected_oid = get_pqc_oid_str(algo)?;
        if pki.algorithm.oid.to_string() != expected_oid {
            return Err(CryptoError::Parameter(format!(
                "OID mismatch: expected {}, got {}",
                expected_oid, pki.algorithm.oid
            )));
        }
    }

    // F-57 Fix: OpenSSL uses a SEQUENCE { seed, expandedKey } inside the privateKey OCTET STRING.
    // We need to extract the expanded key.
    let priv_key_bytes = pki.private_key;

    // RFC 8410: an Ed25519 privateKey wraps CurvePrivateKey, an OCTET STRING
    // of the 32-byte seed. Return the seed; nothing else is accepted.
    if pki.algorithm.oid.to_string() == OID_ED25519 {
        return match priv_key_bytes {
            [0x04, 0x20, seed @ ..] if seed.len() == 32 => Ok(Zeroizing::new(seed.to_vec())),
            _ => Err(CryptoError::Parameter(
                "Invalid Ed25519 PKCS#8: CurvePrivateKey must be a 32-byte OCTET STRING".into(),
            )),
        };
    }
    
    // If it's a SEQUENCE, it might be the "both" format
    if !priv_key_bytes.is_empty() && priv_key_bytes[0] == 0x30 {
        let expected_sizes = match algo {
            "ML-KEM-512" => vec![1632],
            "ML-KEM-768" => vec![2400],
            "ML-KEM-1024" => vec![3168],
            "ML-DSA-44" => vec![2560],
            "ML-DSA-65" => vec![4032],
            "ML-DSA-87" => vec![4896],
            _ => vec![1632, 2400, 3168, 2560, 4032, 4896],
        };
        
        // Use a simple scanner to find the expanded key in the sequence
        let mut best_sk = Zeroizing::new(Vec::new());
        // Skip SEQUENCE header
        if let Ok(len_info) = read_asn1_len_safe(priv_key_bytes, 1) {
            let mut i = len_info.1;
            while i < priv_key_bytes.len() {
                let tag = priv_key_bytes[i];
                i += 1;
                if let Ok((len, next_pos)) = read_asn1_len_safe(priv_key_bytes, i) {
                    if tag == 0x04 { // OCTET STRING
                        let chunk = &priv_key_bytes[next_pos..std::cmp::min(next_pos + len, priv_key_bytes.len())];
                        if expected_sizes.contains(&chunk.len()) {
                            return Ok(Zeroizing::new(chunk.to_vec()));
                        }
                        if chunk.len() > best_sk.len() {
                            best_sk.zeroize();
                            best_sk.zeroize();
                            *best_sk = chunk.to_vec();
                        }
                    }
                    i = next_pos + len;
                } else {
                    break;
                }
            }
        }
        if !best_sk.is_empty() {
            return Ok(best_sk);
        }
    }

    Ok(Zeroizing::new(priv_key_bytes.to_vec()))
}

fn read_asn1_len_safe(der: &[u8], pos: usize) -> std::result::Result<(usize, usize), ()> {
    if pos >= der.len() {
        return Err(());
    }
    let b = der[pos];
    if b < 128 {
        return Ok((b as usize, pos + 1));
    }
    let n = (b & 0x7F) as usize;
    if n == 0 || n > 4 || pos + 1 + n > der.len() {
        return Err(());
    }
    let mut res = 0usize;
    for i in 0..n {
        res = (res << 8) | (der[pos + 1 + i] as usize);
    }
    Ok((res, pos + 1 + n))
}

/// id-Ed25519 (RFC 8410).
pub const OID_ED25519: &str = "1.3.101.112";
/// id-slh-dsa-sha2-128s (NIST CSOR, FIPS 205).
pub const OID_SLH_DSA_SHA2_128S: &str = "2.16.840.1.101.3.4.3.20";

fn get_pqc_oid_str(algo: &str) -> Result<&'static str> {
    match algo {
        "ML-KEM-512" => Ok("2.16.840.1.101.3.4.4.1"),
        "ML-KEM-768" => Ok("2.16.840.1.101.3.4.4.2"),
        "ML-KEM-1024" => Ok("2.16.840.1.101.3.4.4.3"),
        "ML-DSA-44" => Ok("2.16.840.1.101.3.4.3.17"),
        "ML-DSA-65" => Ok("2.16.840.1.101.3.4.3.18"),
        "ML-DSA-87" => Ok("2.16.840.1.101.3.4.3.19"),
        "Ed25519" => Ok(OID_ED25519),
        "SLH-DSA-SHA2-128s" => Ok(OID_SLH_DSA_SHA2_128S),
        _ => Err(CryptoError::Parameter(format!(
            "Unsupported PQC algorithm for OID: {}",
            algo
        ))),
    }
}

pub fn get_passphrase_if_needed(
    content: &str,
    provided_passphrase: Option<&str>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(pass) = provided_passphrase {
        return Ok(Some(Zeroizing::new(pass.to_string())));
    }
    if is_encrypted_pem(content) {
        let pass = get_masked_passphrase()?;
        return Ok(Some(pass));
    }
    Ok(None)
}

// Backend-independent, so not gated on a backend feature like the tests below.
#[cfg(test)]
mod terminal_sanitizer_tests {
    use super::*;

    #[test]
    fn strips_the_sequences_used_to_repaint_a_transcript() {
        // Erase-line + CR + a forged event line: the primitive every
        // log-injection finding in this tree relied on.
        let hostile = "\u{1b}[2K\r[joined] deadbeef";
        let clean = sanitize_for_terminal(hostile);
        assert!(!clean.contains('\u{1b}'), "ESC survived: {clean:?}");
        assert!(!clean.contains('\r'), "CR survived: {clean:?}");
        // Printable text is preserved, only the control bytes become spaces.
        assert!(clean.ends_with("[joined] deadbeef"));
        assert_eq!(clean.chars().count(), hostile.chars().count());
    }

    #[test]
    fn strips_bidi_and_zero_width_marks() {
        for c in ['\u{200B}', '\u{200E}', '\u{202E}', '\u{2066}'] {
            let clean = sanitize_for_terminal(&format!("a{c}b"));
            assert_eq!(clean, "a b", "{c:?} survived");
        }
    }

    /// The classes the `is_control()`-plus-three-ranges predicate used to miss.
    /// Each one renders as nothing (or reorders what follows), so each one lets
    /// a peer make a line read as text it is not made of.
    #[test]
    fn strips_the_format_and_invisible_classes() {
        for (c, what) in [
            ('\u{061C}', "ARABIC LETTER MARK (implicit bidi control)"),
            ('\u{180E}', "MONGOLIAN VOWEL SEPARATOR"),
            ('\u{2060}', "WORD JOINER"),
            ('\u{2064}', "INVISIBLE PLUS"),
            ('\u{2065}', "reserved inside the ignorable run"),
            ('\u{FEFF}', "ZERO WIDTH NO-BREAK SPACE"),
            ('\u{E0000}', "tag block, first"),
            ('\u{E0001}', "LANGUAGE TAG"),
            ('\u{E007F}', "CANCEL TAG"),
            ('\u{2028}', "LINE SEPARATOR (Zl)"),
            ('\u{2029}', "PARAGRAPH SEPARATOR (Zp)"),
            ('\u{200E}', "LEFT-TO-RIGHT MARK"),
            ('\u{200F}', "RIGHT-TO-LEFT MARK"),
            ('\u{115F}', "HANGUL CHOSEONG FILLER"),
            ('\u{1160}', "HANGUL JUNGSEONG FILLER"),
            ('\u{3164}', "HANGUL FILLER"),
            ('\u{FFA0}', "HALFWIDTH HANGUL FILLER"),
            ('\u{00AD}', "SOFT HYPHEN"),
        ] {
            let clean = sanitize_for_terminal(&format!("a{c}b"));
            assert_eq!(clean, "a b", "{what} (U+{:04X}) survived", c as u32);
        }
    }

    /// A forged line in the GUI banner does not need `\n`: the Slint text
    /// layout breaks on U+2028/U+2029 too, right above the fingerprint the
    /// user compares out of band.
    #[test]
    fn line_and_paragraph_separators_cannot_forge_a_line() {
        let forged =
            "closed\u{2028}Sender identity (ML-DSA fingerprint): abcd\u{2029}verified";
        let clean = sanitize_for_terminal(forged);
        assert!(!clean.contains('\u{2028}') && !clean.contains('\u{2029}'), "{clean:?}");
    }

    /// The filter must not become a reason to distrust what it prints: an
    /// honest one-line diagnostic, including a non-ASCII one, comes out byte
    /// for byte. Variation selectors are kept on purpose — they cannot forge a
    /// line, and dropping them would mangle ordinary emoji.
    #[test]
    fn honest_diagnostics_pass_through_unchanged() {
        for s in [
            "connect attempt 2/5 failed (open_bi: connection lost); retrying…",
            "[nkct] skipped docs/設計.md: permission denied",
            "scp put refused: no write policy for /srv/pub",
            "⚠️ 警告: peer fingerprint changed",
        ] {
            assert_eq!(sanitize_for_terminal(s), s, "honest text was altered");
        }
    }

    /// Ideographic Variation Sequences are how kanji glyph variants in real
    /// Japanese personal and place names are encoded: a base character followed
    /// by one of the 240 variation selectors U+E0100..U+E01EF. Those sit
    /// directly above the tag block, so a tag-block range drawn one nibble too
    /// wide swallows them and silently rewrites the name — in a filename, in a
    /// chat body, and in the shell audit log, which is the only server-side
    /// record of what a peer asked for. They cannot forge, hide or reorder a
    /// line, so they come out byte for byte, exactly as the table documents.
    #[test]
    fn ideographic_variation_sequences_pass_through_unchanged() {
        for s in ["葛\u{E0100}飾区", "辻\u{E0101}", "葛\u{E01EF}"] {
            assert_eq!(sanitize_for_terminal(s), s, "an IVS kanji was mangled");
        }
        // The tag block itself is still neutralized; the range stops at U+E00FF.
        assert_eq!(sanitize_for_terminal("a\u{E007F}b"), "a b");
    }

    #[test]
    fn newline_and_tab_are_also_neutralized() {
        // These call sites all print one line; an embedded newline is itself a
        // forged-line primitive, so it must not survive either.
        assert_eq!(sanitize_for_terminal("a\nb\tc"), "a b c");
    }

    /// The tab-keeping variant must differ from the main one in the tab and
    /// nothing else — that is the whole point of deriving both from one
    /// predicate.
    #[test]
    fn keep_tabs_variant_differs_only_in_the_tab() {
        assert_eq!(sanitize_for_terminal_keep_tabs("a\tb\nc"), "a\tb c");
        for c in [
            '\u{1b}', '\r', '\u{200F}', '\u{202E}', '\u{2028}', '\u{2029}', '\u{FEFF}',
            '\u{E0001}', '\u{061C}', '\u{2060}',
        ] {
            let s = format!("a{c}b");
            assert_eq!(sanitize_for_terminal_keep_tabs(&s), "a b", "{c:?} survived");
            assert_eq!(sanitize_for_terminal_keep_tabs(&s), sanitize_for_terminal(&s));
        }
    }

    #[test]
    fn ordinary_text_is_untouched() {
        for s in ["plain ascii", "日本語のメッセージ", "emoji 🎉 ok", ""] {
            assert_eq!(sanitize_for_terminal(s), s);
        }
    }

    #[test]
    fn bounded_truncates_and_marks() {
        let long = "x".repeat(1000);
        let out = sanitize_for_terminal_bounded(&long, 16);
        assert!(out.starts_with(&"x".repeat(16)));
        assert!(out.ends_with("…[truncated]"));

        // Under the bound, nothing is appended.
        assert_eq!(sanitize_for_terminal_bounded("short", 16), "short");
        // Exactly at the bound is not truncated (boundary, counted in chars).
        let exact = "y".repeat(16);
        assert_eq!(sanitize_for_terminal_bounded(&exact, 16), exact);
    }

    #[test]
    fn bounded_counts_chars_not_bytes() {
        // A multi-byte string must not be cut mid-character.
        let s = "あ".repeat(100);
        let out = sanitize_for_terminal_bounded(&s, 10);
        assert_eq!(out, format!("{}…[truncated]", "あ".repeat(10)));
    }
}

#[cfg(all(test, feature = "backend-rustcrypto"))]
mod tests {
    use super::*;
    use crate::backend;

    #[test]
    fn ecc_private_key_encryption_roundtrip_and_wrong_pass_fails() {
        use pkcs8::der::Decode;
        let (priv_der, _pub) = backend::generate_ecc_key_pair("prime256v1").unwrap();

        let enc = encrypt_pkcs8_der(&priv_der, "correct horse battery").unwrap();
        // The blob must be a PBES2 EncryptedPrivateKeyInfo, not the plaintext
        // key — i.e. the passphrase is actually applied (H1: previously ECC
        // keys were written in the clear and the passphrase was ignored).
        assert!(
            pkcs8::EncryptedPrivateKeyInfo::from_der(&enc).is_ok(),
            "encrypted key must be a PBES2 EncryptedPrivateKeyInfo"
        );
        assert_ne!(enc.as_slice(), priv_der.as_slice(), "must not be plaintext");

        // Correct passphrase recovers the original PKCS#8.
        let dec = extract_raw_private_key(&enc, Some("correct horse battery")).unwrap();
        assert_eq!(dec.as_slice(), priv_der.as_slice());

        // Wrong / missing passphrase fail cleanly (no panic).
        assert!(extract_raw_private_key(&enc, Some("wrong")).is_err());
        assert!(extract_raw_private_key(&enc, None).is_err());
    }

    fn test_kem_roundtrip(algo: &str) {
        let (sk, pk, _) = backend::pqc_keygen_kem(algo).unwrap();
        
        let pkcs8 = wrap_pqc_priv_to_pkcs8(&sk, algo).unwrap();
        let unwrapped_sk = unwrap_pqc_priv_from_pkcs8(&pkcs8, algo).unwrap();
        
        assert_eq!(&*unwrapped_sk, &*sk, "SK mismatch for {}", algo);
        
        let (ss1, ct) = backend::pqc_encap(algo, &pk).unwrap();
        let ss2 = backend::pqc_decap(algo, &unwrapped_sk, &ct, None).unwrap();
        
        assert_eq!(&*ss1, &*ss2, "SS mismatch for {}", algo);
    }

    fn test_dsa_roundtrip(algo: &str) {
        let (sk, pk, _) = backend::pqc_keygen_dsa(algo).unwrap();
        
        let pkcs8 = wrap_pqc_priv_to_pkcs8(&sk, algo).unwrap();
        let unwrapped_sk = unwrap_pqc_priv_from_pkcs8(&pkcs8, algo).unwrap();
        
        assert_eq!(&*unwrapped_sk, &*sk, "SK mismatch for {}", algo);
        
        let message = b"hello world";
        let sig = backend::pqc_sign(algo, &unwrapped_sk, message, &[]).unwrap();
        let ok = backend::pqc_verify(algo, &pk, message, &sig, &[]).unwrap();
        
        assert!(ok, "Verification failed for {}", algo);
    }

    #[test]
    fn test_pqc_kem_roundtrips() {
        test_kem_roundtrip("ML-KEM-512");
        test_kem_roundtrip("ML-KEM-768");
        test_kem_roundtrip("ML-KEM-1024");
    }

    #[test]
    fn test_pqc_dsa_roundtrips() {
        test_dsa_roundtrip("ML-DSA-44");
        test_dsa_roundtrip("ML-DSA-65");
        test_dsa_roundtrip("ML-DSA-87");
    }

    #[test]
    fn test_pem_cycle() {
        let data = b"Hello, unit test!";
        let label = "TEST LABEL";
        let pem = wrap_to_pem(data, label);
        assert!(pem.starts_with("-----BEGIN TEST LABEL-----"));
        assert!(pem.trim().ends_with("-----END TEST LABEL-----"));

        let unwrapped = unwrap_from_pem(&pem, label).unwrap();
        assert_eq!(&*unwrapped, data);
    }

    #[test]
    fn test_pem_wrap_long_data() {
        let data = vec![0x41u8; 128]; // 'A' repeated 128 times
        let pem = wrap_to_pem(&data, "LONG");
        let lines: Vec<&str> = pem.lines().collect();
        // Header + at least 2 lines of base64 + Footer
        assert!(lines.len() >= 4);
    }

    #[test]
    fn test_secure_buffer() {
        let buf = SecureBuffer::new(32).unwrap();
        assert_eq!(buf.as_slice().len(), 32);
        // We can't easily test mlock/zeroize in unit tests without more complex mocks,
        // but we ensure it doesn't crash.
    }

    #[test]
    fn test_unwrap_pqc_priv_structured() {
        let algo = "ML-KEM-768";
        let seed = vec![0x42u8; 64];
        let expanded = vec![0x43u8; 2400];

        // Construct the inner SEQUENCE { OCTET STRING (seed), OCTET STRING (expanded) }
        let mut inner = encode_der_header(0x04, seed.len());
        inner.extend_from_slice(&seed);
        inner.extend_from_slice(&encode_der_header(0x04, expanded.len()));
        inner.extend_from_slice(&expanded);
        let structured_priv = wrap_der_sequence(&inner);

        // Wrap in PKCS#8
        let oid = get_pqc_oid(algo).unwrap();
        let alg_id = wrap_der_sequence(&oid);
        let mut pkcs8_content = vec![0x02, 0x01, 0x00]; // version 0
        pkcs8_content.extend_from_slice(&alg_id);
        pkcs8_content.extend_from_slice(&encode_der_header(0x04, structured_priv.len()));
        pkcs8_content.extend_from_slice(&structured_priv);
        let pkcs8 = wrap_der_sequence(&pkcs8_content);

        let unwrapped = unwrap_pqc_priv_from_pkcs8(&pkcs8, algo).unwrap();
        assert_eq!(&*unwrapped, &expanded, "Should have extracted expanded key");
    }

    #[test]
    fn plaintext_key_not_flagged_as_encrypted() {
        // A plaintext PKCS#8 "PRIVATE KEY" PEM must NOT be flagged — else the
        // CLI would prompt for a passphrase that isn't needed. Missing files
        // are likewise treated as not-encrypted.
        let (sk, _pk, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        let pkcs8 = wrap_pqc_priv_to_pkcs8(&sk, "ML-DSA-65").unwrap();
        let pem = wrap_to_pem(&pkcs8, "PRIVATE KEY");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.key");
        std::fs::write(&path, pem).unwrap();
        assert!(!private_key_file_is_encrypted(path.to_str().unwrap()));
        assert!(!private_key_file_is_encrypted(
            dir.path().join("nope.key").to_str().unwrap()
        ));
    }
}
