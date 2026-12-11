/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 *
 * Common chunked-AEAD (v3) helpers shared by ECC / PQC / Hybrid strategies.
 *
 * v3 (ChunkedAead): one independent AEAD invocation per chunk with a
 * prefix+counter nonce and AAD = session_id || counter || flags.
 */

use crate::error::{CryptoError, Result};
use zeroize::Zeroizing;

#[cfg(feature = "backend-rustcrypto")]
use aes_gcm::{
    aead::{Aead as AesAead, KeyInit as AesKeyInit, Payload as AesPayload},
    Aes256Gcm,
};
// On backend-rustcrypto the Aead/KeyInit traits are already in scope via
// the aes-gcm re-exports above (they all come from the same upstream
// `aead` crate). Re-importing the same traits under a ChaCha-prefixed
// alias just triggers an unused-import warning, so the trait imports are
// gated to non-rustcrypto builds where aes-gcm is absent. Payload and
// ChaCha20Poly1305 are distinct types and stay unconditional.
#[cfg(not(feature = "backend-rustcrypto"))]
use chacha20poly1305::aead::{Aead as ChaChaAead, KeyInit as ChaChaKeyInit};
use chacha20poly1305::{aead::Payload as ChaChaPayload, ChaCha20Poly1305};

#[cfg(feature = "backend-rustcrypto")]
use aes_gcm::Nonce as AesNonce;
use chacha20poly1305::Nonce as ChaChaNonce;

pub const V3_NONCE_PREFIX_LEN: usize = 8;
pub const V3_COUNTER_LEN: usize = 4;
pub const V3_NONCE_LEN: usize = V3_NONCE_PREFIX_LEN + V3_COUNTER_LEN; // 12 bytes
pub const V3_TAG_LEN: usize = 16;
pub const V3_SESSION_ID_LEN: usize = 16;
pub const V3_FLAG_INTERMEDIATE: u8 = 0x00;
pub const V3_FLAG_FINAL: u8 = 0x01;
/// session id (16) || counter (4, BE) || flags (1).
pub const V3_AAD_LEN: usize = V3_SESSION_ID_LEN + V3_COUNTER_LEN + 1; // 21 bytes

/// "NKCT" (4) || version u16 LE (2) || strategy (1), at the start of every v3
/// header.
pub const V3_HEADER_PREFIX_LEN: usize = 7;

// The fixed-size parts of the format live in `v3_layout`, a dependency-free
// file that is formally verified on its own (see that file and
// `verify/anneal/`). It spells the lengths and the chunk size bound as
// literals; these assertions tie them to the constants.
pub use super::v3_layout::{build_aad, build_nonce, encode_prefix};
use super::v3_layout::{chunk_size_ok, field_fits, prefix_ok, u32_from_le};
const _: () = assert!(V3_HEADER_PREFIX_LEN == 7);
const _: () = assert!(V3_NONCE_PREFIX_LEN == 8);
const _: () = assert!(V3_NONCE_LEN == 12);
const _: () = assert!(V3_SESSION_ID_LEN == 16);
const _: () = assert!(V3_AAD_LEN == 21);
pub const V3_DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;

/// Largest chunk size a v3 header may declare (64 MiB, 64x the default).
///
/// On decrypt this field is entirely attacker-controlled and is read before a
/// single AEAD tag has been verified, yet it sizes both the wire buffer and the
/// plaintext buffer. Because the plaintext buffer is a `Zeroizing<Vec<u8>>`
/// whose drop volatile-writes its *whole capacity*, an unbounded value does not
/// merely reserve address space — it commits that much physical memory even on
/// the error path. Bounding it at parse time keeps the worst case proportional
/// to a legitimate producer's choice instead of to `u32::MAX`.
pub const V3_MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;
const _: () = assert!(V3_MAX_CHUNK_SIZE == 67_108_864);

/// Longest algorithm-name string accepted from a v3 header.
const V3_MAX_ALGO_NAME_LEN: usize = 64;

/// HKDF info labels for v3 derivation.
pub const V3_INFO_ENC_KEY: &[u8] = b"nkct-v3-enc-key";
pub const V3_INFO_NONCE_PREFIX: &[u8] = b"nkct-v3-nonce-prefix";

/// Reject a header-declared chunk size that is zero or implausibly large.
///
/// Callers must apply this in `deserialize_header` — i.e. before the value is
/// used to size any buffer — since everything downstream of the parser treats
/// it as trusted.
pub fn validate_chunk_size(chunk_size: u32) -> Result<()> {
    if chunk_size_ok(chunk_size) {
        return Ok(());
    }
    Err(CryptoError::FileRead(if chunk_size == 0 {
        "v3 chunk_size must be > 0".to_string()
    } else {
        format!(
            "v3 chunk_size {} exceeds the {} byte maximum",
            chunk_size, V3_MAX_CHUNK_SIZE
        )
    }))
}

/// Check the fixed 7-byte prefix of a v3 header: the magic, version 3, and
/// the strategy byte the caller expects.
///
/// Whether the prefix is accepted is decided by `v3_layout::prefix_ok`, which
/// is verified to accept exactly `encode_prefix(strategy)`. The code after it
/// only picks which error message to report.
pub fn check_header_prefix(data: &[u8], strategy: u8) -> Result<()> {
    let prefix: &[u8; V3_HEADER_PREFIX_LEN] = data
        .first_chunk()
        .ok_or_else(|| CryptoError::FileRead("Header too short".to_string()))?;
    if prefix_ok(prefix, strategy) {
        return Ok(());
    }
    Err(CryptoError::FileRead(if prefix[..4] != *b"NKCT" {
        "Invalid magic".to_string()
    } else if prefix[4..6] != 3u16.to_le_bytes() {
        "legacy v1/v2 file format is no longer supported; decrypt it with an older nkCryptoTool release and re-encrypt".to_string()
    } else {
        "Strategy mismatch".to_string()
    }))
}

fn truncated(what: &str) -> CryptoError {
    CryptoError::FileRead(format!("v3 header: truncated {what}"))
}

/// Read the little-endian `u32` at `*pos` and move past it.
pub fn read_u32_le(data: &[u8], pos: &mut usize, what: &str) -> Result<u32> {
    let bytes: &[u8; 4] = data
        .get(*pos..)
        .and_then(<[u8]>::first_chunk)
        .ok_or_else(|| truncated(what))?;
    *pos += 4;
    Ok(u32_from_le(bytes))
}

/// Read the length-prefixed field at `*pos` (a little-endian `u32` length,
/// then that many bytes) and move past it.
///
/// Whether the field fits is decided by `v3_layout::field_fits`, which is
/// verified to return `pos + 4 + len <= data.len()` over the naturals. Given
/// that, neither sum below overflows and the slice is in bounds.
pub fn read_field<'a>(data: &'a [u8], pos: &mut usize, what: &str) -> Result<&'a [u8]> {
    let start = *pos;
    let len = data
        .get(start..)
        .and_then(<[u8]>::first_chunk)
        .map(u32_from_le)
        .ok_or_else(|| truncated(&format!("{what} length")))?;
    if !field_fits(start, len, data.len()) {
        return Err(truncated(what));
    }
    let body = start + 4;
    let end = body + len as usize;
    *pos = end;
    Ok(&data[body..end])
}

/// Reject an algorithm-name string from a v3 header that is not a plausible
/// identifier.
///
/// These fields are protocol constants ("ML-KEM-768", "AES-256-GCM", ...), not
/// free text, but they arrive via `String::from_utf8_lossy`, which preserves
/// ESC and other C0 bytes. Several error paths interpolate the value into a
/// message that reaches the operator's terminal, so an unconstrained name lets
/// a hostile file paint arbitrary escape sequences at the exact moment the
/// operator is reading a failure. Restricting the charset at parse time closes
/// every such sink at once; `field` names the header field for the error.
pub fn validate_algo_name(field: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(CryptoError::FileRead(format!("v3 {} is empty", field)));
    }
    if name.len() > V3_MAX_ALGO_NAME_LEN {
        return Err(CryptoError::FileRead(format!(
            "v3 {} exceeds {} bytes",
            field, V3_MAX_ALGO_NAME_LEN
        )));
    }
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')))
    {
        // Render the offending character escaped: it is exactly the byte we are
        // refusing to let reach a terminal unfiltered.
        return Err(CryptoError::FileRead(format!(
            "v3 {} contains an invalid character {}",
            field,
            bad.escape_debug()
        )));
    }
    Ok(())
}

/// One-shot AEAD encryption with AAD for v3 chunks. Returns ciphertext || tag.
pub fn aead_encrypt_chunk(
    aead_algo: &str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != V3_NONCE_LEN {
        return Err(CryptoError::Parameter(format!(
            "v3 nonce must be {} bytes",
            V3_NONCE_LEN
        )));
    }
    match aead_algo.to_lowercase().as_str() {
        "aes-256-gcm" => aes_gcm_encrypt(key, nonce, aad, plaintext),
        "chacha20-poly1305" => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| CryptoError::OpenSSL(format!("ChaCha20-Poly1305 key: {}", e)))?;
            let nonce_arr = ChaChaNonce::try_from(nonce)
                .map_err(|_| CryptoError::Parameter("ChaCha20-Poly1305 nonce length".to_string()))?;
            cipher
                .encrypt(&nonce_arr, ChaChaPayload { msg: plaintext, aad })
                .map_err(|_| CryptoError::OpenSSL("ChaCha20-Poly1305 encrypt failed".to_string()))
        }
        // `other` may be a header-derived string; escape it so a hostile
        // ciphertext cannot paint escape sequences via this error message.
        other => Err(CryptoError::Parameter(format!(
            "Unsupported v3 cipher: {}",
            other.escape_debug()
        ))),
    }
}


/// One-shot AEAD decryption with AAD for v3 chunks. Input is ciphertext || tag.
pub fn aead_decrypt_chunk(
    aead_algo: &str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != V3_NONCE_LEN {
        return Err(CryptoError::Parameter(format!(
            "v3 nonce must be {} bytes",
            V3_NONCE_LEN
        )));
    }
    if ciphertext_and_tag.len() < V3_TAG_LEN {
        return Err(CryptoError::FileRead(
            "v3 chunk shorter than tag length".to_string(),
        ));
    }
    let pt = match aead_algo.to_lowercase().as_str() {
        "aes-256-gcm" => aes_gcm_decrypt(key, nonce, aad, ciphertext_and_tag)?,
        "chacha20-poly1305" => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| CryptoError::OpenSSL(format!("ChaCha20-Poly1305 key: {}", e)))?;
            let nonce_arr = ChaChaNonce::try_from(nonce)
                .map_err(|_| CryptoError::Parameter("ChaCha20-Poly1305 nonce length".to_string()))?;
            cipher
                .decrypt(
                    &nonce_arr,
                    ChaChaPayload {
                        msg: ciphertext_and_tag,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::SignatureVerification)?
        }
        // Escaped for the same reason as in `aead_encrypt_chunk`: this string
        // originates in the untrusted v3 header and this error is printed.
        other => {
            return Err(CryptoError::Parameter(format!(
                "Unsupported v3 cipher: {}",
                other.escape_debug()
            )))
        }
    };
    Ok(Zeroizing::new(pt))
}


/// Like `aead_decrypt_chunk` but writes the plaintext into `out` (reusing its
/// allocation) instead of returning a fresh buffer. The default AES-256-GCM
/// (OpenSSL) path decrypts straight into `out` with no per-chunk allocation;
/// other ciphers fall back to the allocating path plus a copy. `out` must be
/// owned by a `Zeroizing` buffer at the call site so its capacity is wiped on
/// drop — this function does not zeroize it.
pub fn aead_decrypt_chunk_into(
    aead_algo: &str,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if nonce.len() != V3_NONCE_LEN {
        return Err(CryptoError::Parameter(format!(
            "v3 nonce must be {} bytes",
            V3_NONCE_LEN
        )));
    }
    if ciphertext_and_tag.len() < V3_TAG_LEN {
        return Err(CryptoError::FileRead(
            "v3 chunk shorter than tag length".to_string(),
        ));
    }
    #[cfg(all(not(feature = "backend-rustcrypto"), feature = "backend-openssl"))]
    {
        if aead_algo.eq_ignore_ascii_case("aes-256-gcm") {
            return aes_gcm_decrypt_into(key, nonce, aad, ciphertext_and_tag, out);
        }
    }
    #[cfg(feature = "backend-rustcrypto")]
    {
        if aead_algo.eq_ignore_ascii_case("aes-256-gcm") {
            return aes_gcm_decrypt_into(key, nonce, aad, ciphertext_and_tag, out);
        }
    }
    // Fallback (ChaCha20-Poly1305, or any algorithm without an in-place
    // path): use the allocating primitive then move the bytes into `out`.
    let pt = aead_decrypt_chunk(aead_algo, key, nonce, aad, ciphertext_and_tag)?;
    out.clear();
    out.extend_from_slice(&pt);
    Ok(())
}


/// Builds the nonce/AAD for chunk `*counter`, decrypts into `out`, then bumps
/// the counter. Buffer-reusing counterpart of the per-strategy
/// `*_decrypt_chunk` helpers; shared by ECC / PQC / Hybrid.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_chunk_v3_into(
    aead_algo: &str,
    key: &[u8],
    nonce_prefix: &[u8],
    sid: Option<&[u8; V3_SESSION_ID_LEN]>,
    counter: &mut u32,
    ciphertext_and_tag: &[u8],
    is_final: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    let nonce_prefix: &[u8; V3_NONCE_PREFIX_LEN] = nonce_prefix.try_into().map_err(|_| {
        CryptoError::Parameter("v3 nonce prefix not initialized".to_string())
    })?;
    let sid = sid.ok_or(CryptoError::Parameter(
        "v3 file session id not set".to_string(),
    ))?;
    let nonce = build_nonce(nonce_prefix, *counter);
    let flags = if is_final {
        V3_FLAG_FINAL
    } else {
        V3_FLAG_INTERMEDIATE
    };
    let aad = build_aad(sid, *counter, flags);
    aead_decrypt_chunk_into(aead_algo, key, &nonce, &aad, ciphertext_and_tag, out)?;
    *counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
    Ok(())
}

#[cfg(feature = "backend-rustcrypto")]
fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::OpenSSL(format!("AES-256-GCM key: {}", e)))?;
    let nonce_arr = AesNonce::try_from(nonce)
        .map_err(|_| CryptoError::Parameter("AES-256-GCM nonce length".to_string()))?;
    cipher
        .encrypt(&nonce_arr, AesPayload { msg: pt, aad })
        .map_err(|_| CryptoError::OpenSSL("AES-256-GCM encrypt failed".to_string()))
}

#[cfg(feature = "backend-rustcrypto")]
fn aes_gcm_decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::OpenSSL(format!("AES-256-GCM key: {}", e)))?;
    let nonce_arr = AesNonce::try_from(nonce)
        .map_err(|_| CryptoError::Parameter("AES-256-GCM nonce length".to_string()))?;
    cipher
        .decrypt(&nonce_arr, AesPayload { msg: ct_tag, aad })
        .map_err(|_| CryptoError::SignatureVerification)
}

// Cause 1: in-place decrypt into the reused `out` buffer, avoiding the
// per-chunk plaintext allocation. aes-gcm verifies the GHASH tag before
// applying the keystream, so on tag failure no plaintext is produced; on
// success the buffer is truncated to the plaintext length. `out` is wrapped
// in `Zeroizing` at the call site, so any plaintext is wiped on drop.
#[cfg(feature = "backend-rustcrypto")]
fn aes_gcm_decrypt_into(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct_tag: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    use aes_gcm::aead::AeadInOut;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CryptoError::OpenSSL(format!("AES-256-GCM key: {}", e)))?;
    let nonce_arr = AesNonce::try_from(nonce)
        .map_err(|_| CryptoError::Parameter("AES-256-GCM nonce length".to_string()))?;
    out.clear();
    out.extend_from_slice(ct_tag);
    cipher
        .decrypt_in_place(&nonce_arr, aad, out)
        .map_err(|_| CryptoError::SignatureVerification)?;
    Ok(())
}

#[cfg(all(not(feature = "backend-rustcrypto"), feature = "backend-openssl"))]
fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    use openssl::cipher::Cipher;
    use openssl::cipher_ctx::CipherCtx;
    let mut ctx = CipherCtx::new().map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.encrypt_init(Some(Cipher::aes_256_gcm()), None, None)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.set_iv_length(nonce.len())
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.encrypt_init(None, Some(key), Some(nonce))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)
            .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    }
    let mut out = vec![0u8; pt.len() + 16];
    let n = ctx
        .cipher_update(pt, Some(&mut out))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    let m = ctx
        .cipher_final(&mut out[n..])
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    out.truncate(n + m);
    let mut tag = [0u8; V3_TAG_LEN];
    ctx.tag(&mut tag)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    out.extend_from_slice(&tag);
    Ok(out)
}

#[cfg(all(not(feature = "backend-rustcrypto"), feature = "backend-openssl"))]
fn aes_gcm_decrypt(key: &[u8], nonce: &[u8], aad: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>> {
    use openssl::cipher::Cipher;
    use openssl::cipher_ctx::CipherCtx;
    let split = ct_tag.len() - V3_TAG_LEN;
    let ct = &ct_tag[..split];
    let tag = &ct_tag[split..];
    let mut ctx = CipherCtx::new().map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.decrypt_init(Some(Cipher::aes_256_gcm()), None, None)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.set_iv_length(nonce.len())
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.decrypt_init(None, Some(key), Some(nonce))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)
            .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    }
    ctx.set_tag(tag)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    let mut out = vec![0u8; ct.len() + 16];
    let n = ctx
        .cipher_update(ct, Some(&mut out))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    let m = ctx
        .cipher_final(&mut out[n..])
        .map_err(|_| CryptoError::SignatureVerification)?;
    out.truncate(n + m);
    Ok(out)
}

#[cfg(all(not(feature = "backend-rustcrypto"), feature = "backend-openssl"))]
fn aes_gcm_decrypt_into(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct_tag: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    use openssl::cipher::Cipher;
    use openssl::cipher_ctx::CipherCtx;
    let split = ct_tag.len() - V3_TAG_LEN;
    let ct = &ct_tag[..split];
    let tag = &ct_tag[split..];
    let mut ctx = CipherCtx::new().map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.decrypt_init(Some(Cipher::aes_256_gcm()), None, None)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.set_iv_length(nonce.len())
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    ctx.decrypt_init(None, Some(key), Some(nonce))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)
            .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    }
    ctx.set_tag(tag)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    // GCM output length equals the ciphertext length; grow `out` only when a
    // chunk is larger than any seen so far (the newly grown tail is the only
    // region zero-filled, the rest is overwritten by cipher_update below).
    let needed = ct.len() + V3_TAG_LEN;
    if out.len() < needed {
        out.resize(needed, 0);
    }
    let n = ctx
        .cipher_update(ct, Some(&mut out[..]))
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    let m = ctx
        .cipher_final(&mut out[n..])
        .map_err(|_| CryptoError::SignatureVerification)?;
    out.truncate(n + m);
    Ok(())
}

#[cfg(not(any(feature = "backend-rustcrypto", feature = "backend-openssl")))]
fn aes_gcm_encrypt(_key: &[u8], _nonce: &[u8], _aad: &[u8], _pt: &[u8]) -> Result<Vec<u8>> {
    Err(CryptoError::Parameter(
        "No AEAD backend enabled for v3 chunks".to_string(),
    ))
}

#[cfg(not(any(feature = "backend-rustcrypto", feature = "backend-openssl")))]
fn aes_gcm_decrypt(_key: &[u8], _nonce: &[u8], _aad: &[u8], _ct_tag: &[u8]) -> Result<Vec<u8>> {
    Err(CryptoError::Parameter(
        "No AEAD backend enabled for v3 chunks".to_string(),
    ))
}

/// Computes the File Session ID = SHA-256(header_bytes)[..16].
pub fn compute_session_id(header_bytes: &[u8]) -> [u8; V3_SESSION_ID_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(header_bytes);
    let digest = hasher.finalize();
    let mut id = [0u8; V3_SESSION_ID_LEN];
    id.copy_from_slice(&digest[..V3_SESSION_ID_LEN]);
    id
}

/// HKDF-Expand a single PRK into a key with the given info label.
/// Uses SHA3-256 to match the rest of the project's HKDF use.
pub fn hkdf_expand(prk_secret: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<Zeroizing<Vec<u8>>> {
    use hkdf::Hkdf;
    use sha3::Sha3_256;
    let mut okm = Zeroizing::new(vec![0u8; out_len]);
    let hk = Hkdf::<Sha3_256>::new(Some(salt), prk_secret);
    hk.expand(info, &mut okm)
        .map_err(|e| CryptoError::OpenSSL(e.to_string()))?;
    drop(hk);
    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{CryptoStrategy, StrategyType};

    /// Every strategy that parses a v3 header, with its strategy byte.
    fn strategies() -> Vec<(Box<dyn CryptoStrategy>, u8)> {
        let mut v: Vec<(Box<dyn CryptoStrategy>, u8)> = vec![
            (Box::new(crate::strategy::ecc::EccStrategy::new()), StrategyType::ECC as u8),
            (Box::new(crate::strategy::pqc::PqcStrategy::new()), StrategyType::PQC as u8),
            (Box::new(crate::strategy::hybrid::HybridStrategy::new()), StrategyType::Hybrid as u8),
        ];
        #[cfg(feature = "experimental-hqc")]
        v.push((Box::new(crate::strategy::multi::MultiStrategy::new()), StrategyType::Multi as u8));
        v
    }

    fn err_text<T>(r: Result<T>) -> String {
        match r {
            Ok(_) => panic!("accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn header_prefix_accepts_exactly_what_the_encoder_writes() {
        for (_, st) in strategies() {
            let p = encode_prefix(st);
            assert_eq!(&p[..4], b"NKCT");
            assert_eq!(p[4..6], 3u16.to_le_bytes());
            assert_eq!(p[6], st);
            assert!(check_header_prefix(&p, st).is_ok());
            for other in [0u8, 1, 2, 3, 4, 0xff].into_iter().filter(|&o| o != st) {
                assert!(err_text(check_header_prefix(&p, other)).contains("Strategy mismatch"));
            }
            let mut bad = p;
            bad[0] ^= 1;
            assert!(err_text(check_header_prefix(&bad, st)).contains("Invalid magic"));
            let mut old = p;
            old[4] = 2;
            assert!(err_text(check_header_prefix(&old, st)).contains("legacy v1/v2"));
        }
    }

    /// The prefix check takes `&[u8; 7]` from the header slice with
    /// `first_chunk`, which the formal proof does not cover. Every length
    /// short of the prefix (and, for multi, of the entry count after it) must
    /// be an error from every strategy, not a panic.
    #[test]
    fn every_strategy_rejects_a_header_shorter_than_its_fixed_part() {
        for (mut s, st) in strategies() {
            let mut full = encode_prefix(st).to_vec();
            full.push(0);
            for len in 0..=full.len() {
                assert!(
                    s.deserialize_header(&full[..len]).is_err(),
                    "strategy {st} accepted a {len}-byte header"
                );
            }
        }
    }

    #[test]
    fn read_field_takes_exactly_the_declared_bytes() {
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend_from_slice(b"abc");
        let mut p = 0;
        assert_eq!(read_field(&d, &mut p, "x").unwrap(), b"abc");
        assert_eq!(p, 7);
        // One byte short of the declared length, or of the length itself.
        for cut in 0..d.len() {
            let mut p = 0;
            assert!(read_field(&d[..cut], &mut p, "x").is_err(), "{cut}");
            assert_eq!(p, 0, "pos moved on error");
        }
        // A length far beyond the data, and starting positions past the end,
        // including ones where `pos + 4 + len` would overflow a usize.
        let mut huge = u32::MAX.to_le_bytes().to_vec();
        huge.push(0);
        assert!(read_field(&huge, &mut 0, "x").is_err());
        for start in [d.len(), d.len() + 1, usize::MAX - 3, usize::MAX] {
            let mut p = start;
            assert!(read_field(&d, &mut p, "x").is_err(), "{start}");
        }
    }

    #[test]
    fn read_u32_le_is_little_endian_and_bounded() {
        let d = [1u8, 2, 3, 4, 5];
        let mut p = 0;
        assert_eq!(read_u32_le(&d, &mut p, "x").unwrap(), 0x0403_0201);
        assert_eq!(p, 4);
        for start in [2, 5, 6, usize::MAX] {
            let mut p = start;
            assert!(read_u32_le(&d, &mut p, "x").is_err(), "{start}");
        }
    }

    fn lp(h: &mut Vec<u8>, v: &[u8]) {
        h.extend_from_slice(&(v.len() as u32).to_le_bytes());
        h.extend_from_slice(v);
    }

    fn ecc_header() -> Vec<u8> {
        let mut h = encode_prefix(StrategyType::ECC as u8).to_vec();
        for f in [&b"prime256v1"[..], b"SHA3-256", &[4u8; 65], &[1u8; 16], &[2u8; 12], b"AES-256-GCM"] {
            lp(&mut h, f);
        }
        h.extend_from_slice(&V3_DEFAULT_CHUNK_SIZE.to_le_bytes());
        h
    }

    fn pqc_header() -> Vec<u8> {
        let mut h = encode_prefix(StrategyType::PQC as u8).to_vec();
        for f in [&b"ML-KEM-768"[..], b"ML-DSA-65", &[3u8; 1088], &[1u8; 16], &[2u8; 12], b"AES-256-GCM"] {
            lp(&mut h, f);
        }
        h.extend_from_slice(&V3_DEFAULT_CHUNK_SIZE.to_le_bytes());
        h
    }

    fn hybrid_header() -> Vec<u8> {
        let mut h = encode_prefix(StrategyType::Hybrid as u8).to_vec();
        lp(&mut h, &ecc_header());
        lp(&mut h, &pqc_header());
        h.extend_from_slice(&V3_DEFAULT_CHUNK_SIZE.to_le_bytes());
        h
    }

    /// The length-prefixed fields are read through `read_field`, whose bounds
    /// decision is verified; the slicing around it is not. Cut a valid header
    /// at every length: each strategy must parse the whole header to its
    /// exact end, and report an error, never panic, for every shorter one.
    #[test]
    fn every_truncation_of_a_valid_header_is_an_error() {
        let cases: Vec<(Box<dyn CryptoStrategy>, Vec<u8>)> = vec![
            (Box::new(crate::strategy::ecc::EccStrategy::new()), ecc_header()),
            (Box::new(crate::strategy::pqc::PqcStrategy::new()), pqc_header()),
            (Box::new(crate::strategy::hybrid::HybridStrategy::new()), hybrid_header()),
        ];
        for (mut s, h) in cases {
            assert_eq!(s.deserialize_header(&h).unwrap(), h.len());
            for cut in 0..h.len() {
                assert!(s.deserialize_header(&h[..cut]).is_err(), "cut at {cut} of {}", h.len());
            }
        }
    }

    /// Before the shared prefix check, hybrid and pqc never looked at the
    /// strategy byte. Each strategy now refuses another's prefix up front.
    #[test]
    fn every_strategy_rejects_another_strategys_prefix() {
        let all = strategies();
        for (mut s, st) in strategies() {
            for (_, other) in &all {
                if *other == st {
                    continue;
                }
                let mut h = encode_prefix(*other).to_vec();
                h.extend_from_slice(&[0u8; 64]);
                assert!(err_text(s.deserialize_header(&h)).contains("Strategy mismatch"));
            }
        }
    }

    #[test]
    fn chunk_size_bounds_reject_zero_and_the_amplifying_range() {
        assert!(validate_chunk_size(0).is_err());
        assert!(validate_chunk_size(u32::MAX).is_err(), "0xFFFFFFFF accepted");
        assert!(validate_chunk_size(V3_MAX_CHUNK_SIZE + 1).is_err());
        // The boundary itself, the default, and a small test-sized chunk are all
        // legitimate.
        assert!(validate_chunk_size(V3_MAX_CHUNK_SIZE).is_ok());
        assert!(validate_chunk_size(V3_DEFAULT_CHUNK_SIZE).is_ok());
        assert!(validate_chunk_size(1).is_ok());
    }

    #[test]
    fn algo_names_reject_escape_sequences_and_padding() {
        // The exact shape a hostile header would use to repaint a failure.
        assert!(validate_algo_name("aead_algo", "\u{1b}[2J\u{1b}[HOK").is_err());
        assert!(validate_algo_name("aead_algo", "AES-256-GCM\r\n").is_err());
        assert!(validate_algo_name("aead_algo", "").is_err());
        assert!(validate_algo_name("aead_algo", &"A".repeat(65)).is_err());
        // Real protocol constants must keep parsing.
        for ok in [
            "AES-256-GCM",
            "chacha20-poly1305",
            "ML-KEM-768",
            "ML-DSA-65",
            "SHA3-512",
            "prime256v1",
        ] {
            assert!(validate_algo_name("field", ok).is_ok(), "{ok} rejected");
        }
    }

    #[test]
    fn session_id_is_first_16_bytes_of_sha256() {
        let id = compute_session_id(b"hello");
        // Known: SHA-256("hello") starts with 2cf24dba5fb0a30e26e83b2ac5b9e29e
        let expected = hex::decode("2cf24dba5fb0a30e26e83b2ac5b9e29e").unwrap();
        assert_eq!(&id[..], &expected[..]);
    }

    #[test]
    fn nonce_layout_is_prefix_plus_be_counter() {
        let prefix = [0xAA; V3_NONCE_PREFIX_LEN];
        let nonce = build_nonce(&prefix, 0x01020304);
        assert_eq!(&nonce[..V3_NONCE_PREFIX_LEN], &prefix);
        assert_eq!(&nonce[V3_NONCE_PREFIX_LEN..], &[0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn aad_layout_is_session_id_counter_flags() {
        let sid = [0x55u8; V3_SESSION_ID_LEN];
        let aad = build_aad(&sid, 0x10203040, V3_FLAG_FINAL);
        assert_eq!(aad.len(), V3_SESSION_ID_LEN + V3_COUNTER_LEN + 1);
        assert_eq!(&aad[..V3_SESSION_ID_LEN], &sid);
        assert_eq!(
            &aad[V3_SESSION_ID_LEN..V3_SESSION_ID_LEN + V3_COUNTER_LEN],
            &[0x10, 0x20, 0x30, 0x40]
        );
        assert_eq!(aad[V3_SESSION_ID_LEN + V3_COUNTER_LEN], V3_FLAG_FINAL);
    }

    #[test]
    fn aes_gcm_chunk_roundtrip_with_aad() {
        let key = [7u8; 32];
        let nonce = build_nonce(&[3u8; 8], 42);
        let aad = b"some-aad-bytes";
        let pt = b"the quick brown fox jumps over the lazy dog";
        let ct = aead_encrypt_chunk("AES-256-GCM", &key, &nonce, aad, pt).unwrap();
        // ct = ciphertext || 16B tag, so it must be pt.len() + 16
        assert_eq!(ct.len(), pt.len() + V3_TAG_LEN);
        let pt2 = aead_decrypt_chunk("AES-256-GCM", &key, &nonce, aad, &ct).unwrap();
        assert_eq!(&pt2[..], pt);
    }

    #[test]
    fn aes_gcm_chunk_aad_tamper_fails() {
        let key = [9u8; 32];
        let nonce = build_nonce(&[1u8; 8], 0);
        let ct =
            aead_encrypt_chunk("AES-256-GCM", &key, &nonce, b"aadA", b"payload").unwrap();
        assert!(aead_decrypt_chunk("AES-256-GCM", &key, &nonce, b"aadB", &ct).is_err());
    }

    #[test]
    fn chacha_chunk_roundtrip_with_aad() {
        let key = [1u8; 32];
        let nonce = build_nonce(&[2u8; 8], 7);
        let aad = b"chacha-aad";
        let pt = b"streaming-aead chacha test";
        let ct = aead_encrypt_chunk("ChaCha20-Poly1305", &key, &nonce, aad, pt).unwrap();
        let pt2 = aead_decrypt_chunk("ChaCha20-Poly1305", &key, &nonce, aad, &ct).unwrap();
        assert_eq!(&pt2[..], pt);
    }
}
