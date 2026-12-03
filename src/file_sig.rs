/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! NKCS v3: file signatures by the composite identity
//! (`docs/design/PQ_DIVERSITY_DESIGN.md` §4.3, Phase 1 step 4).
//!
//! ```text
//! "NKCS" ‖ u16le 3 ‖ u8 suite (0x01) ‖ LP(signer composite public key)
//!        ‖ LP(composite signature, Offline profile)
//! ```
//!
//! `LP` is a u32 little-endian length, as in the v1/v2 containers. The
//! signature covers
//!
//! ```text
//! msg = "NKCS" ‖ u16le 3 ‖ u8 suite ‖ LP(signer public key) ‖ SHA3-512(file)
//! ```
//!
//! under the usage label [`USAGE`], so it binds the container fields as well
//! as the file, and the file is hashed in one streaming pass (v1/v2 buffered
//! the whole file for ML-DSA). All three components (Ed25519, ML-DSA-87,
//! SLH-DSA-SHA2-128s) must verify: the profile is fixed by this format, not
//! read from the file.
//!
//! The signer's public key travels in the file so the verifier needs no key
//! file, which makes the **pin mandatory**: [`verify`] takes the composite
//! fingerprint the verifier trusts and refuses any other signer before it
//! checks a signature. A signature that only matches the key it carries
//! proves nothing.

use crate::composite_sig::{Profile, TriPublicKey, TriSecretKey};
use crate::error::{CryptoError, Result};
use sha3::{Digest, Sha3_512};
use std::io::Read;
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"NKCS";
pub const VERSION: u16 = 3;
/// Composite identity v1: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-128s.
pub const SUITE_TRI_V1: u8 = 0x01;
/// Composite usage label. Distinct from every other composite usage
/// (`nkct-bundle-v1`, `nkct-migrate-id-v1`), so a file signature cannot be
/// replayed as a bundle or migration signature, or the reverse.
pub const USAGE: &[u8] = b"nkct-file-sign-v3";

const PREFIX_LEN: usize = 4 + 2 + 1;

fn wire(m: impl std::fmt::Display) -> CryptoError {
    CryptoError::FileRead(format!("NKCS v3: {m}"))
}

/// SHA3-512 of the file at `path`, read in one streaming pass.
pub fn digest_file(path: &Path) -> Result<[u8; 64]> {
    let mut f = std::fs::File::open(path)
        .map_err(|e| CryptoError::FileRead(format!("{}: {e}", path.display())))?;
    let mut h = Sha3_512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| CryptoError::FileRead(e.to_string()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn signed_prefix(signer: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(PREFIX_LEN + 4 + signer.len());
    p.extend_from_slice(MAGIC);
    p.extend_from_slice(&VERSION.to_le_bytes());
    p.push(SUITE_TRI_V1);
    p.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    p.extend_from_slice(signer);
    p
}

fn message(prefix: &[u8], file_digest: &[u8; 64]) -> Vec<u8> {
    let mut m = Vec::with_capacity(prefix.len() + 64);
    m.extend_from_slice(prefix);
    m.extend_from_slice(file_digest);
    m
}

/// Sign a file (given by its [`digest_file`] digest) with `signer`. Returns
/// the complete `.sig` contents.
pub fn sign(signer: &TriSecretKey, file_digest: &[u8; 64]) -> Result<Vec<u8>> {
    let prefix = signed_prefix(&signer.public().encode());
    let sig = signer.sign(Profile::Offline, USAGE, &message(&prefix, file_digest))?;
    let mut out = prefix;
    out.extend_from_slice(&(sig.len() as u32).to_le_bytes());
    out.extend_from_slice(&sig);
    Ok(out)
}

/// The container version of a signature file, if it is an NKCS container.
/// Lets a caller pick the v3 verifier or the v1/v2 strategy path.
pub fn container_version(bytes: &[u8]) -> Option<u16> {
    if bytes.len() >= 6 && &bytes[..4] == MAGIC {
        Some(u16::from_le_bytes([bytes[4], bytes[5]]))
    } else {
        None
    }
}

/// Verify a v3 signature over a file (by its digest) against the pinned
/// composite fingerprint. Returns the signer's public key.
pub fn verify(sig_file: &[u8], file_digest: &[u8; 64], pin: &[u8; 32]) -> Result<TriPublicKey> {
    if container_version(sig_file) != Some(VERSION) {
        return Err(wire("not an NKCS v3 signature"));
    }
    if sig_file.len() < PREFIX_LEN {
        return Err(wire("truncated"));
    }
    if sig_file[6] != SUITE_TRI_V1 {
        return Err(wire(format!("unknown suite {:#04x}", sig_file[6])));
    }
    let mut off = PREFIX_LEN;
    let mut lp = |max: usize, what: &str| -> Result<std::ops::Range<usize>> {
        let len_bytes = sig_file
            .get(off..off + 4)
            .ok_or_else(|| wire(format!("truncated {what} length")))?;
        let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
        if len > max {
            return Err(wire(format!("{what} is {len} bytes, over the {max}-byte bound")));
        }
        let start = off + 4;
        if sig_file.len() < start + len {
            return Err(wire(format!("truncated {what}")));
        }
        off = start + len;
        Ok(start..off)
    };
    // Bounds: the encoded composite key is 2,668 bytes and the Offline
    // signature 12,559; a few KiB of slack, never an attacker-sized buffer.
    let signer_r = lp(4096, "signer public key")?;
    let sig_r = lp(Profile::Offline.signature_len() + 1024, "signature")?;
    if off != sig_file.len() {
        return Err(wire("trailing bytes after the signature"));
    }

    let signer = TriPublicKey::decode(&sig_file[signer_r.clone()])?;
    // Pin before any signature work: the embedded key is attacker-supplied.
    // Fingerprints are public, so an ordinary comparison is fine here.
    if signer.fingerprint() != *pin {
        return Err(CryptoError::Parameter(format!(
            "NKCS v3: signed by {}, not the pinned identity",
            hex::encode(signer.fingerprint())
        )));
    }
    let prefix = &sig_file[..signer_r.end];
    signer
        .verify(Profile::Offline, USAGE, &message(prefix, file_digest), &sig_file[sig_r])
        .map_err(|_| CryptoError::SignatureVerification)?;
    Ok(signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    /// One key and one signature for the whole module: SLH-DSA-128s signing
    /// takes a few hundred milliseconds in a debug build.
    fn fixture() -> &'static (TriSecretKey, [u8; 64], Vec<u8>) {
        static F: OnceLock<(TriSecretKey, [u8; 64], Vec<u8>)> = OnceLock::new();
        F.get_or_init(|| {
            let sk = TriSecretKey::generate().unwrap();
            let digest: [u8; 64] = Sha3_512::digest(b"the file").into();
            let sig = sign(&sk, &digest).unwrap();
            (sk, digest, sig)
        })
    }

    #[test]
    fn roundtrip_and_pin() {
        let (sk, digest, sig) = fixture();
        let fp = sk.public().fingerprint();
        assert_eq!(container_version(sig), Some(3));
        assert_eq!(verify(sig, digest, &fp).unwrap(), *sk.public());

        // Another pin: refused, whatever the signature says.
        assert!(verify(sig, digest, &[0u8; 32]).is_err());
        // Another file.
        let other: [u8; 64] = Sha3_512::digest(b"another file").into();
        assert!(verify(sig, &other, &fp).is_err());
    }

    #[test]
    fn digest_file_matches_one_shot_hash() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        let data: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let want: [u8; 64] = Sha3_512::digest(&data).into();
        assert_eq!(digest_file(&p).unwrap(), want);
    }

    #[test]
    fn every_byte_is_covered() {
        let (sk, digest, sig) = fixture();
        let fp = sk.public().fingerprint();
        // The SLH-DSA signature is most of the file: step through it sparsely,
        // every byte of everything before it.
        let sig_start = PREFIX_LEN + 4 + sk.public().encode().len() + 4;
        let mut offsets: Vec<usize> = (0..sig_start + 64).collect();
        offsets.extend((sig_start + 64..sig.len()).step_by(41));
        offsets.push(sig.len() - 1);
        for i in offsets {
            let mut bad = sig.clone();
            bad[i] ^= 0x01;
            assert!(verify(&bad, digest, &fp).is_err(), "flipping byte {i} went unnoticed");
        }
    }

    #[test]
    fn malformed_containers_are_refused_without_panicking() {
        let (sk, digest, sig) = fixture();
        let fp = sk.public().fingerprint();
        for cut in (0..sig.len()).step_by(97) {
            assert!(verify(&sig[..cut], digest, &fp).is_err());
        }
        let mut trailing = sig.clone();
        trailing.push(0);
        assert!(verify(&trailing, digest, &fp).is_err());
        let mut v2 = sig.clone();
        v2[4] = 2;
        assert!(verify(&v2, digest, &fp).is_err());
        let mut suite = sig.clone();
        suite[6] = 2;
        assert!(verify(&suite, digest, &fp).is_err());
        // A huge declared length is a bound error, not an allocation.
        let mut huge = sig.clone();
        huge[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(verify(&huge, digest, &fp).is_err());
    }

    #[test]
    fn an_online_profile_signature_is_not_enough() {
        // Ed25519 + ML-DSA only, in an otherwise well-formed container.
        let (sk, digest, _) = fixture();
        let prefix = signed_prefix(&sk.public().encode());
        let two = sk.sign(Profile::Online, USAGE, &message(&prefix, digest)).unwrap();
        let mut file = prefix;
        file.extend_from_slice(&(two.len() as u32).to_le_bytes());
        file.extend_from_slice(&two);
        assert!(verify(&file, digest, &sk.public().fingerprint()).is_err());
    }

    #[test]
    fn a_signature_under_another_usage_does_not_verify() {
        // Same key and message, signed as a bundle: must not pass as a file
        // signature.
        let (sk, digest, _) = fixture();
        let prefix = signed_prefix(&sk.public().encode());
        let other = sk
            .sign(Profile::Offline, b"nkct-bundle-v1", &message(&prefix, digest))
            .unwrap();
        let mut file = prefix;
        file.extend_from_slice(&(other.len() as u32).to_le_bytes());
        file.extend_from_slice(&other);
        assert!(verify(&file, digest, &sk.public().fingerprint()).is_err());
    }
}
