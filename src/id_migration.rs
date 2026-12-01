/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! **Identity migration statement** (`b"NKMI"`), PQ_DIVERSITY_DESIGN.md §6:
//! the one-time move of a pin from an ML-DSA identity to a composite
//! (Ed25519 / ML-DSA-87 / SLH-DSA) identity.
//!
//! The old key signs "my identity is now this composite key". A peer that has
//! the old ML-DSA fingerprint pinned verifies the statement against that pin
//! and re-pins to the composite fingerprint, without a fresh out-of-band check.
//! The new identity countersigns the same body (Offline profile), so a
//! statement only ever names a composite key whose holder agreed to it.
//!
//! ```text
//! body      = "NKMI" ‖ u8(1) ‖ u8(old_dsa_id) ‖ LP(old_mldsa_pub)
//!             ‖ u8(id_suite) ‖ LP(new_tri_pub) ‖ LP(handle) ‖ u64_be(created_at)
//! statement = body ‖ LP(old_sig) ‖ LP(new_sig)
//! old_sig   = ML-DSA-Sign(old_sk, body, ctx = "nkct-migrate-id-v1")
//! new_sig   = composite Offline sign(new_sk, usage = "nkct-migrate-id-v1", body)
//! ```
//!
//! `old_dsa_id` is 1/2/3 for ML-DSA-44/65/87. It is inside both signatures,
//! and the old key's length must match it.

use crate::backend;
use crate::composite_sig::{Profile, TriPublicKey, TriSecretKey};
use crate::error::{CryptoError, Result};
use crate::keybundle::{put_lp, read_lp, ID_SUITE_TRI_V1};
use sha3::{Digest, Sha3_256};

const MAGIC: &[u8; 4] = b"NKMI";
const VERSION: u8 = 1;
/// Both signatures use this label: as the FIPS 204 ctx of the old ML-DSA
/// signature and as the composite usage of the new one.
const USAGE: &[u8] = b"nkct-migrate-id-v1";
/// Bound on the handle; the keys have fixed lengths per algorithm.
const MAX_HANDLE_LEN: usize = 1024;

fn dsa_id(algo: &str) -> Result<u8> {
    match algo {
        "ML-DSA-44" => Ok(1),
        "ML-DSA-65" => Ok(2),
        "ML-DSA-87" => Ok(3),
        other => Err(CryptoError::Parameter(format!(
            "migration: old identity must be ML-DSA, got {other:?}"
        ))),
    }
}

fn dsa_algo(id: u8) -> Result<&'static str> {
    match id {
        1 => Ok("ML-DSA-44"),
        2 => Ok("ML-DSA-65"),
        3 => Ok("ML-DSA-87"),
        other => Err(CryptoError::Parameter(format!(
            "migration: unknown old-identity algorithm id {other}"
        ))),
    }
}

fn body(old_algo: &str, old_pub: &[u8], new: &TriPublicKey, handle: &str, created_at: u64) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    b.extend_from_slice(MAGIC);
    b.push(VERSION);
    b.push(dsa_id(old_algo)?);
    put_lp(&mut b, old_pub);
    b.push(ID_SUITE_TRI_V1);
    put_lp(&mut b, &new.encode());
    put_lp(&mut b, handle.as_bytes());
    b.extend_from_slice(&created_at.to_be_bytes());
    Ok(b)
}

/// Sign a migration statement from the ML-DSA identity (`old_algo`,
/// `old_sk`, `old_pub`) to the composite identity `new`.
pub fn sign_statement(
    old_algo: &str,
    old_sk: &[u8],
    old_pub: &[u8],
    new: &TriSecretKey,
    handle: &str,
    created_at: u64,
) -> Result<Vec<u8>> {
    if handle.len() > MAX_HANDLE_LEN {
        return Err(CryptoError::Parameter("migration: handle too long".into()));
    }
    check_pub_len(old_algo, old_pub)?;
    // The old pub must belong to the old secret, or the statement would
    // name a key its signature does not verify under.
    if backend::pqc_pub_from_priv_dsa(old_algo, old_sk)? != old_pub {
        return Err(CryptoError::Parameter(
            "migration: old public key does not belong to the old private key".into(),
        ));
    }
    let b = body(old_algo, old_pub, new.public(), handle, created_at)?;
    let old_sig = backend::pqc_sign(old_algo, old_sk, &b, USAGE)?;
    let new_sig = new.sign(Profile::Offline, USAGE, &b)?;
    let mut out = b;
    put_lp(&mut out, &old_sig);
    put_lp(&mut out, &new_sig);
    Ok(out)
}

fn check_pub_len(algo: &str, pk: &[u8]) -> Result<()> {
    let want = match algo {
        "ML-DSA-44" => 1312,
        "ML-DSA-65" => 1952,
        "ML-DSA-87" => 2592,
        other => return Err(CryptoError::Parameter(format!("migration: unsupported {other}"))),
    };
    if pk.len() != want {
        return Err(CryptoError::Parameter(format!(
            "migration: {algo} public key must be {want} bytes, got {}",
            pk.len()
        )));
    }
    Ok(())
}

/// A verified migration statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMigration {
    /// The old identity's ML-DSA algorithm.
    pub old_algo: &'static str,
    /// The old identity's fingerprint: SHA3-256 of its raw ML-DSA key (the pin
    /// the statement was checked against).
    pub old_fingerprint: [u8; 32],
    /// The composite identity to pin from now on.
    pub new_identity: TriPublicKey,
    pub handle: String,
    pub created_at: u64,
}

/// Parse and verify a statement against the **pinned old fingerprint**
/// (`SHA3-256(old ML-DSA pub)`). The old key must hash to the pin, its
/// signature must verify, and the new identity's Offline composite
/// countersignature must verify. The caller then pins
/// `new_identity.fingerprint()` in place of the old pin.
pub fn verify_statement(bytes: &[u8], pinned_old_fp: &[u8; 32]) -> Result<VerifiedMigration> {
    let wire = |m: &str| CryptoError::Parameter(format!("migration statement: {m}"));
    let lp = |off: &mut usize| read_lp(bytes, off).map_err(|e| wire(&e.to_string()));
    let byte = |off: &mut usize| -> Result<u8> {
        let v = *bytes.get(*off).ok_or_else(|| wire("truncated"))?;
        *off += 1;
        Ok(v)
    };

    if bytes.len() < 5 || &bytes[..4] != MAGIC {
        return Err(wire("bad magic (not an NKMI statement)"));
    }
    let mut off = 4;
    let version = byte(&mut off)?;
    if version != VERSION {
        return Err(wire(&format!("unsupported version {version}")));
    }
    let old_algo = dsa_algo(byte(&mut off)?)?;
    let old_pub = lp(&mut off)?;
    check_pub_len(old_algo, &old_pub)?;
    let suite = byte(&mut off)?;
    if suite != ID_SUITE_TRI_V1 {
        return Err(wire(&format!("unknown identity suite {suite:#04x}")));
    }
    let new_identity = TriPublicKey::decode(&lp(&mut off)?)?;
    let handle_bytes = lp(&mut off)?;
    if handle_bytes.len() > MAX_HANDLE_LEN {
        return Err(wire("handle too long"));
    }
    let handle = String::from_utf8(handle_bytes).map_err(|_| wire("handle is not UTF-8"))?;
    let ts = bytes.get(off..off + 8).ok_or_else(|| wire("truncated"))?;
    let created_at = u64::from_be_bytes(ts.try_into().expect("8 bytes"));
    off += 8;
    let body_end = off;
    let old_sig = lp(&mut off)?;
    let new_sig = lp(&mut off)?;
    if off != bytes.len() {
        return Err(wire("trailing bytes"));
    }

    let old_fingerprint: [u8; 32] = Sha3_256::digest(&old_pub).into();
    if &old_fingerprint != pinned_old_fp {
        return Err(wire("old identity does not match the pinned fingerprint"));
    }
    let body = &bytes[..body_end];
    if !backend::pqc_verify(old_algo, &old_pub, body, &old_sig, USAGE)? {
        return Err(wire("old identity's signature failed"));
    }
    new_identity
        .verify(Profile::Offline, USAGE, body, &new_sig)
        .map_err(|_| wire("new identity's countersignature failed"))?;

    Ok(VerifiedMigration { old_algo, old_fingerprint, new_identity, handle, created_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    struct Fixture {
        old_sk: Vec<u8>,
        old_pk: Vec<u8>,
        new: TriSecretKey,
        stmt: Vec<u8>,
    }

    fn fx() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| {
            let (sk, pk, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
            let new = TriSecretKey::generate().unwrap();
            let stmt = sign_statement("ML-DSA-65", &sk, &pk, &new, "alice", 1_700_000_000).unwrap();
            Fixture { old_sk: sk.to_vec(), old_pk: pk, new, stmt }
        })
    }

    fn old_fp() -> [u8; 32] {
        Sha3_256::digest(&fx().old_pk).into()
    }

    #[test]
    fn statement_verifies_against_the_old_pin() {
        let v = verify_statement(&fx().stmt, &old_fp()).unwrap();
        assert_eq!(v.old_algo, "ML-DSA-65");
        assert_eq!(v.old_fingerprint, old_fp());
        assert_eq!(&v.new_identity, fx().new.public());
        assert_eq!(v.handle, "alice");
        assert_eq!(v.created_at, 1_700_000_000);
    }

    #[test]
    fn wrong_pin_is_rejected() {
        assert!(verify_statement(&fx().stmt, &[0u8; 32]).is_err());
        // The new identity's own fingerprint is not the pin either.
        assert!(verify_statement(&fx().stmt, &fx().new.public().fingerprint()).is_err());
    }

    #[test]
    fn every_byte_is_covered() {
        // Flipping any byte of the body or either signature must fail.
        let s = &fx().stmt;
        for i in (0..s.len()).step_by(97).chain([5, s.len() - 1]) {
            let mut t = s.clone();
            t[i] ^= 0x01;
            assert!(verify_statement(&t, &old_fp()).is_err(), "byte {i} not covered");
        }
    }

    #[test]
    fn both_signatures_are_required() {
        // Re-sign the same body with a different new identity: the old
        // signature still holds, but the countersignature names another key.
        let other = TriSecretKey::generate().unwrap();
        let s = &fx().stmt;
        // Re-encode the body to find where the signatures start.
        let b = body("ML-DSA-65", &fx().old_pk, fx().new.public(), "alice", 1_700_000_000).unwrap();
        let mut off = b.len();
        let old_sig = read_lp(s, &mut off).unwrap();
        let mut forged = b.clone();
        put_lp(&mut forged, &old_sig);
        put_lp(&mut forged, &other.sign(Profile::Offline, USAGE, &b).unwrap());
        assert!(verify_statement(&forged, &old_fp()).is_err());
        // And an Online (two-signature) countersignature is not enough.
        let mut online = b.clone();
        put_lp(&mut online, &old_sig);
        put_lp(&mut online, &fx().new.sign(Profile::Online, USAGE, &b).unwrap());
        assert!(verify_statement(&online, &old_fp()).is_err());
    }

    #[test]
    fn signer_checks_its_inputs() {
        let f = fx();
        let (_, other_pk, _) = backend::pqc_keygen_dsa("ML-DSA-65").unwrap();
        assert!(sign_statement("ML-DSA-65", &f.old_sk, &other_pk, &f.new, "a", 1).is_err());
        assert!(sign_statement("Ed25519", &f.old_sk, &f.old_pk, &f.new, "a", 1).is_err());
        assert!(sign_statement("ML-DSA-65", &f.old_sk, &f.old_pk, &f.new, &"x".repeat(1025), 1).is_err());
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        let s = &fx().stmt;
        for n in 0..s.len().min(4000) {
            let _ = verify_statement(&s[..n], &old_fp());
        }
        let mut trailing = s.clone();
        trailing.push(0);
        assert!(verify_statement(&trailing, &old_fp()).is_err());
    }
}
