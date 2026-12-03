/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! Composite (AND) signatures over a three-key identity:
//! **Ed25519 ‖ ML-DSA-87 ‖ SLH-DSA-SHA2-128s**. See PQ_DIVERSITY_DESIGN.md §4.2.
//!
//! The three keys rest on three unrelated hardness assumptions (elliptic
//! curves, module lattices, hash functions). A signature is accepted only if
//! **every component the verifier requires** verifies, so a forger has to break
//! all of them.
//!
//! - **Profiles.** [`Profile::Online`] (Ed25519 ‖ ML-DSA) is for per-connection
//!   handshakes. [`Profile::Offline`] (all three) is for one-off signatures:
//!   key distribution and file signing. SLH-DSA-128s takes ~0.1 s (x86) to
//!   ~1.2 s (Pi 4) per signature, which rules it out per connection.
//! - **The verifier picks the profile** from the usage, never from the
//!   signature. A signature that omits SLH-DSA does not decode under `Offline`.
//! - **Every component signs the same `M'`**:
//!   `"nkct-composite-sig-v1" ‖ LP(usage) ‖ SHA3-512(msg)`.
//!   ML-DSA and SLH-DSA also get `usage` as their FIPS 204 / 205 context. A
//!   component cannot be lifted out and replayed as a standalone signature,
//!   and a signature cannot move from one usage to another.
//! - **Fingerprint** = `SHA3-256("nkct-tri-id-v1" ‖ LP(ed) ‖ LP(mldsa) ‖ LP(slh))`.
//!   The label keeps it apart from the ML-DSA-only fingerprints.
//!
//! LP is a u32 little-endian length prefix, as in `keybundle::put_lp`. Every
//! component has a fixed length, and decoding requires an exact match.

use crate::backend;
use crate::error::{CryptoError, Result};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use rand_core::{OsRng, RngCore};
use sha3::{Digest, Sha3_256, Sha3_512};
use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

/// The lattice component. CIRG (2026-11-30) advises the highest level each
/// application can support; see PQ_DIVERSITY_DESIGN.md §8-7.
pub const MLDSA_ALGO: &str = "ML-DSA-87";
/// The hash-based component. SHA2 over SHAKE and `s` over `f` per §8-2.
pub const SLHDSA_ALGO: &str = "SLH-DSA-SHA2-128s";

pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA_PUB_LEN: usize = 2592;
pub const MLDSA_PRIV_LEN: usize = 4896;
pub const MLDSA_SIG_LEN: usize = 4627;
pub const SLHDSA_PUB_LEN: usize = 32;
pub const SLHDSA_PRIV_LEN: usize = 64;
pub const SLHDSA_SIG_LEN: usize = 7856;
/// SLH-DSA-128 security parameter n: seed and randomizer length.
const SLHDSA_N: usize = 16;

const FINGERPRINT_LABEL: &[u8] = b"nkct-tri-id-v1";
const MESSAGE_LABEL: &[u8] = b"nkct-composite-sig-v1";
/// FIPS 204 / 205 encode the context length in one byte.
const USAGE_MAX: usize = 255;

/// Which components a signature carries and a verifier requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Ed25519 ‖ ML-DSA: per-connection handshakes.
    Online,
    /// Ed25519 ‖ ML-DSA ‖ SLH-DSA: key distribution, file signatures.
    Offline,
}

impl Profile {
    /// Encoded length of a signature of this profile.
    pub const fn signature_len(self) -> usize {
        let two = 4 + ED25519_SIG_LEN + 4 + MLDSA_SIG_LEN;
        match self {
            Profile::Online => two,
            Profile::Offline => two + 4 + SLHDSA_SIG_LEN,
        }
    }
}

fn put_lp(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

/// Read one LP field whose length must be exactly `want`.
fn read_lp_exact<'a>(buf: &'a [u8], off: &mut usize, want: usize, what: &str) -> Result<&'a [u8]> {
    let bad = || CryptoError::Parameter(format!("composite: malformed {what}"));
    let len_end = off.checked_add(4).ok_or_else(bad)?;
    let len_bytes: [u8; 4] = buf.get(*off..len_end).ok_or_else(bad)?.try_into().map_err(|_| bad())?;
    if u32::from_le_bytes(len_bytes) as usize != want {
        return Err(CryptoError::Parameter(format!(
            "composite: {what} must be {want} bytes"
        )));
    }
    let end = len_end.checked_add(want).ok_or_else(bad)?;
    let field = buf.get(len_end..end).ok_or_else(bad)?;
    *off = end;
    Ok(field)
}

fn check_usage(usage: &[u8]) -> Result<()> {
    if usage.is_empty() || usage.len() > USAGE_MAX {
        return Err(CryptoError::Parameter(format!(
            "composite: usage label must be 1..={USAGE_MAX} bytes"
        )));
    }
    Ok(())
}

/// `M' = "nkct-composite-sig-v1" ‖ LP(usage) ‖ SHA3-512(msg)`: what every
/// component signs.
pub fn signed_message(usage: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    check_usage(usage)?;
    let mut m = Vec::with_capacity(MESSAGE_LABEL.len() + 4 + usage.len() + 64);
    m.extend_from_slice(MESSAGE_LABEL);
    put_lp(&mut m, usage);
    m.extend_from_slice(&Sha3_512::digest(msg));
    Ok(m)
}

/// Parse an SLH-DSA private key (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`) and
/// recompute `PK.root` from the seeds. The crate's `TryFrom` only copies the
/// stored root, so without this a key whose public half was swapped would
/// load and then sign under a root no verifier holds.
fn slh_signing_key(bytes: &[u8]) -> Result<slh_dsa::SigningKey<Sha2_128s>> {
    let bad = || CryptoError::Parameter("composite: invalid SLH-DSA private key".into());
    if bytes.len() != SLHDSA_PRIV_LEN {
        return Err(bad());
    }
    let n = SLHDSA_N;
    let derived = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
        &bytes[..n],
        &bytes[n..2 * n],
        &bytes[2 * n..3 * n],
    );
    let stored_root = &bytes[3 * n..];
    let derived_pub = derived.as_ref().to_vec();
    if derived_pub[n..] != *stored_root {
        return Err(bad());
    }
    Ok(derived)
}

/// The Ed25519 public key for a 32-byte seed (for keyring binding checks).
pub fn ed25519_public_from_seed(seed: &[u8]) -> Result<[u8; ED25519_PUB_LEN]> {
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.try_into().map_err(|_| {
        CryptoError::Parameter("composite: Ed25519 seed must be 32 bytes".into())
    })?);
    Ok(EdSigningKey::from_bytes(&seed).verifying_key().to_bytes())
}

/// The SLH-DSA public key held inside a private key (for keyring binding
/// checks). Fails unless the key is exactly [`SLHDSA_PRIV_LEN`] bytes.
pub fn slhdsa_public_from_private(private: &[u8]) -> Result<Vec<u8>> {
    if private.len() != SLHDSA_PRIV_LEN {
        return Err(CryptoError::Parameter(format!(
            "composite: {SLHDSA_ALGO} private key must be {SLHDSA_PRIV_LEN} bytes"
        )));
    }
    Ok(slh_signing_key(private)?.as_ref().to_vec())
}

/// The public half of a three-key identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriPublicKey {
    ed25519: [u8; ED25519_PUB_LEN],
    mldsa: Vec<u8>,
    slhdsa: [u8; SLHDSA_PUB_LEN],
}

impl TriPublicKey {
    /// Build from raw component keys. Checks every length and that the
    /// Ed25519 key is a valid point.
    pub fn from_parts(ed25519: &[u8], mldsa: &[u8], slhdsa: &[u8]) -> Result<Self> {
        let ed25519: [u8; ED25519_PUB_LEN] = ed25519.try_into().map_err(|_| {
            CryptoError::Parameter(format!("composite: Ed25519 key must be {ED25519_PUB_LEN} bytes"))
        })?;
        EdVerifyingKey::from_bytes(&ed25519)
            .map_err(|_| CryptoError::Parameter("composite: invalid Ed25519 public key".into()))?;
        if mldsa.len() != MLDSA_PUB_LEN {
            return Err(CryptoError::Parameter(format!(
                "composite: {MLDSA_ALGO} key must be {MLDSA_PUB_LEN} bytes"
            )));
        }
        let slhdsa: [u8; SLHDSA_PUB_LEN] = slhdsa.try_into().map_err(|_| {
            CryptoError::Parameter(format!("composite: {SLHDSA_ALGO} key must be {SLHDSA_PUB_LEN} bytes"))
        })?;
        Ok(Self { ed25519, mldsa: mldsa.to_vec(), slhdsa })
    }

    pub fn ed25519(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.ed25519
    }
    pub fn mldsa(&self) -> &[u8] {
        &self.mldsa
    }
    pub fn slhdsa(&self) -> &[u8; SLHDSA_PUB_LEN] {
        &self.slhdsa
    }

    /// `LP(ed25519) ‖ LP(mldsa) ‖ LP(slhdsa)`: the form sent in handshakes
    /// and stored in KeyBundles (§4.3).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(12 + ED25519_PUB_LEN + MLDSA_PUB_LEN + SLHDSA_PUB_LEN);
        put_lp(&mut b, &self.ed25519);
        put_lp(&mut b, &self.mldsa);
        put_lp(&mut b, &self.slhdsa);
        b
    }

    /// Inverse of [`encode`](Self::encode). Rejects trailing bytes.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut off = 0;
        let ed = read_lp_exact(buf, &mut off, ED25519_PUB_LEN, "Ed25519 public key")?;
        let ml = read_lp_exact(buf, &mut off, MLDSA_PUB_LEN, "ML-DSA public key")?;
        let slh = read_lp_exact(buf, &mut off, SLHDSA_PUB_LEN, "SLH-DSA public key")?;
        if off != buf.len() {
            return Err(CryptoError::Parameter("composite: trailing bytes after public key".into()));
        }
        Self::from_parts(ed, ml, slh)
    }

    /// `SHA3-256("nkct-tri-id-v1" ‖ LP(ed) ‖ LP(mldsa) ‖ LP(slh))`.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(FINGERPRINT_LABEL);
        h.update(self.encode());
        h.finalize().into()
    }

    /// Verify `sig` over `msg` for `usage`, requiring every component of
    /// `profile`. The profile comes from the caller's usage, never from the
    /// signature: a signature of the other profile does not decode.
    pub fn verify(&self, profile: Profile, usage: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
        let m = signed_message(usage, msg)?;
        let parts = CompositeSignature::decode(sig, profile)?;
        // Which component failed is not reported: the caller only needs "no".
        let fail = |_what: &str| CryptoError::SignatureVerification;

        let ed_vk = EdVerifyingKey::from_bytes(&self.ed25519)
            .map_err(|_| CryptoError::Parameter("composite: invalid Ed25519 public key".into()))?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(&parts.ed25519);
        // verify_strict rejects small-order keys and non-canonical signatures.
        ed_vk.verify_strict(&m, &ed_sig).map_err(|_| fail("Ed25519"))?;

        if !backend::pqc_verify(MLDSA_ALGO, &self.mldsa, &m, &parts.mldsa, usage)? {
            return Err(fail("ML-DSA"));
        }

        if profile == Profile::Offline {
            let slh_sig = parts
                .slhdsa
                .as_deref()
                .ok_or_else(|| fail("SLH-DSA"))?;
            let vk = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&self.slhdsa[..])
                .map_err(|_| CryptoError::Parameter("composite: invalid SLH-DSA public key".into()))?;
            let s = slh_dsa::Signature::<Sha2_128s>::try_from(slh_sig).map_err(|_| fail("SLH-DSA"))?;
            vk.try_verify_with_context(&m, usage, &s).map_err(|_| fail("SLH-DSA"))?;
        }
        Ok(())
    }
}

/// A [`TriSecretKey`] shared by reference, for configuration that is cloned
/// per connection (`CryptoConfig::tri_identity`). `Debug` never prints key
/// material.
#[derive(Clone)]
pub struct SharedTriSecret(pub std::sync::Arc<TriSecretKey>);

impl std::fmt::Debug for SharedTriSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedTriSecret({})", hex::encode(self.0.public().fingerprint()))
    }
}

/// The private half of a three-key identity. Every secret is zeroized on drop.
pub struct TriSecretKey {
    ed25519: Zeroizing<[u8; 32]>,
    mldsa: Zeroizing<Vec<u8>>,
    slhdsa: Zeroizing<Vec<u8>>,
    public: TriPublicKey,
}

impl TriSecretKey {
    /// Generate a fresh identity: Ed25519, ML-DSA-87 and SLH-DSA-SHA2-128s.
    pub fn generate() -> Result<Self> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *ed_seed);

        let (ml_sk, _ml_pk, _seed) = backend::pqc_keygen_dsa(MLDSA_ALGO)?;

        // FIPS 205 slh_keygen (Alg. 21) is slh_keygen_internal (Alg. 18) over
        // three fresh n-byte seeds. Drawing them here keeps the crate on the
        // rand_core 0.6 OsRng instead of pulling rand_core 0.10 for SigningKey::new.
        let mut seeds = Zeroizing::new([0u8; 3 * SLHDSA_N]);
        OsRng.fill_bytes(&mut *seeds);
        let slh = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seeds[..SLHDSA_N],
            &seeds[SLHDSA_N..2 * SLHDSA_N],
            &seeds[2 * SLHDSA_N..],
        );
        let slh_bytes = Zeroizing::new(slh.to_vec());

        Self::from_parts(&ed_seed[..], &ml_sk, &slh_bytes)
    }

    /// Rebuild from raw component secrets (Ed25519 seed, ML-DSA-87 private key,
    /// SLH-DSA private key). Every public half is recomputed from its secret,
    /// never taken from outside.
    pub fn from_parts(ed25519_seed: &[u8], mldsa: &[u8], slhdsa: &[u8]) -> Result<Self> {
        let ed25519: Zeroizing<[u8; 32]> = Zeroizing::new(ed25519_seed.try_into().map_err(|_| {
            CryptoError::Parameter("composite: Ed25519 seed must be 32 bytes".into())
        })?);
        if mldsa.len() != MLDSA_PRIV_LEN {
            return Err(CryptoError::Parameter(format!(
                "composite: {MLDSA_ALGO} private key must be {MLDSA_PRIV_LEN} bytes"
            )));
        }
        if slhdsa.len() != SLHDSA_PRIV_LEN {
            return Err(CryptoError::Parameter(format!(
                "composite: {SLHDSA_ALGO} private key must be {SLHDSA_PRIV_LEN} bytes"
            )));
        }
        let ed_pub = EdSigningKey::from_bytes(&ed25519).verifying_key().to_bytes();
        let ml_pub = backend::pqc_pub_from_priv_dsa(MLDSA_ALGO, mldsa)?;
        let slh_pub = slh_signing_key(slhdsa)?.as_ref().to_vec();
        let public = TriPublicKey::from_parts(&ed_pub, &ml_pub, &slh_pub)?;
        Ok(Self {
            ed25519,
            mldsa: Zeroizing::new(mldsa.to_vec()),
            slhdsa: Zeroizing::new(slhdsa.to_vec()),
            public,
        })
    }

    pub fn public(&self) -> &TriPublicKey {
        &self.public
    }

    /// The raw component secrets, for storage: (Ed25519 seed, ML-DSA, SLH-DSA).
    pub fn secret_parts(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.ed25519[..], &self.mldsa, &self.slhdsa)
    }

    /// Sign `msg` for `usage` with the components of `profile`. Returns the
    /// encoded signature: `LP(ed25519) ‖ LP(mldsa) [‖ LP(slhdsa)]`.
    pub fn sign(&self, profile: Profile, usage: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let m = signed_message(usage, msg)?;
        let ed = EdSigningKey::from_bytes(&self.ed25519).sign(&m).to_bytes();
        let ml = backend::pqc_sign(MLDSA_ALGO, &self.mldsa, &m, usage)?;
        let slh = match profile {
            Profile::Online => None,
            Profile::Offline => {
                let sk = slh_signing_key(&self.slhdsa)?;
                // Hedged signing (FIPS 205 §10.2.1): fresh randomness per signature.
                let mut addrnd = [0u8; SLHDSA_N];
                OsRng.fill_bytes(&mut addrnd);
                let s = sk
                    .try_sign_with_context(&m, usage, Some(&addrnd))
                    .map_err(|_| CryptoError::Parameter("composite: SLH-DSA signing failed".into()))?;
                Some(s.to_vec())
            }
        };
        let sig = CompositeSignature { ed25519: ed, mldsa: ml, slhdsa: slh };
        sig.encode()
    }
}

/// A decoded composite signature. Components are kept as raw bytes; lengths
/// are checked on encode and decode.
struct CompositeSignature {
    ed25519: [u8; ED25519_SIG_LEN],
    mldsa: Vec<u8>,
    slhdsa: Option<Vec<u8>>,
}

impl CompositeSignature {
    fn encode(&self) -> Result<Vec<u8>> {
        if self.mldsa.len() != MLDSA_SIG_LEN
            || self.slhdsa.as_ref().is_some_and(|s| s.len() != SLHDSA_SIG_LEN)
        {
            return Err(CryptoError::Parameter("composite: component signature has the wrong length".into()));
        }
        let profile = if self.slhdsa.is_some() { Profile::Offline } else { Profile::Online };
        let mut b = Vec::with_capacity(profile.signature_len());
        put_lp(&mut b, &self.ed25519);
        put_lp(&mut b, &self.mldsa);
        if let Some(s) = &self.slhdsa {
            put_lp(&mut b, s);
        }
        Ok(b)
    }

    fn decode(buf: &[u8], profile: Profile) -> Result<Self> {
        if buf.len() != profile.signature_len() {
            // Not a signature of the profile the verifier requires.
            return Err(CryptoError::SignatureVerification);
        }
        let mut off = 0;
        let ed = read_lp_exact(buf, &mut off, ED25519_SIG_LEN, "Ed25519 signature")?;
        let ml = read_lp_exact(buf, &mut off, MLDSA_SIG_LEN, "ML-DSA signature")?;
        let slh = match profile {
            Profile::Online => None,
            Profile::Offline => Some(read_lp_exact(buf, &mut off, SLHDSA_SIG_LEN, "SLH-DSA signature")?.to_vec()),
        };
        debug_assert_eq!(off, buf.len());
        Ok(Self {
            ed25519: ed.try_into().expect("length checked"),
            mldsa: ml.to_vec(),
            slhdsa: slh,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    const USAGE: &[u8] = b"nkct-test-v1";

    /// Key generation is cheap, but share one key so Offline signing (slow in
    /// debug) is the only per-test cost.
    fn key() -> &'static TriSecretKey {
        static K: OnceLock<TriSecretKey> = OnceLock::new();
        K.get_or_init(|| TriSecretKey::generate().unwrap())
    }

    fn offline_sig() -> &'static Vec<u8> {
        static S: OnceLock<Vec<u8>> = OnceLock::new();
        S.get_or_init(|| key().sign(Profile::Offline, USAGE, b"hello").unwrap())
    }

    #[test]
    fn sizes_match_the_parameter_sets() {
        assert_eq!(backend::mldsa_pub_len(MLDSA_ALGO), Some(MLDSA_PUB_LEN));
        assert_eq!(backend::mldsa_sig_len(MLDSA_ALGO), Some(MLDSA_SIG_LEN));
        let pk = key().public();
        assert_eq!(pk.encode().len(), 12 + 32 + 2592 + 32);
        assert_eq!(offline_sig().len(), Profile::Offline.signature_len());
        assert_eq!(Profile::Online.signature_len(), 4 + 64 + 4 + 4627);
        assert_eq!(Profile::Offline.signature_len(), 4 + 64 + 4 + 4627 + 4 + 7856);
    }

    #[test]
    fn online_round_trip() {
        let sig = key().sign(Profile::Online, USAGE, b"hello").unwrap();
        assert_eq!(sig.len(), Profile::Online.signature_len());
        key().public().verify(Profile::Online, USAGE, b"hello", &sig).unwrap();
    }

    #[test]
    fn offline_round_trip() {
        key().public().verify(Profile::Offline, USAGE, b"hello", offline_sig()).unwrap();
    }

    #[test]
    fn the_verifier_not_the_signature_picks_the_profile() {
        let online = key().sign(Profile::Online, USAGE, b"hello").unwrap();
        // An online signature (no SLH-DSA) must not pass an offline check ...
        assert!(key().public().verify(Profile::Offline, USAGE, b"hello", &online).is_err());
        // ... nor its first two fields with a forged SLH-DSA field appended.
        let mut padded = online.clone();
        put_lp(&mut padded, &[0u8; SLHDSA_SIG_LEN]);
        assert!(key().public().verify(Profile::Offline, USAGE, b"hello", &padded).is_err());
        // And an offline signature is not an online one.
        assert!(key().public().verify(Profile::Online, USAGE, b"hello", offline_sig()).is_err());
    }

    #[test]
    fn every_component_is_required() {
        let pk = key().public();
        // Byte offsets of a byte inside each component signature.
        let ed_at = 4 + 10;
        let ml_at = 4 + 64 + 4 + 10;
        let slh_at = 4 + 64 + 4 + 4627 + 4 + 10;
        for at in [ed_at, ml_at, slh_at] {
            let mut bad = offline_sig().clone();
            bad[at] ^= 1;
            assert!(pk.verify(Profile::Offline, USAGE, b"hello", &bad).is_err(), "flip at {at} accepted");
        }
    }

    #[test]
    fn message_usage_and_key_are_bound() {
        let pk = key().public();
        let sig = key().sign(Profile::Online, USAGE, b"hello").unwrap();
        assert!(pk.verify(Profile::Online, USAGE, b"hellp", &sig).is_err());
        assert!(pk.verify(Profile::Online, b"nkct-other-v1", b"hello", &sig).is_err());
        let other = TriSecretKey::generate().unwrap();
        assert!(other.public().verify(Profile::Online, USAGE, b"hello", &sig).is_err());
    }

    #[test]
    fn a_component_signature_is_not_a_standalone_signature() {
        // The ML-DSA component signs M', not msg: it must not verify over msg
        // under the same ctx, so it cannot be replayed into ML-DSA-only formats.
        let sig = key().sign(Profile::Online, USAGE, b"hello").unwrap();
        let ml_sig = &sig[4 + 64 + 4..];
        let ok = backend::pqc_verify(MLDSA_ALGO, key().public().mldsa(), b"hello", ml_sig, USAGE).unwrap();
        assert!(!ok);
    }

    #[test]
    fn usage_label_bounds() {
        assert!(key().sign(Profile::Online, b"", b"x").is_err());
        assert!(key().sign(Profile::Online, &[b'a'; 256], b"x").is_err());
        assert!(signed_message(&[b'a'; 255], b"x").is_ok());
    }

    #[test]
    fn signed_message_layout() {
        let m = signed_message(b"u", b"abc").unwrap();
        let mut want = b"nkct-composite-sig-v1".to_vec();
        want.extend_from_slice(&[1, 0, 0, 0, b'u']);
        want.extend_from_slice(&Sha3_512::digest(b"abc"));
        assert_eq!(m, want);
    }

    #[test]
    fn secret_key_round_trips_through_its_parts() {
        let (ed, ml, slh) = key().secret_parts();
        let again = TriSecretKey::from_parts(ed, ml, slh).unwrap();
        assert_eq!(again.public(), key().public());
        // A mismatched part yields a different identity, never a silent mix.
        let other = TriSecretKey::generate().unwrap();
        let (_, ml2, _) = other.secret_parts();
        let mixed = TriSecretKey::from_parts(ed, ml2, slh).unwrap();
        assert_ne!(mixed.public().fingerprint(), key().public().fingerprint());
    }

    #[test]
    fn slh_private_key_must_carry_its_own_root() {
        let (ed, ml, slh) = key().secret_parts();
        // Another key's PK.root spliced onto our seeds: the crate's TryFrom
        // alone would accept it; we recompute the root and refuse.
        let other = TriSecretKey::generate().unwrap();
        let (_, _, other_slh) = other.secret_parts();
        let mut spliced = slh.to_vec();
        spliced[3 * SLHDSA_N..].copy_from_slice(&other_slh[3 * SLHDSA_N..]);
        assert!(TriSecretKey::from_parts(ed, ml, &spliced).is_err());
        assert!(slhdsa_public_from_private(&spliced).is_err());
        assert_eq!(slhdsa_public_from_private(slh).unwrap(), key().public().slhdsa());
    }

    #[test]
    fn public_key_encoding_is_strict() {
        let pk = key().public();
        let enc = pk.encode();
        assert_eq!(&TriPublicKey::decode(&enc).unwrap(), pk);
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(TriPublicKey::decode(&trailing).is_err());
        assert!(TriPublicKey::decode(&enc[..enc.len() - 1]).is_err());
        let mut wrong_len = enc.clone();
        wrong_len[0] = 31;
        assert!(TriPublicKey::decode(&wrong_len).is_err());
    }

    #[test]
    fn fingerprint_vector() {
        // Fixed inputs pin the label, the LP layout and the hash.
        let ed = EdSigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        let pk = TriPublicKey::from_parts(&ed, &[0x11; MLDSA_PUB_LEN], &[0x22; SLHDSA_PUB_LEN]).unwrap();
        let mut h = Sha3_256::new();
        h.update(b"nkct-tri-id-v1");
        h.update(32u32.to_le_bytes());
        h.update(ed);
        h.update(2592u32.to_le_bytes());
        h.update([0x11; MLDSA_PUB_LEN]);
        h.update(32u32.to_le_bytes());
        h.update([0x22; SLHDSA_PUB_LEN]);
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(pk.fingerprint(), want);
        // A different component changes the fingerprint.
        let pk2 = TriPublicKey::from_parts(&ed, &[0x11; MLDSA_PUB_LEN], &[0x23; SLHDSA_PUB_LEN]).unwrap();
        assert_ne!(pk.fingerprint(), pk2.fingerprint());
    }
}
