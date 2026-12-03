//! Hybrid PQC crypto adapter for `mls-rs`.
//!
//! ## Phases
//! - **P1**: passthrough only — every method delegated to base.
//! - **P1.5.a**: signature methods overridden to use
//!   `Ed25519 || ML-DSA-65` concatenated keys/signatures.
//! - **P1.5.b**: KEM/HPKE override via a
//!   `CombinedKem<X25519 DhKem, ML-KEM-768, SHA-256, SHAKE-256>` plugged
//!   into a freshly-built cipher suite. The hybrid cipher suite is now a
//!   fully-self-standing cipher suite — not a thin wrapper around the
//!   classical one.
//! - **OpenSSL-free**: the base suite is the in-repo pure-Rust
//!   [`rc_suite::RustCryptoSuite`] (RustCrypto X25519/Ed25519/AES-GCM/HKDF),
//!   so `mls` builds with zero OpenSSL — see `rc_*` submodules.
//!
//! ## Hybrid Cipher Suite
//!
//! A private-use identifier `0xF101` (RFC 9420 reserves the
//! `0xF000..=0xFFFF` range for private experiments) is used to
//! distinguish the hybrid suite. The provider supports *only* this
//! suite — `supported_cipher_suites()` returns `[0xF101]` and any other
//! `CipherSuite` value yields `None` from `cipher_suite_provider()`.
//!
//! ## Construction
//!
//! `cipher_suite_provider(0xF101)` builds:
//!
//! ```text
//! RustCryptoSuite<
//!     CombinedKem<
//!         DhKem<RcEcdh, RcKdf>,     // X25519 (x25519-dalek)
//!         MlKem768Kem,              // ML-KEM-768 (fips203)
//!         Sha256Hasher,             // SHA-256 (sha2)
//!         Shake256Vlh,              // SHAKE-256 (sha3)
//!         XWingSharedSecretHashInput, // X-Wing combiner SS mixing
//!     >,
//!     RcKdf,                        // SHA-256 HKDF (hkdf)
//!     RcAead,                       // AES-128-GCM (aes-gcm)
//! >
//! ```
//!
//! and wraps it in [`HybridCipherSuiteProvider`] which overrides the
//! four signature trait methods to perform `Ed25519 || ML-DSA-65`.
//!
//! ## Composite Layout Reference
//!
//! ### Signatures (P1.5.a)
//! | Field | Bytes |
//! |---|---|
//! | Hybrid SK | `Ed25519 SK (64)` ‖ `ML-DSA-65 SK (4032)` = 4096 |
//! | Hybrid PK | `Ed25519 PK (32)` ‖ `ML-DSA-65 PK (1952)` = 1984 |
//! | Hybrid signature | `Ed25519 sig (64)` ‖ `ML-DSA-65 sig (3309)` = 3373 |
//!
//! ### KEM (P1.5.b)
//! | Field | Bytes |
//! |---|---|
//! | Hybrid SK | `X25519 SK (32)` ‖ `ML-KEM-768 DK (2400)` = 2432 |
//! | Hybrid PK | `X25519 PK (32)` ‖ `ML-KEM-768 EK (1184)` = 1216 |
//! | Hybrid enc | `X25519 enc (32)` ‖ `ML-KEM-768 CT (1088)` = 1120 |
//! | Shared secret | SHA-256(X-Wing-mix(ss1, ss2, ct2, pk2)) = 32 |

// Note on async: mls-rs's `CipherSuiteProvider` trait is declared with
// `maybe_async::must_be_sync` for default (non-`mls_build_async`)
// builds, so every method is *synchronous* despite the `async fn`
// notation in the source. Our impl therefore uses plain `fn` methods
// and no `.await` (the same pattern the OpenSSL provider follows).

pub mod hash_adapter;
pub mod ml_kem_768;

// Pure-Rust (OpenSSL-free) cipher-suite primitives + composition. These
// replace what `mls-rs-crypto-openssl` used to provide so `mls` builds on
// mobile. See `rc_suite::RustCryptoSuite`.
pub mod rc_aead;
pub mod rc_dh;
pub mod rc_hash;
pub mod rc_kdf;
pub mod rc_signer;
pub mod rc_suite;

use fips204::traits::{SerDes, Signer, Verifier};
use mls_rs::CipherSuite;
use mls_rs_core::crypto::{
    CipherSuiteProvider, CryptoProvider, HpkeCiphertext, HpkePublicKey, HpkeSecretKey,
    SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_core::error::IntoAnyError;
use mls_rs_crypto_hpke::dhkem::DhKem;
use mls_rs_crypto_hpke::kem_combiner::xwing::{CombinedKem, XWingSharedSecretHashInput};
use mls_rs_crypto_traits::KemId;

use self::hash_adapter::{Sha256Hasher, Shake256Vlh};
use self::ml_kem_768::MlKemKem;
use self::rc_aead::RcAead;
use self::rc_dh::RcEcdh;
use self::rc_kdf::RcKdf;
use self::rc_suite::{RustCryptoSuite, RustCryptoSuiteError};

// -----------------------------------------------------------------------------
// Cipher-suite identifiers.
// -----------------------------------------------------------------------------

/// Private-use cipher suite ID for our hybrid suite. Constructed via
/// `CipherSuite::from(HYBRID_SUITE_ID)` where needed (the underlying
/// type has no `const fn` constructor exposed publicly).
pub const HYBRID_SUITE_ID: u16 = 0xF101;

/// Private-use cipher suite ID for the **at-rest** hybrid suite
/// (X-Wing / HKDF-SHA512 / AES-256-GCM). Internal-only: it wraps the
/// SQLCipher DEK and is never serialised into MLS structures, so it does
/// not need a `CryptoProvider`. Recorded here for documentation and for
/// the KEK suite byte `0x02`.
pub const AT_REST_SUITE_ID: u16 = 0xF102;

/// Private-use cipher suite ID of the **CNSA 2.0-level** MLS suite (PQ
/// diversity Phase 3a): X25519 + ML-KEM-1024 (same X-Wing-style combiner as
/// `0xF101`), HKDF-SHA256 + AES-256-GCM, and Ed25519 ‖ ML-DSA-87
/// signatures. New MLS storage uses it; storage created before it keeps
/// `0xF101` (MLS cannot change a group's suite, so moving means new groups).
pub const SUITE_F103_ID: u16 = 0xF103;

/// The MLS cipher suites this provider serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsSuite {
    /// `0xF101`: X25519 + ML-KEM-768, AES-128-GCM, Ed25519 ‖ ML-DSA-65.
    F101,
    /// `0xF103`: X25519 + ML-KEM-1024, HKDF-SHA256 + AES-256-GCM,
    /// Ed25519 ‖ ML-DSA-87.
    F103,
}

impl MlsSuite {
    pub fn id(self) -> u16 {
        match self {
            Self::F101 => HYBRID_SUITE_ID,
            Self::F103 => SUITE_F103_ID,
        }
    }

    pub fn cipher_suite(self) -> CipherSuite {
        CipherSuite::from(self.id())
    }

    pub fn from_cipher_suite(cs: CipherSuite) -> Option<Self> {
        match u16::from(cs) {
            HYBRID_SUITE_ID => Some(Self::F101),
            SUITE_F103_ID => Some(Self::F103),
            _ => None,
        }
    }

    fn kem(self) -> MlKemKem {
        match self {
            Self::F101 => MlKemKem::MlKem768,
            Self::F103 => MlKemKem::MlKem1024,
        }
    }

    fn dsa(self) -> MlDsaLevel {
        match self {
            Self::F101 => MlDsaLevel::MlDsa65,
            Self::F103 => MlDsaLevel::MlDsa87,
        }
    }

    /// Where the AEAD comes from. The KDF stays HKDF-SHA256 for every MLS
    /// suite: mls-rs sizes the group id by the KDF output and `GroupId` is
    /// 32 bytes across storage and the wire. HKDF-SHA256 keeps 256-bit key
    /// material; the AEAD key is what AES-256 widens.
    fn aead_suite(self) -> CipherSuite {
        match self {
            Self::F101 => PARAM_SOURCE_SUITE,
            Self::F103 => CipherSuite::CURVE448_AES256,
        }
    }
}

/// The ML-DSA parameter set inside a hybrid signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MlDsaLevel {
    MlDsa65,
    MlDsa87,
}

/// Run `$body` with `$m` bound to the fips204 module of the level.
macro_rules! with_dsa {
    ($lvl:expr, $m:ident => $body:expr) => {
        match $lvl {
            MlDsaLevel::MlDsa65 => {
                use fips204::ml_dsa_65 as $m;
                $body
            }
            MlDsaLevel::MlDsa87 => {
                use fips204::ml_dsa_87 as $m;
                $body
            }
        }
    };
}

impl MlDsaLevel {
    /// (secret key, public key, signature) lengths.
    fn sizes(self) -> (usize, usize, usize) {
        with_dsa!(self, m => (m::SK_LEN, m::PK_LEN, m::SIG_LEN))
    }

    fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

/// Base classical suite used as the *parameter source* for the hybrid
/// suite's KDF/AEAD/X25519 halves. We never expose this suite to MLS;
/// it is only consulted to fetch `Ecdh`, `Kdf`, `Aead`, `KemId` values
/// configured for X25519 / SHA-256 / AES-128-GCM.
const PARAM_SOURCE_SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;

/// Parameter source for the at-rest suite's HPKE key schedule + AEAD:
/// `CURVE448_AES256` = HKDF-SHA512 + AES-256-GCM. Only the KDF and AEAD
/// algorithms are taken from it (not its X448/Ed448 halves), so it imposes
/// no libssl X448 requirement.
const AT_REST_AEAD_KDF_SUITE: CipherSuite = CipherSuite::CURVE448_AES256;

/// Returns the hybrid `CipherSuite` value as a runtime constant. Use
/// this wherever a `CipherSuite` value is needed (mls-rs APIs).
pub fn hybrid_cipher_suite() -> CipherSuite {
    CipherSuite::from(HYBRID_SUITE_ID)
}

// -----------------------------------------------------------------------------
// Signature layout constants (P1.5.a).
// -----------------------------------------------------------------------------

/// Ed25519 secret-key length as the base provider emits it. mls-rs's
/// OpenSSL provider returns the *expanded* 64-byte form
/// (`32-byte seed || 32-byte derived public component`), not the 32-byte
/// raw seed of RFC 8032. We accept the base's convention verbatim so
/// `sign` / `verify` can hand the bytes straight back to the base.
const ED25519_SK_LEN: usize = 64;
/// Ed25519 raw public key length.
const ED25519_PK_LEN: usize = 32;
/// Ed25519 signature length.
const ED25519_SIG_LEN: usize = 64;

/// `0xF101` hybrid lengths (Ed25519 ‖ ML-DSA-65), pinned by tests.
#[cfg(test)]
const HYBRID_SK_LEN: usize = ED25519_SK_LEN + fips204::ml_dsa_65::SK_LEN;
#[cfg(test)]
const HYBRID_PK_LEN: usize = ED25519_PK_LEN + fips204::ml_dsa_65::PK_LEN;
#[cfg(test)]
const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + fips204::ml_dsa_65::SIG_LEN;

// -----------------------------------------------------------------------------
// Type aliases for the composed hybrid cipher suite.
// -----------------------------------------------------------------------------

/// The hybrid KEM: X25519 (pure-Rust `RcEcdh`) combined with
/// ML-KEM-768 via the X-Wing shared-secret combiner.
pub type HybridKem = CombinedKem<
    DhKem<RcEcdh, RcKdf>,
    MlKemKem,
    Sha256Hasher,
    Shake256Vlh,
    XWingSharedSecretHashInput,
>;

/// The bare hybrid cipher suite (KEM/KDF/AEAD only — signatures still
/// come from the base Ed25519 path). [`HybridCipherSuiteProvider`]
/// wraps this to add the hybrid signature scheme on top. Built on the
/// pure-Rust [`RustCryptoSuite`] (no OpenSSL).
pub type HybridSuite = RustCryptoSuite<HybridKem, RcKdf, RcAead>;

// -----------------------------------------------------------------------------
// HybridCryptoProvider — exposes only the hybrid suite.
// -----------------------------------------------------------------------------

/// `CryptoProvider` that exposes a single cipher suite: the hybrid
/// `Ed25519+ML-DSA-65 / X25519+ML-KEM-768 / SHA-256 / AES-128-GCM` suite
/// at private-use ID `0xF101`.
///
/// Construction is parameterless — the provider builds the underlying
/// primitives itself by consulting the OpenSSL provider's parameter
/// constants for `CURVE25519_AES128`.
#[derive(Clone, Debug, Default)]
pub struct HybridCryptoProvider;

impl HybridCryptoProvider {
    pub fn new() -> Self {
        Self
    }
}

/// The suite whose hybrid signature public key has length `len`
/// (Ed25519 ‖ ML-DSA-65 is 1,984 B, Ed25519 ‖ ML-DSA-87 is 2,624 B). Used
/// where a member's credential is verified without the group's suite at
/// hand; the lengths are distinct, so the key names its own suite.
pub fn suite_for_signature_key(len: usize) -> Option<MlsSuite> {
    [MlsSuite::F101, MlsSuite::F103]
        .into_iter()
        .find(|s| ED25519_PK_LEN + s.dsa().sizes().1 == len)
}

/// Build a hybrid (X-Wing-style) cipher suite provider for `suite` whose
/// key-schedule KDF comes from `kdf_suite` and AEAD from `aead_suite`, while
/// the inner Hash/EcSigner stay on the `CURVE25519_AES128` parameters. The
/// ML-KEM level and the ML-DSA level of the signatures come from `suite`.
///
/// For a given `suite` the KEM (X25519 + ML-KEM, with a SHA-256 DhKem KDF)
/// is held **identical** across every KDF/AEAD choice so the generated keypairs
/// are interchangeable — only the HPKE seal/open crypto differs. This lets
/// the at-rest layer wrap its DEK under AES-256-GCM (see
/// [`build_at_rest_suite`]) while the MLS protocol keeps AES-128-GCM, both
/// using the same `at-rest.key` keypair format.
fn build_suite(
    suite: MlsSuite,
    kdf_suite: CipherSuite,
    aead_suite: CipherSuite,
) -> Option<HybridCipherSuiteProvider<HybridSuite>> {
    let kem_kdf = RcKdf::new(PARAM_SOURCE_SUITE)?;
    let ecdh = RcEcdh::new();
    let kem_id = KemId::new(PARAM_SOURCE_SUITE)?;
    // X25519 DhKem with SHA-256 KDF — the same DhKem the standards define
    // for `CURVE25519_AES128`, kept separately so we can hand it to
    // `CombinedKem`. Kept on SHA-256 for *every* variant so the KEM
    // shared-secret derivation (and thus keypair interchangeability) does
    // not depend on the AEAD/KDF choice.
    let x25519 = DhKem::new(ecdh, kem_kdf, kem_id as u16, kem_id.n_secret());
    // X-Wing combiner: the IETF draft's recommended shared-secret
    // mixing for X25519 + ML-KEM-768. See
    // draft-connolly-cfrg-xwing-kem-01.
    let hybrid_kem = CombinedKem::new_xwing(x25519, suite.kem(), Sha256Hasher, Shake256Vlh);

    // HPKE key-schedule KDF and AEAD.
    let kdf = RcKdf::new(kdf_suite)?;
    let aead = RcAead::new(aead_suite)?;

    // RustCryptoSuite::new (like the OpenSSL provider it replaces) builds an
    // inner Hash (SHA-256/512) and an Ed25519 signer from the passed
    // cipher_suite, so we pass the parameter-source suite
    // (`CURVE25519_AES128`) → inner Hash = SHA-256, signer = Ed25519.
    // Neither is exercised by the at-rest HPKE path, and for the MLS path
    // they are exactly the non-PQC halves we want.
    // `HybridCipherSuiteProvider::cipher_suite()` overrides the reported ID
    // back to `0xF101` so mls-rs serialises the right suite into
    // KeyPackages / GroupContext.
    let inner = RustCryptoSuite::new(PARAM_SOURCE_SUITE, hybrid_kem, kdf, aead)?;
    Some(HybridCipherSuiteProvider::new_for(inner, suite))
}

/// Build the MLS-facing provider of `suite`.
pub fn build_mls_suite(suite: MlsSuite) -> Option<HybridCipherSuiteProvider<HybridSuite>> {
    build_suite(suite, PARAM_SOURCE_SUITE, suite.aead_suite())
}

/// Build the **at-rest** hybrid suite: X-Wing KEM with an HKDF-SHA512 HPKE
/// key schedule and AES-256-GCM AEAD (private-use ID
/// [`AT_REST_SUITE_ID`] `0xF102`). Used only to wrap the SQLCipher DEK in
/// `group::at_rest`; never exposed to MLS.
///
/// Upgrading the at-rest AEAD from AES-128 to AES-256 removes the Grover
/// halving concern for the key that wraps the DEK, making the at-rest layer
/// genuinely PQ-safe end to end. The KEM is identical to the `0xF101`
/// suite, so existing `at-rest.key` keypairs keep working.
pub fn build_at_rest_suite() -> Option<HybridCipherSuiteProvider<HybridSuite>> {
    build_suite(MlsSuite::F101, AT_REST_AEAD_KDF_SUITE, AT_REST_AEAD_KDF_SUITE)
}

/// Private-use ID recorded for the **ML-KEM-1024** at-rest suite (PQ
/// diversity Phase 3b): X25519 + ML-KEM-1024, HKDF-SHA512, AES-256-GCM.
/// Internal-only like [`AT_REST_SUITE_ID`]; the KEK suite byte is `0x03`.
pub const AT_REST_1024_SUITE_ID: u16 = 0xF104;

/// Build the ML-KEM-1024 at-rest suite ([`AT_REST_1024_SUITE_ID`]). Its KEM
/// is the `0xF103` MLS suite's (X25519 + ML-KEM-1024); the HPKE key schedule
/// and AEAD are the at-rest ones (HKDF-SHA512 / AES-256-GCM).
pub fn build_at_rest_suite_1024() -> Option<HybridCipherSuiteProvider<HybridSuite>> {
    build_suite(MlsSuite::F103, AT_REST_AEAD_KDF_SUITE, AT_REST_AEAD_KDF_SUITE)
}

/// Build the legacy at-rest suite (AES-128-GCM / HKDF-SHA256), used only to
/// open KEK files written before the AES-256 upgrade (KEK suite byte
/// `0x01`). Identical construction to the MLS-facing `0xF101` suite.
pub fn build_at_rest_suite_legacy() -> Option<HybridCipherSuiteProvider<HybridSuite>> {
    build_suite(MlsSuite::F101, PARAM_SOURCE_SUITE, PARAM_SOURCE_SUITE)
}

impl CryptoProvider for HybridCryptoProvider {
    type CipherSuiteProvider = HybridCipherSuiteProvider<HybridSuite>;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        // We expose only the hybrid suite. Classical-only peers cannot
        // talk to us; that is by design — the whole point of P1.5 is
        // PQC-mandatory group chat.
        [MlsSuite::F103, MlsSuite::F101]
            .into_iter()
            .filter(|s| build_mls_suite(*s).is_some())
            .map(MlsSuite::cipher_suite)
            .collect()
    }

    fn cipher_suite_provider(
        &self,
        cipher_suite: CipherSuite,
    ) -> Option<Self::CipherSuiteProvider> {
        MlsSuite::from_cipher_suite(cipher_suite).and_then(build_mls_suite)
    }
}

// -----------------------------------------------------------------------------
// HybridCipherSuiteProvider — wraps a bare cipher suite provider and
// overrides only the signature methods to perform Ed25519 ‖ ML-DSA-65.
// -----------------------------------------------------------------------------

/// Wraps a bare cipher suite provider `B` and overrides its signature
/// surface to use the hybrid `Ed25519 || ML-DSA-65` scheme. Every other
/// method (hash, KDF, AEAD, HPKE, KEM, MAC, random) is delegated to `B`
/// verbatim.
///
/// Generic in `B` so the same wrapper works for any base
/// `CipherSuiteProvider` — in practice we only instantiate it on
/// [`HybridSuite`] (i.e. `RustCryptoSuite<HybridKem, RcKdf, RcAead>`),
/// but the generic shape makes unit-testing against a bare classical
/// suite straightforward.
#[derive(Clone)]
pub struct HybridCipherSuiteProvider<B> {
    inner: B,
    suite: MlsSuite,
}

impl<B> HybridCipherSuiteProvider<B>
where
    B: CipherSuiteProvider + Send + Sync,
    B::Error: Send + Sync,
{
    /// The `0xF101` wrapper (Ed25519 ‖ ML-DSA-65).
    pub fn new(inner: B) -> Self {
        Self::new_for(inner, MlsSuite::F101)
    }

    /// The wrapper for `suite`, which fixes the reported suite id and the
    /// ML-DSA parameter set of the signatures.
    pub fn new_for(inner: B, suite: MlsSuite) -> Self {
        Self { inner, suite }
    }

    fn dsa(&self) -> MlDsaLevel {
        self.suite.dsa()
    }

    fn lens(&self) -> (usize, usize, usize) {
        let (sk, pk, sig) = self.dsa().sizes();
        (ED25519_SK_LEN + sk, ED25519_PK_LEN + pk, ED25519_SIG_LEN + sig)
    }

    /// Access the wrapped provider. Used by tests; not part of the
    /// public surface for ordinary callers.
    #[cfg(test)]
    pub fn inner(&self) -> &B {
        &self.inner
    }
}

impl<B> CipherSuiteProvider for HybridCipherSuiteProvider<B>
where
    B: CipherSuiteProvider + Send + Sync + Clone,
    B::Error: Send + Sync,
{
    type Error = HybridSuiteError<B::Error>;
    type HpkeContextS = B::HpkeContextS;
    type HpkeContextR = B::HpkeContextR;

    fn cipher_suite(&self) -> CipherSuite {
        // We *always* report the wrapper's suite ID, regardless of what
        // the inner provider was constructed against. mls-rs serialises
        // this into KeyPackages and the GroupContext, so peers know which
        // hybrid provider to wire up on their end.
        self.suite.cipher_suite()
    }

    // ----- pass-through: hash / mac ---------------------------------

    fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.hash(data).map_err(HybridSuiteError::Base)
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.inner.mac(key, data).map_err(HybridSuiteError::Base)
    }

    // ----- pass-through: AEAD --------------------------------------

    fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        self.inner
            .aead_seal(key, data, aad, nonce)
            .map_err(HybridSuiteError::Base)
    }

    fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        self.inner
            .aead_open(key, ciphertext, aad, nonce)
            .map_err(HybridSuiteError::Base)
    }

    fn aead_key_size(&self) -> usize {
        self.inner.aead_key_size()
    }

    fn aead_nonce_size(&self) -> usize {
        self.inner.aead_nonce_size()
    }

    // ----- pass-through: KDF ---------------------------------------

    fn kdf_extract(
        &self,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        self.inner
            .kdf_extract(salt, ikm)
            .map_err(HybridSuiteError::Base)
    }

    fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        self.inner
            .kdf_expand(prk, info, len)
            .map_err(HybridSuiteError::Base)
    }

    fn kdf_extract_size(&self) -> usize {
        self.inner.kdf_extract_size()
    }

    // ----- pass-through: HPKE single-shot --------------------------

    fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Self::Error> {
        self.inner
            .hpke_seal(remote_key, info, aad, pt)
            .map_err(HybridSuiteError::Base)
    }

    fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: mls_rs_core::crypto::HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Self::Error> {
        self.inner
            .hpke_seal_psk(remote_key, info, aad, pt, psk)
            .map_err(HybridSuiteError::Base)
    }

    fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        self.inner
            .hpke_open(ciphertext, local_secret, local_public, info, aad)
            .map_err(HybridSuiteError::Base)
    }

    fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: mls_rs_core::crypto::HpkePsk<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, Self::Error> {
        self.inner
            .hpke_open_psk(ciphertext, local_secret, local_public, info, aad, psk)
            .map_err(HybridSuiteError::Base)
    }

    // ----- pass-through: HPKE streaming setup ----------------------

    fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Self::Error> {
        self.inner
            .hpke_setup_s(remote_key, info)
            .map_err(HybridSuiteError::Base)
    }

    fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Self::Error> {
        self.inner
            .hpke_setup_r(kem_output, local_secret, local_public, info)
            .map_err(HybridSuiteError::Base)
    }

    // ----- pass-through: KEM ---------------------------------------

    fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        self.inner.kem_derive(ikm).map_err(HybridSuiteError::Base)
    }

    fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        self.inner.kem_generate().map_err(HybridSuiteError::Base)
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        self.inner
            .kem_public_key_validate(key)
            .map_err(HybridSuiteError::Base)
    }

    // ----- pass-through: random ------------------------------------

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.random_bytes(out).map_err(HybridSuiteError::Base)
    }

    // ----- override: signatures ------------------------------------

    fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), Self::Error> {
        // Ed25519 portion via the base provider (Ed25519 is the
        // PARAM_SOURCE_SUITE signature scheme there).
        let (ed_sk, ed_pk) = self
            .inner
            .signature_key_generate()
            .map_err(HybridSuiteError::Base)?;
        let ed_sk_bytes: &[u8] = ed_sk.as_bytes();
        let ed_pk_bytes: &[u8] = ed_pk.as_bytes();
        if ed_sk_bytes.len() != ED25519_SK_LEN || ed_pk_bytes.len() != ED25519_PK_LEN {
            return Err(HybridSuiteError::Layout(format!(
                "base Ed25519 key shape unexpected (sk={}, pk={})",
                ed_sk_bytes.len(),
                ed_pk_bytes.len()
            )));
        }

        // ML-DSA portion (level per suite) via `fips204` (pure Rust).
        let dsa = self.dsa();
        let (mldsa_sk_bytes, mldsa_pk_bytes) = with_dsa!(dsa, m => {
            let (pk, sk) = m::try_keygen()
                .map_err(|e| HybridSuiteError::Pqc(format!("{} keygen: {e}", dsa.name())))?;
            (sk.into_bytes().to_vec(), pk.into_bytes().to_vec())
        });

        let (sk_len, pk_len, _) = self.lens();
        let mut sk = Vec::with_capacity(sk_len);
        sk.extend_from_slice(ed_sk_bytes);
        sk.extend_from_slice(&mldsa_sk_bytes);

        let mut pk = Vec::with_capacity(pk_len);
        pk.extend_from_slice(ed_pk_bytes);
        pk.extend_from_slice(&mldsa_pk_bytes);

        Ok((SignatureSecretKey::new(sk), SignaturePublicKey::new(pk)))
    }

    fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Self::Error> {
        let (sk_len, pk_len, _) = self.lens();
        let bytes: &[u8] = secret_key.as_bytes();
        if bytes.len() != sk_len {
            return Err(HybridSuiteError::Layout(format!(
                "hybrid SK length {} (expected {sk_len})",
                bytes.len()
            )));
        }
        let (ed_sk_bytes, mldsa_sk_bytes) = bytes.split_at(ED25519_SK_LEN);

        let ed_sk = SignatureSecretKey::new(ed_sk_bytes.to_vec());
        let ed_pk = self
            .inner
            .signature_key_derive_public(&ed_sk)
            .map_err(HybridSuiteError::Base)?;
        let ed_pk_bytes: &[u8] = ed_pk.as_bytes();
        if ed_pk_bytes.len() != ED25519_PK_LEN {
            return Err(HybridSuiteError::Layout(format!(
                "Ed25519 derive_public returned {} bytes (expected {})",
                ed_pk_bytes.len(),
                ED25519_PK_LEN
            )));
        }

        let dsa = self.dsa();
        let mldsa_pk_bytes = with_dsa!(dsa, m => {
            let arr: [u8; m::SK_LEN] = mldsa_sk_bytes
                .try_into()
                .map_err(|_| HybridSuiteError::Layout(format!("{} SK slice", dsa.name())))?;
            let sk = m::PrivateKey::try_from_bytes(arr)
                .map_err(|e| HybridSuiteError::Pqc(format!("{} SK parse: {e}", dsa.name())))?;
            sk.get_public_key().into_bytes().to_vec()
        });

        let mut pk = Vec::with_capacity(pk_len);
        pk.extend_from_slice(ed_pk_bytes);
        pk.extend_from_slice(&mldsa_pk_bytes);
        Ok(SignaturePublicKey::new(pk))
    }

    fn sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        let (sk_len, _, sig_len) = self.lens();
        let bytes: &[u8] = secret_key.as_bytes();
        if bytes.len() != sk_len {
            return Err(HybridSuiteError::Layout(format!(
                "hybrid SK length {} (expected {sk_len})",
                bytes.len()
            )));
        }
        let (ed_sk_bytes, mldsa_sk_bytes) = bytes.split_at(ED25519_SK_LEN);

        let ed_sk = SignatureSecretKey::new(ed_sk_bytes.to_vec());
        let ed_sig = self
            .inner
            .sign(&ed_sk, data)
            .map_err(HybridSuiteError::Base)?;
        if ed_sig.len() != ED25519_SIG_LEN {
            return Err(HybridSuiteError::Layout(format!(
                "Ed25519 signature length {} (expected {})",
                ed_sig.len(),
                ED25519_SIG_LEN
            )));
        }

        // Empty context is the standard "no ctx" choice from FIPS-204
        // §5.2; binds nothing extra into the signature.
        let dsa = self.dsa();
        let mldsa_sig = with_dsa!(dsa, m => {
            let arr: [u8; m::SK_LEN] = mldsa_sk_bytes
                .try_into()
                .map_err(|_| HybridSuiteError::Layout(format!("{} SK slice", dsa.name())))?;
            let sk = m::PrivateKey::try_from_bytes(arr)
                .map_err(|e| HybridSuiteError::Pqc(format!("{} SK parse: {e}", dsa.name())))?;
            sk.try_sign(data, &[])
                .map_err(|e| HybridSuiteError::Pqc(format!("{} sign: {e}", dsa.name())))?
                .to_vec()
        });

        let mut out = Vec::with_capacity(sig_len);
        out.extend_from_slice(&ed_sig);
        out.extend_from_slice(&mldsa_sig);
        Ok(out)
    }

    fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Self::Error> {
        let (_, pk_len, sig_len) = self.lens();
        let pk_bytes: &[u8] = public_key.as_bytes();
        if pk_bytes.len() != pk_len {
            return Err(HybridSuiteError::Layout(format!(
                "hybrid PK length {} (expected {pk_len})",
                pk_bytes.len()
            )));
        }
        if signature.len() != sig_len {
            return Err(HybridSuiteError::Layout(format!(
                "hybrid signature length {} (expected {sig_len})",
                signature.len()
            )));
        }
        let (ed_pk_bytes, mldsa_pk_bytes) = pk_bytes.split_at(ED25519_PK_LEN);
        let (ed_sig, mldsa_sig_bytes) = signature.split_at(ED25519_SIG_LEN);

        let ed_pk = SignaturePublicKey::new(ed_pk_bytes.to_vec());
        // Ed25519 half — base verifies; any failure short-circuits.
        self.inner
            .verify(&ed_pk, ed_sig, data)
            .map_err(HybridSuiteError::Base)?;

        // ML-DSA half — verifies independently. Both halves must pass for
        // the hybrid signature to be considered valid.
        let dsa = self.dsa();
        let ok = with_dsa!(dsa, m => {
            let pk_arr: [u8; m::PK_LEN] = mldsa_pk_bytes
                .try_into()
                .map_err(|_| HybridSuiteError::Layout(format!("{} PK slice", dsa.name())))?;
            let pk = m::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| HybridSuiteError::Pqc(format!("{} PK parse: {e}", dsa.name())))?;
            let sig_arr: [u8; m::SIG_LEN] = mldsa_sig_bytes
                .try_into()
                .map_err(|_| HybridSuiteError::Layout(format!("{} sig slice", dsa.name())))?;
            pk.verify(data, &sig_arr, &[])
        });
        if !ok {
            return Err(HybridSuiteError::SignatureVerify);
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Error type. Carries either a base provider error or a hybrid-layer
// error (layout / PQC primitive failure).
// -----------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum HybridSuiteError<E> {
    #[error("base provider error: {0:?}")]
    Base(E),
    #[error("hybrid layout: {0}")]
    Layout(String),
    #[error("PQC primitive: {0}")]
    Pqc(String),
    #[error("hybrid signature verification failed")]
    SignatureVerify,
}

impl<E: IntoAnyError> IntoAnyError for HybridSuiteError<E> {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        match self {
            Self::Base(e) => e.into_dyn_error().map_err(HybridSuiteError::Base),
            // IntoAnyError only requires `Debug`, not `Display`, so build
            // the boxed error from the Debug representation. (`E` here
            // does not necessarily implement `Display`.)
            other => Ok(Box::new(SimpleStringError(format!("{other:?}")))),
        }
    }
}

#[derive(Debug)]
struct SimpleStringError(String);
impl std::fmt::Display for SimpleStringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for SimpleStringError {}

// -----------------------------------------------------------------------------
// Convenience alias for callers that just want "the" hybrid error.
// -----------------------------------------------------------------------------

/// Canonical concrete error type emitted by the hybrid suite as wired
/// in production (i.e. on top of [`HybridSuite`]).
pub type HybridProductionError = HybridSuiteError<RustCryptoSuiteError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// `HybridCryptoProvider` exposes exactly the two hybrid suites
    /// (0xF103 preferred, 0xF101 kept). No classical suite leaks out.
    #[test]
    fn provider_advertises_only_hybrid_suites() {
        let p = HybridCryptoProvider::new();
        let suites = p.supported_cipher_suites();
        assert_eq!(
            suites,
            vec![MlsSuite::F103.cipher_suite(), hybrid_cipher_suite()]
        );
        assert!(p.cipher_suite_provider(hybrid_cipher_suite()).is_some());
        assert!(p.cipher_suite_provider(MlsSuite::F103.cipher_suite()).is_some());
        assert!(p.cipher_suite_provider(CipherSuite::from(0xF102)).is_none());
        assert!(
            p.cipher_suite_provider(CipherSuite::CURVE25519_AES128)
                .is_none()
        );
    }

    /// 0xF103: Ed25519 ‖ ML-DSA-87 sizes, roundtrip, tamper detection, and
    /// no cross-acceptance with 0xF101 keys or signatures.
    #[test]
    fn f103_signature_and_kem() {
        let f103 = build_mls_suite(MlsSuite::F103).unwrap();
        let f101 = build_mls_suite(MlsSuite::F101).unwrap();
        assert_eq!(f103.cipher_suite(), CipherSuite::from(0xF103));

        let (sk, pk) = f103.signature_key_generate().unwrap();
        assert_eq!(sk.as_bytes().len(), 64 + fips204::ml_dsa_87::SK_LEN);
        assert_eq!(pk.as_bytes().len(), 32 + 2592);
        assert_eq!(f103.signature_key_derive_public(&sk).unwrap(), pk);
        let sig = f103.sign(&sk, b"m").unwrap();
        assert_eq!(sig.len(), 64 + 4627);
        f103.verify(&pk, &sig, b"m").unwrap();
        let mut bad = sig.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(f103.verify(&pk, &bad, b"m").is_err());
        assert!(f103.verify(&pk, &sig, b"n").is_err());
        // Keys and signatures of one suite are not accepted by the other.
        assert!(f101.verify(&pk, &sig, b"m").is_err());
        assert!(f101.sign(&sk, b"m").is_err());
        assert_eq!(suite_for_signature_key(pk.as_bytes().len()), Some(MlsSuite::F103));
        let (_, pk101) = f101.signature_key_generate().unwrap();
        assert_eq!(suite_for_signature_key(pk101.as_bytes().len()), Some(MlsSuite::F101));
        assert_eq!(suite_for_signature_key(99), None);

        // HPKE seal/open through X25519 + ML-KEM-1024 + AES-256-GCM.
        let (hsk, hpk) = f103.kem_generate().unwrap();
        assert_eq!(hpk.as_ref().len(), 32 + 1568);
        let ct = f103.hpke_seal(&hpk, b"info", Some(b"aad"), b"secret").unwrap();
        assert_eq!(f103.hpke_open(&ct, &hsk, &hpk, b"info", Some(b"aad")).unwrap().as_slice(), b"secret");
        // A 0xF101 key does not fit the 0xF103 KEM.
        let (_, hpk101) = f101.kem_generate().unwrap();
        assert!(f103.hpke_seal(&hpk101, b"info", None, b"x").is_err());
        assert_eq!(f103.aead_key_size(), 32);
        assert_eq!(f101.aead_key_size(), 16);
        assert_eq!(f103.kdf_extract_size(), 32, "GroupId stays 32 bytes");
    }

    /// End-to-end signature round-trip through the hybrid wrapper:
    /// keygen → sign → verify must succeed; mutating either half of
    /// the signature must make it fail.
    #[test]
    fn hybrid_signature_roundtrip_and_tamper_detection() {
        let p = HybridCryptoProvider::new();
        let suite = p.cipher_suite_provider(hybrid_cipher_suite()).expect("ok");

        let msg = b"the quick brown fox jumps over the lazy dog";
        let (sk, pk) = suite.signature_key_generate().expect("keygen");
        assert_eq!(sk.as_bytes().len(), HYBRID_SK_LEN);
        assert_eq!(pk.as_bytes().len(), HYBRID_PK_LEN);

        let sig = suite.sign(&sk, msg).expect("sign");
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        suite.verify(&pk, &sig, msg).expect("verify");

        // Flip a bit in the Ed25519 half (first 64 bytes).
        let mut tampered = sig.clone();
        tampered[0] ^= 0x01;
        assert!(suite.verify(&pk, &tampered, msg).is_err());

        // Flip a bit in the ML-DSA-65 half (after byte 64).
        let mut tampered = sig.clone();
        tampered[ED25519_SIG_LEN + 1] ^= 0x01;
        assert!(suite.verify(&pk, &tampered, msg).is_err());
    }

    /// Hybrid KEM round-trip: kem_generate → hpke_seal → hpke_open must
    /// recover the plaintext, and tampering with the ciphertext must
    /// make `hpke_open` fail. This is the load-bearing property MLS
    /// relies on for Welcome / path-secret encryption.
    #[test]
    fn hybrid_hpke_roundtrip_and_tamper_detection() {
        let p = HybridCryptoProvider::new();
        let suite = p.cipher_suite_provider(hybrid_cipher_suite()).expect("ok");

        let (sk, pk) = suite.kem_generate().expect("kem_generate");
        // The hybrid SK / PK should be the concatenated X25519 + ML-KEM-768
        // byte strings — sanity-check lengths against FIPS-203 + RFC 7748.
        assert_eq!(sk.as_ref().len(), 32 + 2400);
        assert_eq!(pk.as_ref().len(), 32 + 1184);

        let pt = b"hello hybrid HPKE";
        let info = b"unit-test";
        let aad: Option<&[u8]> = Some(b"aad-bytes");

        let ct = suite.hpke_seal(&pk, info, aad, pt).expect("hpke_seal");
        let recovered = suite
            .hpke_open(&ct, &sk, &pk, info, aad)
            .expect("hpke_open");
        assert_eq!(recovered.as_slice(), pt);

        // Tamper with the AEAD ciphertext body; opening must fail.
        let mut tampered_ct = ct.clone();
        if let Some(byte) = tampered_ct.ciphertext.first_mut() {
            *byte ^= 0x01;
        }
        assert!(
            suite
                .hpke_open(&tampered_ct, &sk, &pk, info, aad)
                .is_err(),
            "tampered ciphertext must fail to open"
        );
    }
}
