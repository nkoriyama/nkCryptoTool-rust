/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! Strategy 4 ("Multi", feature `experimental-hqc`): file encryption to a
//! recipient's P-256, ML-KEM and HQC-192 keys at once, so the file stays
//! confidential while **any one** of ECDH, lattice and code-based KEMs holds
//! (`docs/design/PQ_DIVERSITY_DESIGN.md` §3.1, §3.3).
//!
//! Header (all lengths u32 little-endian, as in the other v3 headers):
//!
//! ```text
//! "NKCT" ‖ u16 3 ‖ u8 4 ‖ u8 3
//!   ‖ LP("ECDH-P256") ‖ LP(ECC sub-header)       ephemeral P-256 key
//!   ‖ LP("ML-KEM")    ‖ LP(ML-KEM sub-header)    names the parameter set
//!   ‖ LP("HQC-192")   ‖ LP(HQC ciphertext)
//!   ‖ u32 chunk_size
//! ```
//!
//! Key schedule:
//!
//! ```text
//! ikm  = ss_ecdh ‖ ss_mlkem ‖ ss_hqc
//! salt = SHA3-256(header)                       every ciphertext, chunk size
//! key  = HKDF-SHA3-256(ikm, salt, "nkct-multi-v1-enc-key")
//! ```
//!
//! Unlike strategies 1–3, the KDF itself binds the ciphertexts, so the
//! combination does not rely on each KEM being CCA-secure on its own
//! (the X-Wing argument). The parser requires exactly these three entries in
//! this order: a file cannot drop one of them.
//!
//! **Experimental**: the HQC encoding and OID are provisional (see
//! [`crate::hqc`]), so neither the header nor the key files are stable.

use crate::error::{CryptoError, Result};
use crate::hqc;
use crate::key::SharedKeyProvider;
use crate::strategy::hybrid::{hybrid_v3_decrypt_chunk, hybrid_v3_encrypt_chunk};
use crate::strategy::streaming_aead::{
    self as v3, V3_DEFAULT_CHUNK_SIZE, V3_NONCE_PREFIX_LEN, V3_SESSION_ID_LEN,
};
use crate::strategy::{ecc::EccStrategy, pqc::PqcStrategy, CryptoStrategy, StrategyType};
use std::collections::HashMap;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const ENTRY_COUNT: u8 = 3;
const NAME_ECC: &str = "ECDH-P256";
const NAME_MLKEM: &str = "ML-KEM";
/// Upper bound on the ECC and ML-KEM sub-headers. Both are a few strings, a
/// salt, an IV and one key or ciphertext (ML-KEM-1024's is 1,568 bytes).
const MAX_SUB_HEADER: usize = 4096;
const INFO_ENC_KEY: &[u8] = b"nkct-multi-v1-enc-key";
const INFO_NONCE_PREFIX: &[u8] = b"nkct-multi-v1-nonce-prefix";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MultiStrategy {
    ecc: EccStrategy,
    pqc: PqcStrategy,
    hqc_ciphertext: Vec<u8>,
    hqc_shared_secret: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    recipient_hqc_key: Option<Vec<u8>>,
    user_hqc_privkey_pem: Option<Zeroizing<String>>,
    /// SHA3-256 of the parsed header (decrypt side), the KDF salt.
    #[zeroize(skip)]
    header_digest: Option<[u8; 32]>,
    encryption_key: Zeroizing<Vec<u8>>,

    #[zeroize(skip)]
    chunk_size: u32,
    nonce_prefix: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    file_session_id: Option<[u8; V3_SESSION_ID_LEN]>,
    #[zeroize(skip)]
    chunk_counter: u32,
    #[zeroize(skip)]
    aead_algo_v3: String,
}

impl Default for MultiStrategy {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiStrategy {
    pub fn new() -> Self {
        Self {
            ecc: EccStrategy::new(),
            pqc: PqcStrategy::new(),
            hqc_ciphertext: Vec::new(),
            hqc_shared_secret: Zeroizing::new(Vec::new()),
            recipient_hqc_key: None,
            user_hqc_privkey_pem: None,
            header_digest: None,
            encryption_key: Zeroizing::new(Vec::new()),
            chunk_size: V3_DEFAULT_CHUNK_SIZE,
            nonce_prefix: Zeroizing::new(Vec::new()),
            file_session_id: None,
            chunk_counter: 0,
            aead_algo_v3: "AES-256-GCM".to_string(),
        }
    }

    /// The user's HQC-192 private key as PKCS#8 PEM text. Wins over
    /// `user-hqc-privkey`.
    pub fn set_user_hqc_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.user_hqc_privkey_pem = Some(pem);
    }

    /// Split `key_paths` into the ECC and ML-KEM halves' views, as Hybrid does.
    fn sub_paths(
        key_paths: &HashMap<String, String>,
        ecc_key: &str,
        pqc_key: &str,
        as_key: &str,
    ) -> (HashMap<String, String>, HashMap<String, String>) {
        let mut ecc = key_paths.clone();
        let mut pqc = key_paths.clone();
        if let Some(p) = key_paths.get(ecc_key) {
            ecc.insert(as_key.to_string(), p.clone());
        }
        if let Some(p) = key_paths.get(pqc_key) {
            pqc.insert(as_key.to_string(), p.clone());
        }
        (ecc, pqc)
    }

    fn derive_keys(&mut self, salt: &[u8; 32]) -> Result<()> {
        let ss_ecc = self.ecc.take_shared_secret();
        let ss_pqc = self.pqc.take_shared_secret();
        let ss_hqc = std::mem::take(&mut self.hqc_shared_secret);
        if ss_ecc.is_empty() || ss_pqc.is_empty() || ss_hqc.is_empty() {
            return Err(CryptoError::Parameter(
                "multi: a shared secret is missing".into(),
            ));
        }
        let mut ikm =
            crate::utils::SecureBuffer::new(ss_ecc.len() + ss_pqc.len() + ss_hqc.len())?;
        let (a, rest) = ikm.split_at_mut(ss_ecc.len());
        let (b, c) = rest.split_at_mut(ss_pqc.len());
        a.copy_from_slice(&ss_ecc);
        b.copy_from_slice(&ss_pqc);
        c.copy_from_slice(&ss_hqc);
        self.encryption_key = v3::hkdf_expand(&ikm, salt, INFO_ENC_KEY, 32)?;
        self.nonce_prefix = v3::hkdf_expand(&ikm, salt, INFO_NONCE_PREFIX, V3_NONCE_PREFIX_LEN)?;
        self.chunk_counter = 0;
        Ok(())
    }

    fn hqc_public_for_encryption(&self, key_paths: &HashMap<String, String>) -> Result<Vec<u8>> {
        if let Some(k) = &self.recipient_hqc_key {
            if k.len() != hqc::PUBLIC_KEY_LEN {
                return Err(CryptoError::PublicKeyLoad(format!(
                    "recipient {} key must be {} bytes, got {}",
                    hqc::HQC_ALGO,
                    hqc::PUBLIC_KEY_LEN,
                    k.len()
                )));
            }
            return Ok(k.clone());
        }
        let path = key_paths.get("recipient-hqc-pubkey").ok_or_else(|| {
            CryptoError::PublicKeyLoad(format!("Missing recipient {} public key", hqc::HQC_ALGO))
        })?;
        hqc::public_from_pem(&std::fs::read_to_string(path)?)
    }

    fn hqc_secret_for_decryption(
        &self,
        key_paths: &HashMap<String, String>,
        passphrase: &mut Option<Zeroizing<String>>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let pem: Zeroizing<String> = match &self.user_hqc_privkey_pem {
            Some(p) => p.clone(),
            None => {
                let path = key_paths.get("user-hqc-privkey").ok_or_else(|| {
                    CryptoError::PrivateKeyLoad(format!(
                        "Missing {} private key path",
                        hqc::HQC_ALGO
                    ))
                })?;
                Zeroizing::new(std::fs::read_to_string(path)?)
            }
        };
        if let Some(p) = crate::utils::get_passphrase_if_needed(
            &pem,
            passphrase.as_deref().map(|x| x.as_str()),
        )? {
            *passphrase = Some(p);
        }
        hqc::secret_from_pem(&pem, passphrase.as_deref().map(|x| x.as_str()))
    }
}

fn put_lp(h: &mut Vec<u8>, v: &[u8]) {
    h.extend_from_slice(&(v.len() as u32).to_le_bytes());
    h.extend_from_slice(v);
}

fn read_lp<'a>(data: &'a [u8], pos: &mut usize, max: usize, what: &str) -> Result<&'a [u8]> {
    let len_bytes = data
        .get(*pos..*pos + 4)
        .ok_or_else(|| CryptoError::FileRead(format!("multi header: truncated {what} length")))?;
    let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    if len > max {
        return Err(CryptoError::FileRead(format!(
            "multi header: {what} is {len} bytes, over the {max}-byte bound"
        )));
    }
    *pos += 4;
    let v = data
        .get(*pos..*pos + len)
        .ok_or_else(|| CryptoError::FileRead(format!("multi header: truncated {what}")))?;
    *pos += len;
    Ok(v)
}

fn expect_name(data: &[u8], pos: &mut usize, want: &str) -> Result<()> {
    let got = read_lp(data, pos, 64, "entry name")?;
    if got != want.as_bytes() {
        return Err(CryptoError::FileRead(format!(
            "multi header: expected entry {want:?}, got {:?}",
            String::from_utf8_lossy(got)
        )));
    }
    Ok(())
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(data).into()
}

impl CryptoStrategy for MultiStrategy {
    fn get_strategy_type(&self) -> StrategyType {
        StrategyType::Multi
    }

    fn set_key_provider(&mut self, provider: SharedKeyProvider) {
        self.ecc.set_key_provider(provider.clone());
        self.pqc.set_key_provider(provider);
    }

    fn set_recipient_enc_key(&mut self, raw_mlkem_ek: Vec<u8>) {
        self.pqc.set_recipient_enc_key(raw_mlkem_ek);
    }

    fn set_recipient_hybrid_key(&mut self, p256_spki_der: Vec<u8>) {
        self.ecc.set_recipient_hybrid_key(p256_spki_der);
    }

    /// The recipient's raw HQC-192 public key, already authenticated in
    /// memory (a verified KeyBundle). Wins over `recipient-hqc-pubkey`.
    fn set_recipient_hqc_key(&mut self, public: Vec<u8>) {
        self.recipient_hqc_key = Some(public);
    }

    fn set_user_enc_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.pqc.set_user_enc_privkey_pem(pem);
    }

    fn set_user_hybrid_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.ecc.set_user_enc_privkey_pem(pem);
    }

    fn set_signing_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.pqc.set_signing_privkey_pem(pem);
    }

    /// Writes the Hybrid pair (`*_ecdh.key`, `*_mlkem.key`) plus `*_hqc.key`.
    fn generate_encryption_key_pair(
        &self,
        key_paths: &HashMap<String, String>,
        passphrase: Option<&str>,
        force: bool,
    ) -> Result<()> {
        let derive = |explicit: &str, base: &str| -> String {
            key_paths.get(explicit).cloned().unwrap_or_else(|| {
                key_paths
                    .get(base)
                    .cloned()
                    .unwrap_or_default()
                    .replace(".key", "_hqc.key")
            })
        };
        let hqc_pub = derive("public-hqc-key", "public-key");
        let hqc_priv = derive("private-hqc-key", "private-key");
        if hqc_pub.is_empty() || hqc_priv.is_empty() {
            return Err(CryptoError::Parameter("multi: missing HQC key paths".into()));
        }

        crate::strategy::hybrid::HybridStrategy::new().generate_encryption_key_pair(
            key_paths, passphrase, force,
        )?;
        let (pk, sk) = hqc::keygen()?;
        let pem = hqc::secret_to_pem(&sk, passphrase)?;
        crate::utils::secure_write(&hqc_priv, pem.as_bytes(), force)?;
        crate::utils::secure_write(&hqc_pub, hqc::public_to_pem(&pk)?.as_bytes(), force)?;
        Ok(())
    }

    fn generate_signing_key_pair(
        &self,
        key_paths: &HashMap<String, String>,
        passphrase: Option<&str>,
        force: bool,
    ) -> Result<()> {
        self.pqc.generate_signing_key_pair(key_paths, passphrase, force)
    }

    fn prepare_encryption(&mut self, key_paths: &HashMap<String, String>) -> Result<()> {
        let hqc_pub = self.hqc_public_for_encryption(key_paths)?;
        let (ecc_paths, pqc_paths) = Self::sub_paths(
            key_paths,
            "recipient-ecdh-pubkey",
            "recipient-mlkem-pubkey",
            "recipient-pubkey",
        );
        self.ecc.prepare_shared_secret_encryption(&ecc_paths)?;
        self.pqc.prepare_shared_secret_encryption(&pqc_paths)?;
        let (ct, ss) = hqc::encapsulate(&hqc_pub)?;
        self.hqc_ciphertext = ct;
        self.hqc_shared_secret = ss;

        // The chunk size is set before this runs, so this is byte for byte
        // the header the processor writes next.
        let salt = sha3_256(&self.serialize_header());
        self.derive_keys(&salt)
    }

    fn prepare_decryption(
        &mut self,
        key_paths: &HashMap<String, String>,
        passphrase: &mut Option<Zeroizing<String>>,
    ) -> Result<()> {
        let salt = self.header_digest.ok_or_else(|| {
            CryptoError::Parameter("multi: header must be parsed before decryption".into())
        })?;
        let (ecc_paths, pqc_paths) = Self::sub_paths(
            key_paths,
            "user-ecdh-privkey",
            "user-mlkem-privkey",
            "user-privkey",
        );
        self.ecc.prepare_shared_secret_decryption(&ecc_paths, passphrase)?;
        self.pqc.prepare_shared_secret_decryption(&pqc_paths, passphrase)?;
        let sk = self.hqc_secret_for_decryption(key_paths, passphrase)?;
        self.hqc_shared_secret = hqc::decapsulate(&sk, &self.hqc_ciphertext)?;
        self.derive_keys(&salt)
    }

    fn prepare_signing(
        &mut self,
        priv_key_path: &Path,
        passphrase: &mut Option<Zeroizing<String>>,
        digest_algo: &str,
    ) -> Result<()> {
        self.pqc.prepare_signing(priv_key_path, passphrase, digest_algo)
    }

    fn prepare_verification(&mut self, pub_key_path: &Path, digest_algo: &str) -> Result<()> {
        self.pqc.prepare_verification(pub_key_path, digest_algo)
    }

    fn update_hash(&mut self, data: &[u8]) -> Result<()> {
        self.pqc.update_hash(data)
    }
    fn sign_hash(&mut self) -> Result<Vec<u8>> {
        self.pqc.sign_hash()
    }
    fn verify_hash(&mut self, signature: &[u8]) -> Result<bool> {
        self.pqc.verify_hash(signature)
    }
    fn serialize_signature_header(&self) -> Vec<u8> {
        self.pqc.serialize_signature_header()
    }
    fn deserialize_signature_header(&mut self, data: &[u8]) -> Result<usize> {
        self.pqc.deserialize_signature_header(data)
    }

    fn get_metadata(&self, _magic: &str) -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("Strategy".to_string(), "Multi".to_string());
        m.extend(self.ecc.get_metadata("NKCT"));
        m.extend(self.pqc.get_metadata("NKCT"));
        m.insert("hqc-algo".to_string(), hqc::HQC_ALGO.to_string());
        m
    }

    fn get_header_size(&self) -> usize {
        self.serialize_header().len()
    }

    fn serialize_header(&self) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(b"NKCT");
        h.extend_from_slice(&3u16.to_le_bytes());
        h.push(self.get_strategy_type() as u8);
        h.push(ENTRY_COUNT);
        put_lp(&mut h, NAME_ECC.as_bytes());
        put_lp(&mut h, &self.ecc.serialize_header());
        put_lp(&mut h, NAME_MLKEM.as_bytes());
        put_lp(&mut h, &self.pqc.serialize_header());
        put_lp(&mut h, hqc::HQC_ALGO.as_bytes());
        put_lp(&mut h, &self.hqc_ciphertext);
        h.extend_from_slice(&self.chunk_size.to_le_bytes());
        h
    }

    fn deserialize_header(&mut self, data: &[u8]) -> Result<usize> {
        if data.len() < 8 || &data[0..4] != b"NKCT" {
            return Err(CryptoError::FileRead("Invalid magic".to_string()));
        }
        if u16::from_le_bytes([data[4], data[5]]) != 3 {
            return Err(CryptoError::FileRead("multi header: unsupported version".into()));
        }
        if data[6] != StrategyType::Multi as u8 {
            return Err(CryptoError::FileRead(format!(
                "multi header: strategy byte is {}, not {}",
                data[6],
                StrategyType::Multi as u8
            )));
        }
        if data[7] != ENTRY_COUNT {
            return Err(CryptoError::FileRead(format!(
                "multi header: {} KEM entries, expected {ENTRY_COUNT}",
                data[7]
            )));
        }
        let mut pos = 8;

        expect_name(data, &mut pos, NAME_ECC)?;
        let ecc_h = read_lp(data, &mut pos, MAX_SUB_HEADER, "ECC sub-header")?;
        self.ecc.deserialize_header(ecc_h)?;

        expect_name(data, &mut pos, NAME_MLKEM)?;
        let pqc_h = read_lp(data, &mut pos, MAX_SUB_HEADER, "ML-KEM sub-header")?;
        self.pqc.deserialize_header(pqc_h)?;

        expect_name(data, &mut pos, hqc::HQC_ALGO)?;
        let ct = read_lp(data, &mut pos, hqc::CIPHERTEXT_LEN, "HQC ciphertext")?;
        if ct.len() != hqc::CIPHERTEXT_LEN {
            return Err(CryptoError::FileRead(format!(
                "multi header: HQC ciphertext must be {} bytes, got {}",
                hqc::CIPHERTEXT_LEN,
                ct.len()
            )));
        }
        self.hqc_ciphertext = ct.to_vec();

        let cs = data
            .get(pos..pos + 4)
            .ok_or_else(|| CryptoError::FileRead("multi header: missing chunk_size".into()))?;
        self.chunk_size = u32::from_le_bytes(cs.try_into().unwrap());
        pos += 4;
        // Attacker-controlled and read before any tag is checked.
        v3::validate_chunk_size(self.chunk_size)?;

        self.header_digest = Some(sha3_256(&data[..pos]));
        Ok(pos)
    }

    fn get_tag_size(&self) -> usize {
        16
    }
    fn get_shared_secret(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Vec::new())
    }
    fn get_salt(&self) -> Vec<u8> {
        Vec::new()
    }
    fn get_iv(&self) -> Vec<u8> {
        Vec::new()
    }

    fn chunk_size(&self) -> u32 {
        self.chunk_size
    }
    fn set_chunk_size(&mut self, size: u32) {
        if size > 0 {
            self.chunk_size = size;
        }
    }
    fn file_session_id(&self) -> Option<[u8; V3_SESSION_ID_LEN]> {
        self.file_session_id
    }
    fn set_file_session_id(&mut self, sid: [u8; V3_SESSION_ID_LEN]) {
        self.file_session_id = Some(sid);
    }
    fn nonce_prefix(&self) -> Option<[u8; V3_NONCE_PREFIX_LEN]> {
        self.nonce_prefix.as_slice().try_into().ok()
    }

    fn encrypt_chunk_v3(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>> {
        hybrid_v3_encrypt_chunk(
            &self.aead_algo_v3,
            &self.encryption_key,
            &self.nonce_prefix,
            self.file_session_id.as_ref(),
            &mut self.chunk_counter,
            plaintext,
            is_final,
        )
    }

    fn decrypt_chunk_v3(
        &mut self,
        ciphertext_and_tag: &[u8],
        is_final: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        hybrid_v3_decrypt_chunk(
            &self.aead_algo_v3,
            &self.encryption_key,
            &self.nonce_prefix,
            self.file_session_id.as_ref(),
            &mut self.chunk_counter,
            ciphertext_and_tag,
            is_final,
        )
    }

    fn decrypt_chunk_v3_into(
        &mut self,
        ciphertext_and_tag: &[u8],
        is_final: bool,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        v3::decrypt_chunk_v3_into(
            &self.aead_algo_v3,
            &self.encryption_key,
            &self.nonce_prefix,
            self.file_session_id.as_ref(),
            &mut self.chunk_counter,
            ciphertext_and_tag,
            is_final,
            out,
        )
    }

    fn reset_chunk_counter(&mut self) {
        self.chunk_counter = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Keys {
        _dir: tempfile::TempDir,
        enc: HashMap<String, String>,
        dec: HashMap<String, String>,
    }

    fn keys(kem: &str) -> Keys {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n).to_string_lossy().into_owned();
        let mut gen = HashMap::new();
        gen.insert("public-key".into(), p("pub.key"));
        gen.insert("private-key".into(), p("priv.key"));
        gen.insert("kem-algo".into(), kem.to_string());
        MultiStrategy::new().generate_encryption_key_pair(&gen, None, false).unwrap();

        let mut enc = HashMap::new();
        enc.insert("recipient-ecdh-pubkey".into(), p("pub_ecdh.key"));
        enc.insert("recipient-mlkem-pubkey".into(), p("pub_mlkem.key"));
        enc.insert("recipient-hqc-pubkey".into(), p("pub_hqc.key"));
        enc.insert("kem-algo".into(), kem.to_string());
        let mut dec = HashMap::new();
        dec.insert("user-ecdh-privkey".into(), p("priv_ecdh.key"));
        dec.insert("user-mlkem-privkey".into(), p("priv_mlkem.key"));
        dec.insert("user-hqc-privkey".into(), p("priv_hqc.key"));
        Keys { _dir: dir, enc, dec }
    }

    /// Encrypt `msg` as the processor does; return the file bytes.
    fn encrypt(k: &Keys, msg: &[u8]) -> Vec<u8> {
        let mut s = MultiStrategy::new();
        s.set_chunk_size(4096);
        s.prepare_encryption(&k.enc).unwrap();
        let header = s.serialize_header();
        s.set_file_session_id(v3::compute_session_id(&header));
        let mut out = header;
        out.extend(s.encrypt_chunk_v3(msg, true).unwrap());
        out
    }

    fn decrypt(k: &Keys, file: &[u8]) -> Result<Vec<u8>> {
        let mut s = MultiStrategy::new();
        let n = s.deserialize_header(file)?;
        s.set_file_session_id(v3::compute_session_id(&file[..n]));
        s.prepare_decryption(&k.dec, &mut None)?;
        Ok(s.decrypt_chunk_v3(&file[n..], true)?.to_vec())
    }

    #[test]
    fn roundtrip_for_each_mlkem_level() {
        for kem in ["ML-KEM-768", "ML-KEM-1024"] {
            let k = keys(kem);
            let file = encrypt(&k, b"three KEMs");
            assert_eq!(file[6], 4);
            assert!(file.len() < 16384, "header must fit the processor's peek");
            assert_eq!(decrypt(&k, &file).unwrap(), b"three KEMs");
        }
    }

    #[test]
    fn every_header_byte_is_bound() {
        let k = keys("ML-KEM-768");
        let file = encrypt(&k, b"x");
        let n = MultiStrategy::new().deserialize_header(&file).unwrap();
        // Flip one bit at a sample of offsets across the header (the HQC
        // ciphertext is most of it, so step through it sparsely).
        let mut offsets: Vec<usize> = (0..n.min(2048)).collect();
        offsets.extend((2048..n).step_by(97));
        for i in offsets {
            let mut bad = file.clone();
            bad[i] ^= 0x01;
            assert!(decrypt(&k, &bad).is_err(), "flipping header byte {i} went unnoticed");
        }
    }

    #[test]
    fn the_wrong_hqc_key_fails() {
        let a = keys("ML-KEM-768");
        let b = keys("ML-KEM-768");
        let file = encrypt(&a, b"x");
        // Right ECC and ML-KEM keys, HQC key from someone else.
        let mut dec = a.dec.clone();
        dec.insert("user-hqc-privkey".into(), b.dec["user-hqc-privkey"].clone());
        let mut s = MultiStrategy::new();
        let n = s.deserialize_header(&file).unwrap();
        s.set_file_session_id(v3::compute_session_id(&file[..n]));
        s.prepare_decryption(&dec, &mut None).unwrap();
        assert!(s.decrypt_chunk_v3(&file[n..], true).is_err());
    }

    #[test]
    fn an_entry_cannot_be_dropped_or_reordered() {
        let k = keys("ML-KEM-768");
        let file = encrypt(&k, b"x");
        let mut fewer = file.clone();
        fewer[7] = 2;
        assert!(MultiStrategy::new().deserialize_header(&fewer).is_err());
        let mut hybrid = file.clone();
        hybrid[6] = 3;
        assert!(MultiStrategy::new().deserialize_header(&hybrid).is_err());
        // Swap the first entry name for the second.
        let mut swapped = file.clone();
        let at = 8 + 4;
        swapped[at..at + 6].copy_from_slice(b"ML-KEM");
        assert!(MultiStrategy::new().deserialize_header(&swapped).is_err());
    }

    #[test]
    fn truncated_headers_error_without_panicking() {
        let k = keys("ML-KEM-768");
        let file = encrypt(&k, b"x");
        let n = MultiStrategy::new().deserialize_header(&file).unwrap();
        for cut in (0..n).step_by(13) {
            assert!(MultiStrategy::new().deserialize_header(&file[..cut]).is_err());
        }
    }
}
