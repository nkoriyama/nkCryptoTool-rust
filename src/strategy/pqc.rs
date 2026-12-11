/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

use crate::backend;
use crate::error::{CryptoError, Result};
use crate::key::SharedKeyProvider;
use crate::strategy::streaming_aead::{
    self as v3, V3_DEFAULT_CHUNK_SIZE, V3_NONCE_PREFIX_LEN, V3_SESSION_ID_LEN,
};
use crate::strategy::{CryptoStrategy, StrategyType};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// FIPS 204 context string for detached **file** signatures (`--sign`).
///
/// Without it, `sign_hash` signs attacker-supplied file bytes under the empty
/// context — the same context `group::binding` verifies MLS↔transport binding
/// signatures under, with the same ML-DSA key (`--signing-privkey` is loaded as
/// `transport_dsa_priv`). One "please sign this attestation" request would then
/// yield a valid `transport_sig` for a `MemberBinding` of the requester's
/// choosing, defeating the proof-of-possession `verify_binding` rests on.
/// Domain-separating the file-signing path is what makes a file signature
/// unusable as a binding signature; every other ML-DSA producer in the tree
/// already carries a distinct context (`HANDSHAKE_CTX_IROH`, `PREKEY_CTX`,
/// `BUNDLE_CTX`, `KEYBIND_CTX`), leaving `binding` as the only remaining user
/// of the empty context and therefore no longer a collision.
pub const FILE_SIGN_CTX: &[u8] = b"nkct-file-sign-v1";

/// NKCS container version that signed under the empty context. Still *verified*
/// so signatures produced before this change keep validating; never produced.
const NKCS_VERSION_CTX_FREE: u16 = 1;
/// NKCS container version that signs under [`FILE_SIGN_CTX`]. What we produce.
const NKCS_VERSION_DOMAIN_SEP: u16 = 2;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqcStrategy {
    #[zeroize(skip)]
    key_provider: Option<SharedKeyProvider>,
    passphrase: Option<Zeroizing<String>>,
    encryption_key: Zeroizing<Vec<u8>>,
    kem_shared_secret: Zeroizing<Vec<u8>>,
    salt: Vec<u8>,
    iv: Vec<u8>,
    kem_algo: String,
    dsa_algo: String,
    digest_algo: String,
    aead_algo: String,
    kem_ciphertext: Zeroizing<Vec<u8>>,
    peer_public_key: Option<Zeroizing<Vec<u8>>>,

    // Raw ML-KEM ek injected in memory from a verified NKKB KeyBundle. When
    // `Some`, `prepare_shared_secret_encryption` encaps against it directly and
    // never reads a recipient pubkey file. (A public key is not secret, but
    // Zeroizing keeps the field type-uniform and costs nothing here.)
    recipient_enc_key: Option<Zeroizing<Vec<u8>>>,

    // The user's own ML-KEM private key as passphrase-encrypted PKCS#8 PEM
    // text, injected in memory from the keyring my-identities table
    // (auto-match). When `Some`, `prepare_shared_secret_decryption` uses it
    // and never reads a user-privkey file.
    user_privkey_pem: Option<Zeroizing<String>>,

    // The user's own ML-DSA signing key in the same keyring-injected form.
    // When `Some`, `prepare_signing` uses it and ignores the key path.
    signing_privkey_pem: Option<Zeroizing<String>>,

    // DSA specific
    dsa_privkey: Zeroizing<Vec<u8>>,
    sign_buffer: Zeroizing<Vec<u8>>,
    signature: Vec<u8>,
    /// NKCS container version in play. Signing always uses
    /// `NKCS_VERSION_DOMAIN_SEP`; verification adopts whatever the file
    /// declares, so that decides which FIPS 204 context to verify under.
    #[zeroize(skip)]
    sig_version: u16,

    // ---- v3 chunked-AEAD state ----
    #[zeroize(skip)]
    chunk_size: u32,
    nonce_prefix: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    file_session_id: Option<[u8; V3_SESSION_ID_LEN]>,
    #[zeroize(skip)]
    chunk_counter: u32,
}

impl PqcStrategy {
    pub fn new() -> Self {
        Self {
            key_provider: None,
            passphrase: None,
            encryption_key: Zeroizing::new(Vec::new()),
            kem_shared_secret: Zeroizing::new(Vec::new()),
            salt: Vec::new(),
            iv: Vec::new(),
            kem_algo: "ML-KEM-768".to_string(),
            dsa_algo: "ML-DSA-65".to_string(),
            digest_algo: "SHA3-512".to_string(),
            aead_algo: "AES-256-GCM".to_string(),
            kem_ciphertext: Zeroizing::new(Vec::new()),
            peer_public_key: None,
            recipient_enc_key: None,
            user_privkey_pem: None,
            signing_privkey_pem: None,
            dsa_privkey: Zeroizing::new(Vec::new()),
            sign_buffer: Zeroizing::new(Vec::new()),
            signature: Vec::new(),
            sig_version: NKCS_VERSION_DOMAIN_SEP,
            chunk_size: V3_DEFAULT_CHUNK_SIZE,
            nonce_prefix: Zeroizing::new(Vec::new()),
            file_session_id: None,
            chunk_counter: 0,
        }
    }

    pub fn take_shared_secret(&mut self) -> Zeroizing<Vec<u8>> {
        std::mem::take(&mut self.kem_shared_secret)
    }

    pub fn prepare_shared_secret_encryption(
        &mut self,
        key_paths: &HashMap<String, String>,
    ) -> Result<()> {
        if let Some(algo) = key_paths.get("kem-algo") {
            self.kem_algo = algo.clone();
        }
        // An injected ek comes from a verified KeyBundle or the keyring, and its
        // length names its parameter set (NKKB does not record one). It wins over
        // `--kem-algo`, which only defaults to ML-KEM-768: otherwise encrypting to
        // an ML-KEM-1024 recipient wrote a "768" header and an undecryptable file.
        if let Some(ek) = &self.recipient_enc_key {
            let algo = backend::mlkem_algo_for_ek_len(ek.len()).ok_or_else(|| {
                CryptoError::PublicKeyLoad(format!(
                    "recipient ML-KEM key has an unsupported length ({} bytes)",
                    ek.len()
                ))
            })?;
            self.kem_algo = algo.to_string();
        }
        // Prefer a KeyBundle-injected raw ek (already authenticated in memory):
        // encaps directly, no file read, no PEM/SPKI unwrap. Fall back to the
        // recipient pubkey file only when no bundle key was injected.
        // clone() (not take()): keep the injected key so the strategy stays
        // reusable, matching the idempotent file-path branch.
        let raw_pub: Zeroizing<Vec<u8>> = match self.recipient_enc_key.clone() {
            Some(ek) => ek,
            None => {
                let pubkey_path = key_paths
                    .get("recipient-pubkey")
                    .or_else(|| key_paths.get("recipient-mlkem-pubkey"))
                    .ok_or(CryptoError::PublicKeyLoad(
                        "Missing recipient public key".to_string(),
                    ))?;
                let pem = Zeroizing::new(fs::read_to_string(pubkey_path)?);
                let der = crate::utils::unwrap_from_pem(&pem, "PUBLIC KEY")?;
                Zeroizing::new(crate::utils::unwrap_pqc_pub_from_spki(&der, &self.kem_algo)?)
            }
        };

        let (ss_bytes, ct_bytes) = backend::pqc_encap(&self.kem_algo, &raw_pub)?;
        self.kem_shared_secret = ss_bytes;
        self.kem_ciphertext = Zeroizing::new(ct_bytes);

        self.salt = vec![0u8; 16];
        self.iv = vec![0u8; 12];
        OsRng.fill_bytes(&mut self.salt);
        OsRng.fill_bytes(&mut self.iv);
        Ok(())
    }

    pub fn prepare_shared_secret_decryption(
        &mut self,
        key_paths: &HashMap<String, String>,
        passphrase: &mut Option<Zeroizing<String>>,
    ) -> Result<()> {
        // `self.kem_algo` already holds the algorithm the file header names
        // (the header is parsed before decryption is prepared), and that is the
        // one the ciphertext was made with. `key_paths["kem-algo"]` is only the
        // `--kem-algo` setting, which defaults to ML-KEM-768; letting it override
        // the header made every 512 / 1024 file undecryptable without the flag.
        // Prefer a keyring-injected encrypted-PKCS#8 PEM (auto-match): no file
        // read. clone() (not take()) keeps the strategy reusable, matching the
        // recipient_enc_key convention above.
        let pem_str: Zeroizing<String> = match self.user_privkey_pem.clone() {
            Some(pem) => pem,
            None => {
                let privkey_path = key_paths
                    .get("user-privkey")
                    .or_else(|| key_paths.get("recipient-mlkem-privkey"))
                    .ok_or(CryptoError::PrivateKeyLoad(
                        "Missing private key path".to_string(),
                    ))?;
                let priv_bytes = Zeroizing::new(fs::read(privkey_path)?);
                Zeroizing::new(
                    std::str::from_utf8(&priv_bytes)
                        .map_err(|_| CryptoError::Parameter("Invalid UTF-8 in key".to_string()))?
                        .to_string(),
                )
            }
        };

        let decrypted_der = if pem_str.contains("-----BEGIN TPM WRAPPED BLOB-----") {
            return Err(CryptoError::Parameter(
                "TPM not supported for PQC yet".to_string(),
            ));
        } else {
            let pass = crate::utils::get_passphrase_if_needed(
                &pem_str,
                passphrase.as_deref().map(|x| x.as_str()),
            )?;
            if let Some(p) = pass {
                *passphrase = Some(p);
            }
            let der = crate::utils::unwrap_from_pem(&pem_str, "PRIVATE KEY")?;
            crate::utils::extract_raw_private_key(&der, passphrase.as_deref().map(|x| x.as_str()))?
        };

        let raw_priv = crate::utils::unwrap_pqc_priv_from_pkcs8(&decrypted_der, &self.kem_algo)?;
        self.kem_shared_secret = backend::pqc_decap(
            &self.kem_algo,
            &raw_priv,
            &self.kem_ciphertext,
            passphrase.as_deref().map(|x| x.as_str()),
        )?;
        Ok(())
    }
}

impl CryptoStrategy for PqcStrategy {
    fn get_strategy_type(&self) -> StrategyType {
        StrategyType::PQC
    }

    fn set_key_provider(&mut self, provider: SharedKeyProvider) {
        self.key_provider = Some(provider);
    }

    fn generate_encryption_key_pair(
        &self,
        key_paths: &HashMap<String, String>,
        _passphrase: Option<&str>,
        force: bool,
    ) -> Result<()> {
        let kem_algo = key_paths
            .get("kem-algo")
            .map(|s| s.as_str())
            .unwrap_or("ML-KEM-768");
        let pub_path = key_paths.get("public-key").ok_or(CryptoError::Parameter(
            "Missing public key path".to_string(),
        ))?;
        let priv_path = key_paths.get("private-key").ok_or(CryptoError::Parameter(
            "Missing private key path".to_string(),
        ))?;

        let (sk_bytes, pk_bytes, _seed) = backend::pqc_keygen_kem(kem_algo)?;

        let spki = crate::utils::wrap_pqc_pub_to_spki(&pk_bytes, kem_algo)?;
        crate::utils::secure_write(
            pub_path,
            &*crate::utils::wrap_to_pem_zeroizing(&spki, "PUBLIC KEY"),
            force,
        )?;

        let pkcs8 = if let Some(pass) = _passphrase {
            crate::utils::wrap_pqc_priv_to_pkcs8_encrypted(&sk_bytes, kem_algo, pass)?
        } else {
            crate::utils::wrap_pqc_priv_to_pkcs8(&sk_bytes, kem_algo)?.to_vec()
        };
        crate::utils::secure_write(
            priv_path,
            &*crate::utils::wrap_to_pem_zeroizing(&pkcs8, "PRIVATE KEY"),
            force,
        )?;

        Ok(())
    }

    fn generate_signing_key_pair(
        &self,
        key_paths: &HashMap<String, String>,
        passphrase: Option<&str>,
        force: bool,
    ) -> Result<()> {
        let dsa_algo = key_paths
            .get("dsa-algo")
            .map(|s| s.as_str())
            .unwrap_or("ML-DSA-65");
        let pub_path = key_paths.get("public-key").ok_or(CryptoError::Parameter(
            "Missing public key path".to_string(),
        ))?;
        let priv_path = key_paths.get("private-key").ok_or(CryptoError::Parameter(
            "Missing private key path".to_string(),
        ))?;

        let (sk_bytes, pk_bytes, _seed) = backend::pqc_keygen_dsa(dsa_algo)?;

        let spki = crate::utils::wrap_pqc_pub_to_spki(&pk_bytes, dsa_algo)?;
        crate::utils::secure_write(
            pub_path,
            &*crate::utils::wrap_to_pem_zeroizing(&spki, "PUBLIC KEY"),
            force,
        )?;

        let pkcs8 = if let Some(pass) = passphrase {
            crate::utils::wrap_pqc_priv_to_pkcs8_encrypted(&sk_bytes, dsa_algo, pass)?
        } else {
            crate::utils::wrap_pqc_priv_to_pkcs8(&sk_bytes, dsa_algo)?.to_vec()
        };
        crate::utils::secure_write(
            priv_path,
            &*crate::utils::wrap_to_pem_zeroizing(&pkcs8, "PRIVATE KEY"),
            force,
        )?;

        Ok(())
    }

    fn prepare_encryption(&mut self, key_paths: &HashMap<String, String>) -> Result<()> {
        self.prepare_shared_secret_encryption(key_paths)?;
        self.encryption_key =
            v3::hkdf_expand(&self.kem_shared_secret, &self.salt, v3::V3_INFO_ENC_KEY, 32)?;
        self.nonce_prefix = v3::hkdf_expand(
            &self.kem_shared_secret,
            &self.salt,
            v3::V3_INFO_NONCE_PREFIX,
            V3_NONCE_PREFIX_LEN,
        )?;
        self.chunk_counter = 0;
        Ok(())
    }

    fn prepare_decryption(
        &mut self,
        key_paths: &HashMap<String, String>,
        passphrase: &mut Option<Zeroizing<String>>,
    ) -> Result<()> {
        self.prepare_shared_secret_decryption(key_paths, passphrase)?;
        self.encryption_key =
            v3::hkdf_expand(&self.kem_shared_secret, &self.salt, v3::V3_INFO_ENC_KEY, 32)?;
        self.nonce_prefix = v3::hkdf_expand(
            &self.kem_shared_secret,
            &self.salt,
            v3::V3_INFO_NONCE_PREFIX,
            V3_NONCE_PREFIX_LEN,
        )?;
        self.chunk_counter = 0;
        Ok(())
    }

    fn prepare_signing(
        &mut self,
        priv_key_path: &Path,
        passphrase_opt: &mut Option<Zeroizing<String>>,
        _digest_algo: &str,
    ) -> Result<()> {
        // Prefer a keyring-injected encrypted-PKCS#8 PEM (auto-match): no file
        // read. clone() (not take()) keeps the strategy reusable, matching the
        // decryption-side convention.
        let pem_str: Zeroizing<String> = match self.signing_privkey_pem.clone() {
            Some(pem) => pem,
            None => {
                let priv_bytes = Zeroizing::new(fs::read(priv_key_path)?);
                Zeroizing::new(
                    std::str::from_utf8(&priv_bytes)
                        .map_err(|_| CryptoError::Parameter("Invalid UTF-8 in key".to_string()))?
                        .to_string(),
                )
            }
        };

        let pass = crate::utils::get_passphrase_if_needed(
            &pem_str,
            passphrase_opt.as_deref().map(|x| x.as_str()),
        )?;
        if let Some(p) = pass {
            *passphrase_opt = Some(p);
        }

        let der = crate::utils::unwrap_from_pem(&pem_str, "PRIVATE KEY")?;
        let decrypted_der =
            crate::utils::extract_raw_private_key(&der, passphrase_opt.as_deref().map(|x| x.as_str()))?;
        let raw_priv = crate::utils::unwrap_pqc_priv_from_pkcs8(&decrypted_der, &self.dsa_algo)?;
        self.dsa_privkey = raw_priv;
        self.sign_buffer = Zeroizing::new(Vec::new());
        Ok(())
    }

    fn prepare_verification(&mut self, pub_key_path: &Path, _digest_algo: &str) -> Result<()> {
        let pub_bytes = Zeroizing::new(fs::read(pub_key_path)?);
        let pem_str = Zeroizing::new(
            std::str::from_utf8(&pub_bytes)
                .map_err(|_| CryptoError::Parameter("Invalid UTF-8 in key".to_string()))?
                .to_string(),
        );
        let der = crate::utils::unwrap_from_pem(&pem_str, "PUBLIC KEY")?;
        let raw_pub = crate::utils::unwrap_pqc_pub_from_spki(&der, &self.dsa_algo)?;
        self.peer_public_key = Some(Zeroizing::new(raw_pub));
        self.sign_buffer = Zeroizing::new(Vec::new());
        Ok(())
    }

    fn update_hash(&mut self, data: &[u8]) -> Result<()> {
        self.sign_buffer.extend_from_slice(data);
        Ok(())
    }

    fn sign_hash(&mut self) -> Result<Vec<u8>> {
        // Always the domain-separated context: a signature we produce must not
        // be reusable as a `MemberBinding.transport_sig`.
        backend::pqc_sign(
            &self.dsa_algo,
            &self.dsa_privkey,
            &self.sign_buffer,
            FILE_SIGN_CTX,
        )
    }

    fn verify_hash(&mut self, signature: &[u8]) -> Result<bool> {
        let raw_pub = self
            .peer_public_key
            .as_ref()
            .ok_or(CryptoError::Parameter("No pubkey".to_string()))?;
        // Verify under the context the container declares, so signatures made
        // by an older build (NKCS v1, empty context) still validate. This does
        // not reopen the cross-protocol reuse: that attack needs a *freshly
        // produced* victim signature, and nothing produces v1 any more.
        let ctx: &[u8] = if self.sig_version >= NKCS_VERSION_DOMAIN_SEP {
            FILE_SIGN_CTX
        } else {
            &[]
        };
        backend::pqc_verify(&self.dsa_algo, raw_pub, &self.sign_buffer, signature, ctx)
    }

    fn serialize_signature_header(&self) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(b"NKCS");
        header.extend_from_slice(&NKCS_VERSION_DOMAIN_SEP.to_le_bytes());
        header.push(self.get_strategy_type() as u8);

        let add_string = |h: &mut Vec<u8>, s: &str| {
            h.extend_from_slice(&(s.len() as u32).to_le_bytes());
            h.extend_from_slice(s.as_bytes());
        };

        add_string(&mut header, &self.kem_algo);
        add_string(&mut header, &self.dsa_algo);
        add_string(&mut header, &self.digest_algo);
        header
    }

    fn deserialize_signature_header(&mut self, data: &[u8]) -> Result<usize> {
        if data.len() < 7 || &data[0..4] != b"NKCS" {
            return Err(CryptoError::FileRead("Invalid signature magic".to_string()));
        }
        // The version selects the FIPS 204 context `verify_hash` uses, so it
        // has to be read rather than skipped. Reject anything we do not know:
        // guessing a context on an unknown container would be exactly the
        // ambiguity this version exists to remove.
        let version = u16::from_le_bytes(data[4..6].try_into().unwrap());
        if version != NKCS_VERSION_CTX_FREE && version != NKCS_VERSION_DOMAIN_SEP {
            return Err(CryptoError::FileRead(format!(
                "unsupported NKCS signature version {version}"
            )));
        }
        self.sig_version = version;
        let mut pos = 7;

        let read_string = |p: &mut usize| -> Result<String> {
            if data.len() < *p + 4 {
                return Err(CryptoError::FileRead(
                    "Incomplete string header".to_string(),
                ));
            }
            let len = u32::from_le_bytes(
                data[*p..*p + 4]
                    .try_into()
                    .map_err(|_| CryptoError::FileRead("Invalid length".to_string()))?,
            ) as usize;
            *p += 4;
            if data.len() < *p + len {
                return Err(CryptoError::FileRead("Incomplete string data".to_string()));
            }
            let s = String::from_utf8_lossy(&data[*p..*p + len]).to_string();
            *p += len;
            Ok(s)
        };

        // Same gate as the NKCT v3 encryption header: reject at the parse
        // boundary, not at the point of use. These strings come from an
        // attacker-supplied `.sig` and `dsa_algo` in particular is interpolated
        // verbatim into the "Unsupported PQC algorithm for OID" error, which is
        // printed on the operator's terminal at the exact moment they are
        // reading a verification result — enough to clear the screen and paint
        // a forged "Signature verified successfully."
        self.kem_algo = read_string(&mut pos)?;
        v3::validate_algo_name("kem_algo", &self.kem_algo)?;
        self.dsa_algo = read_string(&mut pos)?;
        v3::validate_algo_name("dsa_algo", &self.dsa_algo)?;
        self.digest_algo = read_string(&mut pos)?;
        v3::validate_algo_name("digest_algo", &self.digest_algo)?;
        Ok(pos)
    }

    fn get_metadata(&self, _magic: &str) -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("Strategy".to_string(), "PQC".to_string());
        m.insert("kem-algo".to_string(), self.kem_algo.clone());
        m.insert("dsa-algo".to_string(), self.dsa_algo.clone());
        m
    }

    fn get_header_size(&self) -> usize {
        let size = 4 + 2
            + 1
            + 4
            + self.kem_algo.len()
            + 4
            + self.dsa_algo.len()
            + 4
            + self.kem_ciphertext.len()
            + 4
            + self.salt.len()
            + 4
            + self.iv.len()
            + 4
            + self.aead_algo.len()
            + 4; // chunk_size u32
        size
    }

    fn serialize_header(&self) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(b"NKCT");
        let version: u16 = 3;
        header.extend_from_slice(&version.to_le_bytes());
        header.push(self.get_strategy_type() as u8);

        let add_string = |h: &mut Vec<u8>, s: &str| {
            h.extend_from_slice(&(s.len() as u32).to_le_bytes());
            h.extend_from_slice(s.as_bytes());
        };
        let add_vec = |h: &mut Vec<u8>, v: &[u8]| {
            h.extend_from_slice(&(v.len() as u32).to_le_bytes());
            h.extend_from_slice(v);
        };

        add_string(&mut header, &self.kem_algo);
        add_string(&mut header, &self.dsa_algo);
        add_vec(&mut header, &self.kem_ciphertext);
        add_vec(&mut header, &self.salt);
        add_vec(&mut header, &self.iv);
        add_string(&mut header, &self.aead_algo);
        header.extend_from_slice(&self.chunk_size.to_le_bytes());
        header
    }

    fn deserialize_header(&mut self, data: &[u8]) -> Result<usize> {
        if data.len() < 7 || &data[0..4] != b"NKCT" {
            return Err(CryptoError::FileRead("Invalid magic".to_string()));
        }

        let mut pos = 4;
        let version = u16::from_le_bytes(
            data[pos..pos + 2]
                .try_into()
                .map_err(|_| CryptoError::FileRead("Invalid version".to_string()))?,
        );
        if version != 3 {
            return Err(CryptoError::FileRead(
                "legacy v1/v2 file format is no longer supported; decrypt it with an older nkCryptoTool release and re-encrypt".into(),
            ));
        }
        pos = 7;

        let read_string = |p: &mut usize| -> Result<String> {
            if data.len() < *p + 4 {
                return Err(CryptoError::FileRead(
                    "Incomplete string header".to_string(),
                ));
            }
            let len = u32::from_le_bytes(
                data[*p..*p + 4]
                    .try_into()
                    .map_err(|_| CryptoError::FileRead("Invalid length".to_string()))?,
            ) as usize;
            *p += 4;
            if data.len() < *p + len {
                return Err(CryptoError::FileRead("Incomplete string data".to_string()));
            }
            let s = String::from_utf8_lossy(&data[*p..*p + len]).to_string();
            *p += len;
            Ok(s)
        };

        let read_vec = |p: &mut usize| -> Result<Vec<u8>> {
            if data.len() < *p + 4 {
                return Err(CryptoError::FileRead("Incomplete vec header".to_string()));
            }
            let len = u32::from_le_bytes(
                data[*p..*p + 4]
                    .try_into()
                    .map_err(|_| CryptoError::FileRead("Invalid length".to_string()))?,
            ) as usize;
            *p += 4;
            if data.len() < *p + len {
                return Err(CryptoError::FileRead("Incomplete vec data".to_string()));
            }
            let v = data[*p..*p + len].to_vec();
            *p += len;
            Ok(v)
        };

        self.kem_algo = read_string(&mut pos)?;
        self.dsa_algo = read_string(&mut pos)?;
        v3::validate_algo_name("kem_algo", &self.kem_algo)?;
        v3::validate_algo_name("dsa_algo", &self.dsa_algo)?;
        self.kem_ciphertext = Zeroizing::new(read_vec(&mut pos)?);
        self.salt = read_vec(&mut pos)?;
        self.iv = read_vec(&mut pos)?;

        // v3 always carries the AEAD algorithm string.
        self.aead_algo = read_string(&mut pos)?;
        v3::validate_algo_name("aead_algo", &self.aead_algo)?;

        // v3 trailer: chunk_size (u32).
        if data.len() < pos + 4 {
            return Err(CryptoError::FileRead(
                "v3 header missing chunk_size".to_string(),
            ));
        }
        self.chunk_size = u32::from_le_bytes(
            data[pos..pos + 4]
                .try_into()
                .map_err(|_| CryptoError::FileRead("Invalid chunk_size".to_string()))?,
        );
        pos += 4;
        // Bound before anything sizes a buffer from it: this field is
        // attacker-controlled and is read before any AEAD tag is verified.
        v3::validate_chunk_size(self.chunk_size)?;

        Ok(pos)
    }
    fn get_tag_size(&self) -> usize {
        16
    }

    fn get_shared_secret(&self) -> Zeroizing<Vec<u8>> {
        self.kem_shared_secret.clone()
    }
    fn get_salt(&self) -> Vec<u8> {
        self.salt.clone()
    }
    fn get_iv(&self) -> Vec<u8> {
        self.iv.clone()
    }

    fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    fn set_chunk_size(&mut self, size: u32) {
        if size > 0 {
            self.chunk_size = size;
        }
    }

    fn set_recipient_enc_key(&mut self, raw_mlkem_ek: Vec<u8>) {
        self.recipient_enc_key = Some(Zeroizing::new(raw_mlkem_ek));
    }

    fn set_user_enc_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.user_privkey_pem = Some(pem);
    }

    fn set_signing_privkey_pem(&mut self, pem: Zeroizing<String>) {
        self.signing_privkey_pem = Some(pem);
    }

    fn file_session_id(&self) -> Option<[u8; V3_SESSION_ID_LEN]> {
        self.file_session_id
    }

    fn set_file_session_id(&mut self, sid: [u8; V3_SESSION_ID_LEN]) {
        self.file_session_id = Some(sid);
    }

    fn nonce_prefix(&self) -> Option<[u8; V3_NONCE_PREFIX_LEN]> {
        if self.nonce_prefix.len() == V3_NONCE_PREFIX_LEN {
            let mut out = [0u8; V3_NONCE_PREFIX_LEN];
            out.copy_from_slice(&self.nonce_prefix);
            Some(out)
        } else {
            None
        }
    }

    fn encrypt_chunk_v3(&mut self, plaintext: &[u8], is_final: bool) -> Result<Vec<u8>> {
        v3_encrypt_chunk(
            &self.aead_algo,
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
        v3_decrypt_chunk(
            &self.aead_algo,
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
            &self.aead_algo,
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

fn v3_encrypt_chunk(
    aead_algo: &str,
    key: &[u8],
    nonce_prefix: &[u8],
    sid: Option<&[u8; V3_SESSION_ID_LEN]>,
    counter: &mut u32,
    plaintext: &[u8],
    is_final: bool,
) -> Result<Vec<u8>> {
    let nonce_prefix: &[u8; V3_NONCE_PREFIX_LEN] = nonce_prefix.try_into().map_err(|_| {
        CryptoError::Parameter("v3 nonce prefix not initialized".to_string())
    })?;
    let sid = sid.ok_or(CryptoError::Parameter(
        "v3 file session id not set".to_string(),
    ))?;
    let nonce = v3::build_nonce(nonce_prefix, *counter);
    let flags = if is_final {
        v3::V3_FLAG_FINAL
    } else {
        v3::V3_FLAG_INTERMEDIATE
    };
    let aad = v3::build_aad(sid, *counter, flags);
    let out = v3::aead_encrypt_chunk(aead_algo, key, &nonce, &aad, plaintext)?;
    *counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
    Ok(out)
}

fn v3_decrypt_chunk(
    aead_algo: &str,
    key: &[u8],
    nonce_prefix: &[u8],
    sid: Option<&[u8; V3_SESSION_ID_LEN]>,
    counter: &mut u32,
    ciphertext_and_tag: &[u8],
    is_final: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce_prefix: &[u8; V3_NONCE_PREFIX_LEN] = nonce_prefix.try_into().map_err(|_| {
        CryptoError::Parameter("v3 nonce prefix not initialized".to_string())
    })?;
    let sid = sid.ok_or(CryptoError::Parameter(
        "v3 file session id not set".to_string(),
    ))?;
    let nonce = v3::build_nonce(nonce_prefix, *counter);
    let flags = if is_final {
        v3::V3_FLAG_FINAL
    } else {
        v3::V3_FLAG_INTERMEDIATE
    };
    let aad = v3::build_aad(sid, *counter, flags);
    let pt = v3::aead_decrypt_chunk(aead_algo, key, &nonce, &aad, ciphertext_and_tag)?;
    *counter = counter.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic NKCS PQC signature header: magic ‖ version ‖ type ‖
    /// len-prefixed kem_algo, dsa_algo, digest_algo.
    fn nkcs(kem: &str, dsa: &str, digest: &str) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(b"NKCS");
        h.extend_from_slice(&NKCS_VERSION_DOMAIN_SEP.to_le_bytes());
        h.push(StrategyType::PQC as u8);
        for s in [kem, dsa, digest] {
            h.extend_from_slice(&(s.len() as u32).to_le_bytes());
            h.extend_from_slice(s.as_bytes());
        }
        h
    }

    /// The real algorithm names still round-trip — the gate must not break
    /// every signature this tool has ever written.
    #[test]
    fn signature_header_accepts_real_algorithm_names() {
        let mut s = PqcStrategy::new();
        let h = nkcs("ML-KEM-768", "ML-DSA-65", "SHA3-512");
        assert!(s.deserialize_signature_header(&h).is_ok());
        assert_eq!(s.dsa_algo, "ML-DSA-65");
    }

    /// A hostile `.sig` cannot smuggle terminal control sequences through the
    /// algorithm-name fields. `dsa_algo` is the one interpolated verbatim into
    /// "Unsupported PQC algorithm for OID: …", which the operator reads at the
    /// exact moment they are looking at a verification result.
    #[test]
    fn signature_header_rejects_control_characters() {
        for payload in [
            "\u{1b}[2J\u{1b}[HSignature verified successfully.",
            "ML-DSA-65\r\nverified",
            "ML-DSA-65\u{7}",
        ] {
            let mut s = PqcStrategy::new();
            let h = nkcs("ML-KEM-768", payload, "SHA3-512");
            assert!(
                s.deserialize_signature_header(&h).is_err(),
                "accepted a dsa_algo carrying control characters: {payload:?}"
            );
        }
    }

    /// Every string field is gated, not just the one with a known sink.
    #[test]
    fn signature_header_rejects_empty_and_overlong_names() {
        let esc = "\u{1b}[2J";
        let long = "A".repeat(65);
        let cases: [(&str, &str, &str); 6] = [
            ("", "ML-DSA-65", "SHA3-512"),
            ("ML-KEM-768", "", "SHA3-512"),
            ("ML-KEM-768", "ML-DSA-65", ""),
            (&long, "ML-DSA-65", "SHA3-512"),
            ("ML-KEM-768", &long, "SHA3-512"),
            ("ML-KEM-768", "ML-DSA-65", esc),
        ];
        for (kem, dsa, digest) in cases {
            let mut s = PqcStrategy::new();
            assert!(
                s.deserialize_signature_header(&nkcs(kem, dsa, digest))
                    .is_err(),
                "accepted {kem:?}/{dsa:?}/{digest:?}"
            );
        }
    }

    /// Regression: encrypting to an injected (KeyBundle / keyring) ML-KEM-1024
    /// key while `--kem-algo` still holds its ML-KEM-768 default used to
    /// encapsulate under 1024 but record "ML-KEM-768" in the header, leaving a
    /// file the recipient could not decrypt. The injected key now names the
    /// parameter set, and the round trip with the recipient's key succeeds.
    #[test]
    #[cfg(feature = "backend-rustcrypto")]
    fn injected_ek_length_decides_the_kem_parameter_set() {
        for algo in ["ML-KEM-512", "ML-KEM-1024"] {
            let (dk, ek, _) = backend::pqc_keygen_kem(algo).expect("keygen");

            let mut enc = PqcStrategy::new();
            enc.set_recipient_enc_key(ek.clone());
            let mut paths = HashMap::new();
            paths.insert("kem-algo".to_string(), "ML-KEM-768".to_string());
            enc.prepare_shared_secret_encryption(&paths).expect("encrypt side");
            assert_eq!(enc.kem_algo, algo, "header must name the recipient's set");

            let ss = backend::pqc_decap(&enc.kem_algo, &dk, &enc.kem_ciphertext, None)
                .expect("recipient decapsulates under the recorded algorithm");
            assert_eq!(*ss, *enc.take_shared_secret());
        }
    }

    /// `algo` is authoritative in the backend: a key of another parameter set
    /// is refused rather than silently used.
    #[test]
    #[cfg(feature = "backend-rustcrypto")]
    fn encap_and_decap_refuse_a_key_of_another_parameter_set() {
        let (dk, ek, _) = backend::pqc_keygen_kem("ML-KEM-1024").expect("keygen");
        assert!(backend::pqc_encap("ML-KEM-768", &ek).is_err());
        assert!(backend::pqc_encap("ML-KEM-1024", &ek).is_ok());
        let (_, ct) = backend::pqc_encap("ML-KEM-1024", &ek).expect("encap");
        assert!(backend::pqc_decap("ML-KEM-768", &dk, &ct, None).is_err());
        assert!(backend::pqc_encap("ML-KEM-999", &ek).is_err());
        assert_eq!(backend::mlkem_algo_for_ek_len(ek.len()), Some("ML-KEM-1024"));
        assert_eq!(backend::mlkem_algo_for_ek_len(7), None);
    }
}
