/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! HQC-192 KEM, the code-based leg of the experimental multi-KEM file
//! encryption (`docs/design/PQ_DIVERSITY_DESIGN.md` §3.3). Feature
//! `experimental-hqc`.
//!
//! **Experimental, no compatibility promised.** FIPS 207 is not final: the
//! encoding may change, and there is no assigned OID. Key files use the
//! provisional OID of the `hqc-kem` crate (`2.16.840.1.101.3.4.4.5`, the next
//! free number in NIST's KEM arc). When NIST assigns the real one, keys and
//! ciphertexts made here will have to be regenerated.
//!
//! Randomness comes from the OS RNG through the crate's deterministic entry
//! points (a 32-byte key seed; a message and salt for encapsulation), so this
//! module does not depend on the crate's `rand` version.

use crate::error::{CryptoError, Result};
use hqc_kem::hqc192;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// The algorithm name written into headers and key files.
pub const HQC_ALGO: &str = "HQC-192";
/// Provisional OID (from `hqc-kem`); NIST has not assigned one.
pub const OID_HQC192: &str = "2.16.840.1.101.3.4.4.5";
const OID_HQC192_DER: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x05];

pub const PUBLIC_KEY_LEN: usize = hqc192::PUBLIC_KEY_SIZE;
pub const SECRET_KEY_LEN: usize = hqc192::SECRET_KEY_SIZE;
pub const CIPHERTEXT_LEN: usize = hqc192::CIPHERTEXT_SIZE;

fn err(m: impl std::fmt::Display) -> CryptoError {
    CryptoError::Parameter(format!("{HQC_ALGO}: {m}"))
}

/// Generate a key pair: `(public key, secret key)`.
pub fn keygen() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let (ek, dk) = hqc192::generate_key_deterministic(&seed);
    Ok((ek.as_ref().to_vec(), Zeroizing::new(dk.as_ref().to_vec())))
}

/// Encapsulate to `public`: `(ciphertext, shared secret)`.
pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let ek = hqc192::EncapsulationKey::try_from(public).map_err(err)?;
    let mut m = Zeroizing::new([0u8; hqc192::MESSAGE_SIZE]);
    OsRng.fill_bytes(m.as_mut());
    let mut salt = [0u8; hqc192::SALT_SIZE];
    OsRng.fill_bytes(&mut salt);
    let (ct, ss) = ek.encapsulate_deterministic(m.as_ref(), &salt).map_err(err)?;
    Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
}

/// Decapsulate `ct` with `secret`. A ciphertext that was not made for this
/// key yields an unrelated secret (implicit rejection), not an error, so a
/// wrong key surfaces as an AEAD failure later.
pub fn decapsulate(secret: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let dk = hqc192::DecapsulationKey::try_from(secret).map_err(err)?;
    let ct = hqc192::Ciphertext::try_from(ct).map_err(err)?;
    let ss = dk.decapsulate(&ct);
    Ok(Zeroizing::new(ss.as_ref().to_vec()))
}

/// The public key embedded in a secret key.
pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>> {
    let dk = hqc192::DecapsulationKey::try_from(secret).map_err(err)?;
    Ok(dk.encapsulation_key().as_ref().to_vec())
}

// ---- key files: PKCS#8 / SPKI under the provisional OID --------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![tag]);
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn algorithm_identifier() -> Zeroizing<Vec<u8>> {
    der_tlv(0x30, &der_tlv(0x06, &OID_HQC192_DER))
}

/// PKCS#8 PEM of `secret`: encrypted (PBES2, as for every other key file)
/// when a passphrase is given, plain otherwise.
pub fn secret_to_pem(secret: &[u8], passphrase: Option<&str>) -> Result<Zeroizing<String>> {
    if secret.len() != SECRET_KEY_LEN {
        return Err(err(format!("secret key must be {SECRET_KEY_LEN} bytes")));
    }
    let mut body = Zeroizing::new(vec![0x02, 0x01, 0x00]);
    body.extend_from_slice(&algorithm_identifier());
    body.extend_from_slice(&der_tlv(0x04, secret));
    let pkcs8 = der_tlv(0x30, &body);
    Ok(match passphrase {
        Some(p) => {
            let enc = crate::utils::encrypt_pkcs8_der(&pkcs8, p)?;
            crate::utils::wrap_to_pem_zeroizing(&enc, "ENCRYPTED PRIVATE KEY")
        }
        None => crate::utils::wrap_to_pem_zeroizing(&pkcs8, "PRIVATE KEY"),
    })
}

/// The secret key in an (encrypted or plain) PKCS#8 PEM. The OID must be
/// HQC-192, and the embedded public key must be well formed.
pub fn secret_from_pem(pem: &str, passphrase: Option<&str>) -> Result<Zeroizing<Vec<u8>>> {
    use pkcs8::der::Decode;
    let der = crate::utils::unwrap_from_pem(pem, "PRIVATE KEY")?;
    let plain = crate::utils::extract_raw_private_key(&der, passphrase)?;
    let pki = pkcs8::PrivateKeyInfo::from_der(&plain).map_err(err)?;
    if pki.algorithm.oid.to_string() != OID_HQC192 {
        return Err(err(format!("not an {HQC_ALGO} key (OID {})", pki.algorithm.oid)));
    }
    let secret = Zeroizing::new(pki.private_key.to_vec());
    public_from_secret(&secret)?;
    Ok(secret)
}

/// SPKI PEM of `public`.
pub fn public_to_pem(public: &[u8]) -> Result<String> {
    if public.len() != PUBLIC_KEY_LEN {
        return Err(err(format!("public key must be {PUBLIC_KEY_LEN} bytes")));
    }
    let mut bits = vec![0x00];
    bits.extend_from_slice(public);
    let mut body = algorithm_identifier().to_vec();
    body.extend_from_slice(&der_tlv(0x03, &bits));
    Ok(crate::utils::wrap_to_pem(&der_tlv(0x30, &body), "PUBLIC KEY"))
}

/// The raw public key in an SPKI PEM. The OID must be HQC-192.
pub fn public_from_pem(pem: &str) -> Result<Vec<u8>> {
    use spki::SubjectPublicKeyInfoRef;
    let der = crate::utils::unwrap_from_pem(pem, "PUBLIC KEY")?;
    let spki = SubjectPublicKeyInfoRef::try_from(der.as_slice()).map_err(err)?;
    if spki.algorithm.oid.to_string() != OID_HQC192 {
        return Err(err(format!("not an {HQC_ALGO} key (OID {})", spki.algorithm.oid)));
    }
    let public = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| err("public key BIT STRING has unused bits"))?
        .to_vec();
    if public.len() != PUBLIC_KEY_LEN {
        return Err(err(format!("public key must be {PUBLIC_KEY_LEN} bytes")));
    }
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_roundtrip_and_implicit_rejection() {
        let (pk, sk) = keygen().unwrap();
        assert_eq!((pk.len(), sk.len()), (PUBLIC_KEY_LEN, SECRET_KEY_LEN));
        assert_eq!(public_from_secret(&sk).unwrap(), pk);
        let (ct, ss) = encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), CIPHERTEXT_LEN);
        assert_eq!(decapsulate(&sk, &ct).unwrap(), ss);

        // Another key, or a flipped ciphertext bit: a different secret.
        let (_, sk2) = keygen().unwrap();
        assert_ne!(decapsulate(&sk2, &ct).unwrap(), ss);
        let mut bad = ct.clone();
        bad[100] ^= 1;
        assert_ne!(decapsulate(&sk, &bad).unwrap(), ss);
        // Wrong lengths are errors.
        assert!(encapsulate(&pk[1..]).is_err());
        assert!(decapsulate(&sk, &ct[1..]).is_err());
    }

    #[test]
    fn key_files_roundtrip() {
        let (pk, sk) = keygen().unwrap();
        let pem = secret_to_pem(&sk, Some("pw")).unwrap();
        assert!(pem.contains("ENCRYPTED PRIVATE KEY"));
        assert_eq!(*secret_from_pem(&pem, Some("pw")).unwrap(), *sk);
        assert!(secret_from_pem(&pem, Some("wrong")).is_err());
        assert!(secret_from_pem(&pem, None).is_err());
        let plain = secret_to_pem(&sk, None).unwrap();
        assert!(!plain.contains("ENCRYPTED"));
        assert_eq!(*secret_from_pem(&plain, None).unwrap(), *sk);

        let pub_pem = public_to_pem(&pk).unwrap();
        assert_eq!(public_from_pem(&pub_pem).unwrap(), pk);
    }

    #[test]
    fn other_algorithms_are_refused() {
        // An ML-KEM key file must not be read as HQC.
        let (_, mlkem_pub) = {
            let (sk, pk, _) = crate::backend::pqc_keygen_kem("ML-KEM-768").unwrap();
            (sk, pk)
        };
        let spki = crate::utils::wrap_pqc_pub_to_spki(&mlkem_pub, "ML-KEM-768").unwrap();
        let pem = crate::utils::wrap_to_pem(&spki, "PUBLIC KEY");
        assert!(public_from_pem(&pem).is_err());
    }
}
