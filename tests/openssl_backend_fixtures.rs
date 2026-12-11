/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! The RustCrypto build still reads what the removed OpenSSL backend wrote.
//! See tests/fixtures/openssl_backend/README.md for how the files were made.

use nkct::backend::rustcrypto_impl as rc;
use std::path::{Path, PathBuf};
use std::process::Command;

const PASS: &str = "openssl-fixture-pass";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/openssl_backend")
}

fn nkct() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nkct"));
    c.env("NK_PASSPHRASE", PASS);
    c
}

fn out_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join("openssl_backend_fixtures").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn ml_kem_ciphertexts_from_openssl_decapsulate() {
    let kat = std::fs::read_to_string(fixtures().join("pqc_kat.txt")).unwrap();
    let mut n = 0;
    for line in kat.lines().filter(|l| l.starts_with("kem-")) {
        let f: Vec<&str> = line.split(' ').collect();
        let (algo, sk, ct, ss) = (f[1], h(f[2]), h(f[3]), h(f[4]));
        let got = rc::pqc_decap(algo, &sk, &ct, None).unwrap();
        assert_eq!(&*got, &ss[..], "{line:.40}");
        // A different ciphertext must not give the same secret.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_ne!(&*rc::pqc_decap(algo, &sk, &bad, None).unwrap(), &ss[..], "{line:.40}");
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn ml_dsa_signatures_and_keys_from_openssl_work() {
    let kat = std::fs::read_to_string(fixtures().join("pqc_kat.txt")).unwrap();
    let mut n = 0;
    for line in kat.lines().filter(|l| l.starts_with("dsa-os ")) {
        let f: Vec<&str> = line.split(' ').collect();
        let (algo, sk, pk, msg) = (f[1], h(f[2]), h(f[3]), h(f[4]));
        let ctx = if f[5] == "-" { Vec::new() } else { h(f[5]) };
        let sig = h(f[6]);
        assert!(rc::pqc_verify(algo, &pk, &msg, &sig, &ctx).unwrap(), "{line:.40}");
        assert!(!rc::pqc_verify(algo, &pk, &msg, &sig, b"other-ctx").unwrap(), "{line:.40}");
        assert!(!rc::pqc_verify(algo, &pk, b"other message", &sig, &ctx).unwrap(), "{line:.40}");
        // The OpenSSL-encoded private key signs, and verifies under its public key.
        let mine = rc::pqc_sign(algo, &sk, &msg, &ctx).unwrap();
        assert!(rc::pqc_verify(algo, &pk, &msg, &mine, &ctx).unwrap(), "{line:.40}");
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn files_encrypted_by_openssl_decrypt() {
    let fx = fixtures();
    let expected = std::fs::read(fx.join("message.txt")).unwrap();
    let cases: [(&str, &[(&str, &str)]); 3] = [
        ("ecc", &[("--user-privkey", "private_enc_ecc.key")]),
        ("pqc", &[("--user-privkey", "private_enc_pqc.key")]),
        (
            "hybrid",
            &[
                ("--user-mlkem-privkey", "private_enc_hybrid_mlkem.key"),
                ("--user-ecdh-privkey", "private_enc_hybrid_ecdh.key"),
            ],
        ),
    ];
    for (mode, keys) in cases {
        let out = out_dir(mode).join("message.dec");
        let mut c = nkct();
        c.args(["--mode", mode, "--decrypt"]);
        for (flag, file) in keys {
            c.arg(flag).arg(fx.join(mode).join(file));
        }
        let r = c.arg("--output-file").arg(&out).arg(fx.join(mode).join("message.enc")).output().unwrap();
        assert!(r.status.success(), "{mode}: {}", String::from_utf8_lossy(&r.stderr));
        assert_eq!(std::fs::read(&out).unwrap(), expected, "{mode}");
    }
}

#[test]
fn signatures_and_signing_keys_from_openssl_work() {
    let fx = fixtures();
    let msg = fx.join("message.txt");
    for mode in ["ecc", "pqc"] {
        let d = fx.join(format!("sign-{mode}"));
        let classical: &[&str] = if mode == "ecc" { &["--allow-classical-only"] } else { &[] };
        let verify = |sig: &Path| {
            nkct()
                .args(["--mode", mode, "--verify"])
                .arg("--signing-pubkey")
                .arg(d.join(format!("public_sign_{mode}.key")))
                .arg("--signature")
                .arg(sig)
                .arg(&msg)
                .output()
                .unwrap()
        };
        let r = verify(&d.join("message.sig"));
        assert!(r.status.success(), "{mode} verify: {}", String::from_utf8_lossy(&r.stderr));

        // The OpenSSL-written private key signs; the result verifies.
        let sig = out_dir(&format!("sign-{mode}")).join("message.sig");
        let r = nkct()
            .args(["--mode", mode, "--sign"])
            .args(classical)
            .arg("--signing-privkey")
            .arg(d.join(format!("private_sign_{mode}.key")))
            .arg("--signature")
            .arg(&sig)
            .arg(&msg)
            .output()
            .unwrap();
        assert!(r.status.success(), "{mode} sign: {}", String::from_utf8_lossy(&r.stderr));
        let r = verify(&sig);
        assert!(r.status.success(), "{mode} re-verify: {}", String::from_utf8_lossy(&r.stderr));
    }
}
