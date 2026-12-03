/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! NKCS v3 through the CLI: `--sign --sig-version 3` with the keyring's
//! composite identity, and `--verify` that picks v3 from the file and
//! requires a pin (fingerprint or keyring contact).

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const PASS: &str = "nkcs-v3-cli-pass";

fn nkct(args: &[&str]) -> Output {
    let b = "./target/debug/nkct";
    if !Path::new(b).exists() {
        Command::new("cargo").arg("build").status().unwrap();
    }
    Command::new(b).env("NK_PASSPHRASE", PASS).args(args).output().unwrap()
}

fn ok(out: &Output, what: &str) -> String {
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn fp_in(s: &str) -> String {
    s.split(|c: char| !c.is_ascii_hexdigit())
        .find(|w| w.len() == 64)
        .expect("fingerprint")
        .to_string()
}

#[test]
fn sign_v3_and_verify_by_pin_and_by_contact() {
    let dir = "tests/tmp_nkcs_v3";
    let _ = fs::remove_dir_all(dir);
    let (alice, bob) = (format!("{dir}/alice"), format!("{dir}/bob"));
    fs::create_dir_all(&bob).unwrap();
    for algo in ["tri-id", "ML-KEM-768", "ML-DSA-65"] {
        ok(&nkct(&["--key-dir", &alice, "--keyring-cmd", "gen-my-key", "--key-algo", algo, "--keybundle-handle", "alice"]), algo);
    }
    let doc = format!("{dir}/doc.bin");
    fs::write(&doc, vec![7u8; 300_000]).unwrap();
    let sig = format!("{dir}/doc.sig");
    let out = ok(
        &nkct(&["--key-dir", &alice, "--sign", "--sig-version", "3", "--keybundle-handle", "alice", "--signature", &sig, &doc]),
        "sign v3",
    );
    let fp = fp_in(&out);
    assert_eq!(&fs::read(&sig).unwrap()[..6], b"NKCS\x03\x00");

    // By pin.
    ok(&nkct(&["--verify", "--signature", &sig, "--signer-fingerprint", &fp, &doc]), "verify by pin");
    // No pin, or another pin: refused.
    assert!(!nkct(&["--verify", "--signature", &sig, &doc]).status.success());
    let other = "00".repeat(32);
    assert!(!nkct(&["--verify", "--signature", &sig, "--signer-fingerprint", &other, &doc]).status.success());
    // A changed file: refused.
    let mut changed = fs::read(&doc).unwrap();
    changed[150_000] ^= 1;
    let doc2 = format!("{dir}/doc2.bin");
    fs::write(&doc2, changed).unwrap();
    assert!(!nkct(&["--verify", "--signature", &sig, "--signer-fingerprint", &fp, &doc2]).status.success());

    // By keyring contact: a v2 contact passes, a v1 contact is refused with a hint.
    let (b1, b2) = (format!("{dir}/a1.nkkb"), format!("{dir}/a2.nkkb"));
    let v1 = fp_in(&ok(
        &nkct(&["--key-dir", &alice, "--mode", "pqc", "--gen-keybundle", "--keybundle-handle", "alice", "--keybundle-output", &b1]),
        "v1 bundle",
    ));
    ok(
        &nkct(&["--key-dir", &alice, "--mode", "pqc", "--gen-keybundle", "--keybundle-version", "2", "--keybundle-handle", "alice", "--keybundle-output", &b2]),
        "v2 bundle",
    );
    ok(&nkct(&["--key-dir", &bob, "--keyring-cmd", "add", "--recipient-keybundle", &b2, "--recipient-fingerprint", &fp, "--keybundle-handle", "alice"]), "add v2");
    ok(&nkct(&["--key-dir", &bob, "--keyring-cmd", "add", "--recipient-keybundle", &b1, "--recipient-fingerprint", &v1, "--keybundle-handle", "alice-old"]), "add v1");
    ok(&nkct(&["--key-dir", &bob, "--verify", "--signature", &sig, "--signer", "alice", &doc]), "verify by contact");
    let out = nkct(&["--key-dir", &bob, "--verify", "--signature", &sig, "--signer", "alice-old", &doc]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("v1"));
    let _ = fs::remove_dir_all(dir);
}
