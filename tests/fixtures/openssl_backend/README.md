# Files written by the OpenSSL backend (cross-implementation fixtures)

nkct had two crypto backends, RustCrypto and OpenSSL, and `tests/interop.rs`
checked that each could read what the other wrote. The OpenSSL backend was
removed, so these files freeze what it wrote. `tests/openssl_backend_fixtures.rs`
checks that the RustCrypto build still reads them: keys and ciphertexts made by
an OpenSSL build of nkct keep working.

Generated from commit `9c95e060` with
`--no-default-features --features backend-openssl-vendored` (OpenSSL 3.6,
vendored). Passphrase for every private key: `openssl-fixture-pass`.

| Path | What |
|---|---|
| `message.txt` | the plaintext |
| `ecc/`, `pqc/`, `hybrid/` | `--gen-enc-key` private keys, and `message.enc` from `--encrypt` to a KeyBundle for them |
| `sign-ecc/`, `sign-pqc/` | `--gen-sign-key` key pair, and `message.sig` from `--sign` over `message.txt` |
| `pqc_kat.txt` | ML-KEM / ML-DSA values from the backend functions, one per line (below) |

`pqc_kat.txt` lines, all values hex:

- `kem-os-key ALGO sk ct ss`: OpenSSL generated the key pair and encapsulated
  to it; `sk` is in OpenSSL's private key encoding.
- `kem-os-encap ALGO sk ct ss`: RustCrypto generated the key pair, OpenSSL
  encapsulated to it.
- `dsa-os ALGO sk pk msg ctx sig`: OpenSSL generated the key pair and signed
  `msg` with context `ctx` (`-` for empty).

Do not regenerate these: the point is that they came from the other
implementation.
