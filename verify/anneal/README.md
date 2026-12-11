# Formal verification of the v3 fixed-size layout (Anneal)

[Anneal](https://github.com/google/anneal) proves properties of Rust code in
Lean 4, over the MIR that rustc emits. This directory verifies
`src/strategy/v3_layout.rs`, the fixed-size parts of the v3 format: the
per-chunk nonce and AAD (SPEC §16.3), the 7-byte header prefix, the
chunk size bound, and the two decisions every length-prefixed header field
goes through:

| Function | Proved for every valid call |
|---|---|
| `build_nonce(&[u8; 8], u32) -> [u8; 12]` | never panics; returns `*prefix ‖ be32(counter)` |
| `build_aad(&[u8; 16], u32, u8) -> [u8; 21]` | never panics; returns `*session_id ‖ be32(counter) ‖ flags` |
| `encode_prefix(u8) -> [u8; 7]` | never panics; returns `"NKCT" ‖ le16(3) ‖ strategy` |
| `prefix_ok(&[u8; 7], u8) -> bool` | never panics; returns true **exactly when** the 7 bytes equal `encode_prefix(strategy)` |
| `chunk_size_ok(u32) -> bool` | never panics; returns true exactly when `0 < n ≤ 64 MiB` |
| `field_fits(usize, u32, usize) -> bool` | never panics; returns true exactly when `pos + 4 + len ≤ data_len`, over the naturals |
| `u32_from_le(&[u8; 4]) -> u32` | never panics; returns `b0 + 256·b1 + 65536·b2 + 16777216·b3` |

## The bridge to the hand-written model

`Model.lean` is the hand-written Lean model of v3 chunked AEAD (originally
`scratch/nkct_v3_proof.lean`): the nonce and AAD layout, the encrypt and
decrypt loops over an abstract AEAD, and theorems about them (distinct
nonces within a file, truncation and reordering detection, the two-pass
decrypt writing only authenticated data). Its definitions of
`validateChunkSize`, `u32ToBeBytes`, `buildNonce` and `buildAad` are in
`ModelCore.lean`, unchanged; Anneal's specification modules may hold only
definitions, so the rest of the model, theorems included, sits in a proof
module.

`Spec.lean` additionally states, and the proof shows:

| Statement | Meaning |
|---|---|
| `nonceModelPost` | `build_nonce` returns the model's `buildNonce xs counter`, where `xs` are the 8 prefix bytes, and `counter < 2^32` |
| `aadModelPost` | `build_aad` returns the model's `buildAad xs counter flags` |
| `chunkModelPost` | `chunk_size_ok(n)` returns the model's `validateChunkSize n` |
| `nonceUnique` | two calls of `build_nonce` that return the same nonce were given the same prefix and counter |
| `aadUnique` | two calls of `build_aad` that return the same AAD were given the same session id, counter and flags |

So the model's theorems about those four functions hold for the Rust
functions. The uniqueness statements are proved with the model's own
`u32ToBeBytes_injective` and `buildAad_injective`. Changing the model's
byte order, its chunk size bound or its AAD layout makes verification fail.

The model's loops (`encLoop`, `decLoop`, `decryptFile`) are *not* linked to
`processor.rs`: they say what a loop that calls these functions in that way
guarantees, and that the real loop is such a loop is still a reading of the
code, not a proof.

`field_fits` computes in `u128`, and the proof shows that the sum never
overflows. Anneal models a 64-bit target, so the statement is proved for
64-bit `usize`; the source does the same `u128` arithmetic on any width.

The `prefix_ok` statement covers both directions: everything the encoder writes is
accepted, and nothing else is. `Proof.lean` also derives the round trip
from it (`PrefixOk.roundtrip`): with `encode_prefix(s)`'s bytes behind the
reference, `prefix_ok(.., s)` returns true. Lean checks that theorem, but it
is not part of the claim Anneal reports.

"Valid call" means the arguments are well-formed values of their types and the
reference points to readable memory holding an initialized array, which is
what safe Rust guarantees. The proof also shows that the read through the
reference succeeds. The statements are in `Spec.lean`. It uses only Anneal's
trusted MIR semantics and the model functions in `ModelCore.lean`, and states the big-endian bytes arithmetically
(`n / 2^24 mod 256`, …) rather than through the semantics' own byte encoder.

## Why this file is linked to the shipped code

Anneal verifies only crates without dependencies, and nkct has many. So
`v3_layout.rs` is written to have none: `request.json` hands *the same file*
that nkct compiles as `crate::strategy::v3_layout` to Anneal as a crate root.
No copy is involved, so the proof is about the source that ships.
`streaming_aead` uses these functions and pins the literals (lengths and
`V3_MAX_CHUNK_SIZE`) to its constants with compile-time assertions. All four
strategies' header parsers go through `streaming_aead::check_header_prefix`,
which takes the prefix with `first_chunk` and calls `prefix_ok`. Those two
steps, and the choice of error message when `prefix_ok` says no, are not
verified; unit tests cover them, including every header length short of the
fixed part.

Every length-prefixed field of every v3 header (and of the ecc / pqc
signature headers) is read by `streaming_aead::read_field`, which decides with
`field_fits` and decodes the length with `u32_from_le`. The slice it then
takes is in bounds *because* of the `field_fits` result; that inference is
not machine-checked, so unit tests cut a valid header of each strategy at
every length.

## Running it

```sh
cargo install cargo-anneal --version 0.2.0-alpha.17 --locked
cargo anneal setup --clear-old < /dev/null    # ~3.6 GB toolchain, cached
cd verify/anneal
cargo anneal verify --request request.json --max-inspector-output-bytes 268435456
```

The size flag is needed because the audit exports every replayed declaration,
which for seven bodies comes to just over the 64 MiB default.

Expect `[SCOPED] VERIFIED`, with axioms `[Quot.sound, propext]` and 0 `sorry`.
The "required items UNVERIFIED" are the array-length constants in the
signatures (`build_nonce::{constant#0}`, …), which have no behavior to verify.
CI runs the same command (`.github/workflows/anneal.yml`) whenever this
directory or `v3_layout.rs` changes.

## Editing `v3_layout.rs`

Any change there must keep verifying. Anneal 0.2.0-alpha.17 supports only part
of Rust, and these are the constraints that matter here:

- No `use` outside `core`, and no references to other nkct items.
- Take fixed-size arrays. A `&[u8]` parameter needs a runtime length check,
  which is a panic path.
- Copy a referenced array once (`let p: [u8; N] = *r;`), then destructure it.
  Anneal cannot yet handle range indexing (`a[..8]`), `copy_from_slice`,
  element indexing (`a[i]`), or destructuring through a reference
  (`let [..] = *r;`).
- No branches. Combine booleans with `&`, not `&&`. `&&` is just as correct,
  but it gives each body several paths, and the proof template handles only
  one.

A change that alters behavior must also change `Spec.lean`, which is the
point: the spec is the reviewed statement of the layout.

## The proof

`Proof.lean` is generated: edit `gen_proof.py`, then run
`python3 gen_proof.py > Proof.lean`. `Model.lean` and `ModelCore.lean` are
written by hand. `build_nonce` and `build_aad` share one
template that differs in array length (8 or 16) and in the trailing flags
byte; the other three bodies have templates of their own. Anneal's symbolic
executor runs each body to a single return. The generated proof then
discharges each side condition from that run, using lemmas proved in the file:

- `read_of_valid_N`: a valid `&[u8; N]` loads successfully. Anneal's
  reference-validity check and its memory read test the same conditions
  (live, in bounds, aligned) and decode the same bytes.
- `dec_TN`: decoding those bytes yields N in-range `u8` values.
- `toBytes_eq`: `to_be_bytes` yields the arithmetic big-endian bytes.
- `bin_cmp`: the semantics' `==`, `!=` and `<=` on unsigned scalars are
  `Nat.beq` / `Nat.ble` on their values.

## What this does not cover

- The loops in `processor.rs` that call these functions: the counter step,
  and the order of chunks and the FINAL flag. `Model.lean` proves what such
  loops guarantee, over its own `encLoop` / `decLoop`, which are not linked
  to the code.
- The AEAD itself.
- The slicing in `read_field` / `read_u32_le` and the order in which each
  strategy reads its fields. The bounds decision and the length decoding are
  verified; the code that applies them takes `&[u8]` and range indexing,
  which Anneal does not support yet. Tests cover it instead.
- What a strategy does with a field's contents (key and name validation).
- Anneal's trusted base: MIR capture, its MIR semantics (including the
  built-in meaning of `to_be_bytes` / `to_le_bytes`), and Lean's kernel. Anneal is alpha
  software, and its Profile v2 semantics, which this proof uses, is marked
  experimental.
