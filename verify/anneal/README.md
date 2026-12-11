# Formal verification of the v3 nonce/AAD layout (Anneal)

[Anneal](https://github.com/google/anneal) proves properties of Rust code in
Lean 4, over the MIR that rustc emits. This directory verifies
`src/strategy/v3_layout.rs`, the two functions that lay out the bytes of every
v3 chunk's nonce and AAD (SPEC §16.3):

| Function | Proved for every valid call |
|---|---|
| `build_nonce(&[u8; 8], u32) -> [u8; 12]` | never panics; returns `*prefix ‖ be32(counter)` |
| `build_aad(&[u8; 16], u32, u8) -> [u8; 21]` | never panics; returns `*session_id ‖ be32(counter) ‖ flags` |

"Valid call" means the arguments are well-formed values of their types and the
reference points to readable memory holding an initialized array, which is
what safe Rust guarantees. The proof also shows that the read through the
reference succeeds. The statements are in `Spec.lean`. It uses only Anneal's
trusted MIR semantics, and states the big-endian bytes arithmetically
(`n / 2^24 mod 256`, …) rather than through the semantics' own byte encoder.

## Why this file is linked to the shipped code

Anneal verifies only crates without dependencies, and nkct has many. So
`v3_layout.rs` is written to have none: `request.json` hands *the same file*
that nkct compiles as `crate::strategy::v3_layout` to Anneal as a crate root.
No copy is involved, so the proof is about the source that ships.
`streaming_aead` re-exports both functions and pins the literal lengths to its
`V3_*_LEN` constants with compile-time assertions.

## Running it

```sh
cargo install cargo-anneal --version 0.2.0-alpha.17 --locked
cargo anneal setup --clear-old < /dev/null    # ~3.6 GB toolchain, cached
cd verify/anneal
cargo anneal verify --request request.json
```

Expect `[SCOPED] VERIFIED`, with axioms `[Quot.sound, propext]` and 0 `sorry`.
The six "required items UNVERIFIED" are the array-length constants in the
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

A change that alters behavior must also change `Spec.lean`, which is the
point: the spec is the reviewed statement of the layout.

## The proof

`Proof.lean` is generated: edit `gen_proof.py`, then run
`python3 gen_proof.py > Proof.lean`. Both functions share one template that
differs in array length (8 or 16) and in the trailing flags byte. Anneal's
symbolic executor runs each body to a single return. The generated proof then
discharges each side condition from that run, using lemmas proved in the file:

- `read_of_valid_N`: a valid `&[u8; N]` loads successfully. Anneal's
  reference-validity check and its memory read test the same conditions
  (live, in bounds, aligned) and decode the same bytes.
- `dec_TN`: decoding those bytes yields N in-range `u8` values.
- `toBytes_eq`: `to_be_bytes` yields the arithmetic big-endian bytes.

## What this does not cover

- What the callers do with the nonce and AAD: nonce uniqueness across
  chunks, the counter step, and truncation detection. Those are modelled
  separately and are not linked to this proof.
- The AEAD itself.
- Anneal's trusted base: MIR capture, its MIR semantics (including the
  built-in meaning of `to_be_bytes`), and Lean's kernel. Anneal is alpha
  software, and its Profile v2 semantics, which this proof uses, is marked
  experimental.
