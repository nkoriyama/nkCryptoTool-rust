/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! Byte layout of the v3 per-chunk nonce and AAD (SPEC §16.3).
//!
//! This file is formally verified with Anneal (`verify/anneal/`): the
//! verifier compiles *this exact file* as a crate of its own and proves, over
//! its MIR, that both functions never panic and return exactly the layout
//! documented on each. For that to stay true the file must keep three
//! properties, which `verify/anneal/README.md` explains:
//!
//! - no `use` of anything outside `core` (the verified crate has no
//!   dependencies, and it is compiled outside nkct);
//! - fixed-size array parameters, so lengths are type facts and no runtime
//!   length check (or panic) is needed;
//! - element-wise destructuring rather than range indexing or
//!   `copy_from_slice`, which the verifier does not support yet.
//!
//! The lengths are literals here; `streaming_aead` pins them to its
//! `V3_*_LEN` constants with compile-time assertions.

/// The 12-byte v3 nonce: the 8-byte prefix followed by the chunk counter in
/// big-endian order.
pub fn build_nonce(prefix: &[u8; 8], counter: u32) -> [u8; 12] {
    let p: [u8; 8] = *prefix;
    let [p0, p1, p2, p3, p4, p5, p6, p7] = p;
    let [c0, c1, c2, c3] = counter.to_be_bytes();
    [p0, p1, p2, p3, p4, p5, p6, p7, c0, c1, c2, c3]
}

/// The 21-byte v3 AAD: the 16-byte file session id, the chunk counter in
/// big-endian order, and the flags byte.
pub fn build_aad(session_id: &[u8; 16], counter: u32, flags: u8) -> [u8; 21] {
    let s: [u8; 16] = *session_id;
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15] = s;
    let [c0, c1, c2, c3] = counter.to_be_bytes();
    [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15, c0, c1, c2, c3, flags,
    ]
}
