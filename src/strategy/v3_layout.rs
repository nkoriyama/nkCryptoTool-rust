/*
 * Copyright (c) 2024-2026 Naohiro KORIYAMA <nkoriyama@gmail.com>
 *
 * This file is part of nkCryptoTool.
 */

//! Fixed-size parts of the v3 format: the 7-byte header prefix, the chunk
//! size bound, the bounds check and length decoding of every length-prefixed
//! header field, and the per-chunk nonce and AAD (SPEC §16.3).
//!
//! This file is formally verified with Anneal (`verify/anneal/`): the
//! verifier compiles *this exact file* as a crate of its own and proves, over
//! its MIR, that every function here never panics and returns exactly what
//! its doc comment says. For that to stay true the file must keep these
//! properties, which `verify/anneal/README.md` explains:
//!
//! - no `use` of anything outside `core` (the verified crate has no
//!   dependencies, and it is compiled outside nkct);
//! - fixed-size array parameters, so lengths are type facts and no runtime
//!   length check (or panic) is needed;
//! - element-wise destructuring rather than range indexing or
//!   `copy_from_slice`, which the verifier does not support yet;
//! - no branches: boolean results combine with `&`, not `&&`, so each body
//!   is a single path. (`&&` would be equally correct; it only makes the
//!   proof larger.)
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

/// The 7-byte prefix of every v3 header: `"NKCT"`, the format version 3 as a
/// little-endian u16, and the strategy byte.
pub fn encode_prefix(strategy: u8) -> [u8; 7] {
    let [v0, v1] = 3u16.to_le_bytes();
    [b'N', b'K', b'C', b'T', v0, v1, strategy]
}

/// Whether `prefix` is exactly `encode_prefix(strategy)`: the magic, version 3,
/// and the expected strategy byte. This is the only check a header's first
/// seven bytes get; everything after them is length-prefixed.
pub fn prefix_ok(prefix: &[u8; 7], strategy: u8) -> bool {
    let p: [u8; 7] = *prefix;
    let [m0, m1, m2, m3, v0, v1, s] = p;
    (m0 == b'N')
        & (m1 == b'K')
        & (m2 == b'C')
        & (m3 == b'T')
        & (v0 == 3)
        & (v1 == 0)
        & (s == strategy)
}

/// Whether a header-declared chunk size is acceptable: nonzero and at most
/// 64 MiB (`V3_MAX_CHUNK_SIZE`).
pub fn chunk_size_ok(chunk_size: u32) -> bool {
    (chunk_size != 0) & (chunk_size <= 67_108_864)
}

/// Whether a length-prefixed header field starting at `pos` fits in
/// `data_len` bytes: its 4-byte length, then `len` bytes of content. Computed
/// in `u128`, so it cannot overflow whatever `usize` is.
pub fn field_fits(pos: usize, len: u32, data_len: usize) -> bool {
    (pos as u128) + 4 + (len as u128) <= (data_len as u128)
}

/// A little-endian `u32`, the encoding of every length and the chunk size in
/// a v3 header.
pub fn u32_from_le(bytes: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*bytes)
}
