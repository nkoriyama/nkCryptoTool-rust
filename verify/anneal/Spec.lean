/-
Specification of src/strategy/v3_layout.rs (SPEC §16.3, v3 chunk framing).

Every name used here comes from Anneal's trusted MIR semantics
(`Trusted.MirSemantics`) or from the hand-written model's functions in ModelCore.lean
(namespace `NkctV3`); the proof's own lemmas are not trusted.
-/
module
prelude
public import Trusted.MirSemantics
public import ModelCore

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-- A `u8` value `k`. -/
def u8 (k : Nat) : Val := .scalar ⟨.i8, false, BitVec.ofNat 128 k⟩

/-- Big-endian bytes of a u32 `n` (`counter.to_be_bytes()`), stated
    arithmetically rather than through the semantics' own byte encoder. -/
def beBytes (n : Nat) : List Val :=
  [u8 (Nat.mod (Nat.div n 16777216) 256), u8 (Nat.mod (Nat.div n 65536) 256),
   u8 (Nat.mod (Nat.div n 256) 256), u8 (Nat.mod n 256)]

/-- `[u8; 8]`, the nonce prefix. -/
abbrev T8 : MirTy := .array (.int .i8 false) 8

/-- `[u8; 16]`, the file session id. -/
abbrev T16 : MirTy := .array (.int .i8 false) 16

/-- `[u8; 4]`, a little-endian u32. -/
abbrev T4 : MirTy := .array (.int .i8 false) 4

/-- `[u8; 7]`, the header prefix. -/
abbrev T7 : MirTy := .array (.int .i8 false) 7

/-- The 7-byte v3 header prefix for strategy byte `s`: `"NKCT"`, then the
    version 3 as a little-endian u16 (`3 mod 256`, `3 / 256`), then `s`. -/
def encodePrefix (s : Val) : List Val :=
  [u8 78, u8 75, u8 67, u8 84, u8 (Nat.mod 3 256), u8 (Nat.div 3 256), s]

/-- `build_nonce(&prefix, counter)`: on every valid call the 8 bytes behind
    the reference are readable, and the call returns, without panicking,
    exactly `*prefix || be32(counter)`. -/
def noncePost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv, .scalar c] =>
        ∃ aid ps, pv.allocId = some aid ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T8 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array ps)) ∧
          SatisfiesPostV2 (entryProgForBody p 0) q
              (fun o => o = .returned ⟨.array (ps ++ beBytes c.bits.toNat), q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 0) q
              (.returned ⟨.array (ps ++ beBytes c.bits.toNat), q.callerMem⟩)
      | _ => False

/-- `build_aad(&session_id, counter, flags)`: on every valid call the 16
    bytes behind the reference are readable, and the call returns, without
    panicking, exactly `*session_id || be32(counter) || flags`. -/
def aadPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 1 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv, .scalar c, .scalar f] =>
        ∃ aid ps, pv.allocId = some aid ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T16 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array ps)) ∧
          SatisfiesPostV2 (entryProgForBody p 1) q
              (fun o => o = .returned ⟨.array (ps ++ beBytes c.bits.toNat ++ [.scalar f]), q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 1) q
              (.returned ⟨.array (ps ++ beBytes c.bits.toNat ++ [.scalar f]), q.callerMem⟩)
      | _ => False

/-- `encode_prefix(strategy)`: never panics; returns exactly
    `encodePrefix strategy`. -/
def encodePost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 2 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [s] =>
        SatisfiesPostV2 (entryProgForBody p 2) q
            (fun o => o = .returned ⟨.array (encodePrefix s), q.callerMem⟩) ∧
          BehaviorV2 (entryProgForBody p 2) q (.returned ⟨.array (encodePrefix s), q.callerMem⟩)
      | _ => False

/-- `prefix_ok(&prefix, strategy)`: the 7 bytes behind the reference are
    readable, and the call returns, without panicking, a bool that is true
    exactly when those bytes are `encodePrefix strategy`. -/
def prefixOkPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 3 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv, s] =>
        ∃ aid ps r, pv.allocId = some aid ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T7 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array ps)) ∧
          (r = true ↔ ps = encodePrefix s) ∧
          SatisfiesPostV2 (entryProgForBody p 3) q
              (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 3) q (.returned ⟨.bool r, q.callerMem⟩)
      | _ => False

/-- `chunk_size_ok(n)`: never panics; returns a bool that is true exactly
    when `0 < n ≤ 64 MiB`. -/
def chunkSizePost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 4 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.scalar n] =>
        ∃ r, (r = true ↔ (0 < n.bits.toNat ∧ n.bits.toNat ≤ 64 * 1024 * 1024)) ∧
          SatisfiesPostV2 (entryProgForBody p 4) q
              (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 4) q (.returned ⟨.bool r, q.callerMem⟩)
      | _ => False

/-- `field_fits(pos, len, data_len)`: never panics; returns a bool that is
    true exactly when `pos + 4 + len ≤ data_len`, computed over the naturals,
    so with no overflow at any width. -/
def fieldFitsPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 5 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.scalar pos, .scalar len, .scalar dataLen] =>
        ∃ r, (r = true ↔ pos.bits.toNat + 4 + len.bits.toNat ≤ dataLen.bits.toNat) ∧
          SatisfiesPostV2 (entryProgForBody p 5) q
              (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 5) q (.returned ⟨.bool r, q.callerMem⟩)
      | _ => False

/-- `u32_from_le(&bytes)`: the 4 bytes behind the reference are readable,
    and the call returns, without panicking,
    `b0 + 256·b1 + 65536·b2 + 16777216·b3`. -/
def u32FromLePost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 6 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv] =>
        ∃ aid b0 b1 b2 b3, pv.allocId = some aid ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T4 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩,
              .scalar ⟨.i8, false, b2⟩, .scalar ⟨.i8, false, b3⟩])) ∧
          SatisfiesPostV2 (entryProgForBody p 6) q
              (fun o => o = .returned ⟨.scalar ⟨.i32, false, BitVec.ofNat 128
                (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩, q.callerMem⟩) ∧
            BehaviorV2 (entryProgForBody p 6) q
              (.returned ⟨.scalar ⟨.i32, false, BitVec.ofNat 128
                (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩, q.callerMem⟩)
      | _ => False

/- The bridge to the hand-written model.

The posts above state each result directly. The ones below state the same
calls in terms of the model's `NkctV3.buildNonce`, `buildAad` and
`validateChunkSize`, so that the model's theorems about those functions are
theorems about the Rust code; and they state, for two calls, the uniqueness
that a nonce and an AAD exist for. -/

/-- A model byte list as `u8` values. -/
def bytes (xs : List Nat) : List Val := xs.map u8

/-- `build_nonce` computes the model's `buildNonce`: on every valid call the
    reference points at 8 bytes `xs`, the counter is below `2^32`, and the
    call returns exactly `buildNonce xs counter`. -/
def nonceModelPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv, .scalar c] =>
        ∃ aid xs, pv.allocId = some aid ∧ xs.length = 8 ∧ (∀ x, x ∈ xs → x < 256) ∧
          c.bits.toNat < NkctV3.U32_BOUND ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T8 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array (bytes xs))) ∧
          SatisfiesPostV2 (entryProgForBody p 0) q
            (fun o => o = .returned ⟨.array (bytes (NkctV3.buildNonce xs c.bits.toNat)), q.callerMem⟩)
      | _ => False

/-- `build_aad` computes the model's `buildAad`: on every valid call the
    reference points at 16 bytes `xs`, the counter is below `2^32`, and the
    call returns exactly `buildAad xs counter flags`. -/
def aadModelPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 1 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.ptr pv, .scalar c, .scalar f] =>
        ∃ aid xs, pv.allocId = some aid ∧ xs.length = 16 ∧ (∀ x, x ∈ xs → x < 256) ∧
          c.bits.toNat < NkctV3.U32_BOUND ∧ f.bits.toNat < 256 ∧
          loadIndirectV2 (entryMemoryWithCaller q.callerMem) T16 ⟨aid, pv.offsetBytes.toNat⟩ =
            .ok (some (.array (bytes xs))) ∧
          SatisfiesPostV2 (entryProgForBody p 1) q
            (fun o => o = .returned
              ⟨.array (bytes (NkctV3.buildAad xs c.bits.toNat f.bits.toNat)), q.callerMem⟩)
      | _ => False

/-- `chunk_size_ok` computes the model's `validateChunkSize`. -/
def chunkModelPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 4 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      match q.args with
      | [.scalar n] =>
        SatisfiesPostV2 (entryProgForBody p 4) q
          (fun o => o = .returned ⟨.bool (NkctV3.validateChunkSize n.bits.toNat), q.callerMem⟩)
      | _ => False

/-- Two valid calls of `build_nonce` that return the same nonce were given
    the same 8 prefix bytes and the same counter. -/
def nonceUnique (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    ∀ q1 q2 : Query, ValidEntryArgsV2 body q1 → ValidEntryArgsV2 body q2 →
      match q1.args, q2.args with
      | [.ptr pv1, .scalar c1], [.ptr pv2, .scalar c2] =>
        ∀ a1 a2 ps1 ps2 v m1 m2, pv1.allocId = some a1 → pv2.allocId = some a2 →
          loadIndirectV2 (entryMemoryWithCaller q1.callerMem) T8 ⟨a1, pv1.offsetBytes.toNat⟩ =
            .ok (some (.array ps1)) →
          loadIndirectV2 (entryMemoryWithCaller q2.callerMem) T8 ⟨a2, pv2.offsetBytes.toNat⟩ =
            .ok (some (.array ps2)) →
          BehaviorV2 (entryProgForBody p 0) q1 (.returned ⟨v, m1⟩) →
          BehaviorV2 (entryProgForBody p 0) q2 (.returned ⟨v, m2⟩) →
          ps1 = ps2 ∧ c1.bits = c2.bits
      | _, _ => True

/-- Two valid calls of `build_aad` that return the same AAD were given the
    same 16 session-id bytes, the same counter and the same flags. -/
def aadUnique (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 1 with
  | none => False
  | some body =>
    ∀ q1 q2 : Query, ValidEntryArgsV2 body q1 → ValidEntryArgsV2 body q2 →
      match q1.args, q2.args with
      | [.ptr pv1, .scalar c1, .scalar f1], [.ptr pv2, .scalar c2, .scalar f2] =>
        ∀ a1 a2 ps1 ps2 v m1 m2, pv1.allocId = some a1 → pv2.allocId = some a2 →
          loadIndirectV2 (entryMemoryWithCaller q1.callerMem) T16 ⟨a1, pv1.offsetBytes.toNat⟩ =
            .ok (some (.array ps1)) →
          loadIndirectV2 (entryMemoryWithCaller q2.callerMem) T16 ⟨a2, pv2.offsetBytes.toNat⟩ =
            .ok (some (.array ps2)) →
          BehaviorV2 (entryProgForBody p 1) q1 (.returned ⟨v, m1⟩) →
          BehaviorV2 (entryProgForBody p 1) q2 (.returned ⟨v, m2⟩) →
          ps1 = ps2 ∧ c1.bits = c2.bits ∧ f1.bits = f2.bits
      | _, _ => True

def specs : SpecsV2 :=
  ⟨fun _ _ => True, fun p =>
    noncePost p ∧ aadPost p ∧ encodePost p ∧ prefixOkPost p ∧ chunkSizePost p ∧
      fieldFitsPost p ∧ u32FromLePost p ∧
      nonceModelPost p ∧ aadModelPost p ∧ chunkModelPost p ∧ nonceUnique p ∧ aadUnique p⟩

end Spec

end
