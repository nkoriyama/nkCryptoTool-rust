/-
Specification of src/strategy/v3_layout.rs (SPEC §16.3, v3 chunk framing).

Every name used here comes from Anneal's trusted MIR semantics
(`Trusted.MirSemantics`); the proof's own lemmas are not trusted.
-/
module
prelude
public import Trusted.MirSemantics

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

def specs : SpecsV2 := ⟨fun _ _ => True, fun p => noncePost p ∧ aadPost p⟩

end Spec

end
