#!/usr/bin/env python3
"""Generate Proof.lean for the Anneal verification of src/strategy/v3_layout.rs.

The two functions differ only in array length (8 vs 16) and in whether a
flags byte is appended, so their proofs are instances of one template. Run
`python3 gen_proof.py > Proof.lean` after changing the template; the checked-in
Proof.lean is the output, and `cargo anneal verify` checks it.
"""

COMMON = r"""theorem ev_arg (a : List Val) (b : MemoryState) (i : Nat) :
    (SymValV2.arg i).evalFrom a b = Trusted.MirSemantics.getElem? a i := rfl
theorem ev_proj (a : List Val) (b : MemoryState) (len idx : Nat) (s : SymValV2) :
    (SymValV2.projIndex len idx s).evalFrom a b =
      (match s.evalFrom a b with | some v => valProjIndex? len idx v | none => none) := rfl
theorem ev_ib (a : List Val) (b : MemoryState) e w sg (s : SymValV2) :
    (SymValV2.intToBytes e w sg s).evalFrom a b =
      (match s.evalFrom a b with | some v => valIntToBytes? e w sg v | none => none) := rfl

theorem toBytes_eq (b : BitVec 128) (hw : truncateBits .i32 b = b) :
    valIntToBytes? .big .i32 false (.scalar ⟨.i32, false, b⟩) = some (.array (Spec.beBytes b.toNat)) := by
  have hEq : (truncateBits .i32 b == b) = true := by rw [hw]; exact beq_self_eq_true _
  change (if (IntWidth.beq .i32 .i32 && (false == false) && (truncateBits .i32 b == b)) = true then
      some (Val.array ((encodeUInt .big 4 b.toNat).map
        (fun x => Val.scalar ⟨.i8, false, BitVec.ofNat 128 x.toNat⟩))) else none) = _
  rw [hEq]
  have hb : ∀ x : Nat, BitVec.ofNat 128 (UInt8.ofNat (Nat.mod x 256)).toNat = BitVec.ofNat 128 (Nat.mod x 256) := by
    intro x; rw [UInt8.toNat_ofNat']
    show BitVec.ofNat 128 (x % 256 % 2 ^ 8) = BitVec.ofNat 128 (x % 256)
    rw [Nat.mod_mod_of_dvd _ (Nat.dvd_refl 256)]
  have h3 : ∀ n : Nat, Nat.div (Nat.div (Nat.div n 256) 256) 256 = Nat.div n 16777216 := by
    intro n; show n / 256 / 256 / 256 = n / 16777216
    rw [Nat.div_div_eq_div_mul, Nat.div_div_eq_div_mul]
  have h2 : ∀ n : Nat, Nat.div (Nat.div n 256) 256 = Nat.div n 65536 := by
    intro n; show n / 256 / 256 = n / 65536
    rw [Nat.div_div_eq_div_mul]
  show some (Val.array [Val.scalar ⟨.i8, false, BitVec.ofNat 128 (UInt8.ofNat (Nat.mod (Nat.div (Nat.div (Nat.div b.toNat 256) 256) 256) 256)).toNat⟩,
      Val.scalar ⟨.i8, false, BitVec.ofNat 128 (UInt8.ofNat (Nat.mod (Nat.div (Nat.div b.toNat 256) 256) 256)).toNat⟩,
      Val.scalar ⟨.i8, false, BitVec.ofNat 128 (UInt8.ofNat (Nat.mod (Nat.div b.toNat 256) 256)).toNat⟩,
      Val.scalar ⟨.i8, false, BitVec.ofNat 128 (UInt8.ofNat (Nat.mod b.toNat 256)).toNat⟩]) = _
  rw [hb, hb, hb, hb, h3, h2]
  rfl

theorem checkU8 (x : Nat) :
    checkValV2 (.scalar ⟨.i8, false, BitVec.ofNat 128 (Nat.mod x 256)⟩) (.int .i8 false) = true := by
  have hlt : (BitVec.ofNat 128 (Nat.mod x 256)).toNat < intWidthModulus .i8 := by
    rw [BitVec.toNat_ofNat]
    show x % 256 % 2 ^ 128 < 256
    have := Nat.mod_lt x (show 256 > 0 by decide)
    omega
  have hEq : (truncateBits .i8 (BitVec.ofNat 128 (Nat.mod x 256)) == BitVec.ofNat 128 (Nat.mod x 256)) = true := by
    rw [truncateBits_of_toNat_lt hlt]; exact beq_self_eq_true _
  change (match (if (truncateBits .i8 (BitVec.ofNat 128 (Nat.mod x 256)) == BitVec.ofNat 128 (Nat.mod x 256)) then
      some (MirTy.int IntWidth.i8 false) else none) with
    | some vTy => MirTy.beq vTy (.int .i8 false)
    | none => false) = true
  rw [hEq]; rfl

theorem checkScalar (w : IntWidth) (b : BitVec 128) (hb : truncateBits w b = b) :
    checkValV2 (.scalar ⟨w, false, b⟩) (.int w false) = true := by
  have hEq : (truncateBits w b == b) = true := by rw [hb]; exact beq_self_eq_true _
  change (match (if (truncateBits w b == b) then some (MirTy.int w false) else none) with
    | some vTy => MirTy.beq vTy (.int w false)
    | none => false) = true
  rw [hEq]; cases w <;> rfl

theorem scalar_inv (w : IntWidth) (v : Val) (h : checkValV2 v (.int w false) = true) :
    ∃ bits, v = .scalar ⟨w, false, bits⟩ ∧ truncateBits w bits = bits := by
  cases v with
  | scalar sv =>
    cases sv with
    | mk w' s bits =>
      change (match (if (truncateBits w' bits == bits) then some (MirTy.int w' s) else none) with
        | some vTy => MirTy.beq vTy (.int w false)
        | none => false) = true at h
      cases hc : (truncateBits w' bits == bits) <;> rw [hc] at h
      · exact nomatch h
      · cases w <;> cases w' <;> cases s <;> first
          | exact ⟨bits, rfl, eq_of_beq hc⟩
          | exact absurd h (by decide)
  | boxPtr p len => cases len <;> contradiction
  | optionVal v =>
    cases v with
    | none => contradiction
    | some v => contradiction
  | _ => first | contradiction | exact absurd h (by decide)

def IsU8 (v : Val) : Prop := ∃ bits, v = .scalar ⟨.i8, false, bits⟩ ∧ truncateBits .i8 bits = bits

def AllP (P : Val → Prop) : List Val → Prop
  | [] => True
  | v :: vs => P v ∧ AllP P vs

theorem dec_i8 (e : TargetEndian) (bs : List AllocByte) (v : Val)
    (h : decodeValV2 e (.int .i8 false) bs = .ok (some v)) : IsU8 v := by
  change ((if !Nat.beq bs.length 1 then Except.error FaultKind.unsupported else
    (match initBytes? bs with
    | none => Except.ok none
    | some raw =>
      match evalConstLit (.int .i8 false) (.scalar (BitVec.ofNat 128 (decodeUInt e raw))) with
      | .ok v => Except.ok (some v)
      | .error k => Except.error k)) : Except FaultKind (Option Val)) = _ at h
  cases hl : Nat.beq bs.length 1 with
  | false => rw [hl] at h; cases h
  | true =>
  rw [hl] at h
  change (match initBytes? bs with
    | none => Except.ok none
    | some raw =>
      match evalConstLit (.int .i8 false) (.scalar (BitVec.ofNat 128 (decodeUInt e raw))) with
      | .ok v => Except.ok (some v)
      | .error k => Except.error k) = _ at h
  cases hi : initBytes? bs with
  | none => rw [hi] at h; cases h
  | some raw =>
    rw [hi] at h
    change (match (if truncateBits .i8 (BitVec.ofNat 128 (decodeUInt e raw)) != BitVec.ofNat 128 (decodeUInt e raw) then
        Except.error FaultKind.unsupported
      else Except.ok (Val.scalar ⟨.i8, false, truncateBits .i8 (BitVec.ofNat 128 (decodeUInt e raw))⟩)) with
      | .ok v => Except.ok (some v)
      | .error k => Except.error k) = _ at h
    cases hc : (truncateBits .i8 (BitVec.ofNat 128 (decodeUInt e raw)) != BitVec.ofNat 128 (decodeUInt e raw)) with
    | true => rw [hc] at h; cases h
    | false =>
      rw [hc] at h
      cases h
      exact ⟨_, rfl, truncateBits_idem _ _⟩

theorem chunks_all (P : Val → Prop) (k : Nat) (f : List AllocByte → Except FaultKind (Option Val))
    (hf : ∀ bs v, f bs = .ok (some v) → P v) :
    ∀ n bs vs, decodeFixedChunks k f n bs = .ok (some vs) → vs.length = n ∧ AllP P vs := by
  intro n
  induction n with
  | zero =>
    intro bs vs h
    unfold decodeFixedChunks at h
    cases he : bs.isEmpty with
    | false => rw [he] at h; cases h
    | true => rw [he] at h; cases h; exact ⟨rfl, trivial⟩
  | succ n ih =>
    intro bs vs h
    unfold decodeFixedChunks at h
    cases h1 : f (bs.take k) with
    | error e => rw [h1] at h; cases h
    | ok o1 =>
      cases o1 with
      | none =>
        rw [h1] at h
        cases h2 : decodeFixedChunks k f n (bs.drop k) with
        | error e => rw [h2] at h; cases h
        | ok o2 => rw [h2] at h; cases o2 <;> cases h
      | some v =>
        rw [h1] at h
        cases h2 : decodeFixedChunks k f n (bs.drop k) with
        | error e => rw [h2] at h; cases h
        | ok o2 =>
          rw [h2] at h
          cases o2 with
          | none => cases h
          | some ws =>
            cases h
            have ⟨hl, ha⟩ := ih _ _ h2
            exact ⟨by rw [List.length_cons, hl], hf _ _ h1, ha⟩

"""


# Lemmas for bodies that compare scalars and return a bool: the trusted
# `evalBinOp` compares `decodeScalar` values (`Int.ofNat` of the truncated
# bits); these turn that into `Nat.beq` / `Nat.ble` on the bits.
SCALAR = r"""
theorem ev_conc (a : List Val) (b : MemoryState) (v : Val) :
    (SymValV2.conc v).evalFrom a b = some v := rfl

theorem wbeq (w : IntWidth) : IntWidth.beq w w = true := by cases w <;> rfl

theorem dec_u (w : IntWidth) (b : BitVec 128) (hb : truncateBits w b = b) :
    decodeScalar ⟨w, false, b⟩ = Int.ofNat b.toNat := by
  show (if false = true then _ else Int.ofNat (truncateBits w b).toNat) = _
  rw [hb]; rfl

theorem int_beq (x y : Nat) : (Int.ofNat x == Int.ofNat y) = Nat.beq x y := by
  cases h : Nat.beq x y with
  | true => rw [Nat.eq_of_beq_eq_true h]; exact beq_self_eq_true _
  | false =>
    have hne := Nat.ne_of_beq_eq_false h
    exact beq_false_of_ne (fun e => hne (Int.ofNat.inj e))

theorem int_ble (x y : Nat) : decide (Int.ofNat x ≤ Int.ofNat y) = Nat.ble x y := by
  cases h : Nat.ble x y with
  | true => exact decide_eq_true (Int.ofNat_le.mpr (Nat.le_of_ble_eq_true h))
  | false =>
    exact decide_eq_false (fun e =>
      Nat.not_le_of_not_ble_eq_true (by rw [h]; exact Bool.false_ne_true) (Int.ofNat_le.mp e))

theorem bin_cmp (op : BinOp) (w : IntWidth) (b c : BitVec 128)
    (hb : truncateBits w b = b) (hc : truncateBits w c = c) :
    evalBinOp op (.scalar ⟨w, false, b⟩) (.scalar ⟨w, false, c⟩) =
      match op with
      | .eq => .ok (.bool (Nat.beq b.toNat c.toNat))
      | .ne => .ok (.bool (!Nat.beq b.toNat c.toNat))
      | .le => .ok (.bool (Nat.ble b.toNat c.toNat))
      | _ => evalBinOp op (.scalar ⟨w, false, b⟩) (.scalar ⟨w, false, c⟩) := by
  cases op <;> try rfl
  all_goals
    simp only [evalBinOp, dec_u w b hb, dec_u w c hc, wbeq, BinOp.isShift, Bool.false_eq_true,
      ↓reduceIte, Bool.true_and, beq_self_eq_true, Bool.not_true, int_beq, int_ble, bne]

theorem ev_bin (a : List Val) (m : MemoryState) (op : BinOp) (l r : SymValV2) (lv rv : Val)
    (hl : l.evalFrom a m = some lv) (hr : r.evalFrom a m = some rv) :
    (SymValV2.binOp op l r).evalFrom a m = valBinOp? op lv rv := by
  rw [SymValV2.evalFrom_binOp, hl, hr]

theorem band (x y : Bool) : valBinOp? .bitAnd (.bool x) (.bool y) = some (.bool (x && y)) := rfl

theorem cmp_eq (w : IntWidth) (b c : BitVec 128) (hb : truncateBits w b = b) (hc : truncateBits w c = c) :
    valBinOp? .eq (.scalar ⟨w, false, b⟩) (.scalar ⟨w, false, c⟩) = some (.bool (Nat.beq b.toNat c.toNat)) := by
  show (match evalBinOp _ _ _ with | .ok res => some res | .error _ => none) = _
  rw [bin_cmp .eq w b c hb hc]

theorem cmp_ne (w : IntWidth) (b c : BitVec 128) (hb : truncateBits w b = b) (hc : truncateBits w c = c) :
    valBinOp? .ne (.scalar ⟨w, false, b⟩) (.scalar ⟨w, false, c⟩) = some (.bool (!Nat.beq b.toNat c.toNat)) := by
  show (match evalBinOp _ _ _ with | .ok res => some res | .error _ => none) = _
  rw [bin_cmp .ne w b c hb hc]

theorem cmp_le (w : IntWidth) (b c : BitVec 128) (hb : truncateBits w b = b) (hc : truncateBits w c = c) :
    valBinOp? .le (.scalar ⟨w, false, b⟩) (.scalar ⟨w, false, c⟩) = some (.bool (Nat.ble b.toNat c.toNat)) := by
  show (match evalBinOp _ _ _ with | .ok res => some res | .error _ => none) = _
  rw [bin_cmp .le w b c hb hc]

/-- A `u8` whose bits are a natural `k` compares equal to the constant `k`
exactly when its bits are `k`. -/
theorem beq_bits (b : BitVec 128) (k : Nat) (hk : k < 2 ^ 128) :
    Nat.beq b.toNat (BitVec.ofNat 128 k).toNat = true ↔ b = BitVec.ofNat 128 k := by
  rw [Nat.beq_eq, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hk]
  constructor
  · intro h; apply BitVec.eq_of_toNat_eq; rw [h, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hk]
  · intro h; rw [h, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hk]

theorem beq_bv (b c : BitVec 128) : Nat.beq b.toNat c.toNat = true ↔ b = c := by
  rw [Nat.beq_eq]
  exact ⟨BitVec.eq_of_toNat_eq, fun h => h ▸ rfl⟩
"""


# Integer facts for field_fits (casts and an i128 add that cannot overflow)
# and u32_from_le (the semantics' little-endian decode is the arithmetic sum).
WIDTH = r"""
theorem bw_le (w : IntWidth) : 2 ^ w.bitWidth ≤ 2 ^ 128 := by
  cases w <;> decide

theorem tb_toNat (w : IntWidth) (b : BitVec 128) :
    (truncateBits w b).toNat = b.toNat % 2 ^ w.bitWidth := by
  have hp : 0 < 2 ^ w.bitWidth := Nat.two_pow_pos _
  have hlt := Nat.mod_lt b.toNat hp
  have hb := bw_le w
  have hw1 : w.bitWidth - 1 - 0 + 1 = w.bitWidth := by cases w <;> decide
  show (BitVec.ofNat 128 (BitVec.ofNat (w.bitWidth - 1 - 0 + 1) (Nat.shiftRight b.toNat 0)).toNat).toNat = _
  rw [hw1, BitVec.toNat_ofNat, BitVec.toNat_ofNat]
  show Nat.shiftRight b.toNat 0 % _ % _ = _
  rw [show Nat.shiftRight b.toNat 0 = b.toNat from rfl]
  exact Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le hlt hb)

theorem tb_lt (w : IntWidth) (b : BitVec 128) (h : truncateBits w b = b) : b.toNat < 2 ^ w.bitWidth := by
  have := tb_toNat w b
  rw [h] at this
  rw [this]; exact Nat.mod_lt _ (Nat.two_pow_pos _)

theorem tb_of_lt (w : IntWidth) (b : BitVec 128) (h : b.toNat < 2 ^ w.bitWidth) : truncateBits w b = b := by
  apply BitVec.eq_of_toNat_eq
  rw [tb_toNat, Nat.mod_eq_of_lt h]

theorem ofNat_toNat (b : BitVec 128) : BitVec.ofNat 128 b.toNat = b := by
  apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt b.isLt]

theorem tb128 (b : BitVec 128) : truncateBits .i128 b = b := tb_of_lt .i128 b b.isLt

theorem cast128 (w : IntWidth) (b : BitVec 128) (hb : truncateBits w b = b) :
    valIntCast? (.int .i128 false) (.scalar ⟨w, false, b⟩) = some (.scalar ⟨.i128, false, b⟩) := by
  unfold valIntCast? evalIntToIntCast
  show (match (match intLikeBits (.scalar ⟨w, false, b⟩) with
    | none => Except.error FaultKind.unsupported
    | some bits => (Except.ok (Val.scalar ⟨.i128, false, truncateBits .i128 (BitVec.ofNat 128 bits)⟩) : Except FaultKind Val)) with
    | .ok res => some res | .error _ => none) = _
  show (match (Except.ok (Val.scalar ⟨.i128, false, truncateBits .i128 (BitVec.ofNat 128 (truncateBits w b).toNat)⟩) : Except FaultKind Val) with
    | .ok res => some res | .error _ => none) = _
  rw [hb, ofNat_toNat, tb128]

theorem bvo (n : Nat) (h : n < 2 ^ 128) : bvOfInt 128 (Int.ofNat n) = BitVec.ofNat 128 n := by
  show BitVec.ofNat 128 (Int.ofNat (Nat.mod n (Int.natAbs (Int.ofNat (Nat.pow 2 128))))).toNat = _
  show BitVec.ofNat 128 (Int.toNat (Int.ofNat (Nat.mod n (Nat.pow 2 128)))) = _
  show BitVec.ofNat 128 (n % 2 ^ 128) = _
  rw [Nat.mod_eq_of_lt h]

theorem arith_add (a b : Nat) (h : a + b < 2 ^ 128) :
    evalArithOp .add .i128 false (Int.ofNat a) (Int.ofNat b) =
      .ok (.scalar ⟨.i128, false, BitVec.ofNat 128 (a + b)⟩) := by
  unfold evalArithOp truncateScalar
  have hs : Int.ofNat a + Int.ofNat b = Int.ofNat (a + b) := rfl
  have hu : BinOp.add.isUnchecked = false := rfl
  have ho : BinOp.add.isOverflowing = false := rfl
  simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, hs, bvo _ h, tb128, hu, ho, Bool.and_false]

theorem add128 (x y : BitVec 128) (h : x.toNat + y.toNat < 2 ^ 128) :
    valBinOp? .add (.scalar ⟨.i128, false, x⟩) (.scalar ⟨.i128, false, y⟩) =
      some (.scalar ⟨.i128, false, BitVec.ofNat 128 (x.toNat + y.toNat)⟩) := by
  simp only [valBinOp?, evalBinOp, dec_u .i128 x (tb128 x), dec_u .i128 y (tb128 y), BinOp.isShift,
    Bool.false_eq_true, ↓reduceIte, wbeq, Bool.true_and, beq_self_eq_true, Bool.not_true, arith_add _ _ h]

theorem u8_lt (b : BitVec 128) (hb : truncateBits .i8 b = b) : b.toNat < 256 := tb_lt .i8 b hb

theorem u8_conv (b : BitVec 128) (hb : truncateBits .i8 b = b) : (UInt8.ofNat b.toNat).toNat = b.toNat := by
  rw [UInt8.toNat_ofNat', Nat.mod_eq_of_lt (u8_lt b hb)]

theorem wf8 (b : BitVec 128) (hb : truncateBits .i8 b = b) : ScalarVal.wf ⟨.i8, false, b⟩ = true := by
  show (truncateBits .i8 b == b) = true
  rw [hb]; exact beq_self_eq_true _

theorem fromLe (b0 b1 b2 b3 : BitVec 128)
    (h0 : truncateBits .i8 b0 = b0) (h1 : truncateBits .i8 b1 = b1)
    (h2 : truncateBits .i8 b2 = b2) (h3 : truncateBits .i8 b3 = b3) :
    valIntFromBytes? .little .i32 false
      (.array [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩, .scalar ⟨.i8, false, b2⟩, .scalar ⟨.i8, false, b3⟩]) =
      some (.scalar ⟨.i32, false,
        BitVec.ofNat 128 (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩) := by
  have l0 := u8_lt b0 h0
  have l1 := u8_lt b1 h1
  have l2 := u8_lt b2 h2
  have l3 := u8_lt b3 h3
  have hN : b0.toNat + 256 * (b1.toNat + 256 * (b2.toNat + 256 * (b3.toNat + 256 * 0))) =
      b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat := by omega
  have hlt : (BitVec.ofNat 128 (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)).toNat <
      2 ^ IntWidth.bitWidth .i32 := by
    rw [BitVec.toNat_ofNat]
    show _ % 2 ^ 128 < 2 ^ 32
    rw [Nat.mod_eq_of_lt (by omega)]
    omega
  unfold valIntFromBytes?
  simp only [byteArrayVals?, wbeq, wf8 b0 h0, wf8 b1 h1, wf8 b2 h2, wf8 b3 h3, Bool.not_false, Bool.and_self,
    ↓reduceIte]
  have hl : Nat.beq [Val.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩, .scalar ⟨.i8, false, b2⟩,
      .scalar ⟨.i8, false, b3⟩].length IntWidth.i32.byteSize = true := rfl
  have hd : decodeUInt .little [UInt8.ofNat b0.toNat, UInt8.ofNat b1.toNat, UInt8.ofNat b2.toNat,
      UInt8.ofNat b3.toNat] = b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat := by
    show (UInt8.ofNat b0.toNat).toNat + 256 * ((UInt8.ofNat b1.toNat).toNat + 256 * ((UInt8.ofNat b2.toNat).toNat
      + 256 * ((UInt8.ofNat b3.toNat).toNat + 256 * 0))) = _
    rw [u8_conv b0 h0, u8_conv b1 h1, u8_conv b2 h2, u8_conv b3 h3, hN]
  simp only [hl, ↓reduceIte]
  rw [hd, tb_of_lt .i32 _ hlt]
"""


def scalars(n, var="b"):
    return "[" + ", ".join(f".scalar ⟨.i8, false, {var}{i}⟩" for i in range(n)) + "]"


def dec_t(n):
    ps = " ".join(f"p{i}" for i in range(n))
    plist = ", ".join(f"p{i}" for i in range(n))
    isu8 = " ∧ ".join(f"IsU8 p{i}" for i in range(n))
    alist = ", ".join(f"a{i}" for i in range(n))
    us = ", ".join("_" for _ in range(n))
    return f"""
theorem dec_T{n} (e : TargetEndian) (bs : List AllocByte) (v : Val)
    (h : decodeValV2 e T{n} bs = .ok (some v)) :
    ∃ {ps}, v = .array [{plist}] ∧
      {isu8} := by
  change ((if !Nat.beq bs.length ({n} * 1) then Except.error FaultKind.unsupported else
    match decodeFixedChunks 1 (decodeValV2 e (.int .i8 false)) {n} bs with
    | .error k => Except.error k
    | .ok none => Except.ok none
    | .ok (some vs) => Except.ok (some (Val.array vs))) : Except FaultKind (Option Val)) = _ at h
  cases hl : Nat.beq bs.length ({n} * 1) with
  | false => rw [hl] at h; cases h
  | true =>
    rw [hl] at h
    change (match decodeFixedChunks 1 (decodeValV2 e (.int .i8 false)) {n} bs with
      | .error k => Except.error k
      | .ok none => Except.ok none
      | .ok (some vs) => Except.ok (some (Val.array vs))) = _ at h
    cases hc : decodeFixedChunks 1 (decodeValV2 e (.int .i8 false)) {n} bs with
    | error k => rw [hc] at h; cases h
    | ok o =>
      cases o with
      | none => rw [hc] at h; cases h
      | some vs =>
        rw [hc] at h; cases h
        have ⟨hlen, hall⟩ := chunks_all IsU8 1 _ (fun bs v hd => dec_i8 e bs v hd) {n} bs vs hc
        match vs, hlen, hall with
        | [{plist}], _, ⟨{alist}, _⟩ =>
          exact ⟨{us}, rfl, {alist}⟩
"""


def read_of_valid(n):
    return f"""
/-- A valid shared reference to `[u8; {n}]` has provenance, and loading
through it succeeds with a decodable value. -/
theorem read_of_valid_{n} (m : MemoryState) (p : PtrVal)
    (h : refValidInMem m .shared T{n} (.ptr p) = .ok ()) :
    ∃ aid bs v, p.allocId = some aid ∧ loadIndirectV2 m T{n} ⟨aid, p.offsetBytes.toNat⟩ = .ok (some v) ∧
      readMemPtrV2 m T{n} p = .ok v ∧ decodeValV2 profileV2TargetEndian T{n} bs = .ok (some v) := by
  have hS : isSupportedV2PointeeTy T{n} = true := rfl
  have hO : isOwnedDataTyV2 T{n} = true := rfl
  have hL : layoutOfTyV2 T{n} = some ⟨{n}, 0⟩ := rfl
  have hU : isUnsizedTy T{n} = false := rfl
  have hR : isRefTy T{n} = false := rfl
  have hM : Mutability.beq .shared .mut = false := rfl
  have hN : Nat.blt 0 {n} = true := rfl
  have hN0 : Nat.beq {n} 0 = false := rfl
  cases hA : p.allocId with
  | none =>
    simp only [refValidInMem, hA, hS, hO, hL, hN, Bool.not_true, Bool.and_false, Bool.or_true,
      ↓reduceIte, Bool.false_eq_true] at h
    cases h
  | some aid =>
    simp only [refValidInMem, hA, hS, hO, hL, hM, Bool.not_true, Bool.and_false, Bool.false_and,
      ↓reduceIte, Bool.false_eq_true] at h
    cases hF : findAllocation aid m.allocations with
    | none => rw [hF] at h; cases h
    | some a =>
      rw [hF] at h
      cases hc : (!a.live || !isInBounds a p.offsetBytes.toNat {n} || !isAligned a p.offsetBytes.toNat 0) with
      | true => simp only [hc, ↓reduceIte] at h; cases h
      | false =>
        simp only [hc, ↓reduceIte, Bool.false_eq_true] at h
        cases hd : decodeValV2 profileV2TargetEndian T{n} (List.take {n} (List.drop p.offsetBytes.toNat a.bytes)) with
        | error k => rw [hd] at h; cases h
        | ok ov =>
          cases ov with
          | none => rw [hd] at h; cases h
          | some v =>
            refine ⟨aid, _, v, rfl, ?_, ?_, hd⟩
            · simp only [loadIndirectV2, readBytes, hL, hF, hc, hN0, hd, ↓reduceIte, Bool.false_eq_true]
            · simp only [readMemPtrV2, loadIndirectV2, readBytes, hU, hL, hA, hF, hc, hN0, hR, hd,
                ↓reduceIte, Bool.false_eq_true]

theorem ptr_inv_{n} (v : Val) (h : checkValV2 v (.ref .shared T{n}) = true) : ∃ p, v = .ptr p := by
  cases v with
  | ptr p => exact ⟨p, rfl⟩
  | boxPtr p len => cases len <;> contradiction
  | optionVal v =>
    cases v with
    | none => contradiction
    | some v => contradiction
  | _ => first | contradiction | exact absurd h (by decide)
"""


def body(name, idx, n, flag):
    """Proof for one function: `n` prefix bytes behind a reference, a u32
    counter, and (if `flag`) a trailing u8 argument copied to the end."""
    PS = scalars(n)
    args = "[.ptr p, .scalar ⟨.i32, false, b⟩" + (", .scalar ⟨.i8, false, f⟩]" if flag else "]")
    tail = " ++ [.scalar ⟨.i8, false, f⟩]" if flag else ""
    ret = f"{PS} ++ Spec.beBytes b.toNat{tail}"
    tree = (f"(match symExecTreeV2 Captured.body_{idx} SymCutConfigV2.empty 400 "
            f"(initSymFrameV2 {idx} Captured.body_{idx}) [] with | .ok t => t "
            f"| .error _ => .cutBlock 0 (initSymFrameV2 {idx} Captured.body_{idx}) [])")
    bs = " ".join(f"b{i}" for i in range(n))
    hbs = "\n".join(f"    (hb{i} : truncateBits .i8 b{i} = b{i})" for i in range(n))
    hlist = ", ".join(f"h{i}" for i in range(n))
    hdefs = "\n".join(f"  have h{i} := checkScalar .i8 b{i} hb{i}" for i in range(n))
    hf_param = "\n    (hf : truncateBits .i8 f = f)" if flag else ""
    f_param = " f" if flag else ""
    hf_check = ", checkScalar .i8 f hf" if flag else ""
    nargs = 3 if flag else 2
    tys = f"[.ref .shared T{n}, .int .i32 false" + (", .int .i8 false]" if flag else "]")
    argvars = "[a0, a1, a2]" if flag else "[a0, a1]"
    match_args = "[.ptr pv, .scalar c, .scalar f]" if flag else "[.ptr pv, .scalar c]"
    spec_ret = "ps ++ Spec.beBytes c.bits.toNat" + (" ++ [.scalar f]" if flag else "")
    chk = ("(checkValV2 a0 _ && (checkValV2 a1 _ && (checkValV2 a2 _ && true)))" if flag
           else "(checkValV2 a0 _ && (checkValV2 a1 _ && true))")
    refs_tail = ("(refsValidInMem (entryMemoryWithCaller cm) (.int .i32 false) (.scalar ⟨.i32, false, b⟩) &&\n"
                 "            (refsValidInMem (entryMemoryWithCaller cm) (.int .i8 false) (.scalar ⟨.i8, false, f⟩) && true))"
                 if flag else
                 "(refsValidInMem (entryMemoryWithCaller cm) (.int .i32 false) (.scalar ⟨.i32, false, b⟩) && true)")
    obt_f = "      obtain ⟨f, rfl, hf⟩ := scalar_inv .i8 a2 c2\n" if flag else ""
    XS = "[" + ", ".join(f"b{i}.toNat" for i in range(n)) + "]"
    f_bound = " ∧ f.bits.toNat < 256" if flag else ""
    f_lt = ", tb_lt .i8 f hf" if flag else ""
    model_ret = ("NkctV3.buildAad xs c.bits.toNat f.bits.toNat" if flag
                 else "NkctV3.buildNonce xs c.bits.toNat")
    model_inst = (f"NkctV3.buildAad {XS} b.toNat f.toNat" if flag
                  else f"NkctV3.buildNonce {XS} b.toNat")
    model_fn = "NkctV3.buildAad" if flag else "NkctV3.buildNonce"
    rfls = " | ".join(["rfl"] * n)
    c_names = "⟨c0, c1, c2⟩" if flag else "⟨c0, c1⟩"
    pvars = " ".join(f"p{i}" for i in range(n))
    uvars = " ".join(f"u{i}" for i in range(n)).replace(" ", ", ")
    obt_b = "\n".join(f"      obtain ⟨b{i}, rfl, hb{i}⟩ := u{i}" for i in range(n))
    hb_args = " ".join(f"hb{i}" for i in range(n))
    hf_arg = " hf" if flag else ""
    argcases = "\n".join(f"          | {k}, _ => ⟨_, rfl⟩" for k in range(nargs))
    short = []
    short.append("    | [], h, _ => exact absurd h (by decide)")
    for m in range(1, nargs):
        vs = ", ".join(f"a{i}" for i in range(m))
        conj = "(" + " && (".join(f"checkValV2 a{i} _" for i in range(m)) + " && false" + ")" * m
        rws = ", ".join(["Bool.and_false"] * m)
        short.append(f"    | [{vs}], h, _ =>\n      change {conj} = true at h\n      rw [{rws}] at h; exact nomatch h")
    vs = " :: ".join(f"a{i}" for i in range(nargs + 1))
    conj = "(" + " && (".join(f"checkValV2 a{i} _" for i in range(nargs)) + " && false" + ")" * nargs
    rws = ", ".join(["Bool.and_false"] * nargs)
    short.append(f"    | {vs} :: rest, h, _ =>\n      change {conj} = true at h\n      rw [{rws}] at h; exact nomatch h")
    short = "\n".join(short)
    return f"""
namespace {name}

noncomputable abbrev P := entryProgForBody Captured.program {idx}

theorem tree_eq : symExecTreeV2 Captured.body_{idx} SymCutConfigV2.empty 400
    (initSymFrameV2 {idx} Captured.body_{idx}) [] = .ok {tree} := rfl

theorem holds (p : PtrVal) ({bs} b{f_param} : BitVec 128) (cm : CallerMemory)
{hbs}
    (hw : truncateBits .i32 b = b){hf_param} (hCM : validCallerMemory cm = true)
    (hread : readMemPtrV2 (entryMemoryWithCaller cm) T{n} p = .ok (.array {PS})) :
    SymTreeHoldsV2 P ⟨{args}, cm⟩
      (fun o => o = .returned ⟨.array ({ret}), cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) {tree} := by
  have hT := toBytes_eq b hw
  have hIB : (SymValV2.intToBytes .big .i32 false (SymValV2.arg 1)).evalFrom
      {args} (entryMemoryWithCaller cm) = some (.array (Spec.beBytes b.toNat)) := by
    rw [ev_ib, ev_arg]; exact hT
  have hIBc : checkValV2 (.array (Spec.beBytes b.toNat)) (.array (.int .i8 false) 4) = true := by
    unfold Spec.beBytes Spec.u8
    show (Nat.beq 4 4 && checkValUniformV2 _ _) = true
    simp only [checkValUniformV2, checkU8]
    rfl
  have hload : (SymValV2.load .entry (SymValV2.arg 0) T{n}).evalFrom
      {args} (entryMemoryWithCaller cm) = some (.array {PS}) := by
    show (match readMemPtrV2 (entryMemoryWithCaller cm) T{n} p with
      | .ok v => some v | .error _ => none) = _
    rw [hread]
{hdefs}
  have hTc : checkValV2 (.array {PS}) T{n} = true := by
    show (Nat.beq {n} {n} && checkValUniformV2 _ _) = true
    simp only [checkValUniformV2, {hlist}]
    rfl
  have hmem : (initSymFrameV2 {idx} Captured.body_{idx}).mem = SymMemV2.entry := rfl
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    · exact ⟨_, _, _, rfl, rfl, hread⟩
    all_goals simp only [symObligationHoldsV2From, Nat.add_sub_cancel, Nat.zero_add, Nat.sub_self, hmem,
      ev_proj, hload, hIB]
    all_goals first
      | (rw [SymValV2.evalFrom_array]
         simp only [evalSymValsV2From, List.foldr, List.map, Nat.add_sub_cancel, Nat.zero_add, Nat.sub_self,
           hmem, ev_proj, hload, hIB]
         refine ⟨.array ({ret}), rfl, ?_⟩
         unfold Spec.beBytes Spec.u8
         show (Nat.beq _ _ && checkValUniformV2 _ _) = true
         simp only [List.cons_append, List.nil_append, checkValUniformV2, {hlist}, checkU8{hf_check}]
         rfl)
      | (refine ⟨_, rfl, ?_⟩
         first
           | simp only [{hlist}, checkScalar .i32 b hw{hf_check}, hTc, hIBc]
           | exact checkU8 _)
  · rw [SymValV2.evalInMem_array]
    simp only [evalSymValsV2From, List.foldr, List.map, Nat.add_sub_cancel, Nat.zero_add, Nat.sub_self,
      hmem, ev_proj, hload, hIB]
    rfl
  · rfl
  · rfl

theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_{idx} q) :
    WellFormedV2 P q ∧
    (match q.args with
    | {match_args} =>
      ∃ aid ps, pv.allocId = some aid ∧
        loadIndirectV2 (entryMemoryWithCaller q.callerMem) T{n} ⟨aid, pv.offsetBytes.toNat⟩ =
          .ok (some (.array ps)) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.array ({spec_ret}), q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.array ({spec_ret}), q.callerMem⟩)
    | _ => False) ∧
    (match q.args with
    | {match_args} =>
      ∃ aid xs, pv.allocId = some aid ∧ xs.length = {n} ∧ (∀ x ∈ xs, x < 256) ∧
        c.bits.toNat < NkctV3.U32_BOUND{f_bound} ∧
        loadIndirectV2 (entryMemoryWithCaller q.callerMem) T{n} ⟨aid, pv.offsetBytes.toNat⟩ =
          .ok (some (.array (Spec.bytes xs))) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.array (Spec.bytes ({model_ret})), q.callerMem⟩)
    | _ => False) := by
  have hCM := hValid.1
  have hArgs := hValid.2.1
  have hRefs := hValid.2.2.1
  cases q with
  | mk args cm =>
    dsimp only at hCM hArgs hRefs
    change checkArgsMatchV2 args {tys} = true at hArgs
    change refsValidInMemList (entryMemoryWithCaller cm) {tys} args = true at hRefs
    match args, hArgs, hRefs with
    | {argvars}, hArgs, hRefs =>
      change {chk} = true at hArgs
      simp only [Bool.and_true, Bool.and_eq_true] at hArgs
      obtain {c_names} := hArgs
      obtain ⟨b, rfl, hw⟩ := scalar_inv .i32 a1 c1
{obt_f}      obtain ⟨p, rfl⟩ := ptr_inv_{n} a0 c0
      have hRV : refValidInMem (entryMemoryWithCaller cm) .shared T{n} (.ptr p) = .ok () := by
        change (refsValidInMem (entryMemoryWithCaller cm) (.ref .shared T{n}) (.ptr p) &&
          {refs_tail}) = true at hRefs
        simp only [Bool.and_true, Bool.and_eq_true] at hRefs
        have h1 := hRefs.1
        change (match refValidInMem (entryMemoryWithCaller cm) .shared T{n} (.ptr p) with
          | .ok () => true | .error _ => false) = true at h1
        cases hr : refValidInMem (entryMemoryWithCaller cm) .shared T{n} (.ptr p) with
        | ok u => cases u; rfl
        | error k => rw [hr] at h1; cases h1
      obtain ⟨aid, bs, v, hA, hLoad, hRead, hDec⟩ := read_of_valid_{n} _ p hRV
      obtain ⟨{pvars.replace(" ", ", ")}, rfl, {uvars}⟩ := dec_T{n} _ bs v hDec
{obt_b}
      have hH := holds p {bs} b{f_param} cm {hb_args} hw{hf_arg} hCM hRead
      have hR := symExecV2_exact_of_tree (p := Captured.program) (defId := {idx}) (body := Captured.body_{idx})
        (q := ⟨{args}, cm⟩) (cuts := SymCutConfigV2.empty) (fuel := 400)
        (onCutBlock := fun _ _ _ => False) (onCutCall := fun _ _ _ _ _ _ => False)
        rfl rfl hValid rfl
        (fun k hk => match k, hk with
{argcases}
          | k + {nargs}, hk => absurd hk (by show ¬ (k + {nargs} < {nargs}); omega))
        tree_eq (fun _ _ _ h => h.elim) (fun _ _ _ _ _ _ h => h.elim) hH
      have hPS : {PS} = Spec.bytes {XS} := by
        simp only [Spec.bytes, List.map_cons, List.map_nil, Bridge.bytes_u8]
      have hRet : Spec.bytes ({model_inst}) = {ret} := by
        rw [hPS]
        simp only [{model_fn}, Spec.bytes, List.map_append, List.map_cons, List.map_nil,
          Bridge.beBytes_model, Bridge.bytes_u8]
      have hL2 := hLoad
      rw [hPS] at hL2
      have hS2 := hR.2.2
      rw [← hRet] at hS2
      refine ⟨hR.1, ⟨aid, _, hA, hLoad, hR.2.2, hR.2.1⟩,
        ⟨aid, {XS}, hA, rfl, ?_, tb_lt .i32 b hw{f_lt}, hL2, hS2⟩⟩
      intro x hx
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
      obtain {rfls} := hx
      all_goals (apply tb_lt .i8; assumption)
{short}

end {name}
"""


def tree_of(idx):
    return (f"(match symExecTreeV2 Captured.body_{idx} SymCutConfigV2.empty 400 "
            f"(initSymFrameV2 {idx} Captured.body_{idx}) [] with | .ok t => t "
            f"| .error _ => .cutBlock 0 (initSymFrameV2 {idx} Captured.body_{idx}) [])")


def tree_head(idx):
    return f"""
noncomputable abbrev P := entryProgForBody Captured.program {idx}

noncomputable abbrev tree := {tree_of(idx)}

theorem tree_eq : symExecTreeV2 Captured.body_{idx} SymCutConfigV2.empty 400
    (initSymFrameV2 {idx} Captured.body_{idx}) [] = .ok tree := rfl

theorem hmem : (initSymFrameV2 {idx} Captured.body_{idx}).mem = SymMemV2.entry := rfl
"""


# Byte constants the prefix bodies mention, with their truncation facts.
PREFIX_BYTES = [78, 75, 67, 84, 3, 0]


def consts():
    out = []
    for k in sorted(set(PREFIX_BYTES)):
        out.append(f"theorem tr8_{k} : truncateBits .i8 (BitVec.ofNat 128 {k}) = BitVec.ofNat 128 {k} := by decide")
    out.append("theorem tr16_3 : truncateBits .i16 (BitVec.ofNat 128 3) = BitVec.ofNat 128 3 := by decide")
    out.append("theorem tr32_0 : truncateBits .i32 (BitVec.ofNat 128 0) = BitVec.ofNat 128 0 := by decide")
    out.append("theorem tr32_max : truncateBits .i32 (BitVec.ofNat 128 67108864) = "
               "BitVec.ofNat 128 67108864 := by decide")
    return "\n" + "\n".join(out) + "\n"


TRS = ", ".join(f"tr8_{k}" for k in sorted(set(PREFIX_BYTES))) + ", tr16_3, tr32_0, tr32_max"


def one_arg_main(idx, ty, post, holds_call, witness):
    """`main` for a body with a single scalar argument of type `ty`."""
    return f"""
theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_{idx} q) :
    WellFormedV2 P q ∧
    match q.args with
{post}
    | _ => False := by
  have hCM := hValid.1
  have hArgs := hValid.2.1
  cases q with
  | mk args cm =>
    dsimp only at hCM hArgs
    change checkArgsMatchV2 args [{ty}] = true at hArgs
    match args, hArgs with
    | [a0], hArgs =>
      change (checkValV2 a0 _ && true) = true at hArgs
      rw [Bool.and_true] at hArgs
      obtain ⟨b, rfl, hw⟩ := scalar_inv _ a0 hArgs
      have hH := {holds_call}
      have hR := symExecV2_exact_of_tree (p := Captured.program) (defId := {idx}) (body := Captured.body_{idx})
        (q := ⟨_, cm⟩) (cuts := SymCutConfigV2.empty) (fuel := 400)
        (onCutBlock := fun _ _ _ => False) (onCutCall := fun _ _ _ _ _ _ => False)
        rfl rfl hValid rfl
        (fun k hk => match k, hk with
          | 0, _ => ⟨_, rfl⟩
          | k + 1, hk => absurd hk (by show ¬ (k + 1 < 1); omega))
        tree_eq (fun _ _ _ h => h.elim) (fun _ _ _ _ _ _ h => h.elim) hH
      exact ⟨hR.1, {witness}⟩
    | [], h => exact absurd h (by decide)
    | a0 :: a1 :: rest, h =>
      change (checkValV2 a0 _ && false) = true at h
      rw [Bool.and_false] at h; exact nomatch h
"""


CHUNK = r"""
namespace Chunk
@@HEAD@@
theorem holds (b : BitVec 128) (cm : CallerMemory)
    (hw : truncateBits .i32 b = b) (hCM : validCallerMemory cm = true) :
    SymTreeHoldsV2 P ⟨[.scalar ⟨.i32, false, b⟩], cm⟩
      (fun o => o = .returned ⟨.bool (!(Nat.beq b.toNat 0) && Nat.ble b.toNat 67108864), cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree := by
  have ha : (SymValV2.arg 0).evalFrom [.scalar ⟨.i32, false, b⟩] (entryMemoryWithCaller cm) =
      some (.scalar ⟨.i32, false, b⟩) := rfl
  have hne := ev_bin _ _ .ne _ _ _ _ ha (ev_conc _ _ (.scalar ⟨.i32, false, BitVec.ofNat 128 0⟩))
  rw [cmp_ne .i32 b _ hw tr32_0] at hne
  have hle := ev_bin _ _ .le _ _ _ _ ha (ev_conc _ _ (.scalar ⟨.i32, false, BitVec.ofNat 128 67108864⟩))
  rw [cmp_le .i32 b _ hw tr32_max] at hle
  have hand := ev_bin _ _ .bitAnd _ _ _ _ hne hle
  rw [band] at hand
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    all_goals simp only [symObligationHoldsV2From, Nat.zero_add, Nat.sub_self, hmem, tr32_0, tr32_max]
    all_goals first
      | exact ⟨_, hand, rfl⟩
      | exact ⟨_, hne, rfl⟩
      | exact ⟨_, hle, rfl⟩
      | exact ⟨_, rfl, checkScalar .i32 b hw⟩
  · simp only [Nat.zero_add, Nat.sub_self, hmem, tr32_0, tr32_max]
    exact hand
  · rfl
  · rfl

theorem iff (n : Nat) :
    ((!Nat.beq n 0) && Nat.ble n 67108864) = true ↔ (0 < n ∧ n ≤ 64 * 1024 * 1024) := by
  rw [Bool.and_eq_true, Bool.not_eq_true', Nat.ble_eq]
  constructor
  · intro h; exact ⟨Nat.pos_of_ne_zero (Nat.ne_of_beq_eq_false h.1), h.2⟩
  · intro h
    refine ⟨?_, h.2⟩
    cases hb : Nat.beq n 0 with
    | false => rfl
    | true => exact absurd (Nat.eq_of_beq_eq_true hb) (Nat.pos_iff_ne_zero.mp h.1)
@@MAIN@@
end Chunk
"""


def chunk():
    post = """    | [.scalar n] =>
      ∃ r, (r = true ↔ (0 < n.bits.toNat ∧ n.bits.toNat ≤ 64 * 1024 * 1024)) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.bool r, q.callerMem⟩)"""
    return (CHUNK.replace("@@HEAD@@", tree_head(4))
            .replace("@@MAIN@@", one_arg_main(4, ".int .i32 false", post, "holds b cm hw hCM",
                                              "_, iff b.toNat, hR.2.2, hR.2.1")))


ENCODE = r"""
namespace Encode
@@HEAD@@
theorem ib : (SymValV2.intToBytes .little .i16 false
      (SymValV2.conc (.scalar ⟨.i16, false, BitVec.ofNat 128 3⟩))).evalFrom a m =
    some (.array [.scalar ⟨.i8, false, BitVec.ofNat 128 3⟩, .scalar ⟨.i8, false, BitVec.ofNat 128 0⟩]) := by
  rw [ev_ib, ev_conc]; rfl

theorem holds (f : BitVec 128) (cm : CallerMemory)
    (hf : truncateBits .i8 f = f) (hCM : validCallerMemory cm = true) :
    SymTreeHoldsV2 P ⟨[.scalar ⟨.i8, false, f⟩], cm⟩
      (fun o => o = .returned ⟨.array (Spec.encodePrefix (.scalar ⟨.i8, false, f⟩)), cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree := by
  have hc : checkValV2 (.array [.scalar ⟨.i8, false, BitVec.ofNat 128 3⟩,
      .scalar ⟨.i8, false, BitVec.ofNat 128 0⟩]) (.array (.int .i8 false) 2) = true := by decide
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    all_goals simp only [symObligationHoldsV2From, Nat.zero_add, Nat.sub_self, hmem, @@TRS@@, ev_proj, ib]
    all_goals first
      | exact ⟨_, rfl, hc⟩
      | exact ⟨_, rfl, checkScalar .i8 f hf⟩
      | exact ⟨_, rfl, by decide⟩
      | (rw [SymValV2.evalFrom_array]
         simp only [evalSymValsV2From, List.foldr, List.map, Nat.zero_add, Nat.sub_self, hmem, @@TRS@@, ev_proj, ib]
         refine ⟨_, rfl, ?_⟩
         show (Nat.beq 7 7 && checkValUniformV2 _ _) = true
         simp only [checkValUniformV2, checkScalar .i8 f hf]
         rfl)
  · rw [SymValV2.evalInMem_array]
    simp only [evalSymValsV2From, List.foldr, List.map, Nat.zero_add, Nat.sub_self, hmem, @@TRS@@, ev_proj, ib]
    rfl
  · rfl
  · rfl
@@MAIN@@
end Encode
"""


def encode():
    post = """    | [s] =>
      SatisfiesPostV2 P q (fun o => o = .returned ⟨.array (Spec.encodePrefix s), q.callerMem⟩) ∧
        BehaviorV2 P q (.returned ⟨.array (Spec.encodePrefix s), q.callerMem⟩)"""
    return (ENCODE.replace("@@HEAD@@", tree_head(2)).replace("@@TRS@@", TRS)
            .replace("@@MAIN@@", one_arg_main(2, ".int .i8 false", post, "holds b cm hw hCM",
                                              "hR.2.2, hR.2.1")))


def prefix_ok():
    """`prefix_ok(&[u8; 7], u8) -> bool`: seven byte comparisons joined by `&`."""
    n = 7
    PS = scalars(n)
    args = "[.ptr p, .scalar ⟨.i8, false, f⟩]"
    bs = " ".join(f"b{i}" for i in range(n))
    hbs = "\n".join(f"    (hb{i} : truncateBits .i8 b{i} = b{i})" for i in range(n))
    # Comparison i: byte i against constant K_i, or (i = 6) against the strategy.
    xs = [f"Nat.beq b{i}.toNat (BitVec.ofNat 128 {k}).toNat" for i, k in enumerate(PREFIX_BYTES)]
    xs.append("Nat.beq b6.toNat f.toNat")
    R = f"({xs[0]})"
    for x in xs[1:]:
        R = f"({R} && ({x}))"
    lines = []
    lines.append(f"  have hload : (SymValV2.load .entry (SymValV2.arg 0) T7).evalFrom\n"
                 f"      {args} (entryMemoryWithCaller cm) = some (.array {PS}) := by\n"
                 f"    show (match readMemPtrV2 (entryMemoryWithCaller cm) T7 p with\n"
                 f"      | .ok v => some v | .error _ => none) = _\n"
                 f"    rw [hread]")
    for i in range(n):
        lines.append(f"  have hp{i} : (SymValV2.projIndex 7 {i} (SymValV2.load .entry (SymValV2.arg 0) T7)).evalFrom\n"
                     f"      {args} (entryMemoryWithCaller cm) = some (.scalar ⟨.i8, false, b{i}⟩) := by\n"
                     f"    rw [ev_proj, hload]; rfl")
    lines.append(f"  have ha1 : (SymValV2.arg 1).evalFrom {args} (entryMemoryWithCaller cm) =\n"
                 f"      some (.scalar ⟨.i8, false, f⟩) := rfl")
    for i, k in enumerate(PREFIX_BYTES):
        lines.append(f"  have he{i} := ev_bin _ _ .eq _ _ _ _ hp{i} (ev_conc _ _ (.scalar ⟨.i8, false, BitVec.ofNat 128 {k}⟩))\n"
                     f"  rw [cmp_eq .i8 b{i} _ hb{i} tr8_{k}] at he{i}")
    lines.append("  have he6 := ev_bin _ _ .eq _ _ _ _ hp6 ha1\n  rw [cmp_eq .i8 b6 f hb6 hf] at he6")
    lines.append("  have hc0 := he0")
    for i in range(1, n):
        lines.append(f"  have hc{i} := ev_bin _ _ .bitAnd _ _ _ _ hc{i-1} he{i}\n  rw [band] at hc{i}")
    for i in range(n):
        lines.append(f"  have h{i} := checkScalar .i8 b{i} hb{i}")
    lines.append("  have hfc := checkScalar .i8 f hf")
    hl = ", ".join(f"h{i}" for i in range(n))
    lines.append(f"  have hTc : checkValV2 (.array {PS}) T7 = true := by\n"
                 f"    show (Nat.beq 7 7 && checkValUniformV2 _ _) = true\n"
                 f"    simp only [checkValUniformV2, {hl}]\n    rfl")
    haves = "\n".join(lines)
    evs = ", ".join([f"hp{i}" for i in range(n)] + [f"he{i}" for i in range(n)] + [f"hc{i}" for i in range(1, n)])
    pvars = ", ".join(f"p{i}" for i in range(n))
    uvars = ", ".join(f"u{i}" for i in range(n))
    obt_b = "\n".join(f"      obtain ⟨b{i}, rfl, hb{i}⟩ := u{i}" for i in range(n))
    hb_args = " ".join(f"hb{i}" for i in range(n))
    beqs = ", ".join(f"beq_bits b{i} {k} (by decide)" for i, k in enumerate(PREFIX_BYTES))
    return f"""
namespace PrefixOk
{tree_head(3)}
/-- The value `prefix_ok` returns, as the conjunction of its seven comparisons. -/
noncomputable abbrev R ({bs} f : BitVec 128) : Bool := {R}

theorem holds (p : PtrVal) ({bs} f : BitVec 128) (cm : CallerMemory)
{hbs}
    (hf : truncateBits .i8 f = f) (hCM : validCallerMemory cm = true)
    (hread : readMemPtrV2 (entryMemoryWithCaller cm) T7 p = .ok (.array {PS})) :
    SymTreeHoldsV2 P ⟨{args}, cm⟩
      (fun o => o = .returned ⟨.bool (R {bs} f), cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree := by
{haves}
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    · exact ⟨_, _, _, rfl, rfl, hread⟩
    all_goals simp only [symObligationHoldsV2From, Nat.add_sub_cancel, Nat.zero_add, Nat.sub_self, hmem,
      {TRS}, hload, ha1, {evs}, Option.some.injEq, exists_eq_left', {hl}, hfc, hTc]
    all_goals first | rfl | exact ⟨_, rfl, rfl⟩
  · simp only [Nat.add_sub_cancel, Nat.zero_add, Nat.sub_self, hmem, {TRS}]
    exact hc6
  · rfl
  · rfl

theorem iff ({bs} f : BitVec 128) :
    R {bs} f = true ↔ {PS} = Spec.encodePrefix (.scalar ⟨.i8, false, f⟩) := by
  have m3 : Nat.mod 3 256 = 3 := by decide
  have d3 : Nat.div 3 256 = 0 := by decide
  simp only [R, Spec.encodePrefix, Spec.u8, m3, d3, Bool.and_eq_true, List.cons.injEq, Val.scalar.injEq,
    ScalarVal.mk.injEq, true_and, and_true, {beqs}, beq_bv b6 f, and_assoc]

theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_3 q) :
    WellFormedV2 P q ∧
    match q.args with
    | [.ptr pv, s] =>
      ∃ aid ps r, pv.allocId = some aid ∧
        loadIndirectV2 (entryMemoryWithCaller q.callerMem) T7 ⟨aid, pv.offsetBytes.toNat⟩ =
          .ok (some (.array ps)) ∧
        (r = true ↔ ps = Spec.encodePrefix s) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.bool r, q.callerMem⟩)
    | _ => False := by
  have hCM := hValid.1
  have hArgs := hValid.2.1
  have hRefs := hValid.2.2.1
  cases q with
  | mk args cm =>
    dsimp only at hCM hArgs hRefs
    change checkArgsMatchV2 args [.ref .shared T7, .int .i8 false] = true at hArgs
    change refsValidInMemList (entryMemoryWithCaller cm) [.ref .shared T7, .int .i8 false] args = true at hRefs
    match args, hArgs, hRefs with
    | [a0, a1], hArgs, hRefs =>
      change (checkValV2 a0 _ && (checkValV2 a1 _ && true)) = true at hArgs
      simp only [Bool.and_true, Bool.and_eq_true] at hArgs
      obtain ⟨c0, c1⟩ := hArgs
      obtain ⟨f, rfl, hf⟩ := scalar_inv .i8 a1 c1
      obtain ⟨p, rfl⟩ := ptr_inv_7 a0 c0
      have hRV : refValidInMem (entryMemoryWithCaller cm) .shared T7 (.ptr p) = .ok () := by
        change (refsValidInMem (entryMemoryWithCaller cm) (.ref .shared T7) (.ptr p) &&
          (refsValidInMem (entryMemoryWithCaller cm) (.int .i8 false) (.scalar ⟨.i8, false, f⟩) && true)) = true at hRefs
        simp only [Bool.and_true, Bool.and_eq_true] at hRefs
        have h1 := hRefs.1
        change (match refValidInMem (entryMemoryWithCaller cm) .shared T7 (.ptr p) with
          | .ok () => true | .error _ => false) = true at h1
        cases hr : refValidInMem (entryMemoryWithCaller cm) .shared T7 (.ptr p) with
        | ok u => cases u; rfl
        | error k => rw [hr] at h1; cases h1
      obtain ⟨aid, bs, v, hA, hLoad, hRead, hDec⟩ := read_of_valid_7 _ p hRV
      obtain ⟨{pvars}, rfl, {uvars}⟩ := dec_T7 _ bs v hDec
{obt_b}
      have hH := holds p {bs} f cm {hb_args} hf hCM hRead
      have hR := symExecV2_exact_of_tree (p := Captured.program) (defId := 3) (body := Captured.body_3)
        (q := ⟨{args}, cm⟩) (cuts := SymCutConfigV2.empty) (fuel := 400)
        (onCutBlock := fun _ _ _ => False) (onCutCall := fun _ _ _ _ _ _ => False)
        rfl rfl hValid rfl
        (fun k hk => match k, hk with
          | 0, _ => ⟨_, rfl⟩
          | 1, _ => ⟨_, rfl⟩
          | k + 2, hk => absurd hk (by show ¬ (k + 2 < 2); omega))
        tree_eq (fun _ _ _ h => h.elim) (fun _ _ _ _ _ _ h => h.elim) hH
      exact ⟨hR.1, aid, _, _, hA, hLoad, iff {bs} f, hR.2.2, hR.2.1⟩
    | [], h, _ => exact absurd h (by decide)
    | [a0], h, _ =>
      change (checkValV2 a0 _ && false) = true at h
      rw [Bool.and_false] at h; exact nomatch h
    | a0 :: a1 :: a2 :: rest, h, _ =>
      change (checkValV2 a0 _ && (checkValV2 a1 _ && false)) = true at h
      rw [Bool.and_false, Bool.and_false] at h; exact nomatch h

/-- Round trip: when the seven bytes behind the reference are what
`encode_prefix(s)` returns, `prefix_ok(&them, s)` returns `true`. This is a
consequence of the two specifications, checked here but not part of the
claim Anneal reports. -/
theorem roundtrip (q : Query) (hValid : ValidEntryArgsV2 Captured.body_3 q) (pv : PtrVal) (s : Val)
    (hq : q.args = [.ptr pv, s]) (aid : Nat) (hA : pv.allocId = some aid)
    (hMem : loadIndirectV2 (entryMemoryWithCaller q.callerMem) T7 ⟨aid, pv.offsetBytes.toNat⟩ =
      .ok (some (.array (Spec.encodePrefix s)))) :
    BehaviorV2 P q (.returned ⟨.bool true, q.callerMem⟩) := by
  have hm := (main q hValid).2
  rw [hq] at hm
  obtain ⟨aid', ps, r, hA', hL, hiff, _, hB⟩ := hm
  rw [hA] at hA'
  cases hA'
  rw [hMem] at hL
  cases hL
  rw [hiff.mpr rfl] at hB
  exact hB

end PrefixOk
"""


FIELD = r"""
namespace FieldFits
@@HEAD@@
/-- The value `field_fits` returns: `pos + 4 + len <= data_len`, with each
sum as the semantics computes it in `u128`. -/
noncomputable abbrev R (a l d : BitVec 128) : Bool :=
  Nat.ble (BitVec.ofNat 128 ((BitVec.ofNat 128 (a.toNat + (BitVec.ofNat 128 4).toNat)).toNat + l.toNat)).toNat d.toNat

theorem holds (a l d : BitVec 128) (cm : CallerMemory)
    (ha : truncateBits .isize a = a) (hl : truncateBits .i32 l = l) (hd : truncateBits .isize d = d)
    (hCM : validCallerMemory cm = true) :
    SymTreeHoldsV2 P ⟨[.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩], cm⟩
      (fun o => o = .returned ⟨.bool (R a l d), cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree := by
  have la : a.toNat < 2 ^ 64 := tb_lt .isize a ha
  have ll : l.toNat < 2 ^ 32 := tb_lt .i32 l hl
  have h4 : (BitVec.ofNat 128 4).toNat = 4 := by decide
  have ca : (SymValV2.intCast (.int .i128 false) (SymValV2.arg 0)).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.i128, false, a⟩) := by
    rw [SymValV2.evalFrom_intCast]; exact cast128 .isize a ha
  have cl : (SymValV2.intCast (.int .i128 false) (SymValV2.arg 1)).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.i128, false, l⟩) := by
    rw [SymValV2.evalFrom_intCast]; exact cast128 .i32 l hl
  have cd : (SymValV2.intCast (.int .i128 false) (SymValV2.arg 2)).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.i128, false, d⟩) := by
    rw [SymValV2.evalFrom_intCast]; exact cast128 .isize d hd
  have e0 : (SymValV2.arg 0).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.isize, false, a⟩) := rfl
  have e1 : (SymValV2.arg 1).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.i32, false, l⟩) := rfl
  have e2 : (SymValV2.arg 2).evalFrom
      [.scalar ⟨.isize, false, a⟩, .scalar ⟨.i32, false, l⟩, .scalar ⟨.isize, false, d⟩]
      (entryMemoryWithCaller cm) = some (.scalar ⟨.isize, false, d⟩) := rfl
  have s1 := ev_bin _ _ .add _ _ _ _ ca (ev_conc _ _ (.scalar ⟨.i128, false, BitVec.ofNat 128 4⟩))
  rw [add128 a _ (by rw [h4]; omega)] at s1
  have s2 := ev_bin _ _ .add _ _ _ _ s1 cl
  rw [add128 _ l (by rw [BitVec.toNat_ofNat, h4, Nat.mod_eq_of_lt (by omega)]; omega)] at s2
  have s3 := ev_bin _ _ .le _ _ _ _ s2 cd
  rw [cmp_le .i128 _ d (tb128 _) (tb128 d)] at s3
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    all_goals simp only [symObligationHoldsV2From, Nat.zero_add, Nat.sub_self, Nat.add_sub_cancel, tb128,
      e0, e1, e2, ca, cl, cd, s1, s2, s3, Option.some.injEq, exists_eq_left',
      checkScalar .isize a ha, checkScalar .i32 l hl, checkScalar .isize d hd]
    all_goals first
      | exact checkScalar .i128 _ (tb128 _)
      | exact (rfl : checkValV2 (.bool _) .bool = true)
  · simp only [Nat.zero_add, Nat.sub_self, Nat.add_sub_cancel, hmem, tb128]
    exact s3
  · rfl
  · rfl

theorem iff (a l d : BitVec 128) (la : a.toNat < 2 ^ 64) (ll : l.toNat < 2 ^ 32) :
    R a l d = true ↔ a.toNat + 4 + l.toNat ≤ d.toNat := by
  have h4 : (BitVec.ofNat 128 4).toNat = 4 := by decide
  simp only [R, Nat.ble_eq, BitVec.toNat_ofNat, h4]
  rw [Nat.mod_eq_of_lt (by omega : a.toNat + 4 < 2 ^ 128),
    Nat.mod_eq_of_lt (by omega : a.toNat + 4 + l.toNat < 2 ^ 128)]

theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_5 q) :
    WellFormedV2 P q ∧
    match q.args with
    | [.scalar pos, .scalar len, .scalar dataLen] =>
      ∃ r, (r = true ↔ pos.bits.toNat + 4 + len.bits.toNat ≤ dataLen.bits.toNat) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.bool r, q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.bool r, q.callerMem⟩)
    | _ => False := by
  have hCM := hValid.1
  have hArgs := hValid.2.1
  cases q with
  | mk args cm =>
    dsimp only at hCM hArgs
    change checkArgsMatchV2 args [.int .isize false, .int .i32 false, .int .isize false] = true at hArgs
    match args, hArgs with
    | [a0, a1, a2], hArgs =>
      change (checkValV2 a0 _ && (checkValV2 a1 _ && (checkValV2 a2 _ && true))) = true at hArgs
      simp only [Bool.and_true, Bool.and_eq_true] at hArgs
      obtain ⟨c0, c1, c2⟩ := hArgs
      obtain ⟨a, rfl, ha⟩ := scalar_inv .isize a0 c0
      obtain ⟨l, rfl, hl⟩ := scalar_inv .i32 a1 c1
      obtain ⟨d, rfl, hd⟩ := scalar_inv .isize a2 c2
      have hH := holds a l d cm ha hl hd hCM
      have hR := symExecV2_exact_of_tree (p := Captured.program) (defId := 5) (body := Captured.body_5)
        (q := ⟨_, cm⟩) (cuts := SymCutConfigV2.empty) (fuel := 400)
        (onCutBlock := fun _ _ _ => False) (onCutCall := fun _ _ _ _ _ _ => False)
        rfl rfl hValid rfl
        (fun k hk => match k, hk with
          | 0, _ => ⟨_, rfl⟩
          | 1, _ => ⟨_, rfl⟩
          | 2, _ => ⟨_, rfl⟩
          | k + 3, hk => absurd hk (by show ¬ (k + 3 < 3); omega))
        tree_eq (fun _ _ _ h => h.elim) (fun _ _ _ _ _ _ h => h.elim) hH
      exact ⟨hR.1, _, iff a l d (tb_lt .isize a ha) (tb_lt .i32 l hl), hR.2.2, hR.2.1⟩
    | [], h => exact absurd h (by decide)
    | [a0], h =>
      change (checkValV2 a0 _ && false) = true at h
      rw [Bool.and_false] at h; exact nomatch h
    | [a0, a1], h =>
      change (checkValV2 a0 _ && (checkValV2 a1 _ && false)) = true at h
      rw [Bool.and_false, Bool.and_false] at h; exact nomatch h
    | a0 :: a1 :: a2 :: a3 :: rest, h =>
      change (checkValV2 a0 _ && (checkValV2 a1 _ && (checkValV2 a2 _ && false))) = true at h
      rw [Bool.and_false, Bool.and_false, Bool.and_false] at h; exact nomatch h

end FieldFits
"""


def field_fits():
    return FIELD.replace("@@HEAD@@", tree_head(5))


U32LE = r"""
namespace U32FromLe
@@HEAD@@
theorem holds (p : PtrVal) (b0 b1 b2 b3 : BitVec 128) (cm : CallerMemory)
    (hb0 : truncateBits .i8 b0 = b0) (hb1 : truncateBits .i8 b1 = b1)
    (hb2 : truncateBits .i8 b2 = b2) (hb3 : truncateBits .i8 b3 = b3)
    (hCM : validCallerMemory cm = true)
    (hread : readMemPtrV2 (entryMemoryWithCaller cm) T4 p = .ok (.array
      [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩, .scalar ⟨.i8, false, b2⟩, .scalar ⟨.i8, false, b3⟩])) :
    SymTreeHoldsV2 P ⟨[.ptr p], cm⟩
      (fun o => o = .returned ⟨.scalar ⟨.i32, false, BitVec.ofNat 128
        (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩, cm⟩)
      (fun _ _ _ => False) (fun _ _ _ _ _ _ => False) tree := by
  have hload : (SymValV2.load .entry (SymValV2.arg 0) T4).evalFrom [.ptr p] (entryMemoryWithCaller cm) =
      some (.array [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩, .scalar ⟨.i8, false, b2⟩,
        .scalar ⟨.i8, false, b3⟩]) := by
    show (match readMemPtrV2 (entryMemoryWithCaller cm) T4 p with
      | .ok v => some v | .error _ => none) = _
    rw [hread]
  have hv : (SymValV2.intFromBytes .little .i32 false (SymValV2.load .entry (SymValV2.arg 0) T4)).evalFrom
      [.ptr p] (entryMemoryWithCaller cm) = some (.scalar ⟨.i32, false, BitVec.ofNat 128
        (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩) := by
    rw [SymValV2.evalFrom_intFromBytes, hload]; exact fromLe b0 b1 b2 b3 hb0 hb1 hb2 hb3
  have hlt : (BitVec.ofNat 128 (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)).toNat <
      2 ^ IntWidth.bitWidth .i32 := by
    have := u8_lt b0 hb0; have := u8_lt b1 hb1; have := u8_lt b2 hb2; have := u8_lt b3 hb3
    rw [BitVec.toNat_ofNat]
    show _ % 2 ^ 128 < 2 ^ 32
    rw [Nat.mod_eq_of_lt (by omega)]
    omega
  have hTc : checkValV2 (.array [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩, .scalar ⟨.i8, false, b2⟩,
      .scalar ⟨.i8, false, b3⟩]) T4 = true := by
    show (Nat.beq 4 4 && checkValUniformV2 _ _) = true
    simp only [checkValUniformV2, checkScalar .i8 b0 hb0, checkScalar .i8 b1 hb1, checkScalar .i8 b2 hb2,
      checkScalar .i8 b3 hb3]
    rfl
  show SymTreeHoldsV2 P _ _ _ _ (.ret _ _ _ .entry)
  refine SymTreeHoldsV2.ret_entry ?_ hCM ?_ ?_ ?_ rfl
  · repeat' (first | exact True.intro | apply And.intro)
    · exact ⟨_, _, _, rfl, rfl, hread⟩
    all_goals simp only [symObligationHoldsV2From, Nat.zero_add, Nat.sub_self, hmem, hload, hv,
      Option.some.injEq, exists_eq_left', hTc]
    all_goals first | rfl | exact checkScalar .i32 _ (tb_of_lt .i32 _ hlt)
  · simp only [Nat.zero_add, Nat.sub_self, hmem]
    exact hv
  · rfl
  · rfl

theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_6 q) :
    WellFormedV2 P q ∧
    match q.args with
    | [.ptr pv] =>
      ∃ aid b0 b1 b2 b3, pv.allocId = some aid ∧
        loadIndirectV2 (entryMemoryWithCaller q.callerMem) T4 ⟨aid, pv.offsetBytes.toNat⟩ =
          .ok (some (.array [.scalar ⟨.i8, false, b0⟩, .scalar ⟨.i8, false, b1⟩,
            .scalar ⟨.i8, false, b2⟩, .scalar ⟨.i8, false, b3⟩])) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.scalar ⟨.i32, false, BitVec.ofNat 128
          (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩, q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.scalar ⟨.i32, false, BitVec.ofNat 128
            (b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat)⟩, q.callerMem⟩)
    | _ => False := by
  have hCM := hValid.1
  have hArgs := hValid.2.1
  have hRefs := hValid.2.2.1
  cases q with
  | mk args cm =>
    dsimp only at hCM hArgs hRefs
    change checkArgsMatchV2 args [.ref .shared T4] = true at hArgs
    change refsValidInMemList (entryMemoryWithCaller cm) [.ref .shared T4] args = true at hRefs
    match args, hArgs, hRefs with
    | [a0], hArgs, hRefs =>
      change (checkValV2 a0 _ && true) = true at hArgs
      rw [Bool.and_true] at hArgs
      obtain ⟨p, rfl⟩ := ptr_inv_4 a0 hArgs
      have hRV : refValidInMem (entryMemoryWithCaller cm) .shared T4 (.ptr p) = .ok () := by
        change (refsValidInMem (entryMemoryWithCaller cm) (.ref .shared T4) (.ptr p) && true) = true at hRefs
        rw [Bool.and_true] at hRefs
        change (match refValidInMem (entryMemoryWithCaller cm) .shared T4 (.ptr p) with
          | .ok () => true | .error _ => false) = true at hRefs
        cases hr : refValidInMem (entryMemoryWithCaller cm) .shared T4 (.ptr p) with
        | ok u => cases u; rfl
        | error k => rw [hr] at hRefs; cases hRefs
      obtain ⟨aid, bs, v, hA, hLoad, hRead, hDec⟩ := read_of_valid_4 _ p hRV
      obtain ⟨p0, p1, p2, p3, rfl, u0, u1, u2, u3⟩ := dec_T4 _ bs v hDec
      obtain ⟨b0, rfl, hb0⟩ := u0
      obtain ⟨b1, rfl, hb1⟩ := u1
      obtain ⟨b2, rfl, hb2⟩ := u2
      obtain ⟨b3, rfl, hb3⟩ := u3
      have hH := holds p b0 b1 b2 b3 cm hb0 hb1 hb2 hb3 hCM hRead
      have hR := symExecV2_exact_of_tree (p := Captured.program) (defId := 6) (body := Captured.body_6)
        (q := ⟨[.ptr p], cm⟩) (cuts := SymCutConfigV2.empty) (fuel := 400)
        (onCutBlock := fun _ _ _ => False) (onCutCall := fun _ _ _ _ _ _ => False)
        rfl rfl hValid rfl
        (fun k hk => match k, hk with
          | 0, _ => ⟨_, rfl⟩
          | k + 1, hk => absurd hk (by show ¬ (k + 1 < 1); omega))
        tree_eq (fun _ _ _ h => h.elim) (fun _ _ _ _ _ _ h => h.elim) hH
      exact ⟨hR.1, aid, _, _, _, _, hA, hLoad, hR.2.2, hR.2.1⟩
    | [], h, _ => exact absurd h (by decide)
    | a0 :: a1 :: rest, h, _ =>
      change (checkValV2 a0 _ && false) = true at h
      rw [Bool.and_false] at h; exact nomatch h

end U32FromLe
"""


def u32_from_le():
    return U32LE.replace("@@HEAD@@", tree_head(6))


# Facts linking the spec's byte lists to the hand-written model, used by the
# nonce and AAD proofs (which state their result both ways).
BRIDGE_PRE = r"""
namespace Bridge

theorem bytes_u8 (b : BitVec 128) : Spec.u8 b.toNat = .scalar ⟨.i8, false, b⟩ := by
  unfold Spec.u8; rw [ofNat_toNat]

theorem beBytes_model (n : Nat) : Spec.beBytes n = Spec.bytes (NkctV3.u32ToBeBytes n) := rfl

end Bridge
"""

HEADER = """-- Generated by gen_proof.py; edit the generator, not this file.
module
prelude
import Init.Data.Bool
import Init.Data.BitVec.Lemmas
import Init.Data.BitVec.Bootstrap
import Init.Data.Nat.Lemmas
import Init.Data.UInt.Lemmas
import Init.Data.Int.Lemmas
import Init.Omega
import Init.Data.List.Lemmas
import Spec
import Model
public import Expected
import Anneal.MirWp.Scalars
import Anneal.MirSymExec.V2.Soundness
import Anneal.MirSymExec.V2.Exec

namespace Proof
open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec.V2
open Spec (T4 T7 T8 T16)
set_option maxRecDepth 100000

"""

def unique(name, idx, n, flag):
    """For two valid calls returning the same value: the inputs were equal."""
    a1 = "[.ptr pv1, .scalar c1, .scalar f1]" if flag else "[.ptr pv1, .scalar c1]"
    a2 = "[.ptr pv2, .scalar c2, .scalar f2]" if flag else "[.ptr pv2, .scalar c2]"
    concl = "ps1 = ps2 ∧ c1.bits = c2.bits" + (" ∧ f1.bits = f2.bits" if flag else "")
    names = "pv1 c1 f1 pv2 c2 f2" if flag else "pv1 c1 pv2 c2"
    fb = ", hf1" if flag else ""
    fb2 = ", hf2" if flag else ""
    if flag:
        core = """    obtain ⟨hs, hc, hf⟩ := NkctV3.buildAad_injective hl1 hl2 hc1 hc2 hv
    subst hs
    exact ⟨hL1'.symm.trans hL2', BitVec.eq_of_toNat_eq hc, BitVec.eq_of_toNat_eq hf⟩"""
        lt = """(all_app (all_app hb1 (u32_lt _)) (by
      intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx; rw [hx]; exact hf1))"""
        lt2 = lt.replace("hb1","hb2").replace("hf1","hf2")
    else:
        core = """    obtain ⟨hs, hbe⟩ := List.append_inj hv (hl1.trans hl2.symm)
    subst hs
    exact ⟨hL1'.symm.trans hL2', BitVec.eq_of_toNat_eq (NkctV3.u32ToBeBytes_injective hc1 hc2 hbe)⟩"""
        lt = "(all_app hb1 (u32_lt _))"
        lt2 = "(all_app hb2 (u32_lt _))"
    return f"""
theorem {name.lower()}_unique (q1 q2 : Query) (h1 : ValidEntryArgsV2 Captured.body_{idx} q1)
    (h2 : ValidEntryArgsV2 Captured.body_{idx} q2) :
    match q1.args, q2.args with
    | {a1}, {a2} =>
      ∀ a1 a2 ps1 ps2 v m1 m2, pv1.allocId = some a1 → pv2.allocId = some a2 →
        loadIndirectV2 (entryMemoryWithCaller q1.callerMem) T{n} ⟨a1, pv1.offsetBytes.toNat⟩ =
          .ok (some (.array ps1)) →
        loadIndirectV2 (entryMemoryWithCaller q2.callerMem) T{n} ⟨a2, pv2.offsetBytes.toNat⟩ =
          .ok (some (.array ps2)) →
        BehaviorV2 (entryProgForBody Captured.program {idx}) q1 (.returned ⟨v, m1⟩) →
        BehaviorV2 (entryProgForBody Captured.program {idx}) q2 (.returned ⟨v, m2⟩) →
        {concl}
    | _, _ => True := by
  have k1 := ({name}.main q1 h1).2.2
  have k2 := ({name}.main q2 h2).2.2
  rcases q1 with ⟨args1, cm1⟩
  rcases q2 with ⟨args2, cm2⟩
  dsimp only at k1 k2 ⊢
  split
  · rename_i {names}
    obtain ⟨aid1, xs1, hA1, hl1, hb1, hc1{fb}, hL1, hS1⟩ := k1
    obtain ⟨aid2, xs2, hA2, hl2, hb2, hc2{fb2}, hL2, hS2⟩ := k2
    intro a1 a2 ps1 ps2 v m1 m2 hA1' hA2' hL1' hL2' hB1 hB2
    rw [hA1] at hA1'; cases hA1'
    rw [hA2] at hA2'; cases hA2'
    rw [hL1] at hL1'; rw [hL2] at hL2'
    simp only [Except.ok.injEq, Option.some.injEq, Val.array.injEq] at hL1' hL2'
    have e1 := hS1.2 _ hB1
    have e2 := hS2.2 _ hB2
    injection e1 with e1; injection e1 with ev1 _
    injection e2 with e2; injection e2 with ev2 _
    have hv := ev1.symm.trans ev2
    injection hv with hv
    have hv := bytes_inj {lt} {lt2} hv
{core}
  · trivial
"""


BRIDGE_POST = r"""
namespace Bridge

def val8 : Val → Nat
  | .scalar s => s.bits.toNat
  | _ => 0

theorem val8_u8 (x : Nat) (h : x < 256) : val8 (Spec.u8 x) = x := by
  show (BitVec.ofNat 128 x).toNat = x
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (Nat.lt_trans h (by decide))

theorem unbytes (xs : List Nat) (h : ∀ x ∈ xs, x < 256) : (Spec.bytes xs).map val8 = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    show val8 (Spec.u8 x) :: (Spec.bytes xs).map val8 = x :: xs
    rw [val8_u8 x (h x (List.mem_cons_self ..)), ih (fun y hy => h y (List.mem_cons_of_mem _ hy))]

theorem bytes_inj {xs ys : List Nat} (hx : ∀ x ∈ xs, x < 256) (hy : ∀ y ∈ ys, y < 256)
    (h : Spec.bytes xs = Spec.bytes ys) : xs = ys := by
  rw [← unbytes xs hx, ← unbytes ys hy, h]

theorem u32_lt (n : Nat) : ∀ x ∈ NkctV3.u32ToBeBytes n, x < 256 := by
  intro x hx
  simp only [NkctV3.u32ToBeBytes, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl | rfl <;> exact Nat.mod_lt _ (by decide)

theorem all_app {a b : List Nat} (ha : ∀ x ∈ a, x < 256) (hb : ∀ x ∈ b, x < 256) :
    ∀ x ∈ a ++ b, x < 256 := by
  intro x hx
  rcases List.mem_append.mp hx with h | h
  · exact ha x h
  · exact hb x h

theorem vcs_iff (n : Nat) :
    NkctV3.validateChunkSize n = true ↔ (0 < n ∧ n ≤ 64 * 1024 * 1024) := by
  unfold NkctV3.validateChunkSize NkctV3.V3_MAX_CHUNK_SIZE
  simp only [Bool.and_eq_true, decide_eq_true_eq]

theorem chunk_model (q : Query) (hValid : ValidEntryArgsV2 Captured.body_4 q) :
    match q.args with
    | [.scalar n] =>
      SatisfiesPostV2 (entryProgForBody Captured.program 4) q
        (fun o => o = .returned ⟨.bool (NkctV3.validateChunkSize n.bits.toNat), q.callerMem⟩)
    | _ => False := by
  have k := (Chunk.main q hValid).2
  rcases q with ⟨args, cm⟩
  dsimp only at k ⊢
  split
  · rename_i n
    obtain ⟨r, hr, hS, _⟩ := k
    have hEq : r = NkctV3.validateChunkSize n.bits.toNat :=
      Bool.eq_iff_iff.mpr (hr.trans (vcs_iff _).symm)
    subst hEq
    exact hS
  · rename_i hne
    split at k
    · exact absurd rfl (hne _)
    · exact k.elim
""" + unique("Nonce", 0, 8, False) + unique("Aad", 1, 16, True) + r"""
end Bridge
"""


FOOTER = """
public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    match defId, hFound with
    | 0, hFound =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (Nonce.main q hValid).1⟩
    | 1, hFound =>
      have hEq : Captured.body_1 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (Aad.main q hValid).1⟩
    | 2, hFound =>
      have hEq : Captured.body_2 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (Encode.main q hValid).1⟩
    | 3, hFound =>
      have hEq : Captured.body_3 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (PrefixOk.main q hValid).1⟩
    | 4, hFound =>
      have hEq : Captured.body_4 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (Chunk.main q hValid).1⟩
    | 5, hFound =>
      have hEq : Captured.body_5 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (FieldFits.main q hValid).1⟩
    | 6, hFound =>
      have hEq : Captured.body_6 = body := Option.some.inj hFound
      subst hEq
      exact ⟨hFound, rfl, fun q hValid _ => (U32FromLe.main q hValid).1⟩
    | _ + 7, hFound => cases hFound
  · exact ⟨fun q hValid => (Nonce.main q hValid).2.1, fun q hValid => (Aad.main q hValid).2.1,
      fun q hValid => (Encode.main q hValid).2, fun q hValid => (PrefixOk.main q hValid).2,
      fun q hValid => (Chunk.main q hValid).2, fun q hValid => (FieldFits.main q hValid).2,
      fun q hValid => (U32FromLe.main q hValid).2,
      fun q hValid => (Nonce.main q hValid).2.2, fun q hValid => (Aad.main q hValid).2.2,
      Bridge.chunk_model, Bridge.nonce_unique, Bridge.aad_unique⟩

end Proof
"""

if __name__ == "__main__":
    print(HEADER + COMMON + SCALAR + WIDTH + consts()
          + dec_t(4) + dec_t(7) + dec_t(8) + dec_t(16)
          + read_of_valid(4) + read_of_valid(7) + read_of_valid(8) + read_of_valid(16)
          + BRIDGE_PRE + body("Nonce", 0, 8, False) + body("Aad", 1, 16, True)
          + encode() + prefix_ok() + chunk() + field_fits() + u32_from_le() + BRIDGE_POST + FOOTER, end="")
