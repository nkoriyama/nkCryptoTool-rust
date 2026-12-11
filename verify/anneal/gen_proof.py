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
    match q.args with
    | {match_args} =>
      ∃ aid ps, pv.allocId = some aid ∧
        loadIndirectV2 (entryMemoryWithCaller q.callerMem) T{n} ⟨aid, pv.offsetBytes.toNat⟩ =
          .ok (some (.array ps)) ∧
        SatisfiesPostV2 P q (fun o => o = .returned ⟨.array ({spec_ret}), q.callerMem⟩) ∧
          BehaviorV2 P q (.returned ⟨.array ({spec_ret}), q.callerMem⟩)
    | _ => False := by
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
      exact ⟨hR.1, aid, _, hA, hLoad, hR.2.2, hR.2.1⟩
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
import Spec
public import Expected
import Anneal.MirWp.Scalars
import Anneal.MirSymExec.V2.Soundness
import Anneal.MirSymExec.V2.Exec

namespace Proof
open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec.V2
open Spec (T7 T8 T16)
set_option maxRecDepth 100000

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
    | _ + 5, hFound => cases hFound
  · exact ⟨fun q hValid => (Nonce.main q hValid).2, fun q hValid => (Aad.main q hValid).2,
      fun q hValid => (Encode.main q hValid).2, fun q hValid => (PrefixOk.main q hValid).2,
      fun q hValid => (Chunk.main q hValid).2⟩

end Proof
"""

if __name__ == "__main__":
    print(HEADER + COMMON + SCALAR + consts()
          + dec_t(7) + dec_t(8) + dec_t(16) + read_of_valid(7) + read_of_valid(8) + read_of_valid(16)
          + body("Nonce", 0, 8, False) + body("Aad", 1, 16, True)
          + encode() + prefix_ok() + chunk() + FOOTER, end="")
