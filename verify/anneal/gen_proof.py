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


HEADER = """-- Generated by gen_proof.py; edit the generator, not this file.
module
prelude
import Init.Data.Bool
import Init.Data.BitVec.Lemmas
import Init.Data.BitVec.Bootstrap
import Init.Data.Nat.Lemmas
import Init.Data.UInt.Lemmas
import Init.Omega
import Spec
public import Expected
import Anneal.MirWp.Scalars
import Anneal.MirSymExec.V2.Soundness
import Anneal.MirSymExec.V2.Exec

namespace Proof
open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.MirSymExec.V2
open Spec (T8 T16)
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
    | _ + 2, hFound => cases hFound
  · exact ⟨fun q hValid => (Nonce.main q hValid).2, fun q hValid => (Aad.main q hValid).2⟩

end Proof
"""

if __name__ == "__main__":
    print(HEADER + COMMON + dec_t(8) + dec_t(16) + read_of_valid(8) + read_of_valid(16)
          + body("Nonce", 0, 8, False) + body("Aad", 1, 16, True) + FOOTER, end="")
