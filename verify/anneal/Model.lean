/-
  Ported from scratch/nkct_v3_proof.lean for the Anneal toolchain: the same
  definitions and theorems, as a `module` with targeted `Init.*` imports
  (Anneal refuses a monolithic `import Init`). Two `simp` calls that relied
  on the full default simp set are spelled out, and the `#print axioms`
  commands are dropped. The functions the Rust code is compared with
  (validateChunkSize, u32ToBeBytes, buildNonce, buildAad and their
  constants) live in ModelCore.lean, because Anneal's specification modules
  may hold definitions only; the rest of the model, theorems included, is
  here, unchanged.
-/
module
prelude
public import Init.Omega
public import Init.Data.List.Lemmas
public import Init.Data.Nat.Lemmas
public import Init.Data.Bool
public import Init.Tactics
public import Init.Data.Option.Lemmas
public import Init.ByCases
public import Init.PropLemmas
public import Init.Data.List.Sublist
public import Init.Data.List.TakeDrop
public import Init.Data.List.Nat.TakeDrop
public import ModelCore

@[expose] public section

/-
  NKCT v3 ChunkedAead Formal Specification & Proof Prototype (Lean 4)

  References:
    - SPEC.md §16.3–§16.6 (v3 ChunkedAead, Integrity Detection Matrix, Two-Pass Decrypt)
    - src/strategy/streaming_aead.rs (validate_chunk_size, build_nonce, build_aad)
    - src/strategy/hybrid.rs (hybrid_v3_encrypt_chunk / hybrid_v3_decrypt_chunk)
    - src/processor.rs (Two-Pass decrypt loop)

  Scope / modelling choices:
    - AEAD is abstract (`Aead`), with a symbolic integrity assumption
      (`replay_bound`); results are Dolev-Yao, not computational.
    - Nonce uniqueness is per file under a fixed 8-byte prefix.  Across files
      it rests on per-file keys / prefixes, which are out of scope here.
    - Byte-level framing (chunk_size, short-chunk and tag-length checks) is
      abstracted: the decrypt loop receives the already-split wire chunks.
    - The two passes of the decrypt are assumed to read identical input.
    - Header tampering is out of scope: decryption uses the same key `k`,
      nonce prefix `p` and session id `sid` as encryption.  The attacker
      controls only the sequence of wire chunks, not the header fields
      (session id, prefix, chunk_size) nor the key derivation.
    - Only the file format path (processor.rs) is modelled.  The P2P file
      transfer path (src/network/mod.rs, ~L840-850) takes the chunk flag from
      the first byte of each received frame rather than from the chunk's
      position, so its truncation detection rests on a different mechanism
      and the theorems below do not cover it.

  Correspondence notes (where the model is pinned to the code's behaviour):
    - Counter: `checked_add(1)?` runs *after* the AEAD call, so the chunk at
      counter u32::MAX is sealed/opened and then dropped with CounterOverflow.
      The model emits a chunk at counter c iff c + 1 < 2^32.
    - Finality is not a strategy state: `encrypt_chunk_v3` /
      `decrypt_chunk_v3_into` accept further calls after a FINAL chunk.  It is
      the processor loops that stop (encrypt: `is_final = nxt_len == 0` then
      break; decrypt: `is_final_chunk = bytes_remaining == 0`, then
      `!final_seen` -> TruncationDetected).  The model therefore states
      finality about `encLoop` / `decLoop`, not about a per-step state.
    - Lengths: `build_nonce` / `build_aad` take `&[u8]` and `assert_eq!` the
      length.  Here the 16-byte session id is a hypothesis (`sid.length = 16`);
      the prefix length is not needed for any theorem below.
-/

namespace NkctV3

-- ============================================================
-- 1. Constants & Chunk Size Validation (streaming_aead.rs)
-- ============================================================
-- (defined in ModelCore.lean)

/-- Spec 1: Any validated chunk size satisfies 1 ≤ n ≤ 64 MiB and
    its wire length (n + 16-byte AEAD tag) never overflows u32. -/
theorem validateChunkSize_bounds (n : Nat) (h : validateChunkSize n = true) :
    1 ≤ n ∧ n ≤ V3_MAX_CHUNK_SIZE ∧ n + V3_TAG_LEN < U32_BOUND := by
  unfold validateChunkSize at h
  unfold V3_MAX_CHUNK_SIZE at h ⊢
  unfold V3_TAG_LEN U32_BOUND
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  omega

-- ============================================================
-- 2. 4-byte Big-Endian Counter Encoding (counter.to_be_bytes())
-- ============================================================
-- (defined in ModelCore.lean)

theorem u32ToBeBytes_length (n : Nat) : (u32ToBeBytes n).length = 4 := by
  rfl

theorem u32ToBeBytes_injective {a b : Nat}
    (ha : a < U32_BOUND) (hb : b < U32_BOUND)
    (heq : u32ToBeBytes a = u32ToBeBytes b) : a = b := by
  simp [u32ToBeBytes, U32_BOUND] at ha hb heq
  rcases heq with ⟨h0, h1, h2, h3⟩
  omega

-- ============================================================
-- 3. Nonce & AAD Injectivity (build_nonce / build_aad)
-- ============================================================
-- (defined in ModelCore.lean)

/-- Spec 2: Under a fixed 8-byte prefix, distinct u32 counters always
    yield distinct 12-byte nonces (no nonce collision within a file). -/
theorem buildNonce_injective {p : List Nat} {c1 c2 : Nat}
    (hc1 : c1 < U32_BOUND) (hc2 : c2 < U32_BOUND)
    (heq : buildNonce p c1 = buildNonce p c2) : c1 = c2 := by
  unfold buildNonce at heq
  have hbe : u32ToBeBytes c1 = u32ToBeBytes c2 := List.append_cancel_left heq
  exact u32ToBeBytes_injective hc1 hc2 hbe

/-- Spec 3 (SPEC §16.4 Integrity Detection Matrix):
    AAD = SID(16B) || counter(4B BE) || flags(1B) is injective.
    Cross-file mix-and-match, chunk reordering, or FINAL-flag forgery
    must produce a distinct AAD. -/
theorem buildAad_injective
    {sid1 sid2 : List Nat} (hs1 : sid1.length = 16) (hs2 : sid2.length = 16)
    {c1 c2 : Nat} (hc1 : c1 < U32_BOUND) (hc2 : c2 < U32_BOUND)
    {f1 f2 : Nat}
    (heq : buildAad sid1 c1 f1 = buildAad sid2 c2 f2) :
    sid1 = sid2 ∧ c1 = c2 ∧ f1 = f2 := by
  unfold buildAad at heq
  have hpre_len : (sid1 ++ u32ToBeBytes c1).length = (sid2 ++ u32ToBeBytes c2).length := by
    simp [hs1, hs2, u32ToBeBytes_length]
  have ⟨hpre, hflag⟩ := List.append_inj heq hpre_len
  have ⟨hsid, hbe⟩ := List.append_inj hpre (by rw [hs1, hs2])
  have hc : c1 = c2 := u32ToBeBytes_injective hc1 hc2 hbe
  have hf : f1 = f2 := by simpa using hflag
  exact ⟨hsid, hc, hf⟩

-- ============================================================
-- 4. Abstract AEAD (symbolic / Dolev-Yao integrity)
-- ============================================================
/-- An AEAD scheme, abstracted.  `replay_bound` is the symbolic stand-in for
    INT-CTXT: a ciphertext the attacker obtained from an honest encryption
    opens only under the exact nonce and AAD it was sealed with, and only to
    the plaintext that was sealed.  This is an idealisation — it says nothing
    about computational security — but it is exactly the property the v3
    framing relies on, and nothing stronger. -/
structure Aead (Key Ct : Type) where
  enc : Key → List Nat → List Nat → List Nat → Ct
  dec : Key → List Nat → List Nat → Ct → Option (List Nat)
  correct : ∀ k n a m, dec k n a (enc k n a m) = some m
  replay_bound : ∀ k n a n' a' m' m,
    dec k n a (enc k n' a' m') = some m → n = n' ∧ a = a' ∧ m = m'

/-- The assumptions of `Aead` are satisfiable (non-vacuity witness). -/
def symbolicAead : Aead Unit (List Nat × List Nat × List Nat) where
  enc _ n a m := (n, a, m)
  dec _ n a c := if c.1 = n ∧ c.2.1 = a then some c.2.2 else none
  correct := by intros; simp
  replay_bound := by
    intro _ n a n' a' m' m h
    by_cases hc : n' = n ∧ a' = a
    · simp only [hc, and_self, ↓reduceIte, Option.some.injEq] at h
      exact ⟨hc.1.symm, hc.2.symm, h.symm⟩
    · simp only [hc, ↓reduceIte] at h
      contradiction

-- ============================================================
-- 5. Encrypt / decrypt loops (processor.rs + *_v3_*_chunk)
-- ============================================================
def V3_FLAG_INTERMEDIATE : Nat := 0x00
def V3_FLAG_FINAL        : Nat := 0x01

def flagOf (fin : Bool) : Nat := if fin then V3_FLAG_FINAL else V3_FLAG_INTERMEDIATE

theorem flagOf_injective {a b : Bool} (h : flagOf a = flagOf b) : a = b := by
  cases a <;> cases b <;> simp_all [flagOf, V3_FLAG_FINAL, V3_FLAG_INTERMEDIATE]

inductive Err where
  | counterOverflow   -- CryptoError::CounterOverflow
  | authFailed        -- AEAD tag mismatch
  | truncated         -- CryptoError::TruncationDetected (loop ended, !final_seen)
  deriving DecidableEq

section Loops
variable {Key Ct : Type} (A : Aead Key Ct) (k : Key) (p sid : List Nat)

/-- Encrypt loop, processor.rs:550-572.  The input is the sequence of
    plaintext chunks `fill_chunk` produces; `is_final = nxt_len == 0`, i.e.
    the chunk is final iff no chunk follows it.  The counter step follows the
    code's order: AEAD first, then `checked_add(1)?`; on overflow the sealed
    chunk is dropped with the error, so a chunk at counter `c` is emitted iff
    `c + 1 < 2^32` (counter `u32::MAX` is never emitted). -/
def encLoop (c : Nat) : List (List Nat) → Except Err (List Ct)
  | [] => .ok []
  | m :: ms =>
    if c + 1 < U32_BOUND then
      match encLoop (c + 1) ms with
      | .ok cs => .ok (A.enc k (buildNonce p c) (buildAad sid c (flagOf ms.isEmpty)) m :: cs)
      | .error e => .error e
    else .error .counterOverflow

/-- One pass of the decrypt loop, processor.rs:659-710.  The input is the
    sequence of wire chunks after framing (the `to_read != max_chunk_wire`
    and `to_read < tag_len` checks are abstracted away: they only narrow the
    accepted inputs further).  `is_final_chunk = bytes_remaining == 0`, i.e.
    final iff it is the last wire chunk.  An empty body never sets
    `final_seen` and is rejected as truncation. -/
def decLoop (c : Nat) : List Ct → Except Err (List (List Nat))
  | [] => .error .truncated
  | x :: xs =>
    if c + 1 < U32_BOUND then
      match A.dec k (buildNonce p c) (buildAad sid c (flagOf xs.isEmpty)) x with
      | none => .error .authFailed
      | some m =>
        if xs.isEmpty then .ok [m]
        else
          match decLoop (c + 1) xs with
          | .ok ms => .ok (m :: ms)
          | .error e => .error e
    else .error .counterOverflow

private theorem isEmpty_eq_beq {α} (l : List α) : l.isEmpty = (0 + 1 == l.length + 1) := by
  cases l <;> simp

/-- Positional characterisation of the encrypt loop: chunk `i` is sealed under
    counter `c+i` (and `c+i+1 < 2^32`), and its flag is FINAL iff it is the
    last chunk. -/
theorem encLoop_spec {c : Nat} {ms : List (List Nat)} {hs : List Ct}
    (h : encLoop A k p sid c ms = .ok hs) :
    hs.length = ms.length ∧
    ∀ i (h1 : i < hs.length) (h2 : i < ms.length),
      c + i + 1 < U32_BOUND ∧
      hs[i] = A.enc k (buildNonce p (c + i))
                (buildAad sid (c + i) (flagOf (i + 1 == ms.length))) ms[i] := by
  induction ms generalizing c hs with
  | nil =>
      simp only [encLoop, Except.ok.injEq] at h
      subst h
      exact ⟨rfl, fun i h1 _ => absurd h1 (Nat.not_lt_zero _)⟩
  | cons m ms ih =>
      simp only [encLoop] at h
      split at h
      · rename_i hc
        split at h
        · rename_i cs hrest
          simp only [Except.ok.injEq] at h
          subst h
          have ⟨hlen, hspec⟩ := ih hrest
          refine ⟨by simp [hlen], ?_⟩
          intro i h1 h2
          cases i with
          | zero =>
              refine ⟨by omega, ?_⟩
              simp [isEmpty_eq_beq]
          | succ i =>
              have ⟨hb, he⟩ := hspec i (by simpa using h1) (by simpa using h2)
              refine ⟨by omega, ?_⟩
              simp only [List.getElem_cons_succ, List.length_cons]
              rw [he]
              have e1 : c + 1 + i = c + (i + 1) := by omega
              have e2 : (i + 1 == ms.length) = (i + 1 + 1 == ms.length + 1) := by
                apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq]; omega
              rw [e1, e2]
        · contradiction
      · contradiction

/-- Positional characterisation of one decrypt pass. -/
theorem decLoop_spec {c : Nat} {xs : List Ct} {out : List (List Nat)}
    (h : decLoop A k p sid c xs = .ok out) :
    xs ≠ [] ∧ out.length = xs.length ∧
    ∀ i (h1 : i < xs.length) (h2 : i < out.length),
      c + i + 1 < U32_BOUND ∧
      A.dec k (buildNonce p (c + i))
        (buildAad sid (c + i) (flagOf (i + 1 == xs.length))) xs[i] = some out[i] := by
  induction xs generalizing c out with
  | nil => simp [decLoop] at h
  | cons x xs ih =>
      simp only [decLoop] at h
      split at h
      · rename_i hc
        split at h
        · contradiction
        · rename_i m hdec
          split at h
          · rename_i hemp
            simp only [Except.ok.injEq] at h
            subst h
            have hxs : xs = [] := List.isEmpty_iff.mp hemp
            subst hxs
            refine ⟨by simp, rfl, ?_⟩
            intro i h1 _
            have hi : i = 0 := by simpa using h1
            subst hi
            exact ⟨by omega, by simpa using hdec⟩
          · rename_i hemp
            split at h
            · rename_i ms hrest
              simp only [Except.ok.injEq] at h
              subst h
              have ⟨_, hlen, hspec⟩ := ih hrest
              refine ⟨by simp, by simp [hlen], ?_⟩
              intro i h1 h2
              cases i with
              | zero =>
                  refine ⟨by omega, ?_⟩
                  simpa [isEmpty_eq_beq] using hdec
              | succ i =>
                  have ⟨hb, hd⟩ := hspec i (by simpa using h1) (by simpa using h2)
                  refine ⟨by omega, ?_⟩
                  simp only [List.getElem_cons_succ, List.length_cons]
                  have e1 : c + 1 + i = c + (i + 1) := by omega
                  have e2 : (i + 1 == xs.length) = (i + 1 + 1 == xs.length + 1) := by
                    apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq]; omega
                  rw [← e1, ← e2]
                  exact hd
            · contradiction
      · contradiction

-- ============================================================
-- 6. Theorems
-- ============================================================

/-- Spec 4a (nonce non-reuse): within one file, distinct chunks are sealed
    under distinct nonces, and every counter used is ≤ u32::MAX - 1. -/
theorem encLoop_nonces_distinct {c : Nat} {ms : List (List Nat)} {hs : List Ct}
    (h : encLoop A k p sid c ms = .ok hs)
    {i j : Nat} (hi : i < hs.length) (hj : j < hs.length)
    (heq : buildNonce p (c + i) = buildNonce p (c + j)) : i = j := by
  have ⟨hlen, hspec⟩ := encLoop_spec A k p sid h
  have ⟨bi, _⟩ := hspec i hi (hlen ▸ hi)
  have ⟨bj, _⟩ := hspec j hj (hlen ▸ hj)
  have := buildNonce_injective (by omega) (by omega) heq
  omega

/-- Spec 4b (finality): exactly the last emitted chunk carries FINAL. -/
theorem encLoop_final_iff_last {c : Nat} {ms : List (List Nat)} {hs : List Ct}
    (h : encLoop A k p sid c ms = .ok hs)
    (i : Nat) (h1 : i < hs.length) (h2 : i < ms.length) :
    hs[i] = A.enc k (buildNonce p (c + i))
              (buildAad sid (c + i) (flagOf (i + 1 == hs.length))) ms[i] := by
  have ⟨hlen, hspec⟩ := encLoop_spec A k p sid h
  rw [hlen]
  exact (hspec i h1 h2).2

/-- Spec 5 (round trip): a decrypt pass over an honestly encrypted non-empty
    file returns the plaintext chunks. -/
theorem decLoop_encLoop {c : Nat} {ms : List (List Nat)} {hs : List Ct}
    (hne : ms ≠ []) (h : encLoop A k p sid c ms = .ok hs) :
    decLoop A k p sid c hs = .ok ms := by
  induction ms generalizing c hs with
  | nil => contradiction
  | cons m ms ih =>
      simp only [encLoop] at h
      split at h
      · rename_i hc
        split at h
        · rename_i cs hrest
          simp only [Except.ok.injEq] at h
          subst h
          have hlen := (encLoop_spec A k p sid hrest).1
          cases ms with
          | nil =>
              have : cs = [] := by simpa using hlen
              subst this
              simp [decLoop, hc, A.correct]
          | cons m' ms' =>
              have hcs : cs.isEmpty = false := by
                cases cs with
                | nil => simp at hlen
                | cons _ _ => rfl
              have := ih (by simp) hrest
              simp [decLoop, hc, A.correct, hcs, this]
        · contradiction
      · contradiction

/-- Spec 6 (SPEC §16.4 Integrity Detection Matrix, symbolic):
    if the attacker builds a wire sequence `xs` only out of chunks of an
    honestly encrypted file `hs` — any reordering, dropping, duplicating,
    truncating at a chunk boundary, or extending — and a decrypt pass accepts
    it, then `xs` *is* `hs` and the output is the original plaintext. -/
theorem decLoop_accepts_only_original
    (hsid : sid.length = 16)
    {c : Nat} {ms : List (List Nat)} {hs xs : List Ct} {out : List (List Nat)}
    (henc : encLoop A k p sid c ms = .ok hs)
    (hsub : ∀ x ∈ xs, x ∈ hs)
    (hdec : decLoop A k p sid c xs = .ok out) :
    xs = hs ∧ out = ms := by
  have ⟨hlenE, hE⟩ := encLoop_spec A k p sid henc
  have ⟨hne, hlenD, hD⟩ := decLoop_spec A k p sid hdec
  -- Pointwise: xs[i] can only be hs[i], with matching flag and plaintext.
  have point : ∀ i (hi : i < xs.length), ∃ hj : i < hs.length,
      xs[i] = hs[i] ∧ out[i]'(by omega) = ms[i]'(by omega) ∧
      (i + 1 == xs.length) = (i + 1 == ms.length) := by
    intro i hi
    obtain ⟨j, hj, hxj⟩ := List.mem_iff_getElem.mp (hsub _ (List.getElem_mem hi))
    have ⟨bi, hdi⟩ := hD i hi (by omega)
    have ⟨bj, hej⟩ := hE j hj (by omega)
    rw [← hxj, hej] at hdi
    have ⟨hn, ha, hm⟩ := A.replay_bound _ _ _ _ _ _ _ hdi
    have hij : c + i = c + j := buildNonce_injective (by omega) (by omega) hn
    have ⟨_, _, hf⟩ := buildAad_injective hsid hsid (by omega) (by omega) ha
    have hij' : i = j := by omega
    subst hij'
    exact ⟨hj, hxj.symm, hm, flagOf_injective hf⟩
  -- The last accepted chunk carried FINAL, so it is the last honest chunk.
  have hxlen : xs.length = hs.length := by
    have hpos : 0 < xs.length := List.length_pos_iff.mpr hne
    have ⟨_, _, _, hf⟩ := point (xs.length - 1) (by omega)
    have e : xs.length - 1 + 1 = xs.length := by omega
    rw [e] at hf
    simp only [beq_self_eq_true] at hf
    have := (beq_iff_eq.mp hf.symm)
    omega
  refine ⟨List.ext_getElem hxlen fun i h1 _ => (point i h1).2.1, ?_⟩
  exact List.ext_getElem (by omega) fun i h1 _ => (point i (by omega)).2.2.1

/-- Corollary (truncation at a chunk boundary is detected). -/
theorem decLoop_rejects_truncation
    (hsid : sid.length = 16)
    {c n : Nat} {ms : List (List Nat)} {hs : List Ct}
    (henc : encLoop A k p sid c ms = .ok hs) (hn : n < hs.length) :
    ∀ out, decLoop A k p sid c (hs.take n) ≠ .ok out := by
  intro out hdec
  have hsub : ∀ x ∈ hs.take n, x ∈ hs := fun x hx => List.mem_of_mem_take hx
  have ⟨heq, _⟩ := decLoop_accepts_only_original A k p sid hsid henc hsub hdec
  have := congrArg List.length heq
  simp at this
  omega

/-- Pass 2 of the decrypt, processor.rs:659-710 with a writer: each chunk's
    plaintext is written right after `decrypt_chunk_v3_into` returns Ok
    (which includes the counter step), so on an error the chunks already
    written stay written.  Returns the write log and the pass result. -/
def writePass (c : Nat) : List Ct → List (List Nat) × Except Err Unit
  | [] => ([], .error .truncated)
  | x :: xs =>
    if c + 1 < U32_BOUND then
      match A.dec k (buildNonce p c) (buildAad sid c (flagOf xs.isEmpty)) x with
      | none => ([], .error .authFailed)
      | some m =>
        if xs.isEmpty then ([m], .ok ())
        else
          match writePass (c + 1) xs with
          | (w, r) => (m :: w, r)
    else ([], .error .counterOverflow)

/-- Two-pass decrypt, processor.rs:717-723: pass 1 (`decLoop`) verifies only
    and writes nothing; only if it succeeds does `reset_chunk_counter()` run
    and pass 2 (`writePass`) replay from counter 0, writing as it goes.
    Returns the write log and the overall result.  Modelled under the
    assumption that the input does not change between the passes. -/
def decryptFile (xs : List Ct) : List (List Nat) × Except Err (List (List Nat)) :=
  match decLoop A k p sid 0 xs with
  | .error e => ([], .error e)
  | .ok out =>
    match writePass A k p sid 0 xs with
    | (w, .ok ()) => (w, .ok out)
    | (w, .error e) => (w, .error e)

/-- On input that a verify pass accepts, the write pass writes exactly the
    authenticated plaintext and succeeds. -/
theorem writePass_of_decLoop {c : Nat} {xs : List Ct} {out : List (List Nat)}
    (h : decLoop A k p sid c xs = .ok out) :
    writePass A k p sid c xs = (out, .ok ()) := by
  induction xs generalizing c out with
  | nil => simp [decLoop] at h
  | cons x xs ih =>
      simp only [decLoop] at h
      split at h
      · rename_i hc
        split at h
        · contradiction
        · rename_i m hdec
          split at h
          · rename_i hemp
            simp only [Except.ok.injEq] at h
            subst h
            simp only [writePass, hc, ↓reduceIte, hdec]
            simp [hemp]
          · rename_i hemp
            split at h
            · rename_i ms hrest
              simp only [Except.ok.injEq] at h
              subst h
              simp only [writePass, hc, ↓reduceIte, hdec]
              simp [hemp, ih hrest]
            · contradiction
      · contradiction

/-- Spec 8 (THREAT 37-1, authenticate before write): the two-pass decrypt
    either writes nothing, or the whole input was authenticated end to end
    and what it writes is exactly that authenticated plaintext — never a
    partial or unauthenticated prefix. -/
theorem decryptFile_writes_only_authenticated (xs : List Ct) :
    (decryptFile A k p sid xs).1 = [] ∨
    ∃ out, decLoop A k p sid 0 xs = .ok out ∧
      decryptFile A k p sid xs = (out, .ok out) := by
  unfold decryptFile
  cases h : decLoop A k p sid 0 xs with
  | error e => exact Or.inl rfl
  | ok out =>
      refine Or.inr ⟨out, rfl, ?_⟩
      simp [writePass_of_decLoop A k p sid h]

/-- Corollary: for a wire sequence built from an honest file's chunks, the
    decrypt writes nothing or writes exactly the original plaintext. -/
theorem decryptFile_honest_writes
    (hsid : sid.length = 16)
    {ms : List (List Nat)} {hs xs : List Ct}
    (henc : encLoop A k p sid 0 ms = .ok hs)
    (hsub : ∀ x ∈ xs, x ∈ hs) :
    (decryptFile A k p sid xs).1 = [] ∨
    (xs = hs ∧ decryptFile A k p sid xs = (ms, .ok ms)) := by
  rcases decryptFile_writes_only_authenticated A k p sid xs with h | ⟨out, hdec, hw⟩
  · exact Or.inl h
  · have ⟨hx, ho⟩ := decLoop_accepts_only_original A k p sid hsid henc hsub hdec
    subst ho
    exact Or.inr ⟨hx, hw⟩

end Loops

/-- Spec 7 (cross-file mix-and-match): a chunk sealed for another session id
    never opens in this file, whatever the counter, flag or nonce. -/
theorem foreign_session_rejected {Key Ct : Type} (A : Aead Key Ct) (k : Key)
    {sid sid' : List Nat} (hs : sid.length = 16) (hs' : sid'.length = 16) (hne : sid ≠ sid')
    {c c' : Nat} (hc : c < U32_BOUND) (hc' : c' < U32_BOUND)
    (n n' : List Nat) (f f' : Nat) (m' : List Nat) :
    A.dec k n (buildAad sid c f) (A.enc k n' (buildAad sid' c' f') m') = none := by
  cases hd : A.dec k n (buildAad sid c f) (A.enc k n' (buildAad sid' c' f') m') with
  | none => rfl
  | some m =>
      have ⟨_, ha, _⟩ := A.replay_bound _ _ _ _ _ _ _ hd
      exact absurd (buildAad_injective hs hs' hc hc' ha).1 hne

-- Print axioms used by each theorem to confirm zero `sorry` and no custom axioms.

end NkctV3

end
