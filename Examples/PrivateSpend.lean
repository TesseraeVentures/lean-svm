/-
  Examples.PrivateSpend
  The check a shielded pool makes before it spends a note, in one stack frame and no heap:
  a Groth16 proof that the sender knows the secret behind a commitment, and that a nullifier is
  that secret's.

  - `sol_poseidon` makes the circuit's one public input, Poseidon(commitment, nullifier), from
    the two values the instruction carries.
  - `sol_alt_bn128_compression` decompresses the proof's three points.
  - `sol_alt_bn128_group_op` makes the prepared input IC[0] + input * IC[1] and checks the
    pairing of four pairs: e(-A, B) e(prepared, gamma) e(C, delta) e(alpha, beta) = 1.
  - `constBytes` keeps the 576-byte verifying key in `.rodata`.

  It is the verifier only. A pool would also check the commitment against its tree and record
  the nullifier, so that a note is spent once.

  Instruction data, 192 bytes, no accounts:
    [0..32]     -A, a compressed G1 point (the proof carries A already negated)
    [32..96]    B, a compressed G2 point
    [96..128]   C, a compressed G1 point
    [128..160]  the commitment, a big-endian field element
    [160..192]  the nullifier, a big-endian field element

  The key is for this example only (`Examples.PrivateSpendKey`). The circuit, the key and the
  proof the runner sends are made by `scripts/zk-fixtures`.
-/
import LeanSVM
import Examples.PrivateSpendKey

open LeanSVM
open LeanSVM.CPI (bind_ok_elim)

namespace Examples.PrivateSpend

abbrev ixLen : UInt64 := 192

/-! One custom error for each check that can refuse. -/
abbrev errValues    : UInt64 := Err.custom 1
abbrev errPointA    : UInt64 := Err.custom 2
abbrev errPointB    : UInt64 := Err.custom 3
abbrev errPointC    : UInt64 := Err.custom 4
abbrev errPrepare   : UInt64 := Err.custom 5
abbrev errPairing   : UInt64 := Err.custom 6
abbrev errNotProved : UInt64 := Err.custom 7

/-- Poseidon(commitment, nullifier), written where the multiplication reads its scalar. The
    runtime refuses a value that is not below the field's modulus, and a hash is always below
    it, so the public input needs no check of its own. -/
@[noinline] def hashPublicInput (ix mulIn : Ptr) : SolanaM Unit := do
  let vals ← stackAlloc 32
  storeU64 vals 0  (ix + 128)
  storeU64 vals 8  32
  storeU64 vals 16 (ix + 160)
  storeU64 vals 24 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian vals 2 (mulIn + 64)
  SolanaM.require (rc == 0) errValues

/-- The proof's points decompressed into their places in the pairing buffer: -A at 0, B at 64
    and C at 384. The runtime refuses bytes that are no point of the curve. -/
@[noinline] def loadProof (ix pairing : Ptr) : SolanaM Unit := do
  let rcA ← altBn128Compression AltBn128.g1DecompressBe ix 32 pairing
  SolanaM.require (rcA == 0) errPointA
  let rcB ← altBn128Compression AltBn128.g2DecompressBe (ix + 32) 64 (pairing + 64)
  SolanaM.require (rcB == 0) errPointB
  let rcC ← altBn128Compression AltBn128.g1DecompressBe (ix + 96) 32 (pairing + 384)
  SolanaM.require (rcC == 0) errPointC

/-- The prepared input IC[0] + input * IC[1], written at 192 in the pairing buffer. `mulIn`
    holds IC[1] and then the input, and `addIn` holds IC[0] in its second half. Each call writes
    its result straight into the next call's input. -/
@[noinline] def prepareInput (pairing mulIn addIn : Ptr) : SolanaM Unit := do
  let rcMul ← altBn128GroupOp AltBn128.g1MulBe mulIn 96 addIn
  SolanaM.require (rcMul == 0) errPrepare
  let rcAdd ← altBn128GroupOp AltBn128.g1AddBe addIn 128 (pairing + 192)
  SolanaM.require (rcAdd == 0) errPrepare

/-- The pairing check of the four pairs in `pairing`. The runtime answers with 32 bytes, the
    last of which is one when the product of the pairings is one. -/
@[noinline] def checkPairing (pairing : Ptr) : SolanaM Unit := do
  let answer ← stackAlloc 32
  let rc ← altBn128GroupOp AltBn128.pairingBe pairing 768 answer
  SolanaM.require (rc == 0) errPairing
  let last ← loadU8 answer 31
  SolanaM.require (last == 1) errNotProved

def entrypoint (input : Ptr) : SolanaM Unit := do
  let (ix, _) ← Input.parse0 input
  SolanaM.require (ix.len == ixLen) Err.invalidInstructionData
  let pairing ← stackAlloc 768
  let mulIn ← stackAlloc 96
  let addIn ← stackAlloc 128
  Examples.PrivateSpendKey.write pairing mulIn addIn
  hashPublicInput ix.ptr mulIn
  loadProof ix.ptr pairing
  prepareInput pairing mulIn addIn
  checkPairing pairing

/-! ### Memory, without assuming that addresses do not wrap -/

theorem add_succ_toUInt64 (a : UInt64) (j : Nat) : a + (j + 1).toUInt64 = a + 1 + j.toUInt64 := by
  show a + UInt64.ofNat (j + 1) = a + 1 + UInt64.ofNat j
  rw [UInt64.ofNat_add]
  simp only [UInt64.add_assoc, UInt64.add_comm (UInt64.ofNat j)]
  rfl

/-- Bytes read depend on memory alone. -/
theorem readBytes_mem (s t : SvmState) (h : s.mem = t.mem) (a : UInt64) (n : Nat) :
    s.readBytes a n = t.readBytes a n := by
  induction n generalizing a with
  | zero => rfl
  | succ k ih => simp only [SvmState.readBytes, SvmState.readU8, h, ih]

/-- A write of bytes leaves every address it does not reach as it was. -/
theorem writeBytes_mem_of_ne (s : SvmState) (a : UInt64) (bs : List UInt8) (x : UInt64)
    (h : ∀ j, j < bs.length → a + j.toUInt64 ≠ x) : (s.writeBytes a bs).mem x = s.mem x := by
  induction bs generalizing s a with
  | nil => rfl
  | cons b rest ih =>
    have hrest : ∀ j, j < rest.length → a + 1 + j.toUInt64 ≠ x := fun j hj => by
      rw [← add_succ_toUInt64]
      exact h (j + 1) (by simp only [List.length_cons]; omega)
    have hhead : x ≠ a := fun hx => h 0 (by simp) (by rw [hx]; exact UInt64.add_zero a)
    simp only [SvmState.writeBytes]
    rw [ih (s.writeU8 a b) (a + 1) hrest]
    simp [SvmState.writeU8, hhead]

/-- A byte written is the byte read back, for any list shorter than the address space. -/
theorem writeBytes_readU8 (s : SvmState) (a : UInt64) (bs : List UInt8) (i : Nat)
    (hlen : bs.length ≤ 2 ^ 64) (hi : i < bs.length) :
    (s.writeBytes a bs).readU8 (a + i.toUInt64) = bs[i] := by
  induction bs generalizing s a i with
  | nil => simp at hi
  | cons b rest ih =>
    simp only [List.length_cons] at hlen hi
    cases i with
    | zero =>
      have hzero : a + (0 : Nat).toUInt64 = a := UInt64.add_zero a
      have hrest : ∀ j, j < rest.length → a + 1 + j.toUInt64 ≠ a := fun j hj heq => by
        rw [← add_succ_toUInt64, UInt64.add_eq_left] at heq
        have hnat := congrArg UInt64.toNat heq
        have hmod : (j + 1) % 2 ^ 64 = 0 := by simpa [Nat.toUInt64] using hnat
        rw [Nat.mod_eq_of_lt (by omega)] at hmod
        omega
      simp only [SvmState.writeBytes, SvmState.readU8, hzero, List.getElem_cons_zero]
      rw [writeBytes_mem_of_ne (s.writeU8 a b) (a + 1) rest a hrest]
      simp [SvmState.writeU8]
    | succ k =>
      simp only [SvmState.writeBytes, List.getElem_cons_succ]
      rw [add_succ_toUInt64]
      exact ih (s.writeU8 a b) (a + 1) k (by omega) (by omega)

theorem require_ok {cond : Bool} {code : UInt64} {s s' : SvmState}
    (h : SolanaM.require cond code s = .ok () s') : cond = true ∧ s' = s := by
  cases cond with
  | true =>
    simp only [SolanaM.require, ↓reduceIte, SolanaM.pure, SvmStep.ok.injEq, true_and] at h
    exact ⟨rfl, h.symm⟩
  | false =>
    simp [SolanaM.require, SolanaM.fail] at h

/-! ### What is proved -/

/-- In state `s`, the runtime's pairing function answers the 768 bytes at `pairing` with 32 bytes
    ending in one. -/
def PairingAnsweredOne (pairing : Ptr) (s : SvmState) : Prop :=
  ∃ out, s.altBn128GroupOp AltBn128.pairingBe (s.readBytes pairing 768) = .wrote out ∧
    out.length = 32 ∧ out[31]? = some 1

/-- **THEOREM (`checkPairing_ok`)**: the last step succeeds only if the pairing call answered one
    for the buffer it was given. -/
theorem checkPairing_ok (pairing : Ptr) (s s' : SvmState)
    (h : checkPairing pairing s = .ok () s') : PairingAnsweredOne pairing s := by
  unfold checkPairing at h
  obtain ⟨answer, s1, hAlloc, hk1⟩ := bind_ok_elim h
  obtain ⟨rc, s2, hCall, hk2⟩ := bind_ok_elim hk1
  obtain ⟨_, s3, hRc, hk3⟩ := bind_ok_elim hk2
  obtain ⟨last, s4, hLoad, hLast⟩ := bind_ok_elim hk3
  obtain ⟨hrc, hs3⟩ := require_ok hRc
  obtain ⟨hlast, _⟩ := require_ok hLast
  have hrc0 : rc = 0 := by simpa using hrc
  have hlast1 : last = 1 := by simpa using hlast
  simp only [stackAlloc, rawStackAlloc, SvmStep.ok.injEq] at hAlloc
  obtain ⟨hanswer, hs1⟩ := hAlloc
  rw [hrc0] at hCall
  obtain ⟨out, hout, hfit, hs2⟩ := (sysAltBn128GroupOp_ok_zero_iff _ _ _ _ _ _).mp hCall
  have hknown : AltBn128.groupOpOutputLen? AltBn128.pairingBe = some 32 := by decide
  have hlen : out.length = 32 := by
    rw [hknown] at hfit
    simpa [CryptoOutcome.fits] using hfit
  simp only [loadU8, rawLoadU8, SvmStep.ok.injEq] at hLoad
  have hread := writeBytes_readU8 s1 answer out 31 (by omega) (by omega)
  refine ⟨out, ?_, hlen, ?_⟩
  · rw [readBytes_mem s1 s (by rw [← hs1])] at hout
    rw [← hs1] at hout
    exact hout
  · rw [List.getElem?_eq_getElem (by omega), ← hread, ← hs2, ← hs3]
    exact congrArg some (hLoad.1.trans hlast1)

/-- **THEOREM (`privateSpend_accepts_only_what_the_pairing_accepts`)**: the program returns
    success only if, in the state it had reached, the runtime's pairing function answered one
    for its pairing buffer.

    It is a statement about the model of `LeanSVM.Runtime`, in which the pairing is a function
    the state carries. It holds for every such function, so it says nothing of BN254 or of
    Groth16, and it does not say that the 768 bytes are the proof, the key and the prepared
    input. -/
theorem privateSpend_accepts_only_what_the_pairing_accepts (input : Ptr) (s s' : SvmState)
    (h : entrypoint input s = .ok () s') : ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  unfold entrypoint at h
  obtain ⟨⟨ix, _⟩, _, _, h1⟩ := bind_ok_elim h
  dsimp only at h1
  obtain ⟨_, _, _, h2⟩ := bind_ok_elim h1
  obtain ⟨pairing, _, _, h3⟩ := bind_ok_elim h2
  obtain ⟨mulIn, _, _, h4⟩ := bind_ok_elim h3
  obtain ⟨addIn, _, _, h5⟩ := bind_ok_elim h4
  obtain ⟨_, _, _, h6⟩ := bind_ok_elim h5
  obtain ⟨_, _, _, h7⟩ := bind_ok_elim h6
  obtain ⟨_, _, _, h8⟩ := bind_ok_elim h7
  obtain ⟨_, s1, _, h9⟩ := bind_ok_elim h8
  exact ⟨pairing, s1, checkPairing_ok pairing s1 s' h9⟩

/-- **THEOREM (`privateSpend_accepts_nothing_if_the_pairing_refuses`)**: if the runtime's pairing
    function refuses every call, as it does in the model's default state, the program accepts no
    instruction at all. -/
theorem privateSpend_accepts_nothing_if_the_pairing_refuses (input : Ptr) (s s' : SvmState)
    (hrefuse : ∀ s1 : SvmState, ∀ op bytes, s1.altBn128GroupOp op bytes = .refused) :
    entrypoint input s ≠ .ok () s' := by
  intro h
  obtain ⟨pairing, s1, out, hout, _⟩ := privateSpend_accepts_only_what_the_pairing_accepts input s s' h
  rw [hrefuse] at hout
  cases hout

end Examples.PrivateSpend
