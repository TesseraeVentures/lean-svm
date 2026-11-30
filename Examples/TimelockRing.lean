/-
  Examples.TimelockRing
  A ring for `Examples.ShieldedPool`: a program that decides when its notes move. This one
  lets them move only from a given slot on.

  **What a ring is.** A note in the pool can name a ring, which is Poseidon of the two halves of
  the address of the ring's authority. The pool spends such a note only when that authority
  signs. Here the authority is a program address of this program, so nothing can make it sign
  but this program, and this program makes it sign only by calling the pool, once the ring's
  own rule holds. A ring needs no change to the pool and no leave from it: anyone can deploy
  one, and a note is in it as soon as its leaf names it.

  **This ring.** A config account holds the slot from which the ring's notes may move and the
  address of the pool it works with. The authority is the program address with the seeds
  "ring", the config's address and one byte the config keeps, so each config is its own ring.
  A spend through the ring carries the pool's own instruction data, unchanged, and the pool's
  own accounts in the pool's order, for a note of SOL or of a token alike. The pool checks
  the proof as it does for any spend. Each of the pool's accounts is passed once, so a
  spend of one note through a ring puts an account of its own in the second nullifier's place. Before the slot, the ring makes no call and the
  authority does not sign, so no note of the ring can be spent, privately or otherwise.

  The config's two values are written once and never change. As with a token's mint, the
  account is created and initialised in one transaction, by whoever makes the ring.

  Instructions:
    0 init       [config (writable)]                          1 + slot (u64) + pool program (32) + byte (u8)
    2 or 4 spend [config, authority, pool program,            the pool's data for its instruction 2,
                  then the pool's accounts for that spend]    a spend of SOL, or 4, a spend of tokens

  **What is proved here**, about this source under the model in `LeanSVM.Runtime`:
    * `timelockRing_moves_notes_only_from_the_slot`: a spend through the ring succeeds only if
      the clock's slot has reached the slot the config holds.
    * `timelockRing_calls_only_its_pool`: and only if the program it is about to call is the
      pool the config names.
  That the authority's signature reaches the pool only through this call rests on the runtime's
  check of program addresses, which is tested in `svm-runner` and not proved.
-/
import LeanSVM
import Examples.ShieldedPool

open LeanSVM
open LeanSVM.CPI (bind_ok_elim)
open Examples.PrivateSpend (require_ok)
open Examples.ShieldedPool (SameKey pubkeyEq_spec readDataU64_ok dataLen_ok)

namespace Examples.TimelockRing

abbrev configLen : UInt64 := 56
abbrev offInit   : UInt64 := 0
abbrev offUnlock : UInt64 := 8
abbrev offPool   : UInt64 := 16
abbrev offBump   : UInt64 := 48

/-- "ring" as the four bytes of a little-endian word: the first seed of the authority. -/
abbrev authorityTag : UInt32 := 0x676e6972

abbrev errLocked : UInt64 := Err.custom 20
abbrev errClock  : UInt64 := Err.custom 21

/-- The most accounts of the pool's a spend through the ring passes on. A spend of tokens has
    ten. -/
abbrev maxForwarded : UInt64 := 12

/-- The config account is this program's, of the config's size and passed once. -/
@[noinline] def requireConfig (config progId : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup config
  let owned ← pubkeyEq (AccountView.ownerPtr config) progId
  SolanaM.require owned Err.illegalOwner
  let len ← AccountView.dataLen config
  SolanaM.require (len == configLen) Err.invalidAccountData

def handleInit (config progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 42) Err.invalidInstructionData
  requireConfig config progId
  let writable ← AccountView.isWritable config
  SolanaM.require writable Err.invalidAccountData
  let done ← AccountView.readDataU64 config offInit
  SolanaM.require (done == 0) Err.accountAlreadyInitialized
  let unlock ← rawLoadU64 (ix + 1)
  let bump ← loadU8 ix 41
  AccountView.writeDataU64 config offUnlock unlock
  pubkeyCopy (AccountView.dataPtr config + offPool) (ix + 9)
  AccountView.writeDataU8 config offBump bump
  AccountView.writeDataU64 config offInit 1

/-- The clock's slot has reached the slot the config holds. The config is read before the clock
    is, so what is compared is what the account held when the instruction began. -/
@[noinline] def requireUnlocked (config : Ptr) : SolanaM Unit := do
  let unlock ← AccountView.readDataU64 config offUnlock
  let clock ← stackAlloc 40
  let rc ← getClock clock
  SolanaM.require (rc == 0) errClock
  let now ← loadU64 clock 0
  SolanaM.require (now >= unlock) errLocked

/-- Write the pool's accounts for the call, `remaining` of them from `acc` on: each goes on as
    it came, writable or signing as the transaction has it, and each is passed once. -/
def forwardAccounts (acc metas infos remaining : UInt64) : SolanaM Unit := do
  if h : remaining == 0 then return ()
  else
    AccountView.requireNonDup acc
    let writable ← rawLoadU8 (acc + ABI.accIsWritableOffset)
    let signer ← rawLoadU8 (acc + ABI.accIsSignerOffset)
    CPI.writeMeta metas acc writable signer
    CPI.writeAccountInfo infos acc
    let next ← AccountView.nextCursor acc
    forwardAccounts next (metas + 16) (infos + 56) (remaining - 1)
termination_by remaining.toNat
decreasing_by
  have hne : remaining.toNat ≠ 0 := by
    intro hz
    have h0 : remaining = 0 := UInt64.toNat_inj.mp (by rw [hz]; rfl)
    exact h (by rw [h0]; rfl)
  have h1 : (1 : UInt64).toNat = 1 := rfl
  change (remaining - 1).toNat < remaining.toNat
  rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), h1]
  omega

/-- The call into the pool, with the ring's authority signing. The pool's `count` accounts from
    `first` on go to it in the order they came, and the authority after them, where the pool
    looks for a ring's authority. -/
@[noinline] def callPool (config authority poolProgram first count ix ixLen : UInt64) : SolanaM Unit := do
  SolanaM.require (count >= 1) Err.notEnoughAccountKeys
  SolanaM.require (count <= maxForwarded) Err.invalidArgument
  AccountView.requireNonDup authority
  -- 40 for the instruction, 208 for thirteen metas, 728 for thirteen account infos, 72 for the seeds
  let buf ← stackAlloc 1048
  let metas := buf + 40
  let infos := buf + 248
  let sbuf  := buf + 976
  forwardAccounts first metas infos count
  CPI.writeMeta (metas + count * 16) authority 0 1
  CPI.writeAccountInfo (infos + count * 56) authority
  CPI.writeInstruction buf (AccountView.keyPtr poolProgram) metas (count + 1) ix ixLen
  -- The authority's seeds: "ring", the config's address, the config's byte.
  let bump ← AccountView.readDataU8 config offBump
  let seedsArr   := sbuf + 8
  let signersArr := sbuf + 56
  storeU32 sbuf 0 authorityTag
  storeU8  sbuf 4 bump
  storeU64 seedsArr 0  sbuf
  storeU64 seedsArr 8  4
  storeU64 seedsArr 16 (AccountView.keyPtr config)
  storeU64 seedsArr 24 32
  storeU64 seedsArr 32 (sbuf + 4)
  storeU64 seedsArr 40 1
  storeU64 signersArr 0 seedsArr
  storeU64 signersArr 8 3
  let rc ← sysInvokeSignedC buf infos (count + 1) signersArr 1
  SolanaM.require (rc == 0) rc

/-- A spend through the ring. Every check comes before the clock is read, and the call into the
    pool comes last. -/
def spendVia (config authority poolProgram first count progId ix ixLen : UInt64) : SolanaM Unit := do
  requireConfig config progId
  let done ← AccountView.readDataU64 config offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  AccountView.requireNonDup poolProgram
  let same ← pubkeyEq (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool)
  SolanaM.require same Err.incorrectProgramId
  requireUnlocked config
  callPool config authority poolProgram first count ix ixLen

def entrypoint (input : Ptr) : SolanaM Unit := do
  let (n, config, ix, progId) ← Input.parseIxOnly input
  SolanaM.require (ix.len >= 1) Err.invalidInstructionData
  let op ← loadU8 ix.ptr 0
  if op == 0 then
    SolanaM.require (n >= 1) Err.notEnoughAccountKeys
    handleInit config progId ix.ptr ix.len
  else if op == 2 || op == 4 then
    SolanaM.require (n >= 4) Err.notEnoughAccountKeys
    let authority ← AccountView.nextCursor config
    let poolProgram ← AccountView.nextCursor authority
    let first ← AccountView.nextCursor poolProgram
    spendVia config authority poolProgram first (n - 3) progId ix.ptr ix.len
  else
    SolanaM.fail Err.invalidInstructionData

/-! ## What is proved -/

/-- The config's check reads and changes nothing. -/
theorem requireConfig_ok {config progId : Ptr} {s s' : SvmState}
    (h : requireConfig config progId s = .ok () s') : s' = s := by
  unfold requireConfig at h
  obtain ⟨_, s1, hDup, h1⟩ := bind_ok_elim h
  obtain ⟨owned, s2, hOwn, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hOr, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hLen, h4⟩ := bind_ok_elim h3
  have e1 : s1 = s := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e2 : s2 = s1 := by
    obtain ⟨b, hb, _⟩ := pubkeyEq_spec (AccountView.ownerPtr config) progId s1
    rw [hb] at hOwn
    simp only [SvmStep.ok.injEq] at hOwn
    exact hOwn.2.symm
  have e3 : s3 = s2 := (require_ok hOr).2
  have e4 : s4 = s3 := dataLen_ok hLen
  have e5 : s' = s4 := (require_ok h4).2
  rw [e5, e4, e3, e2, e1]

/-- The stack pointer is where a buffer of 40 bytes below it is a place the clock can be
    written. The runtime puts the stack at 0x200000000, far inside this. -/
def StackHoldsClock (s : SvmState) : Prop :=
  s.stackSp - 40 ≠ 0 ∧ s.stackSp - 40 ≤ 0xFFFFFFFFFFFFFFD7

/-- **THEOREM (`requireUnlocked_ok`)**: the ring's gate opens only if the clock's slot has
    reached the slot the config account holds. -/
theorem requireUnlocked_ok {config : Ptr} {s s' : SvmState} (hsp : StackHoldsClock s)
    (h : requireUnlocked config s = .ok () s') :
    s.readU64 (config + (ABI.accDataOffset + offUnlock)) ≤ s.slot := by
  unfold requireUnlocked at h
  obtain ⟨unlock, s1, hU, h1⟩ := bind_ok_elim h
  obtain ⟨clock, s2, hA, h2⟩ := bind_ok_elim h1
  obtain ⟨rc, s3, hC, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hR, h4⟩ := bind_ok_elim h3
  obtain ⟨now, s5, hN, h5⟩ := bind_ok_elim h4
  obtain ⟨hunlock, e1⟩ := readDataU64_ok hU
  simp only [stackAlloc, rawStackAlloc, SvmStep.ok.injEq] at hA
  obtain ⟨hclock, hs2⟩ := hA
  have h40 : ((40 : UInt64) + 7) &&& 0xFFFFFFFFFFFFFFF8 = 40 := by decide
  rw [h40, e1] at hclock hs2
  have hslot : s2.slot = s.slot := by rw [← hs2]
  obtain ⟨sc, hcall, hread, _⟩ :=
    (sysGetClock_spec clock s2).2 (by rw [← hclock]; exact hsp.1) (by rw [← hclock]; exact hsp.2)
  simp only [getClock] at hC
  rw [hcall] at hC
  simp only [SvmStep.ok.injEq] at hC
  have e4 : s4 = s3 := (require_ok hR).2
  simp only [loadU64, rawLoadU64, SvmStep.ok.injEq] at hN
  have hnow : now = s.slot := by
    rw [← hN.1, e4, ← hC.2, ← hslot, ← hread]
    congr 1
    bv_decide
  have hge : decide (now ≥ unlock) = true := (require_ok h5).1
  rw [hnow, hunlock] at hge
  exact of_decide_eq_true hge

/-- **THEOREM (`timelockRing_moves_notes_only_from_the_slot`)**: a spend through the ring
    succeeds only if the clock's slot has reached the slot the ring's config holds. Before it,
    the ring makes no call into the pool, so its authority signs nothing. -/
theorem timelockRing_moves_notes_only_from_the_slot
    (config authority poolProgram first count progId ix ixLen : UInt64) (s s' : SvmState)
    (hsp : StackHoldsClock s)
    (h : spendVia config authority poolProgram first count progId ix ixLen s = .ok () s') :
    s.readU64 (config + (ABI.accDataOffset + offUnlock)) ≤ s.slot := by
  unfold spendVia at h
  obtain ⟨_, s1, hCfg, h1⟩ := bind_ok_elim h
  obtain ⟨done, s2, hD, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hDr, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hDup, h4⟩ := bind_ok_elim h3
  obtain ⟨same, s5, hEq, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hSr, h6⟩ := bind_ok_elim h5
  obtain ⟨_, s7, hUn, _⟩ := bind_ok_elim h6
  have e1 : s1 = s := requireConfig_ok hCfg
  have e2 : s2 = s1 := (readDataU64_ok hD).2
  have e3 : s3 = s2 := (require_ok hDr).2
  have e4 : s4 = s3 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e5 : s5 = s4 := by
    obtain ⟨b, hb, _⟩ := pubkeyEq_spec (AccountView.keyPtr poolProgram)
      (AccountView.dataPtr config + offPool) s4
    rw [hb] at hEq
    simp only [SvmStep.ok.injEq] at hEq
    exact hEq.2.symm
  have e6 : s6 = s5 := (require_ok hSr).2
  have hs6 : s6 = s := by rw [e6, e5, e4, e3, e2, e1]
  rw [hs6] at hUn
  exact requireUnlocked_ok hsp hUn

/-- **THEOREM (`timelockRing_calls_only_its_pool`)**: a spend through the ring succeeds only if
    the program it calls is the pool whose address the config holds. So the authority's
    signature goes to that pool and to no other program. -/
theorem timelockRing_calls_only_its_pool
    (config authority poolProgram first count progId ix ixLen : UInt64) (s s' : SvmState)
    (h : spendVia config authority poolProgram first count progId ix ixLen s = .ok () s') :
    SameKey s (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool) := by
  unfold spendVia at h
  obtain ⟨_, s1, hCfg, h1⟩ := bind_ok_elim h
  obtain ⟨done, s2, hD, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hDr, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hDup, h4⟩ := bind_ok_elim h3
  obtain ⟨same, s5, hEq, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hSr, _⟩ := bind_ok_elim h5
  have e1 : s1 = s := requireConfig_ok hCfg
  have e2 : s2 = s1 := (readDataU64_ok hD).2
  have e3 : s3 = s2 := (require_ok hDr).2
  have e4 : s4 = s3 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have hs4 : s4 = s := by rw [e4, e3, e2, e1]
  rw [hs4] at hEq
  obtain ⟨b, hb, hiff⟩ := pubkeyEq_spec (AccountView.keyPtr poolProgram)
    (AccountView.dataPtr config + offPool) s
  rw [hb] at hEq
  simp only [SvmStep.ok.injEq] at hEq
  exact hiff.mp (by rw [hEq.1]; exact (require_ok hSr).1)

end Examples.TimelockRing
