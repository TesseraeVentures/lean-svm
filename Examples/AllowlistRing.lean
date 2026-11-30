/-
  Examples.AllowlistRing
  A ring for `Examples.ShieldedPool` whose notes are held by members only. A member is a
  wallet. A note of the ring names one as its data: the hash of the wallet's address. The ring
  keeps a list of those hashes, and signs a spend only when the member the notes name signs the
  transaction and is on the list, and when the new notes that stay in the ring name members
  too. So a note that names a member moves only with that member's signature, whoever holds
  its secret, and nobody off the list is paid inside the ring.

  **What it shows and hides.** The amounts stay private, as in any spend. Who pays whom inside
  the ring does not: a member signs, and the data of the notes spent and of the new notes are
  in the open. That is what an allow list is for.

  **Notes may leave.** A spend whose new notes are in no ring takes value out of the ring, to
  the recipient the proof names. New notes in another ring are refused.

  **The list** has up to eight members and is changed by the ring's admin, the wallet that
  signed when the config was written. A member taken off the list cannot spend, and their
  notes stay where they are until they are put back.

  The config account is owned by this program and holds 376 bytes:
    [0..8]     1 once initialized
    [8..16]    the last seed of the authority's address
    [16..48]   the admin's address
    [48..80]   the pool program's address
    [80..112]  the ring as a note's leaf carries it: the hash of the authority's address
    [112..120] the number of members
    [120..376] up to eight members, each the hash of a wallet's address

  Instructions:
    0 init   [config (writable), admin (signer)]           1 + pool program (32)
    1 add    [config (writable), admin (signer)]           1 + the member's address (32)
    3 remove [config (writable), admin (signer)]           1 + the member's address (32)
    2 or 4 spend [config, authority, pool program,         the pool's data for its instruction 2,
                  member (signer),                          a spend of SOL, or 4, a spend of tokens
                  then the pool's accounts for that spend]

  **What is proved here**, about this source under the model in `LeanSVM.Runtime`:
    * `allowlistRing_moves_notes_only_for_a_signer`: a spend through the ring succeeds only if
      the member's account signed, and only into the pool the config names.
    * `allowlistRing_moves_notes_only_for_a_listed_member`: and only if the hash of that
      account's address, which the program computes, is one of the entries of the list and is
      the data of the notes spent.
  That the new notes name members is checked by the same scan and is tested. That the
  authority's signature reaches the pool only through this call rests on the runtime.
-/
import LeanSVM
import Examples.ShieldedPool
import Examples.Ring

open LeanSVM
open LeanSVM.CPI (bind_ok_elim)
open Examples.PrivateSpend (require_ok)
open Examples.ShieldedPool (SameKey pubkeyEq_spec readDataU64_ok dataLen_ok isSigner_ok rootEntries)

namespace Examples.AllowlistRing

abbrev configLen  : UInt64 := 376
abbrev offInit    : UInt64 := 0
abbrev offBump    : UInt64 := 8
abbrev offAdmin   : UInt64 := 16
abbrev offPool    : UInt64 := 48
abbrev offRing    : UInt64 := 80
abbrev offCount   : UInt64 := 112
abbrev offMembers : UInt64 := 120
abbrev maxMembers : UInt64 := 8

abbrev errNotMember     : UInt64 := Err.custom 30
abbrev errNotTheirNote  : UInt64 := Err.custom 31
abbrev errOtherRing     : UInt64 := Err.custom 32
abbrev errListFull      : UInt64 := Err.custom 33
abbrev errAlreadyMember : UInt64 := Err.custom 34

/-- The config account is this program's, of the config's size and passed once. -/
@[noinline] def requireConfig (config progId : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup config
  let owned ← pubkeyEq (AccountView.ownerPtr config) progId
  SolanaM.require owned Err.illegalOwner
  let len ← AccountView.dataLen config
  SolanaM.require (len == configLen) Err.invalidAccountData

/-- The entry of the list that is `item`, or zero if none is. -/
def findListed (list item remaining : UInt64) : SolanaM Ptr := do
  if h : remaining == 0 then return 0
  else
    let same ← pubkeyEq list item
    if same then return list
    else findListed (list + 32) item (remaining - 1)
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

def handleInit (config progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 33) Err.invalidInstructionData
  requireConfig config progId
  let writable ← AccountView.isWritable config
  SolanaM.require writable Err.invalidAccountData
  let done ← AccountView.readDataU64 config offInit
  SolanaM.require (done == 0) Err.accountAlreadyInitialized
  let admin ← AccountView.nextCursor config
  AccountView.requireNonDup admin
  let signed ← AccountView.isSigner admin
  SolanaM.require signed Err.missingRequiredSignature
  -- The ring as a leaf carries it is the hash of the authority's address, which the runtime finds.
  let address ← stackAlloc 32
  let bump ← Examples.Ring.findAuthority config progId address
  Examples.ShieldedPool.hashAddress address (AccountView.dataPtr config + offRing)
  AccountView.writeDataU64 config offBump bump.toUInt64
  pubkeyCopy (AccountView.dataPtr config + offAdmin) (AccountView.keyPtr admin)
  pubkeyCopy (AccountView.dataPtr config + offPool) (ix + 1)
  AccountView.writeDataU64 config offCount 0
  AccountView.writeDataU64 config offInit 1

/-- The config is this program's and written, and the account after it is its admin's and
    signed. The admin's account is the answer. -/
@[noinline] def requireAdmin (config progId : Ptr) : SolanaM Ptr := do
  requireConfig config progId
  let writable ← AccountView.isWritable config
  SolanaM.require writable Err.invalidAccountData
  let done ← AccountView.readDataU64 config offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  let admin ← AccountView.nextCursor config
  AccountView.requireNonDup admin
  let signed ← AccountView.isSigner admin
  SolanaM.require signed Err.missingRequiredSignature
  let theirs ← pubkeyEq (AccountView.keyPtr admin) (AccountView.dataPtr config + offAdmin)
  SolanaM.require theirs Err.missingRequiredSignature
  return admin

/-- Put a wallet on the list: the hash of the address in the instruction, after the members
    already there. -/
def handleAdd (config progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 33) Err.invalidInstructionData
  let _ ← requireAdmin config progId
  let name ← stackAlloc 32
  Examples.ShieldedPool.hashAddress (ix + 1) name
  let count ← AccountView.readDataU64 config offCount
  SolanaM.require (count < maxMembers) errListFull
  let members := AccountView.dataPtr config + offMembers
  let there ← findListed members name count
  SolanaM.require (there == 0) errAlreadyMember
  pubkeyCopy (members + count * 32) name
  AccountView.writeDataU64 config offCount (count + 1)

/-- Take a wallet off the list. The last member takes its place. -/
def handleRemove (config progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 33) Err.invalidInstructionData
  let _ ← requireAdmin config progId
  let name ← stackAlloc 32
  Examples.ShieldedPool.hashAddress (ix + 1) name
  let count ← AccountView.readDataU64 config offCount
  let members := AccountView.dataPtr config + offMembers
  let there ← findListed members name count
  SolanaM.require (there != 0) errNotMember
  pubkeyCopy there (members + (count - 1) * 32)
  AccountView.writeDataU64 config offCount (count - 1)

/-- The 32 bytes are all zero: no ring. -/
@[noinline] def isNoRing (ring : Ptr) : SolanaM Bool := do
  let w0 ← rawLoadU64 ring
  let w1 ← rawLoadU64 (ring + 8)
  let w2 ← rawLoadU64 (ring + 16)
  let w3 ← rawLoadU64 (ring + 24)
  return (w0 ||| w1 ||| w2 ||| w3) == 0

/-- Where the new notes of a spend go. If they stay in this ring, each names a member. If they
    do not, they are in no ring: value leaves this ring only to the open, not into another
    ring. -/
@[noinline] def requireDestination (config ix count : UInt64) : SolanaM Unit := do
  let members := AccountView.dataPtr config + offMembers
  let stays ← pubkeyEq (ix + Examples.ShieldedPool.offOutRing) (AccountView.dataPtr config + offRing)
  if stays then
    Examples.Ring.requireListed members (ix + Examples.ShieldedPool.offOutData1) count errNotMember
    Examples.Ring.requireListed members (ix + Examples.ShieldedPool.offOutData2) count errNotMember
  else
    let leaves ← isNoRing (ix + Examples.ShieldedPool.offOutRing)
    SolanaM.require leaves errOtherRing

/-- A spend through the ring. The member's account signed, the hash of its address is on the
    list and is the data of the notes spent, and the new notes go where the ring allows. Only
    then does the ring call the pool, which checks the proof as it does for any spend. -/
def spendVia (config authority poolProgram member first count progId ix ixLen : UInt64) : SolanaM Unit := do
  requireConfig config progId
  let done ← AccountView.readDataU64 config offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  AccountView.requireNonDup poolProgram
  let same ← pubkeyEq (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool)
  SolanaM.require same Err.incorrectProgramId
  AccountView.requireNonDup member
  let signed ← AccountView.isSigner member
  SolanaM.require signed Err.missingRequiredSignature
  SolanaM.require (ixLen == Examples.ShieldedPool.spendLen) Err.invalidInstructionData
  let name ← stackAlloc 32
  Examples.ShieldedPool.hashAddress (AccountView.keyPtr member) name
  let members ← AccountView.readDataU64 config offCount
  Examples.Ring.requireListed (AccountView.dataPtr config + offMembers) name members errNotMember
  let theirs ← pubkeyEq (ix + Examples.ShieldedPool.offInData) name
  SolanaM.require theirs errNotTheirNote
  requireDestination config ix members
  let bump ← AccountView.readDataU8 config offBump
  Examples.Ring.callPool config authority poolProgram first count ix ixLen bump

def entrypoint (input : Ptr) : SolanaM Unit := do
  let (n, config, ix, progId) ← Input.parseIxOnly input
  SolanaM.require (ix.len >= 1) Err.invalidInstructionData
  let op ← loadU8 ix.ptr 0
  if op == 0 then
    SolanaM.require (n >= 2) Err.notEnoughAccountKeys
    handleInit config progId ix.ptr ix.len
  else if op == 1 then
    SolanaM.require (n >= 2) Err.notEnoughAccountKeys
    handleAdd config progId ix.ptr ix.len
  else if op == 3 then
    SolanaM.require (n >= 2) Err.notEnoughAccountKeys
    handleRemove config progId ix.ptr ix.len
  else if op == 2 || op == 4 then
    SolanaM.require (n >= 5) Err.notEnoughAccountKeys
    let authority ← AccountView.nextCursor config
    let poolProgram ← AccountView.nextCursor authority
    let member ← AccountView.nextCursor poolProgram
    let first ← AccountView.nextCursor member
    spendVia config authority poolProgram member first (n - 4) progId ix.ptr ix.len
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

/-- The steps of a spend through the ring, with everything before the member's address is
    hashed read from the state the instruction started in. `sa` is that state with room made on
    the stack for the hash, and `sh` the state once the hash is written at `name`. -/
theorem spendVia_steps {config authority poolProgram member first count progId ix ixLen : UInt64}
    {s s' : SvmState}
    (h : spendVia config authority poolProgram member first count progId ix ixLen s = .ok () s') :
    SameKey s (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool) ∧
    s.readU8 (member + 1) ≠ 0 ∧
    ∃ (sa sh : SvmState) (name : Ptr),
      sa = { s with stackSp := s.stackSp - 32 } ∧
      Examples.ShieldedPool.hashAddress (AccountView.keyPtr member) name sa = .ok () sh ∧
      (∃ p ∈ rootEntries (AccountView.dataPtr config + offMembers)
          (sh.readU64 (config + (ABI.accDataOffset + offCount))).toNat,
        SameKey sh p name) ∧
      SameKey sh (ix + Examples.ShieldedPool.offInData) name := by
  unfold spendVia at h
  obtain ⟨_, s1, hCfg, h1⟩ := bind_ok_elim h
  obtain ⟨done, s2, hD, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hDr, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hDup, h4⟩ := bind_ok_elim h3
  obtain ⟨same, s5, hEq, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hSr, h6⟩ := bind_ok_elim h5
  obtain ⟨_, s7, hMd, h7⟩ := bind_ok_elim h6
  obtain ⟨signed, s8, hSg, h8⟩ := bind_ok_elim h7
  obtain ⟨_, s9, hSgr, h9⟩ := bind_ok_elim h8
  obtain ⟨_, s10, hLen, h10⟩ := bind_ok_elim h9
  obtain ⟨name, sa, hAlloc, h11⟩ := bind_ok_elim h10
  obtain ⟨_, sh, hHash, h12⟩ := bind_ok_elim h11
  obtain ⟨members, s13, hCount, h13⟩ := bind_ok_elim h12
  obtain ⟨_, s14, hListed, h14⟩ := bind_ok_elim h13
  obtain ⟨theirs, s15, hTheirs, h15⟩ := bind_ok_elim h14
  obtain ⟨_, s16, hTr, _⟩ := bind_ok_elim h15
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
  have hpool : SameKey s (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool) :=
    hiff.mp (by rw [hEq.1]; exact (require_ok hSr).1)
  have e6 : s6 = s := by rw [(require_ok hSr).2, ← hEq.2]
  have e7 : s7 = s6 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hMd).2
  rw [e7, e6] at hSg
  have hsigned : s.readU8 (member + 1) ≠ 0 := by
    simp only [AccountView.isSigner, rawLoadU8, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure,
      SvmStep.ok.injEq] at hSg
    have ht : signed = true := (require_ok hSgr).1
    rw [← hSg.1] at ht
    simpa using ht
  have e8 : s8 = s := by rw [isSigner_ok hSg]
  have e9 : s9 = s8 := (require_ok hSgr).2
  have e10 : s10 = s9 := (require_ok hLen).2
  have hs10 : s10 = s := by rw [e10, e9, e8]
  rw [hs10] at hAlloc
  simp only [stackAlloc, rawStackAlloc, SvmStep.ok.injEq] at hAlloc
  have h32 : ((32 : UInt64) + 7) &&& 0xFFFFFFFFFFFFFFF8 = 32 := by decide
  rw [h32] at hAlloc
  obtain ⟨hcount, e13⟩ := readDataU64_ok hCount
  rw [e13] at hListed
  subst hcount
  obtain ⟨e14, hlisted⟩ := Examples.Ring.requireListed_ok _ _ _ _ _ sh s14 rfl hListed
  rw [e14] at hTheirs
  obtain ⟨c, hc, hciff⟩ := pubkeyEq_spec (ix + Examples.ShieldedPool.offInData) name sh
  rw [hc] at hTheirs
  simp only [SvmStep.ok.injEq] at hTheirs
  exact ⟨hpool, hsigned, sa, sh, name, hAlloc.2.symm, hHash, hlisted,
    hciff.mp (by rw [hTheirs.1]; exact (require_ok hTr).1)⟩

/-- **THEOREM (`allowlistRing_moves_notes_only_for_a_signer`)**: a spend through the ring succeeds
    only if the member's account signed the transaction, and only into the pool whose address
    the config holds. -/
theorem allowlistRing_moves_notes_only_for_a_signer
    (config authority poolProgram member first count progId ix ixLen : UInt64) (s s' : SvmState)
    (h : spendVia config authority poolProgram member first count progId ix ixLen s = .ok () s') :
    s.readU8 (member + 1) ≠ 0 ∧
    SameKey s (AccountView.keyPtr poolProgram) (AccountView.dataPtr config + offPool) := by
  obtain ⟨hpool, hsigned, _⟩ := spendVia_steps h
  exact ⟨hsigned, hpool⟩

/-- **THEOREM (`allowlistRing_moves_notes_only_for_a_listed_member`)**: a spend through the ring
    succeeds only if the hash of the member's address, as the program computed it, is one of the
    entries of the ring's list, and is the data of the notes the spend says it spends. The pool
    then checks that those notes do carry that data. -/
theorem allowlistRing_moves_notes_only_for_a_listed_member
    (config authority poolProgram member first count progId ix ixLen : UInt64) (s s' : SvmState)
    (h : spendVia config authority poolProgram member first count progId ix ixLen s = .ok () s') :
    ∃ (sh : SvmState) (name : Ptr),
      Examples.ShieldedPool.hashAddress (AccountView.keyPtr member) name
        { s with stackSp := s.stackSp - 32 } = .ok () sh ∧
      (∃ p ∈ rootEntries (AccountView.dataPtr config + offMembers)
          (sh.readU64 (config + (ABI.accDataOffset + offCount))).toNat,
        SameKey sh p name) ∧
      SameKey sh (ix + Examples.ShieldedPool.offInData) name := by
  obtain ⟨_, _, sa, sh, name, hsa, hHash, hlisted, htheirs⟩ := spendVia_steps h
  subst hsa
  exact ⟨sh, name, hHash, hlisted, htheirs⟩

end Examples.AllowlistRing
