/-
  Examples.ShieldedPool
  A small shielded pool for SOL, with no heap. Deposit any amount. Later, spend the note: pay any
  part of it to any address, send any part to someone else's note without a lamport leaving the
  pool, and keep the rest in a new note. Put in 12.45 SOL, take out 3.56 SOL, send a friend 2 SOL
  of what is left, and a note of 6.89 SOL remains that only its holder can spend.

  A note is an amount and a secret. Its holder shows the chain Poseidon(1, secret), the holder's
  key, and the note's leaf in the pool's Merkle tree is Poseidon(amount, holder's key, ring).
  Spending it shows Poseidon(2, secret), its nullifier.

  **Rings.** A note can belong to a ring: a program that decides when its notes move. The ring
  in a leaf is Poseidon of the two halves of the address of the ring's authority, or zero for a
  note in no ring. The pool spends a ringed note only when that authority signs the
  instruction, and an authority is a program address, so only the ring's program can make it
  sign, by calling the pool. The proof says which ring the note spent is in and which ring the
  two new notes are in, so a ring decides if its notes may leave. `Examples.TimelockRing`
  is a ring whose notes move only from a given slot on.

  - **Deposit** takes the amount from the depositor and appends the leaf to a Poseidon Merkle
    tree of depth 20, kept in the pool account as its right-hand frontier. The program makes the
    leaf itself from the amount it took, so a note cannot hold more than was paid in.
  - **Spend** takes a Groth16 proof that some leaf of the tree is a note with this nullifier, and
    that the amount paid out and the amounts of two new notes add up to it. The proof's one
    public input is Poseidon(root, nullifier, first new leaf, second new leaf, amount paid,
    recipient, ring of the note spent, ring of the new notes), which the program computes from
    the instruction, the recipient account's address and the account that signed as the ring's
    authority. The root is one of the last 32 the pool has had, so a proof stays good while other
    people's deposits and spends land ahead of it. So a proof pays one amount to one recipient
    and leaves two notes, and nobody learns which note it spends. The two new leaves join the
    tree.

    With an amount paid, it is a withdrawal, and the rest is change. With nothing paid, it is a
    private transfer: the chain is shown a nullifier and two leaves, and no amount and no party.
    The receiver's note is for a holder's key the receiver gave the sender, one key a note.

  **A note is spent once.** Each nullifier has one account of its own, at the program address
  with the seeds "null", the nullifier and the byte 255. A spend takes that account while the
  system program still owns it, and makes this program its owner with a call signed by those
  seeds, which the runtime allows for that address and no other. The byte is fixed, so a
  nullifier has one account. About half of all nullifiers have no such address, and a note with
  one of those could not be spent, so whoever makes a note picks a secret whose nullifier has
  one (`scripts/zk-fixtures` shows how).

  The Groth16 check is `Examples.PrivateSpend`'s, with this pool's key.

  Accounts and instruction data, by the first byte of the data:
    0 init      [pool (writable)]                                       1 byte
    1 deposit   [depositor (signer, writable), pool (writable), system] 1 + amount (u64) + holder's key (32) + ring (32)
    2 spend     [pool (writable), recipient (writable),                 1 + -A (32) + B (64) + C (32) + nullifier (32)
                 the nullifier's account (writable),                      + two new leaves (32 each) + amount paid (u64)
                 payer (signer, writable), system,                        + the root the proof is for (32)
                 and for a ringed note the ring's authority (signer)]     + the ring of the new notes (32)

  The payer funds the nullifier's account, 890,880 lamports of rent for an account with no data.

  The pool account is owned by the program and holds 1,728 bytes:
    [0..8]      1 once initialized
    [8..16]     the number of leaves
    [16..48]    the tree's root
    [48..688]   the frontier: for each height, the last left-hand node waiting for its right
    [688..696]  where the next root goes in the ring below
    [696..704]  how many roots the ring holds, up to 32
    [704..1728] the last 32 roots, 32 bytes each

  What it leaves out, each of which a pool for real use needs:
  - It remembers 32 roots, so a proof must land within 32 changes of the tree after it is
    built.
  - What is deposited and what is paid out are public, as they must be where SOL crosses the
    pool's edge. What moves between notes inside the pool is not.
  - A sender tells a receiver about their note off chain. A real pool encrypts that to the
    receiver in the transaction.
  - A spend takes one note. A real pool lets a spend join two.
  - No fee and no relayer.
  - The key is for this example only (`Examples.ShieldedPoolKey`).
-/
import LeanSVM
import Examples.PrivateSpend
import Examples.ShieldedPoolKey

open LeanSVM
open LeanSVM.CPI (bind_ok_elim)

namespace Examples.ShieldedPool

abbrev treeDepth    : UInt64 := 20
abbrev maxLeaves    : UInt64 := 1048576
abbrev maxRoots     : UInt64 := 32

abbrev poolLen      : UInt64 := 1728
abbrev offInit      : UInt64 := 0
abbrev offLeaves    : UInt64 := 8
abbrev offRoot      : UInt64 := 16
abbrev offFrontier  : UInt64 := 48
abbrev offRootNext  : UInt64 := 688
abbrev offRootCount : UInt64 := 696
abbrev offRoots     : UInt64 := 704

/-- The first seed of a nullifier's account: the four bytes "null". -/
abbrev nullifierTag  : UInt32 := 0x6c6c756e
/-- The last seed of a nullifier's account. It is fixed, so a nullifier has one account. -/
abbrev nullifierSeed : UInt8 := 255
/-- The rent of an account with no data, which a nullifier's account holds. -/
abbrev nullifierRent : UInt64 := 890880

/-! The pool's own errors. The proof's are `Examples.PrivateSpend`'s, 1 to 7. -/
abbrev errSpent     : UInt64 := Err.custom 8
abbrev errNotMarked : UInt64 := Err.custom 9
abbrev errTreeFull  : UInt64 := Err.custom 10
abbrev errAmount    : UInt64 := Err.custom 11
abbrev errRoot      : UInt64 := Err.custom 12

/-- The pool account is this program's, writable, of the pool's size and passed once. -/
@[noinline] def requirePool (pool progId : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup pool
  let writable ← AccountView.isWritable pool
  SolanaM.require writable Err.invalidAccountData
  let owned ← pubkeyEq (AccountView.ownerPtr pool) progId
  SolanaM.require owned Err.illegalOwner
  let len ← AccountView.dataLen pool
  SolanaM.require (len == poolLen) Err.invalidAccountData

/-! ### Amounts as field elements -/

/-- The eight bytes of a word in the other order. -/
@[inline] def byteSwap64 (a : UInt64) : UInt64 :=
  ((a &&& 0xFF) <<< 56) ||| (((a >>> 8) &&& 0xFF) <<< 48) ||| (((a >>> 16) &&& 0xFF) <<< 40) |||
  (((a >>> 24) &&& 0xFF) <<< 32) ||| (((a >>> 32) &&& 0xFF) <<< 24) |||
  (((a >>> 40) &&& 0xFF) <<< 16) ||| (((a >>> 48) &&& 0xFF) <<< 8) ||| (a >>> 56)

/-- A lamport amount as the field element `sol_poseidon` reads: 32 big-endian bytes, the amount
    in the last eight. -/
@[inline] def writeAmountField (dst : Ptr) (amount : UInt64) : SolanaM Unit := do
  storeU64 dst 0 0
  storeU64 dst 8 0
  storeU64 dst 16 0
  storeU64 dst 24 (byteSwap64 amount)

/-! ### The roots the pool remembers -/

/-- Put the tree's root into the ring of the last 32, over the oldest once the ring is full. -/
@[noinline] def recordRoot (pool : Ptr) : SolanaM Unit := do
  let next ← AccountView.readDataU64 pool offRootNext
  pubkeyCopy (AccountView.dataPtr pool + offRoots + next * 32) (AccountView.dataPtr pool + offRoot)
  AccountView.writeDataU64 pool offRootNext ((next + 1) &&& 31)
  let count ← AccountView.readDataU64 pool offRootCount
  if count < maxRoots then
    AccountView.writeDataU64 pool offRootCount (count + 1)

/-- One of the `remaining` roots from `roots` on is this one. -/
def requireKnownRoot (roots root remaining : UInt64) : SolanaM Unit := do
  if h : remaining == 0 then SolanaM.fail errRoot
  else
    let same ← pubkeyEq roots root
    if same then return ()
    else requireKnownRoot (roots + 32) root (remaining - 1)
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

/-! ### Init -/

def handleInit (pool progId : Ptr) : SolanaM Unit := do
  requirePool pool progId
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 0) Err.accountAlreadyInitialized
  Examples.ShieldedPoolKey.writeEmptyRoot (AccountView.dataPtr pool + offRoot)
  AccountView.writeDataU64 pool offLeaves 0
  AccountView.writeDataU64 pool offRootNext 0
  AccountView.writeDataU64 pool offRootCount 0
  recordRoot pool
  AccountView.writeDataU64 pool offInit 1

/-! ### The tree -/

/-- The levels of one insertion that are still to do, from the bottom. `work` is one block of
    stack: the empty subtrees' hashes at 0, the node being carried up at 640, the hash's output
    at 672 and the two slices `sol_poseidon` reads at 704. `index` is the leaf's index shifted
    right once a level, so its lowest bit tells a left child from a right one.

    A left child waits in the frontier, and its parent is its hash with an empty subtree. A right
    child's parent is the hash of the waiting left child with it. -/
def insertLevels (index frontier work remaining : UInt64) : SolanaM Unit := do
  if h : remaining == 0 then return ()
  else
    let level := (treeDepth - remaining) * 32
    let node := work + 640
    let out := work + 672
    let vals := work + 704
    if index &&& 1 == 0 then
      pubkeyCopy (frontier + level) node
      storeU64 vals 0 node
      storeU64 vals 16 (work + level)
    else
      storeU64 vals 0 (frontier + level)
      storeU64 vals 16 node
    let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian vals 2 out
    SolanaM.require (rc == 0) Examples.PrivateSpend.errValues
    pubkeyCopy node out
    insertLevels (index >>> 1) frontier work (remaining - 1)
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

/-- Append a leaf to the tree, write the new root and remember it. -/
@[noinline] def insertLeaf (pool leaf : Ptr) : SolanaM Unit := do
  let index ← AccountView.readDataU64 pool offLeaves
  SolanaM.require (index < maxLeaves) errTreeFull
  let work ← stackAlloc 736
  Examples.ShieldedPoolKey.writeEmptyHashes work
  pubkeyCopy (work + 640) leaf
  storeU64 work 712 32
  storeU64 work 728 32
  insertLevels index (AccountView.dataPtr pool + offFrontier) work treeDepth
  pubkeyCopy (AccountView.dataPtr pool + offRoot) (work + 640)
  AccountView.writeDataU64 pool offLeaves (index + 1)
  recordRoot pool

/-! ### Deposit -/

/-- The leaf of a note of `amount` for this holder's key in this ring, Poseidon(amount, key,
    ring), appended to the tree. The amount is the one the program took, so the note holds no
    more than was paid. -/
@[noinline] def depositNote (pool holderKey ring amount : UInt64) : SolanaM Unit := do
  let buf ← stackAlloc 112
  writeAmountField buf amount
  storeU64 buf 32 buf
  storeU64 buf 40 32
  storeU64 buf 48 holderKey
  storeU64 buf 56 32
  storeU64 buf 64 ring
  storeU64 buf 72 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian (buf + 32) 3 (buf + 80)
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues
  insertLeaf pool (buf + 80)

def handleDeposit (depositor progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 73) Err.invalidInstructionData
  let pool ← AccountView.nextCursor depositor
  let sysProg ← AccountView.nextCursor pool
  AccountView.requireNonDup depositor
  let signed ← AccountView.isSigner depositor
  SolanaM.require signed Err.missingRequiredSignature
  requirePool pool progId
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  CPI.checkSystemProg sysProg
  let amount ← rawLoadU64 (ix + 1)
  SolanaM.require (amount != 0) errAmount
  CPI.systemTransfer sysProg depositor pool amount
  depositNote pool (ix + 9) (ix + 41) amount

/-! ### A nullifier's account -/

/-- The account's owner is the system program, whose address is all zeros: nothing has claimed
    it. -/
@[noinline] def ownerIsSystem (acc : Ptr) : SolanaM Bool := do
  let w0 ← rawLoadU64 (acc + 40)
  let w1 ← rawLoadU64 (acc + 48)
  let w2 ← rawLoadU64 (acc + 56)
  let w3 ← rawLoadU64 (acc + 64)
  return (w0 ||| w1 ||| w2 ||| w3) == 0

/-- The nullifier's account has not been used: it is passed once, writable, and the system
    program still owns it. -/
@[noinline] def requireFresh (nf : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup nf
  let writable ← AccountView.isWritable nf
  SolanaM.require writable Err.invalidAccountData
  let free ← ownerIsSystem nf
  SolanaM.require free errSpent

/-- Mark the nullifier spent: fund its account, and make this program its owner with a call
    signed by the seeds "null", the nullifier and 255. The runtime lets those seeds sign for the
    address they derive and for no other, so an account that is not this nullifier's is refused
    there. Then look: the account must have left the system program's hands. -/
@[noinline] def markSpent (sysProg payer nf progId nullifier : Ptr) : SolanaM Unit := do
  CPI.systemTransfer sysProg payer nf nullifierRent
  CPI.systemAssignSigned sysProg nf progId nullifierTag nullifier nullifierSeed
  let free ← ownerIsSystem nf
  SolanaM.require (!free) errNotMarked

/-! ### Rings -/

/-- The ring whose authority is this account, written at `ring`: Poseidon of the two halves of
    its address. The account must have signed the instruction. A ring's authority is a program
    address, which signs only when its program calls the pool, so this is the gate a ringed note
    passes through. -/
@[noinline] def ringOfSigner (authority ring : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup authority
  let signed ← AccountView.isSigner authority
  SolanaM.require signed Err.missingRequiredSignature
  let buf ← stackAlloc 96
  let key := AccountView.keyPtr authority
  let k0 ← loadU64 key 0
  let k1 ← loadU64 key 8
  let k2 ← loadU64 key 16
  let k3 ← loadU64 key 24
  storeU64 buf 0 0
  storeU64 buf 8 0
  storeU64 buf 16 k0
  storeU64 buf 24 k1
  storeU64 buf 32 0
  storeU64 buf 40 0
  storeU64 buf 48 k2
  storeU64 buf 56 k3
  storeU64 buf 64 buf
  storeU64 buf 72 32
  storeU64 buf 80 (buf + 32)
  storeU64 buf 88 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian (buf + 64) 2 ring
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues

/-! ### Spend -/

/-- Poseidon(root, nullifier, first new leaf, second new leaf, amount paid, recipient, ring of
    the note spent, ring of the new notes), written where the multiplication reads its scalar. An address is 32 bytes and a field element is a
    little less, so the recipient goes in as two halves of 16 bytes, each a 32-byte big-endian
    number. -/
@[noinline] def hashPublicInput (root recipient nullifier out1 out2 amount inRing outRing mulIn : UInt64) :
    SolanaM Unit := do
  let buf ← stackAlloc 96
  let key := AccountView.keyPtr recipient
  let k0 ← loadU64 key 0
  let k1 ← loadU64 key 8
  let k2 ← loadU64 key 16
  let k3 ← loadU64 key 24
  storeU64 buf 0 0
  storeU64 buf 8 0
  storeU64 buf 16 k0
  storeU64 buf 24 k1
  storeU64 buf 32 0
  storeU64 buf 40 0
  storeU64 buf 48 k2
  storeU64 buf 56 k3
  writeAmountField (buf + 64) amount
  let vals ← stackAlloc 144
  storeU64 vals 0  root
  storeU64 vals 8  32
  storeU64 vals 16 nullifier
  storeU64 vals 24 32
  storeU64 vals 32 out1
  storeU64 vals 40 32
  storeU64 vals 48 out2
  storeU64 vals 56 32
  storeU64 vals 64 (buf + 64)
  storeU64 vals 72 32
  storeU64 vals 80 buf
  storeU64 vals 88 32
  storeU64 vals 96 (buf + 32)
  storeU64 vals 104 32
  storeU64 vals 112 inRing
  storeU64 vals 120 32
  storeU64 vals 128 outRing
  storeU64 vals 136 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian vals 9 (mulIn + 64)
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues

/-- The proof at `proof` shows a note of the tree with this root and this nullifier, in the ring
    `inRing`, whose amount is `amount` and the amounts of the two new leaves together, which are
    in the ring `outRing`, for this recipient. -/
@[noinline] def verifySpend (root recipient proof nullifier out1 out2 amount inRing outRing : UInt64) :
    SolanaM Unit := do
  let pairing ← stackAlloc 768
  let mulIn ← stackAlloc 96
  let addIn ← stackAlloc 128
  Examples.ShieldedPoolKey.write pairing mulIn addIn
  hashPublicInput root recipient nullifier out1 out2 amount inRing outRing mulIn
  Examples.PrivateSpend.loadProof proof pairing
  Examples.PrivateSpend.prepareInput pairing mulIn addIn
  Examples.PrivateSpend.checkPairing pairing

/-- Write the two balances the spend worked out at its start. -/
@[noinline] def settleSpend (pool recipient newPool newTo : UInt64) : SolanaM Unit := do
  AccountView.setLamports pool newPool
  AccountView.setLamports recipient newTo

/-- A spend. What it will pay is worked out from the two balances as they are before the proof
    is looked at, and written last, after the proof is accepted, the two new notes have joined
    the tree and the nullifier's account is marked. So the payment does not depend on anything
    those steps do in between. -/
def spendWith (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 297) Err.invalidInstructionData
  requirePool pool progId
  AccountView.requireNonDup recipient
  let writable ← AccountView.isWritable recipient
  SolanaM.require writable Err.invalidAccountData
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  requireFresh nf
  AccountView.requireNonDup payer
  let signed ← AccountView.isSigner payer
  SolanaM.require signed Err.missingRequiredSignature
  CPI.checkSystemProg sysProg
  let rootCount ← AccountView.readDataU64 pool offRootCount
  requireKnownRoot (AccountView.dataPtr pool + offRoots) (ix + 233) rootCount
  let amount ← rawLoadU64 (ix + 225)
  let poolBal ← AccountView.lamports pool
  let newPool ← checkedSub64 poolBal amount Err.insufficientFunds
  let toBal ← AccountView.lamports recipient
  let newTo ← checkedAdd64 toBal amount
  verifySpend (ix + 233) recipient (ix + 1) (ix + 129) (ix + 161) (ix + 193) amount inRing (ix + 265)
  insertLeaf pool (ix + 161)
  insertLeaf pool (ix + 193)
  markSpent sysProg payer nf progId (ix + 129)
  settleSpend pool recipient newPool newTo

/-- The accounts of a spend, in the order the instruction gives them. With a sixth account the
    note spent is in that account's ring, and the account must have signed. With five, it is in
    no ring: the ring is zero, and a proof for a ringed note does not fit. -/
def handleSpend (pool progId ix ixLen n : UInt64) : SolanaM Unit := do
  let recipient ← AccountView.nextCursor pool
  let nf ← AccountView.nextCursor recipient
  let payer ← AccountView.nextCursor nf
  let sysProg ← AccountView.nextCursor payer
  let ring ← stackAlloc 32
  if n >= 6 then
    let authority ← AccountView.nextCursor sysProg
    ringOfSigner authority ring
  else
    storeU64 ring 0 0
    storeU64 ring 8 0
    storeU64 ring 16 0
    storeU64 ring 24 0
  spendWith pool recipient nf payer sysProg progId ix ixLen ring

def entrypoint (input : Ptr) : SolanaM Unit := do
  let (n, a0, ix, progId) ← Input.parseIxOnly input
  SolanaM.require (ix.len >= 1) Err.invalidInstructionData
  let op ← loadU8 ix.ptr 0
  if op == 0 then
    SolanaM.require (n >= 1) Err.notEnoughAccountKeys
    handleInit a0 progId
  else if op == 1 then
    SolanaM.require (n >= 3) Err.notEnoughAccountKeys
    handleDeposit a0 progId ix.ptr ix.len
  else if op == 2 then
    SolanaM.require (n >= 5) Err.notEnoughAccountKeys
    handleSpend a0 progId ix.ptr ix.len n
  else
    SolanaM.fail Err.invalidInstructionData

/-! ### What is proved -/

open Examples.PrivateSpend (PairingAnsweredOne checkPairing_ok require_ok)

/-- Swapping a word's bytes twice gives the word back, and one known value. -/
theorem byteSwap64_involutive (a : UInt64) : byteSwap64 (byteSwap64 a) = a := by
  unfold byteSwap64
  bv_decide

theorem byteSwap64_example : byteSwap64 0x0102030405060708 = 0x0807060504030201 := by
  decide

/-- **THEOREM (`verifySpend_ok`)**: the proof check succeeds only if the runtime's pairing
    function answered one for the pairing buffer. -/
theorem verifySpend_ok (root recipient proof nullifier out1 out2 amount inRing outRing : UInt64)
    (s s' : SvmState)
    (h : verifySpend root recipient proof nullifier out1 out2 amount inRing outRing s = .ok () s') :
    ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  unfold verifySpend at h
  obtain ⟨pairing, _, _, h1⟩ := bind_ok_elim h
  obtain ⟨mulIn, _, _, h2⟩ := bind_ok_elim h1
  obtain ⟨addIn, _, _, h3⟩ := bind_ok_elim h2
  obtain ⟨_, _, _, h4⟩ := bind_ok_elim h3
  obtain ⟨_, _, _, h5⟩ := bind_ok_elim h4
  obtain ⟨_, _, _, h6⟩ := bind_ok_elim h5
  obtain ⟨_, s1, _, h7⟩ := bind_ok_elim h6
  exact ⟨pairing, s1, checkPairing_ok pairing s1 s' h7⟩

/-! ### Keys, and the roots the pool holds -/

/-- The 32 bytes at `p` and at `q` are the same, as the four words `pubkeyEq` compares. -/
def SameKey (s : SvmState) (p q : Ptr) : Prop :=
  s.readU64 p = s.readU64 q ∧ s.readU64 (p + 8) = s.readU64 (q + 8) ∧
  s.readU64 (p + 16) = s.readU64 (q + 16) ∧ s.readU64 (p + 24) = s.readU64 (q + 24)

/-- `pubkeyEq` reads and changes nothing, and answers true exactly when the two keys are the same. -/
theorem pubkeyEq_spec (p q : Ptr) (s : SvmState) :
    ∃ b, pubkeyEq p q s = .ok b s ∧ (b = true ↔ SameKey s p q) := by
  unfold pubkeyEq rawLoadU64
  by_cases h0 : s.readU64 p = s.readU64 q
  · by_cases h1 : s.readU64 (p + 8) = s.readU64 (q + 8)
    · by_cases h2 : s.readU64 (p + 16) = s.readU64 (q + 16)
      · by_cases h3 : s.readU64 (p + 24) = s.readU64 (q + 24)
        · exact ⟨true, by simp [Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure, h0, h1, h2, h3],
            by simp [SameKey, h0, h1, h2, h3]⟩
        · exact ⟨false, by simp [Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure, h0, h1, h2, h3],
            by simp [SameKey, h3]⟩
      · exact ⟨false, by simp [Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure, h0, h1, h2],
          by simp [SameKey, h2]⟩
    · exact ⟨false, by simp [Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure, h0, h1],
        by simp [SameKey, h1]⟩
  · exact ⟨false, by simp [Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure, h0],
      by simp [SameKey, h0]⟩

/-- The addresses of `n` roots kept one after another from `roots`, as the scan walks them. -/
def rootEntries (roots : Ptr) : Nat → List Ptr
  | 0 => []
  | n + 1 => roots :: rootEntries (roots + 32) n

/-- **THEOREM (`requireKnownRoot_ok`)**: the scan of the roots succeeds only if one of those it
    walks is the root asked about, and it changes nothing. -/
theorem requireKnownRoot_ok (n : Nat) : ∀ (roots root remaining : UInt64) (s s' : SvmState),
    remaining.toNat = n → requireKnownRoot roots root remaining s = .ok () s' →
    s' = s ∧ ∃ p ∈ rootEntries roots n, SameKey s p root := by
  induction n with
  | zero =>
    intro roots root remaining s s' hn h
    have hz : remaining = 0 := UInt64.toNat_inj.mp (by rw [hn]; rfl)
    subst hz
    unfold requireKnownRoot at h
    simp [SolanaM.fail] at h
  | succ k ih =>
    intro roots root remaining s s' hn h
    have hne : (remaining == 0) = false := by
      apply beq_false_of_ne
      intro hz
      rw [hz] at hn
      have h0 : (0 : UInt64).toNat = 0 := rfl
      omega
    unfold requireKnownRoot at h
    simp only [hne, Bool.false_eq_true, ↓reduceDIte] at h
    obtain ⟨same, s1, hEq, hrest⟩ := bind_ok_elim h
    obtain ⟨b, hb, hiff⟩ := pubkeyEq_spec roots root s
    rw [hb] at hEq
    simp only [SvmStep.ok.injEq] at hEq
    obtain ⟨hbsame, hs1⟩ := hEq
    subst hs1
    subst hbsame
    cases b with
    | true =>
      simp only [↓reduceIte, Pure.pure, SolanaM.pure, SvmStep.ok.injEq, true_and] at hrest
      exact ⟨hrest.symm, roots, by simp [rootEntries], hiff.mp rfl⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hrest
      have h1 : (1 : UInt64).toNat = 1 := rfl
      have hk : (remaining - 1).toNat = k := by
        rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), h1]
        omega
      obtain ⟨hs', p, hp, hsame⟩ := ih (roots + 32) root (remaining - 1) s s' hk hrest
      exact ⟨hs', p, by simp only [rootEntries, List.mem_cons]; exact Or.inr hp, hsame⟩

/-! ### Steps of a spend that only read -/

theorem isWritable_ok {acc : Ptr} {b : Bool} {s s' : SvmState}
    (h : AccountView.isWritable acc s = .ok b s') : s' = s := by
  simp only [AccountView.isWritable, rawLoadU8, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure,
    SvmStep.ok.injEq] at h
  exact h.2.symm

theorem isSigner_ok {acc : Ptr} {b : Bool} {s s' : SvmState}
    (h : AccountView.isSigner acc s = .ok b s') : s' = s := by
  simp only [AccountView.isSigner, rawLoadU8, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure,
    SvmStep.ok.injEq] at h
  exact h.2.symm

theorem dataLen_ok {acc : Ptr} {v : UInt64} {s s' : SvmState}
    (h : AccountView.dataLen acc s = .ok v s') : s' = s := by
  simp only [AccountView.dataLen, rawLoadU64, SvmStep.ok.injEq] at h
  exact h.2.symm

theorem readDataU64_ok {acc off v : UInt64} {s s' : SvmState}
    (h : AccountView.readDataU64 acc off s = .ok v s') :
    v = s.readU64 (acc + (ABI.accDataOffset + off)) ∧ s' = s := by
  simp only [AccountView.readDataU64, rawLoadU64, SvmStep.ok.injEq] at h
  exact ⟨h.1.symm, h.2.symm⟩

theorem rawLoadU64_spec {p v : UInt64} {s s' : SvmState}
    (h : rawLoadU64 p s = .ok v s') : v = s.readU64 p ∧ s' = s := by
  simp only [rawLoadU64, SvmStep.ok.injEq] at h
  exact ⟨h.1.symm, h.2.symm⟩

theorem lamports_spec {acc : Ptr} {v : UInt64} {s s' : SvmState}
    (h : AccountView.lamports acc s = .ok v s') : v = s.readU64 (acc + 72) ∧ s' = s := by
  simp only [AccountView.lamports, rawLoadU64, SvmStep.ok.injEq] at h
  exact ⟨h.1.symm, h.2.symm⟩

theorem checkedSub64_spec {a b e v : UInt64} {s s' : SvmState}
    (h : checkedSub64 a b e s = .ok v s') : b ≤ a ∧ v = a - b ∧ s' = s := by
  unfold checkedSub64 at h
  obtain ⟨_, s1, hr, hp⟩ := bind_ok_elim h
  obtain ⟨hc, hs1⟩ := require_ok hr
  simp only [Pure.pure, SolanaM.pure, SvmStep.ok.injEq] at hp
  exact ⟨by simpa using hc, hp.1.symm, by rw [← hp.2, hs1]⟩

theorem checkedAdd64_spec {a b v : UInt64} {s s' : SvmState}
    (h : checkedAdd64 a b s = .ok v s') : a ≤ a + b ∧ v = a + b ∧ s' = s := by
  unfold checkedAdd64 at h
  obtain ⟨_, s1, hr, hp⟩ := bind_ok_elim h
  obtain ⟨hc, hs1⟩ := require_ok hr
  simp only [Pure.pure, SolanaM.pure, SvmStep.ok.injEq] at hp
  exact ⟨by simpa using hc, hp.1.symm, by rw [← hp.2, hs1]⟩

/-- The pool's checks read and change nothing. -/
theorem requirePool_ok {pool progId : Ptr} {s s' : SvmState}
    (h : requirePool pool progId s = .ok () s') : s' = s := by
  unfold requirePool at h
  obtain ⟨_, s1, hDup, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, hW, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hWr, h3⟩ := bind_ok_elim h2
  obtain ⟨owned, s4, hOwn, h4⟩ := bind_ok_elim h3
  obtain ⟨_, s5, hOr, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hLen, h6⟩ := bind_ok_elim h5
  have e1 : s1 = s := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e2 : s2 = s1 := isWritable_ok hW
  have e3 : s3 = s2 := (require_ok hWr).2
  have e4 : s4 = s3 := by
    obtain ⟨b, hb, _⟩ := pubkeyEq_spec (AccountView.ownerPtr pool) progId s3
    rw [hb] at hOwn
    simp only [SvmStep.ok.injEq] at hOwn
    exact hOwn.2.symm
  have e5 : s5 = s4 := (require_ok hOr).2
  have e6 : s6 = s5 := dataLen_ok hLen
  have e7 : s' = s6 := (require_ok h6).2
  rw [e7, e6, e5, e4, e3, e2, e1]

/-! ### A nullifier's account, as the program reads it -/

/-- The four words of the account's owner are zero: the system program owns it. -/
def OwnerIsSystem (s : SvmState) (acc : Ptr) : Prop :=
  (s.readU64 (acc + 40) ||| s.readU64 (acc + 48) ||| s.readU64 (acc + 56) ||| s.readU64 (acc + 64)) = 0

/-- `ownerIsSystem` reads and changes nothing, and answers true exactly when the system program
    owns the account. -/
theorem ownerIsSystem_spec (acc : Ptr) (s : SvmState) :
    ∃ b, ownerIsSystem acc s = .ok b s ∧ (b = true ↔ OwnerIsSystem s acc) :=
  ⟨(s.readU64 (acc + 40) ||| s.readU64 (acc + 48) ||| s.readU64 (acc + 56) ||| s.readU64 (acc + 64)) == 0,
    by simp [ownerIsSystem, rawLoadU64, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure],
    by simp [OwnerIsSystem]⟩

/-- A nullifier's account is taken only while the system program owns it, and looking changes
    nothing. -/
theorem requireFresh_ok {nf : Ptr} {s s' : SvmState}
    (h : requireFresh nf s = .ok () s') : s' = s ∧ OwnerIsSystem s nf := by
  unfold requireFresh at h
  obtain ⟨_, s1, hDup, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, hW, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hWr, h3⟩ := bind_ok_elim h2
  obtain ⟨free, s4, hOwn, hReq⟩ := bind_ok_elim h3
  have e1 : s1 = s := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e2 : s2 = s1 := isWritable_ok hW
  have e3 : s3 = s2 := (require_ok hWr).2
  have hs3 : s3 = s := by rw [e3, e2, e1]
  rw [hs3] at hOwn
  obtain ⟨b, hb, hiff⟩ := ownerIsSystem_spec nf s
  rw [hb] at hOwn
  simp only [SvmStep.ok.injEq] at hOwn
  obtain ⟨hfree, hs4⟩ := require_ok hReq
  exact ⟨by rw [hs4, ← hOwn.2], hiff.mp (by rw [hOwn.1]; exact hfree)⟩

/-- **THEOREM (`markSpent_ok`)**: marking succeeds only if, when it is done, the system program no
    longer owns the nullifier's account. Whatever the two calls into the system program did, the
    program looked afterwards. -/
theorem markSpent_ok {sysProg payer nf progId nullifier : Ptr} {s s' : SvmState}
    (h : markSpent sysProg payer nf progId nullifier s = .ok () s') : ¬ OwnerIsSystem s' nf := by
  unfold markSpent at h
  obtain ⟨_, _, _, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, _, h2⟩ := bind_ok_elim h1
  obtain ⟨free, s3, hOwn, hReq⟩ := bind_ok_elim h2
  obtain ⟨b, hb, hiff⟩ := ownerIsSystem_spec nf s2
  rw [hb] at hOwn
  simp only [SvmStep.ok.injEq] at hOwn
  obtain ⟨hnot, hs'⟩ := require_ok hReq
  have hs2 : s' = s2 := by rw [hs', ← hOwn.2]
  rw [hs2]
  intro hsys
  have hb' : b = true := hiff.mpr hsys
  rw [← hOwn.1, hb'] at hnot
  exact absurd hnot (by decide)

/-! ### The ring's gate -/

/-- **THEOREM (`ringOfSigner_ok`)**: the pool takes an account as a ring's authority only if that
    account signed the instruction. So a spend that names a ring has that ring's signature, and
    a ring's authority, being a program address, signs only when the ring's program calls. -/
theorem ringOfSigner_ok {authority ring : Ptr} {s s' : SvmState}
    (h : ringOfSigner authority ring s = .ok () s') : s.readU8 (authority + 1) ≠ 0 := by
  unfold ringOfSigner at h
  obtain ⟨_, s1, hDup, h1⟩ := bind_ok_elim h
  obtain ⟨signed, s2, hSg, h2⟩ := bind_ok_elim h1
  obtain ⟨_, _, hReq, _⟩ := bind_ok_elim h2
  have e1 : s1 = s := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  rw [e1] at hSg
  simp only [AccountView.isSigner, rawLoadU8, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure,
    SvmStep.ok.injEq] at hSg
  have hsigned : signed = true := (require_ok hReq).1
  rw [← hSg.1] at hsigned
  simpa using hsigned

/-! ### The steps of a spend -/

/-- The steps of a spend that succeeds, with everything before the proof check read from the
    state the instruction started in: the nullifier's account, the root, the amount, and the two
    balances the settlement will write. The theorems below all start here. -/
theorem spendWith_steps {pool recipient nf payer sysProg progId ix ixLen inRing : Ptr} {s s' : SvmState}
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    ∃ sv si sj sm,
      OwnerIsSystem s nf ∧
      s.readU64 (ix + 225) ≤ s.readU64 (pool + 72) ∧
      s.readU64 (recipient + 72) ≤ s.readU64 (recipient + 72) + s.readU64 (ix + 225) ∧
      requireKnownRoot (AccountView.dataPtr pool + offRoots) (ix + 233)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))) s = .ok () s ∧
      verifySpend (ix + 233) recipient (ix + 1) (ix + 129) (ix + 161) (ix + 193) (s.readU64 (ix + 225))
        inRing (ix + 265) s = .ok () sv ∧
      insertLeaf pool (ix + 161) sv = .ok () si ∧
      insertLeaf pool (ix + 193) si = .ok () sj ∧
      markSpent sysProg payer nf progId (ix + 129) sj = .ok () sm ∧
      settleSpend pool recipient
        (s.readU64 (pool + 72) - s.readU64 (ix + 225))
        (s.readU64 (recipient + 72) + s.readU64 (ix + 225)) sm = .ok () s' := by
  unfold spendWith at h
  obtain ⟨_, s1, hLen, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, hPool, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hDup, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hW, h4⟩ := bind_ok_elim h3
  obtain ⟨_, s5, hWr, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hDone, h6⟩ := bind_ok_elim h5
  obtain ⟨_, s7, hDr, h7⟩ := bind_ok_elim h6
  obtain ⟨_, s8, hFresh, h8⟩ := bind_ok_elim h7
  obtain ⟨_, s9, hPd, h9⟩ := bind_ok_elim h8
  obtain ⟨_, s10, hSg, h10⟩ := bind_ok_elim h9
  obtain ⟨_, s11, hSr, h11⟩ := bind_ok_elim h10
  obtain ⟨_, s12, hSys, h12⟩ := bind_ok_elim h11
  obtain ⟨rootCount, s13, hRc, h13⟩ := bind_ok_elim h12
  obtain ⟨_, s14, hKnown, h14⟩ := bind_ok_elim h13
  obtain ⟨amount, s15, hAmt, h15⟩ := bind_ok_elim h14
  obtain ⟨poolBal, s16, hPb, h16⟩ := bind_ok_elim h15
  obtain ⟨newPool, s17, hSub, h17⟩ := bind_ok_elim h16
  obtain ⟨toBal, s18, hTb, h18⟩ := bind_ok_elim h17
  obtain ⟨newTo, s19, hAdd, h19⟩ := bind_ok_elim h18
  obtain ⟨_, sv, hVer, h20⟩ := bind_ok_elim h19
  obtain ⟨_, si, hIns, h21⟩ := bind_ok_elim h20
  obtain ⟨_, sj, hIns2, h22⟩ := bind_ok_elim h21
  obtain ⟨_, sm, hMark, hSettle⟩ := bind_ok_elim h22
  have e1 : s1 = s := (require_ok hLen).2
  have e2 : s2 = s1 := requirePool_ok hPool
  have e3 : s3 = s2 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e4 : s4 = s3 := isWritable_ok hW
  have e5 : s5 = s4 := (require_ok hWr).2
  have e6 : s6 = s5 := (readDataU64_ok hDone).2
  have e7 : s7 = s6 := (require_ok hDr).2
  have hs7 : s7 = s := by rw [e7, e6, e5, e4, e3, e2, e1]
  rw [hs7] at hFresh
  obtain ⟨e8, hfresh⟩ := requireFresh_ok hFresh
  have e9 : s9 = s8 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hPd).2
  have e10 : s10 = s9 := isSigner_ok hSg
  have e11 : s11 = s10 := (require_ok hSr).2
  have e12 : s12 = s11 := (CPI.checkSystemProg_sound sysProg s11 s12 hSys).1
  have hs12 : s12 = s := by rw [e12, e11, e10, e9, e8]
  rw [hs12] at hRc
  obtain ⟨hrc, e13⟩ := readDataU64_ok hRc
  rw [e13] at hKnown
  have e14 : s14 = s := (requireKnownRoot_ok rootCount.toNat _ _ rootCount s s14 rfl hKnown).1
  rw [e14] at hKnown hAmt
  obtain ⟨hamt, e15⟩ := rawLoadU64_spec hAmt
  rw [e15] at hPb
  obtain ⟨hpb, e16⟩ := lamports_spec hPb
  rw [e16] at hSub
  obtain ⟨hge, hnp, e17⟩ := checkedSub64_spec hSub
  rw [e17] at hTb
  obtain ⟨htb, e18⟩ := lamports_spec hTb
  rw [e18] at hAdd
  obtain ⟨hov, hnt, e19⟩ := checkedAdd64_spec hAdd
  rw [e19] at hVer
  subst hamt
  subst hrc
  subst hpb
  subst htb
  subst hnp
  subst hnt
  exact ⟨sv, si, sj, sm, hfresh, hge, hov, hKnown, hVer, hIns, hIns2, hMark, hSettle⟩

/-- **THEOREM (`shieldedPool_pays_only_what_the_pairing_accepts`)**: a spend succeeds, and so
    pays, only if the runtime's pairing function answered one for the pairing buffer.

    Like `Examples.PrivateSpend`'s, it is a statement about the model of `LeanSVM.Runtime`: it
    holds for every pairing function, and does not say what the buffer holds. -/
theorem shieldedPool_pays_only_what_the_pairing_accepts
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  obtain ⟨sv, _, _, _, _, _, _, _, hVer, _, _, _, _⟩ := spendWith_steps h
  exact verifySpend_ok _ _ _ _ _ _ _ _ _ s sv hVer

/-- **THEOREM (`shieldedPool_spends_against_a_recorded_root`)**: a spend succeeds only if the root
    it names is one of the roots the pool holds in its ring, in the state the instruction
    started in. A proof against a root the pool never had is not looked at. -/
theorem shieldedPool_spends_against_a_recorded_root
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    ∃ p ∈ rootEntries (AccountView.dataPtr pool + offRoots)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))).toNat,
      SameKey s p (ix + 233) := by
  obtain ⟨_, _, _, _, _, _, _, hKnown, _, _, _, _, _⟩ := spendWith_steps h
  exact (requireKnownRoot_ok _ _ _ _ s s rfl hKnown).2

/-- **THEOREM (`shieldedPool_takes_only_an_unused_nullifier_account`)**: a spend succeeds only if,
    in the state the instruction started in, the system program still owns the nullifier's
    account. -/
theorem shieldedPool_takes_only_an_unused_nullifier_account
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    OwnerIsSystem s nf := by
  obtain ⟨_, _, _, _, hfresh, _⟩ := spendWith_steps h
  exact hfresh

/-! ### A note is spent once -/

/-- A read past a write to other bytes: `readU64_writeU64_disjoint`, its conditions as one. -/
theorem read_past (s : SvmState) (a b v : UInt64)
    (h : (a + 8 ≤ b ∨ b + 8 ≤ a) ∧ a ≤ 0xFFFFFFFFFFFFFFF7 ∧ b ≤ 0xFFFFFFFFFFFFFFF7) :
    (s.writeU64 a v).readU64 b = s.readU64 b :=
  SvmState.readU64_writeU64_disjoint s a b v h.1 h.2.1 h.2.2

theorem setLamports_ok {acc v : UInt64} {s s' : SvmState}
    (h : AccountView.setLamports acc v s = .ok () s') :
    s' = s.writeU64 (acc + ABI.accLamportsOffset) v := by
  simp only [AccountView.setLamports, rawStoreU64, SvmStep.ok.injEq, true_and] at h
  exact h.symm

/-- The settlement is the two balances written. -/
theorem settleSpend_ok {pool recipient newPool newTo : UInt64} {s s' : SvmState}
    (h : settleSpend pool recipient newPool newTo s = .ok () s') :
    s' = (s.writeU64 (pool + 72) newPool).writeU64 (recipient + 72) newTo := by
  unfold settleSpend at h
  obtain ⟨_, s1, hp, hr⟩ := bind_ok_elim h
  have e1 := setLamports_ok hp
  have e2 := setLamports_ok hr
  rw [e2, e1]

/-- **THEOREM (`shieldedPool_no_double_spend`)**: once a spend has taken a nullifier's account, no
    spend that names that account succeeds, whoever it would pay, whatever amount it asks for
    and whatever proof it carries.

    The second spend is taken in the state the first one left. That other instructions in
    between leave the account marked rests on the runtime: only this program can change an
    account it owns. That a nullifier has one account and no other rests on the runtime too: the
    signed call in `markSpent` is allowed only for the address the nullifier's seeds derive.
    Both are tested on LiteSVM, not proved. The conditions say that addresses do not wrap and
    that the three accounts come in the order the instruction gives them. -/
theorem shieldedPool_no_double_spend
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr)
    (recipient2 payer2 sysProg2 ix2 ixLen2 inRing2 : Ptr) (s s' s'' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    spendWith pool recipient2 nf payer2 sysProg2 progId ix2 ixLen2 inRing2 s' ≠ .ok () s'' := by
  intro h2
  have hfresh := shieldedPool_takes_only_an_unused_nullifier_account _ _ _ _ _ _ _ _ _ s' s'' h2
  obtain ⟨_, _, _, sm, _, _, _, _, _, _, _, hMark, hSettle⟩ := spendWith_steps h
  have hmarked := markSpent_ok hMark
  have e := settleSpend_ok hSettle
  subst e
  apply hmarked
  unfold OwnerIsSystem at hfresh ⊢
  have e40 : ((sm.writeU64 (pool + 72) (s.readU64 (pool + 72) - s.readU64 (ix + 225))).writeU64
      (recipient + 72) (s.readU64 (recipient + 72) + s.readU64 (ix + 225))).readU64 (nf + 40) =
      sm.readU64 (nf + 40) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e48 : ((sm.writeU64 (pool + 72) (s.readU64 (pool + 72) - s.readU64 (ix + 225))).writeU64
      (recipient + 72) (s.readU64 (recipient + 72) + s.readU64 (ix + 225))).readU64 (nf + 48) =
      sm.readU64 (nf + 48) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e56 : ((sm.writeU64 (pool + 72) (s.readU64 (pool + 72) - s.readU64 (ix + 225))).writeU64
      (recipient + 72) (s.readU64 (recipient + 72) + s.readU64 (ix + 225))).readU64 (nf + 56) =
      sm.readU64 (nf + 56) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e64 : ((sm.writeU64 (pool + 72) (s.readU64 (pool + 72) - s.readU64 (ix + 225))).writeU64
      (recipient + 72) (s.readU64 (recipient + 72) + s.readU64 (ix + 225))).readU64 (nf + 64) =
      sm.readU64 (nf + 64) := by
    rw [read_past, read_past]
    all_goals bv_decide
  rw [e40, e48, e56, e64] at hfresh
  exact hfresh

/-! ### A spend moves exactly the amount it names -/

/-- After the settlement the two balances are the ones it was given. -/
theorem settleSpend_balances {pool recipient newPool newTo : UInt64} {s s' : SvmState}
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (h : settleSpend pool recipient newPool newTo s = .ok () s') :
    s'.readU64 (pool + 72) = newPool ∧ s'.readU64 (recipient + 72) = newTo := by
  have e := settleSpend_ok h
  subst e
  refine ⟨?_, SvmState.readU64_writeU64_same _ _ _⟩
  rw [read_past, SvmState.readU64_writeU64_same]
  all_goals bv_decide

/-- **THEOREM (`shieldedPool_spend_moves_the_amount`)**: a spend that succeeds leaves the pool with
    exactly the amount the instruction names less than it had when the instruction started, and
    the recipient with exactly that much more. The amount is the eight bytes at 225 of the
    instruction data. The pool held at least that much, and the recipient's balance did not
    overflow.

    It holds from the start of the instruction to its end, whatever the proof check, the tree
    and the calls into the system program do in between, because the spend works out both
    balances first and writes them last. The conditions are that addresses do not wrap and that
    the recipient's account comes after the pool's, as the runtime lays them out. -/
theorem shieldedPool_spend_moves_the_amount
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    s.readU64 (ix + 225) ≤ s.readU64 (pool + 72) ∧
    s.readU64 (recipient + 72) ≤ s.readU64 (recipient + 72) + s.readU64 (ix + 225) ∧
    s'.readU64 (pool + 72) = s.readU64 (pool + 72) - s.readU64 (ix + 225) ∧
    s'.readU64 (recipient + 72) = s.readU64 (recipient + 72) + s.readU64 (ix + 225) := by
  obtain ⟨_, _, _, _, _, hge, hov, _, _, _, _, _, hsettle⟩ := spendWith_steps h
  obtain ⟨hpool, hrec⟩ := settleSpend_balances hp hr hpr hsettle
  exact ⟨hge, hov, hpool, hrec⟩

/-- **THEOREM (`shieldedPool_spend_conserves_lamports`)**: so the two balances together are what
    they were. -/
theorem shieldedPool_spend_conserves_lamports
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    s'.readU64 (pool + 72) + s'.readU64 (recipient + 72) =
      s.readU64 (pool + 72) + s.readU64 (recipient + 72) := by
  obtain ⟨_, _, hpool, hrec⟩ :=
    shieldedPool_spend_moves_the_amount pool recipient nf payer sysProg progId ix ixLen inRing s s' hp hr hpr h
  rw [hpool, hrec]
  bv_decide

/-- **THEOREM (`shieldedPool_private_transfer_moves_no_lamports`)**: a spend that pays nothing
    out, which is a transfer between notes, leaves the pool's balance and the recipient's
    exactly as they were. -/
theorem shieldedPool_private_transfer_moves_no_lamports
    (pool recipient nf payer sysProg progId ix ixLen inRing : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (hzero : s.readU64 (ix + 225) = 0)
    (h : spendWith pool recipient nf payer sysProg progId ix ixLen inRing s = .ok () s') :
    s'.readU64 (pool + 72) = s.readU64 (pool + 72) ∧
    s'.readU64 (recipient + 72) = s.readU64 (recipient + 72) := by
  obtain ⟨_, _, hpool, hrec⟩ :=
    shieldedPool_spend_moves_the_amount pool recipient nf payer sysProg progId ix ixLen inRing s s' hp hr hpr h
  rw [hzero] at hpool hrec
  exact ⟨by rw [hpool]; bv_decide, by rw [hrec]; bv_decide⟩

end Examples.ShieldedPool
