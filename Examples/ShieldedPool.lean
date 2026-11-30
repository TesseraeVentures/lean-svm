/-
  Examples.ShieldedPool
  A small shielded pool for SOL and tokens, with no heap. Deposit any amount. Later, spend the note: pay any
  part of it to any address, send any part to someone else's note without a lamport leaving the
  pool, and keep the rest in a new note. Put in 12.45 SOL, take out 3.56 SOL, send a friend 2 SOL
  of what is left, and a note of 6.89 SOL remains that only its holder can spend.

  A holder has a secret, and their key is Poseidon(1, secret). Their address is that key and
  an X25519 key, and it is used again and again. Whoever makes a note for them picks a number
  of their own, the note's blinding, and the note's owner is Poseidon(key, blinding), so two
  notes for one holder do not look alike. A note's leaf in the pool's Merkle tree is
  Poseidon(amount, owner, ring, asset). Spending it shows Poseidon(2, secret, the leaf's
  index), its nullifier: the index is the note's own, so every note has its own nullifier.

  **A note reaches its holder in the transaction that makes it.** A deposit and a spend carry
  each new note's amount and blinding encrypted to its holder's X25519 key, 88 bytes a note
  (HPKE, RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305; `scripts/zk-fixtures` seals and
  opens them). The holder tries each note they see, and it is theirs if it opens and its leaf
  is the one on chain. The key that reads is not the secret that spends. The program does not
  read the sealed notes. A spend's proof is bound to them, through their SHA-256, so they
  cannot be swapped on the way.

  **Assets.** A note is of one asset: zero for SOL, and for a token Poseidon of the two halves
  of its mint's address. Tokens of the SPL Token program and of Token-2022 go in and out the
  same way. The proof says that the two new notes are of the asset of the note spent, and the
  program works the asset out from the mint account it is given, so no asset is taken out as
  another. A token's notes are held in token accounts whose authority is the pool's own program
  address, with the seeds "pool", the pool's address and one byte. A deposit is credited with
  what the pool's token account received, which is less than what was sent if the token takes
  a fee on transfers.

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
    that the amount paid out and the amounts of two new notes add up to it. It can join two
    notes: the proof is then for two leaves of the same asset and ring with two nullifiers, and
    what is paid and the two new notes add up to both. A spend of one note gives zero for the
    second nullifier. The proof's one
    public input is Poseidon(root, nullifier, second nullifier, first new leaf, second new leaf,
    amount paid, recipient, ring of the notes spent, ring of the new notes, asset, the sealed
    notes' hash), which the program computes from the instruction, the recipient account's
    address, the account that signed as the ring's authority and the mint. The root is one of the last 32 the pool has had, so a proof stays good while other
    people's deposits and spends land ahead of it. So a proof pays one amount to one recipient
    and leaves two notes, and nobody learns which note it spends. The two new leaves join the
    tree.

    With an amount paid, it is a withdrawal, and the rest is change. With nothing paid, it is a
    private transfer: the chain is shown a nullifier and two leaves, and no amount and no party.
    The receiver's note is for their address, which they give out once and anyone can send to.

  **A note is spent once.** Each nullifier has one account of its own, at the program address
  with the seeds "null" and the nullifier, and the highest last seed that gives an address. The
  program asks the runtime for that address (`sol_try_find_program_address`) and takes no other
  account for the nullifier. A spend takes the account while the system program still owns it,
  and makes this program its owner with a call signed by those seeds. Every nullifier has such
  an account, so no note is made that cannot be spent.

  The Groth16 check is `Examples.PrivateSpend`'s, with this pool's key.

  Accounts and instruction data, by the first byte of the data:
    0 init           [pool (writable), the pool's authority (writable),     1 + the authority's last seed (u8)
                      system]
    1 deposit        [depositor (signer, writable), pool (writable),        1 + amount (u64) + the note's owner (32)
                      system]                                                 + ring (32) + the note, sealed (88)
    2 spend          [pool (writable), recipient (writable),                1 + -A (32) + B (64) + C (32) + nullifier (32)
                      the nullifier's account (writable),                     + two new leaves (32 each) + amount paid (u64)
                      the second nullifier's account (writable),              + the root the proof is for (32)
                      payer (signer, writable), system,                       + the ring of the new notes (32)
                      and for a ringed note the ring's authority (signer)]    + the second nullifier (32), or zeros
                                                                              + the two new notes, sealed (88 each)
    3 deposit tokens [depositor (signer), pool (writable),                  as for 1
                      the depositor's token account (writable),
                      the pool's token account (writable), mint,
                      token program]
    4 spend tokens   [pool (writable), recipient's token account            as for 2
                      (writable), the nullifier's account (writable),
                      the second nullifier's account (writable),
                      payer (signer, writable), system,
                      the pool's token account (writable),
                      the pool's authority, mint, token program,
                      and for a ringed note the ring's authority (signer)]

  The payer funds each nullifier's account, 890,880 lamports of rent for an account with no
  data. With no second note, the account in the second nullifier's place is not looked at, and
  any account does.

  The pool account is owned by the program and holds 1,768 bytes:
    [0..8]       1 once initialized
    [8..16]      the number of leaves
    [16..48]     the tree's root
    [48..688]    the frontier: for each height, the last left-hand node waiting for its right
    [688..696]   where the next root goes in the ring below
    [696..704]   how many roots the ring holds, up to 32
    [704..1728]  the last 32 roots, 32 bytes each
    [1728..1760] the address of the pool's authority
    [1760..1768] the last seed of that address

  What it leaves out, each of which a pool for real use needs:
  - It remembers 32 roots, so a proof must land within 32 changes of the tree after it is
    built.
  - What is deposited and what is paid out are public, and so is which token, as they must be
    where SOL or a token crosses the pool's edge. What moves between notes inside the pool is
    not, but a private transfer of a token's notes names the token's mint.
  - A deposit of a token that takes a fee on transfers is credited with what arrived. That is
    written and not tested: the tokens in `svm-runner` take no fee.
  - A holder finds their notes by trying every note on chain. A real pool gives each sealed
    note a tag that lets its holder skip the others quickly.
  - Nothing checks that a sealed note is the note beside it. Whoever seals a wrong one loses
    what they sent, and nobody else does.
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

abbrev poolLen      : UInt64 := 1768
abbrev offInit      : UInt64 := 0
abbrev offLeaves    : UInt64 := 8
abbrev offRoot      : UInt64 := 16
abbrev offFrontier  : UInt64 := 48
abbrev offRootNext  : UInt64 := 688
abbrev offRootCount : UInt64 := 696
abbrev offRoots     : UInt64 := 704
abbrev offAuthority : UInt64 := 1728
abbrev offBump      : UInt64 := 1760

/-- The first seed of the pool's authority: the four bytes "pool". -/
abbrev authorityTag : UInt32 := 0x6c6f6f70

/-- The first seed of a nullifier's account: the four bytes "null". -/
abbrev nullifierTag  : UInt32 := 0x6c6c756e
/-- A note sealed to its holder: HPKE's 32-byte encapsulated key, the 40 bytes of the amount and
    the blinding, and the cipher's 16-byte tag. -/
abbrev sealedLen : UInt64 := 88
/-- A deposit's data: its first byte, the amount, the owner, the ring and one sealed note. -/
abbrev depositLen : UInt64 := 161
/-- A spend's data: 329 bytes of proof and public values, and two sealed notes from there on. -/
abbrev spendLen : UInt64 := 505
abbrev offSealed : UInt64 := 329
/-- The rent of an account with no data, which a nullifier's account holds. -/
abbrev nullifierRent : UInt64 := 890880

/-! The pool's own errors. The proof's are `Examples.PrivateSpend`'s, 1 to 7. -/
abbrev errSpent     : UInt64 := Err.custom 8
abbrev errNotMarked : UInt64 := Err.custom 9
abbrev errTreeFull  : UInt64 := Err.custom 10
abbrev errAmount    : UInt64 := Err.custom 11
abbrev errRoot      : UInt64 := Err.custom 12
abbrev errVault     : UInt64 := Err.custom 13
abbrev errNullifierAccount : UInt64 := Err.custom 14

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

/-- Zero as a field element: SOL as an asset, and no ring. -/
@[noinline] def writeZeroField (dst : Ptr) : SolanaM Unit := do
  storeU64 dst 0 0
  storeU64 dst 8 0
  storeU64 dst 16 0
  storeU64 dst 24 0

/-- An address as one field element, written at `dst`: Poseidon of its two halves, each a
    32-byte big-endian number. An address is 32 bytes and a field element is a little less. A
    ring is its authority's address like this, and a token is its mint's. -/
@[noinline] def hashAddress (key dst : Ptr) : SolanaM Unit := do
  let buf ← stackAlloc 96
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
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian (buf + 64) 2 dst
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues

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

/-- Init. The account after the pool is the pool's authority, the program address with the
    seeds "pool", the pool's address and the byte the instruction gives. The program has no call
    that works such an address out, so it has the runtime show it: a call signed by those seeds
    that assigns the account to the system program, which owns it already. The call changes
    nothing, and the runtime allows it only for the address the seeds derive. The address and
    the byte are then kept, and the pool's token accounts are the ones this address controls. -/
def handleInit (pool progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == 2) Err.invalidInstructionData
  requirePool pool progId
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 0) Err.accountAlreadyInitialized
  let authority ← AccountView.nextCursor pool
  let sysProg ← AccountView.nextCursor authority
  AccountView.requireNonDup authority
  AccountView.requireNonDup sysProg
  CPI.checkSystemProg sysProg
  let bump ← loadU8 ix 1
  CPI.systemAssignSigned sysProg authority (AccountView.keyPtr sysProg) authorityTag
    (AccountView.keyPtr pool) bump
  pubkeyCopy (AccountView.dataPtr pool + offAuthority) (AccountView.keyPtr authority)
  AccountView.writeDataU64 pool offBump bump.toUInt64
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

/-- The leaf of a note of `amount` of this asset for this owner in this ring,
    Poseidon(amount, owner, ring, asset), appended to the tree. The amount is the one the pool
    took, so the note holds no more than was paid. -/
@[noinline] def depositNote (pool holderKey ring asset amount : UInt64) : SolanaM Unit := do
  let buf ← stackAlloc 128
  writeAmountField buf amount
  storeU64 buf 32 buf
  storeU64 buf 40 32
  storeU64 buf 48 holderKey
  storeU64 buf 56 32
  storeU64 buf 64 ring
  storeU64 buf 72 32
  storeU64 buf 80 asset
  storeU64 buf 88 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian (buf + 32) 4 (buf + 96)
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues
  insertLeaf pool (buf + 96)

def handleDeposit (depositor progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == depositLen) Err.invalidInstructionData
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
  let sol ← stackAlloc 32
  writeZeroField sol
  depositNote pool (ix + 9) (ix + 41) sol amount

/-! ### Tokens -/

/-- The mint is an account of this token program, passed once. -/
@[noinline] def requireMint (mint tokProg : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup mint
  let owned ← pubkeyEq (AccountView.ownerPtr mint) (AccountView.keyPtr tokProg)
  SolanaM.require owned Err.illegalOwner
  let len ← AccountView.dataLen mint
  SolanaM.require (len >= 82) Err.invalidAccountData

/-- The account is a token account of this token program, for this mint, that the pool's
    authority controls: the first 32 bytes of a token account are its mint and the next 32 the
    address that may move its tokens. -/
@[noinline] def requireVault (pool vault mint tokProg : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup vault
  let owned ← pubkeyEq (AccountView.ownerPtr vault) (AccountView.keyPtr tokProg)
  SolanaM.require owned Err.illegalOwner
  let len ← AccountView.dataLen vault
  SolanaM.require (len >= 165) Err.invalidAccountData
  let ofMint ← pubkeyEq (AccountView.dataPtr vault) (AccountView.keyPtr mint)
  SolanaM.require ofMint errVault
  let ours ← pubkeyEq (AccountView.dataPtr vault + 32) (AccountView.dataPtr pool + offAuthority)
  SolanaM.require ours errVault

/-- A deposit of tokens. The note is credited with what the pool's token account received: its
    balance after the transfer less its balance before. For most tokens that is the amount sent.
    For a token that takes a fee on transfers it is less, and the note holds what the pool
    holds. -/
def handleDepositToken (depositor progId ix ixLen : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == depositLen) Err.invalidInstructionData
  let pool ← AccountView.nextCursor depositor
  let source ← AccountView.nextCursor pool
  let vault ← AccountView.nextCursor source
  let mint ← AccountView.nextCursor vault
  let tokProg ← AccountView.nextCursor mint
  AccountView.requireNonDup depositor
  let signed ← AccountView.isSigner depositor
  SolanaM.require signed Err.missingRequiredSignature
  requirePool pool progId
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  AccountView.requireNonDup source
  AccountView.requireNonDup tokProg
  CPI.checkTokenOr2022Prog tokProg
  requireMint mint tokProg
  requireVault pool vault mint tokProg
  let amount ← rawLoadU64 (ix + 1)
  let decimals ← AccountView.readDataU8 mint 44
  let before ← AccountView.readDataU64 vault 64
  CPI.tokenTransferChecked tokProg source mint vault depositor amount decimals
  let after ← AccountView.readDataU64 vault 64
  let received ← checkedSub64 after before errAmount
  SolanaM.require (received != 0) errAmount
  let asset ← stackAlloc 32
  hashAddress (AccountView.keyPtr mint) asset
  depositNote pool (ix + 9) (ix + 41) asset received

/-- Pay tokens out of the pool's token account, with the pool's authority signing. Nothing is
    paid on a private transfer, and no call is made. -/
@[noinline] def payTokens (pool vault mint recipient authority tokProg amount : UInt64) : SolanaM Unit := do
  if amount != 0 then
    let decimals ← AccountView.readDataU8 mint 44
    let bump ← AccountView.readDataU8 pool offBump
    CPI.tokenTransferCheckedSigned tokProg vault mint recipient authority amount decimals
      authorityTag (AccountView.keyPtr pool) bump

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

/-- The spend names a second note: its second nullifier is not all zeros. -/
@[noinline] def hasSecondNote (nullifier2 : Ptr) : SolanaM Bool := do
  let w0 ← rawLoadU64 nullifier2
  let w1 ← rawLoadU64 (nullifier2 + 8)
  let w2 ← rawLoadU64 (nullifier2 + 16)
  let w3 ← rawLoadU64 (nullifier2 + 24)
  return (w0 ||| w1 ||| w2 ||| w3) != 0

/-- No note of the spend has been spent: the first nullifier's account is unused, and so is the
    second one's when the spend joins two notes. -/
@[noinline] def requireUnspent (nf nf2 : Ptr) (second : Bool) : SolanaM Unit := do
  requireFresh nf
  if second then requireFresh nf2

/-- Take a nullifier's account. Its address is the one the runtime derives for this program
    from the seeds "null" and the nullifier, with the highest last seed that gives an address:
    the program asks the runtime for it and takes no other account. Then it funds the account
    and makes this program its owner with a call signed by those seeds. -/
@[noinline] def claim (sysProg payer nf progId nullifier : Ptr) : SolanaM Unit := do
  -- two seeds as (address, length) at 0, the tag at 32, the address found at 40, its last seed at 72
  let seeds ← stackAlloc 80
  storeU32 seeds 32 nullifierTag
  storeU64 seeds 0 (seeds + 32)
  storeU64 seeds 8 4
  storeU64 seeds 16 nullifier
  storeU64 seeds 24 32
  let rc ← tryFindProgramAddress seeds 2 progId (seeds + 40) (seeds + 72)
  SolanaM.require (rc == 0) errNullifierAccount
  let same ← pubkeyEq (seeds + 40) (AccountView.keyPtr nf)
  SolanaM.require same errNullifierAccount
  let bump ← loadU8 seeds 72
  CPI.systemTransfer sysProg payer nf nullifierRent
  CPI.systemAssignSigned sysProg nf progId nullifierTag nullifier bump

/-- The account has left the system program's hands. -/
@[noinline] def requireMarked (nf : Ptr) : SolanaM Unit := do
  let free ← ownerIsSystem nf
  SolanaM.require (!free) errNotMarked

/-- Take the nullifier's account, and the second nullifier's when the spend joins two notes. -/
@[noinline] def claimNotes (sysProg payer nf nf2 progId nullifier nullifier2 : Ptr) (second : Bool) :
    SolanaM Unit := do
  claim sysProg payer nf progId nullifier
  if second then claim sysProg payer nf2 progId nullifier2

/-- Both accounts have left the system program's hands, the second when there is a second note. -/
@[noinline] def requireNotesMarked (nf nf2 : Ptr) (second : Bool) : SolanaM Unit := do
  requireMarked nf
  if second then requireMarked nf2

/-- Mark the notes of the spend as spent: take each nullifier's account, and then look at each.
    The looking comes after every call, so what it finds is how the accounts are left. -/
@[noinline] def markSpent (sysProg payer nf nf2 progId nullifier nullifier2 : Ptr) (second : Bool) :
    SolanaM Unit := do
  claimNotes sysProg payer nf nf2 progId nullifier nullifier2 second
  requireNotesMarked nf nf2 second

/-! ### Rings -/

/-- The ring whose authority is this account, written at `ring`: the hash of its address. The
    account must have signed the instruction. A ring's authority is a program
    address, which signs only when its program calls the pool, so this is the gate a ringed note
    passes through. -/
@[noinline] def ringOfSigner (authority ring : Ptr) : SolanaM Unit := do
  AccountView.requireNonDup authority
  let signed ← AccountView.isSigner authority
  SolanaM.require signed Err.missingRequiredSignature
  hashAddress (AccountView.keyPtr authority) ring

/-! ### Spend -/

/-- The two sealed notes of a spend as one field element at `dst`: their SHA-256, with its first
    byte cleared so that it is below the field's modulus. The proof is bound to it, so the notes
    a spend carries are the ones its maker sealed. -/
@[noinline] def hashSealedNotes (sealed dst : Ptr) : SolanaM Unit := do
  let slice ← stackAlloc 16
  storeU64 slice 0 sealed
  storeU64 slice 8 (2 * sealedLen)
  let rc ← sha256 slice 1 dst
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues
  storeU8 dst 0 0

/-- Poseidon(root, nullifier, second nullifier, first new leaf, second new leaf, amount paid,
    recipient, ring of the notes spent, ring of the new notes, asset, the sealed notes' hash),
    written where the multiplication reads its scalar. An address is 32 bytes and a field element is a little
    less, so the recipient goes in as two halves of 16 bytes, each a 32-byte big-endian number. -/
@[noinline] def hashPublicInput
    (root recipient nullifier nullifier2 out1 out2 amount inRing outRing asset sealedHash mulIn : UInt64) :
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
  let vals ← stackAlloc 192
  storeU64 vals 0  root
  storeU64 vals 8  32
  storeU64 vals 16 nullifier
  storeU64 vals 24 32
  storeU64 vals 32 nullifier2
  storeU64 vals 40 32
  storeU64 vals 48 out1
  storeU64 vals 56 32
  storeU64 vals 64 out2
  storeU64 vals 72 32
  storeU64 vals 80 (buf + 64)
  storeU64 vals 88 32
  storeU64 vals 96 buf
  storeU64 vals 104 32
  storeU64 vals 112 (buf + 32)
  storeU64 vals 120 32
  storeU64 vals 128 inRing
  storeU64 vals 136 32
  storeU64 vals 144 outRing
  storeU64 vals 152 32
  storeU64 vals 160 asset
  storeU64 vals 168 32
  storeU64 vals 176 sealedHash
  storeU64 vals 184 32
  let rc ← poseidon Poseidon.bn254X5 Poseidon.bigEndian vals 12 (mulIn + 64)
  SolanaM.require (rc == 0) Examples.PrivateSpend.errValues

/-- The proof at `proof` shows a note of the tree with this root and this nullifier, and a
    second one with the second nullifier unless that is zero, in the ring `inRing` and of the
    asset `asset`. Their amounts are `amount` and the amounts of the two new leaves together,
    which are in the ring `outRing` and of the same asset, for this recipient, and it was made
    for the two sealed notes at `sealed`. -/
@[noinline] def verifySpend
    (root recipient proof nullifier nullifier2 out1 out2 amount inRing outRing asset sealed : UInt64) :
    SolanaM Unit := do
  let pairing ← stackAlloc 768
  let mulIn ← stackAlloc 96
  let addIn ← stackAlloc 128
  let sealedHash ← stackAlloc 32
  Examples.ShieldedPoolKey.write pairing mulIn addIn
  hashSealedNotes sealed sealedHash
  hashPublicInput root recipient nullifier nullifier2 out1 out2 amount inRing outRing asset sealedHash mulIn
  Examples.PrivateSpend.loadProof proof pairing
  Examples.PrivateSpend.prepareInput pairing mulIn addIn
  Examples.PrivateSpend.checkPairing pairing

/-- Write the two balances the spend worked out at its start. -/
@[noinline] def settleSpend (pool recipient newPool newTo : UInt64) : SolanaM Unit := do
  AccountView.setLamports pool newPool
  AccountView.setLamports recipient newTo

/-- A spend of SOL. What it will pay is worked out from the two balances as they are before the proof
    is looked at, and written last, after the proof is accepted, the two new notes have joined
    the tree and the nullifier's account is marked. So the payment does not depend on anything
    those steps do in between. -/
def spendWith (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) : SolanaM Unit := do
  SolanaM.require (ixLen == spendLen) Err.invalidInstructionData
  requirePool pool progId
  AccountView.requireNonDup recipient
  let writable ← AccountView.isWritable recipient
  SolanaM.require writable Err.invalidAccountData
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  let second ← hasSecondNote (ix + 297)
  requireUnspent nf nf2 second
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
  verifySpend (ix + 233) recipient (ix + 1) (ix + 129) (ix + 297) (ix + 161) (ix + 193) amount inRing
    (ix + 265) asset (ix + offSealed)
  insertLeaf pool (ix + 161)
  insertLeaf pool (ix + 193)
  markSpent sysProg payer nf nf2 progId (ix + 129) (ix + 297) second
  settleSpend pool recipient newPool newTo

/-- The accounts of a spend of SOL, in the order the instruction gives them. With a seventh
    account the notes spent are in that account's ring, and the account must have signed. With
    six, they are in no ring: the ring is zero, and a proof for a ringed note does not fit. The
    asset is zero, so a proof for a token's note does not fit either. -/
def handleSpend (pool progId ix ixLen n : UInt64) : SolanaM Unit := do
  let recipient ← AccountView.nextCursor pool
  let nf ← AccountView.nextCursor recipient
  let nf2 ← AccountView.nextCursor nf
  let payer ← AccountView.nextCursor nf2
  let sysProg ← AccountView.nextCursor payer
  let ring ← stackAlloc 32
  let sol ← stackAlloc 32
  writeZeroField sol
  if n >= 7 then
    let authority ← AccountView.nextCursor sysProg
    ringOfSigner authority ring
  else
    writeZeroField ring
  spendWith pool recipient nf nf2 payer sysProg progId ix ixLen ring sol

/-- Everything a spend of tokens does before it marks its nullifiers' accounts. The asset is
    worked out from the mint account, so the proof is for notes of this token. The recipient is
    a token account, and its address is the one the proof is bound to. -/
def tokenSpendBefore
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (second : Bool) : SolanaM Unit := do
  SolanaM.require (ixLen == spendLen) Err.invalidInstructionData
  requirePool pool progId
  let done ← AccountView.readDataU64 pool offInit
  SolanaM.require (done == 1) Err.uninitializedAccount
  requireUnspent nf nf2 second
  AccountView.requireNonDup recipient
  AccountView.requireNonDup payer
  let signed ← AccountView.isSigner payer
  SolanaM.require signed Err.missingRequiredSignature
  CPI.checkSystemProg sysProg
  AccountView.requireNonDup vault
  AccountView.requireNonDup authority
  AccountView.requireNonDup tokProg
  CPI.checkTokenOr2022Prog tokProg
  requireMint mint tokProg
  let ours ← pubkeyEq (AccountView.keyPtr authority) (AccountView.dataPtr pool + offAuthority)
  SolanaM.require ours errVault
  let rootCount ← AccountView.readDataU64 pool offRootCount
  requireKnownRoot (AccountView.dataPtr pool + offRoots) (ix + 233) rootCount
  let amount ← rawLoadU64 (ix + 225)
  let asset ← stackAlloc 32
  hashAddress (AccountView.keyPtr mint) asset
  verifySpend (ix + 233) recipient (ix + 1) (ix + 129) (ix + 297) (ix + 161) (ix + 193) amount inRing
    (ix + 265) asset (ix + offSealed)
  insertLeaf pool (ix + 161)
  insertLeaf pool (ix + 193)
  payTokens pool vault mint recipient authority tokProg amount

/-- A spend of tokens. Marking the nullifiers' accounts is its last step, so the state it leaves
    is the one in which the program has just looked that they are marked. -/
def spendTokenWith
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr) :
    SolanaM Unit := do
  let second ← hasSecondNote (ix + 297)
  tokenSpendBefore pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing
    second
  markSpent sysProg payer nf nf2 progId (ix + 129) (ix + 297) second

/-- The accounts of a spend of tokens. With an eleventh account the notes spent are in that
    account's ring. -/
def handleSpendToken (pool progId ix ixLen n : UInt64) : SolanaM Unit := do
  let recipient ← AccountView.nextCursor pool
  let nf ← AccountView.nextCursor recipient
  let nf2 ← AccountView.nextCursor nf
  let payer ← AccountView.nextCursor nf2
  let sysProg ← AccountView.nextCursor payer
  let vault ← AccountView.nextCursor sysProg
  let authority ← AccountView.nextCursor vault
  let mint ← AccountView.nextCursor authority
  let tokProg ← AccountView.nextCursor mint
  let ring ← stackAlloc 32
  if n >= 11 then
    let ringAuthority ← AccountView.nextCursor tokProg
    ringOfSigner ringAuthority ring
  else
    writeZeroField ring
  spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen ring

def entrypoint (input : Ptr) : SolanaM Unit := do
  let (n, a0, ix, progId) ← Input.parseIxOnly input
  SolanaM.require (ix.len >= 1) Err.invalidInstructionData
  let op ← loadU8 ix.ptr 0
  if op == 0 then
    SolanaM.require (n >= 3) Err.notEnoughAccountKeys
    handleInit a0 progId ix.ptr ix.len
  else if op == 1 then
    SolanaM.require (n >= 3) Err.notEnoughAccountKeys
    handleDeposit a0 progId ix.ptr ix.len
  else if op == 2 then
    SolanaM.require (n >= 6) Err.notEnoughAccountKeys
    handleSpend a0 progId ix.ptr ix.len n
  else if op == 3 then
    SolanaM.require (n >= 6) Err.notEnoughAccountKeys
    handleDepositToken a0 progId ix.ptr ix.len
  else if op == 4 then
    SolanaM.require (n >= 10) Err.notEnoughAccountKeys
    handleSpendToken a0 progId ix.ptr ix.len n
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
theorem verifySpend_ok
    (root recipient proof nullifier nullifier2 out1 out2 amount inRing outRing asset sealed : UInt64)
    (s s' : SvmState)
    (h : verifySpend root recipient proof nullifier nullifier2 out1 out2 amount inRing outRing asset sealed s =
      .ok () s') :
    ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  unfold verifySpend at h
  obtain ⟨pairing, _, _, h1⟩ := bind_ok_elim h
  obtain ⟨mulIn, _, _, h2⟩ := bind_ok_elim h1
  obtain ⟨addIn, _, _, h3⟩ := bind_ok_elim h2
  obtain ⟨sealedHash, _, _, h3b⟩ := bind_ok_elim h3
  obtain ⟨_, _, _, h4⟩ := bind_ok_elim h3b
  obtain ⟨_, _, _, h4b⟩ := bind_ok_elim h4
  obtain ⟨_, _, _, h5⟩ := bind_ok_elim h4b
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

/-- The spend names a second note: the 32 bytes of its second nullifier are not all zero. -/
def HasSecondNote (s : SvmState) (p : Ptr) : Prop :=
  (s.readU64 p ||| s.readU64 (p + 8) ||| s.readU64 (p + 16) ||| s.readU64 (p + 24)) ≠ 0

/-- `hasSecondNote` reads and changes nothing, and answers true exactly when the second
    nullifier is not zero. -/
theorem hasSecondNote_spec (p : Ptr) (s : SvmState) :
    ∃ b, hasSecondNote p s = .ok b s ∧ (b = true ↔ HasSecondNote s p) :=
  ⟨(s.readU64 p ||| s.readU64 (p + 8) ||| s.readU64 (p + 16) ||| s.readU64 (p + 24)) != 0,
    by simp [hasSecondNote, rawLoadU64, Bind.bind, SolanaM.bind, Pure.pure, SolanaM.pure],
    by simp [HasSecondNote]⟩

/-- No note of a spend has been spent: the first nullifier's account is unused, and so is the
    second's when there is a second note. Looking changes nothing. -/
theorem requireUnspent_ok {nf nf2 : Ptr} {second : Bool} {s s' : SvmState}
    (h : requireUnspent nf nf2 second s = .ok () s') :
    s' = s ∧ OwnerIsSystem s nf ∧ (second = true → OwnerIsSystem s nf2) := by
  unfold requireUnspent at h
  obtain ⟨_, s1, hF, h1⟩ := bind_ok_elim h
  obtain ⟨e1, hfresh⟩ := requireFresh_ok hF
  rw [e1] at h1
  cases second with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, Pure.pure, SolanaM.pure, SvmStep.ok.injEq, true_and] at h1
    exact ⟨h1.symm, hfresh, fun hc => absurd hc (by decide)⟩
  | true =>
    simp only [↓reduceIte] at h1
    obtain ⟨e2, hfresh2⟩ := requireFresh_ok h1
    exact ⟨e2, hfresh, fun _ => hfresh2⟩

/-- An account passes the look only if the system program no longer owns it, and looking changes
    nothing. -/
theorem requireMarked_ok {nf : Ptr} {s s' : SvmState}
    (h : requireMarked nf s = .ok () s') : s' = s ∧ ¬ OwnerIsSystem s nf := by
  unfold requireMarked at h
  obtain ⟨free, s1, hOwn, hReq⟩ := bind_ok_elim h
  obtain ⟨b, hb, hiff⟩ := ownerIsSystem_spec nf s
  rw [hb] at hOwn
  simp only [SvmStep.ok.injEq] at hOwn
  obtain ⟨hnot, hs'⟩ := require_ok hReq
  refine ⟨by rw [hs', ← hOwn.2], ?_⟩
  intro hsys
  have hb' : b = true := hiff.mpr hsys
  rw [← hOwn.1, hb'] at hnot
  exact absurd hnot (by decide)

/-- **THEOREM (`claim_takes_the_derived_account`)**: a nullifier's account is taken only if the
    runtime's derivation answered an address for the two seeds the program gave it and this
    program's address, and the account's address is those 32 bytes. The derivation is a
    function of the seeds and the program, so one nullifier has one account.

    The seeds are read from where the program wrote them, `seeds`: the four bytes "null" and
    the 32 bytes of the nullifier. That they are those bytes is not stated here. -/
theorem claim_takes_the_derived_account {sysProg payer nf progId nullifier : Ptr} {s s' : SvmState}
    (h : claim sysProg payer nf progId nullifier s = .ok () s') :
    ∃ (sa : SvmState) (seeds : Ptr) (address : List UInt8) (bump : UInt8),
      sa.findProgramAddress (sa.readSlices seeds 2) (sa.readBytes progId 32) = some (address, bump) ∧
      address.length = 32 ∧
      SameKey ((sa.writeBytes (seeds + 40) address).writeU8 (seeds + 72) bump) (seeds + 40)
        (AccountView.keyPtr nf) := by
  unfold claim at h
  obtain ⟨seeds, s1, _, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, _, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, _, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, _, h4⟩ := bind_ok_elim h3
  obtain ⟨_, s5, _, h5⟩ := bind_ok_elim h4
  obtain ⟨_, sa, _, h6⟩ := bind_ok_elim h5
  obtain ⟨rc, s7, hFind, h7⟩ := bind_ok_elim h6
  obtain ⟨_, s8, hRc, h8⟩ := bind_ok_elim h7
  obtain ⟨same, s9, hEq, h9⟩ := bind_ok_elim h8
  obtain ⟨_, s10, hSame, _⟩ := bind_ok_elim h9
  obtain ⟨hrc, e8⟩ := require_ok hRc
  have hrc0 : rc = 0 := by simpa using hrc
  rw [hrc0] at hFind
  simp only [tryFindProgramAddress] at hFind
  obtain ⟨address, bump, hfound, hlen, e7⟩ :=
    sysTryFindProgramAddress_ok_zero seeds 2 progId (seeds + 40) (seeds + 72) sa s7 hFind
  rw [e8, e7] at hEq
  obtain ⟨b, hb, hiff⟩ := pubkeyEq_spec (seeds + 40) (AccountView.keyPtr nf)
    ((sa.writeBytes (seeds + 40) address).writeU8 (seeds + 72) bump)
  rw [hb] at hEq
  simp only [SvmStep.ok.injEq] at hEq
  exact ⟨sa, seeds, address, bump, hfound, hlen, hiff.mp (by rw [hEq.1]; exact (require_ok hSame).1)⟩

/-- **THEOREM (`markSpent_ok`)**: marking succeeds only if, when it is done, the system program no
    longer owns the nullifier's account, nor the second nullifier's when there is a second note.
    Whatever the calls into the system program did, the program looked after all of them. -/
theorem markSpent_ok {sysProg payer nf nf2 progId nullifier nullifier2 : Ptr} {second : Bool}
    {s s' : SvmState}
    (h : markSpent sysProg payer nf nf2 progId nullifier nullifier2 second s = .ok () s') :
    ¬ OwnerIsSystem s' nf ∧ (second = true → ¬ OwnerIsSystem s' nf2) := by
  unfold markSpent at h
  obtain ⟨_, s1, _, h1⟩ := bind_ok_elim h
  unfold requireNotesMarked at h1
  obtain ⟨_, s2, hM, h2⟩ := bind_ok_elim h1
  obtain ⟨e2, hmarked⟩ := requireMarked_ok hM
  rw [e2] at h2
  cases second with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, Pure.pure, SolanaM.pure, SvmStep.ok.injEq, true_and] at h2
    rw [← h2]
    exact ⟨hmarked, fun hc => absurd hc (by decide)⟩
  | true =>
    simp only [↓reduceIte] at h2
    obtain ⟨e3, hmarked2⟩ := requireMarked_ok h2
    rw [e3]
    exact ⟨hmarked, fun _ => hmarked2⟩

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
    state the instruction started in: if there is a second note, the nullifiers' accounts,
    the root, the amount, and the two balances the settlement will write. The theorems below all
    start here. -/
theorem spendWith_steps {pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr}
    {s s' : SvmState}
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    ∃ second sv si sj sm,
      (second = true ↔ HasSecondNote s (ix + 297)) ∧
      OwnerIsSystem s nf ∧
      (second = true → OwnerIsSystem s nf2) ∧
      s.readU64 (ix + 225) ≤ s.readU64 (pool + 72) ∧
      s.readU64 (recipient + 72) ≤ s.readU64 (recipient + 72) + s.readU64 (ix + 225) ∧
      requireKnownRoot (AccountView.dataPtr pool + offRoots) (ix + 233)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))) s = .ok () s ∧
      verifySpend (ix + 233) recipient (ix + 1) (ix + 129) (ix + 297) (ix + 161) (ix + 193)
        (s.readU64 (ix + 225)) inRing (ix + 265) asset (ix + offSealed) s = .ok () sv ∧
      insertLeaf pool (ix + 161) sv = .ok () si ∧
      insertLeaf pool (ix + 193) si = .ok () sj ∧
      markSpent sysProg payer nf nf2 progId (ix + 129) (ix + 297) second sj = .ok () sm ∧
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
  obtain ⟨second, s7b, hSec, h7b⟩ := bind_ok_elim h7
  obtain ⟨_, s8, hFresh, h8⟩ := bind_ok_elim h7b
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
  rw [hs7] at hSec
  obtain ⟨b, hb, hiff⟩ := hasSecondNote_spec (ix + 297) s
  rw [hb] at hSec
  simp only [SvmStep.ok.injEq] at hSec
  obtain ⟨hbsec, e7b⟩ := hSec
  subst hbsec
  rw [← e7b] at hFresh
  obtain ⟨e8, hfresh, hfresh2⟩ := requireUnspent_ok hFresh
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
  exact ⟨b, sv, si, sj, sm, hiff, hfresh, hfresh2, hge, hov, hKnown, hVer, hIns, hIns2, hMark, hSettle⟩

/-- **THEOREM (`shieldedPool_pays_only_what_the_pairing_accepts`)**: a spend succeeds, and so
    pays, only if the runtime's pairing function answered one for the pairing buffer.

    Like `Examples.PrivateSpend`'s, it is a statement about the model of `LeanSVM.Runtime`: it
    holds for every pairing function, and does not say what the buffer holds. -/
theorem shieldedPool_pays_only_what_the_pairing_accepts
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  obtain ⟨_, sv, _, _, _, _, _, _, _, _, _, hVer, _⟩ := spendWith_steps h
  exact verifySpend_ok _ _ _ _ _ _ _ _ _ _ _ _ s sv hVer

/-- **THEOREM (`shieldedPool_spends_against_a_recorded_root`)**: a spend succeeds only if the root
    it names is one of the roots the pool holds in its ring, in the state the instruction
    started in. A proof against a root the pool never had is not looked at. -/
theorem shieldedPool_spends_against_a_recorded_root
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    ∃ p ∈ rootEntries (AccountView.dataPtr pool + offRoots)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))).toNat,
      SameKey s p (ix + 233) := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, hKnown, _⟩ := spendWith_steps h
  exact (requireKnownRoot_ok _ _ _ _ s s rfl hKnown).2

/-- **THEOREM (`shieldedPool_takes_only_unused_nullifier_accounts`)**: a spend succeeds only if,
    in the state the instruction started in, the system program still owns the nullifier's
    account, and the second nullifier's too when the spend joins two notes. -/
theorem shieldedPool_takes_only_unused_nullifier_accounts
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    OwnerIsSystem s nf ∧ (HasSecondNote s (ix + 297) → OwnerIsSystem s nf2) := by
  obtain ⟨_, _, _, _, _, hsec, hfresh, hfresh2, _⟩ := spendWith_steps h
  exact ⟨hfresh, fun h2 => hfresh2 (hsec.mpr h2)⟩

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

/-- The settlement writes two balances, and neither is the owner of an account that comes after
    the recipient's. The conditions say that addresses do not wrap and that the accounts come in
    the order the instruction gives them. -/
theorem settlement_keeps_the_owner (sm : SvmState) (pool recipient acc a b : UInt64)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : acc ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ acc) :
    OwnerIsSystem ((sm.writeU64 (pool + 72) a).writeU64 (recipient + 72) b) acc ↔
      OwnerIsSystem sm acc := by
  have e40 : ((sm.writeU64 (pool + 72) a).writeU64 (recipient + 72) b).readU64 (acc + 40) =
      sm.readU64 (acc + 40) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e48 : ((sm.writeU64 (pool + 72) a).writeU64 (recipient + 72) b).readU64 (acc + 48) =
      sm.readU64 (acc + 48) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e56 : ((sm.writeU64 (pool + 72) a).writeU64 (recipient + 72) b).readU64 (acc + 56) =
      sm.readU64 (acc + 56) := by
    rw [read_past, read_past]
    all_goals bv_decide
  have e64 : ((sm.writeU64 (pool + 72) a).writeU64 (recipient + 72) b).readU64 (acc + 64) =
      sm.readU64 (acc + 64) := by
    rw [read_past, read_past]
    all_goals bv_decide
  unfold OwnerIsSystem
  rw [e40, e48, e56, e64]

/-- **THEOREM (`shieldedPool_spend_marks_the_nullifiers`)**: a spend of SOL that succeeds leaves
    the nullifier's account marked, and the second nullifier's too when it joins two notes: the
    system program no longer owns them. The settlement writes two balances after the mark, and
    the conditions say that those are not the accounts' owners. -/
theorem shieldedPool_spend_marks_the_nullifiers
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF) (hn2 : nf2 ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf) (hrn2 : recipient + 80 ≤ nf2)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    ¬ OwnerIsSystem s' nf ∧ (HasSecondNote s (ix + 297) → ¬ OwnerIsSystem s' nf2) := by
  obtain ⟨second, _, _, _, sm, hsec, _, _, _, _, _, _, _, _, hMark, hSettle⟩ := spendWith_steps h
  obtain ⟨hmarked, hmarked2⟩ := markSpent_ok hMark
  have e := settleSpend_ok hSettle
  subst e
  exact ⟨fun hfresh => hmarked ((settlement_keeps_the_owner sm pool recipient nf _ _ hp hr hn hpr hrn).mp hfresh),
    fun h2 hfresh => hmarked2 (hsec.mpr h2)
      ((settlement_keeps_the_owner sm pool recipient nf2 _ _ hp hr hn2 hpr hrn2).mp hfresh)⟩

/-- **THEOREM (`shieldedPool_no_double_spend`)**: once a spend has taken a nullifier's account, no
    spend that names that account succeeds, whoever it would pay, whatever amount it asks for
    and whatever proof it carries.

    The second spend is taken in the state the first one left. That other instructions in
    between leave the account marked rests on the runtime: only this program can change an
    account it owns. That a nullifier has one account and no other rests on the runtime too: the
    program takes only the address the runtime derives from the nullifier
    (`claim_takes_the_derived_account`), and the signed call in `claim` is allowed only for it.
    Both are tested on LiteSVM, not proved. The conditions say that addresses do not wrap and
    that the accounts come in the order the instruction gives them. -/
theorem shieldedPool_no_double_spend
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr)
    (recipient' nf2' payer' sysProg' ix' ixLen' inRing' asset' : Ptr) (s s' s'' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF) (hn2 : nf2 ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf) (hrn2 : recipient + 80 ≤ nf2)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    spendWith pool recipient' nf nf2' payer' sysProg' progId ix' ixLen' inRing' asset' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ s s' hp hr hn hn2 hpr hrn hrn2 h).1
    (shieldedPool_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

/-- **THEOREM (`shieldedPool_no_double_spend_of_a_joined_note`)**: a note spent as the second
    note of a join cannot then be spent as the note of a spend. -/
theorem shieldedPool_no_double_spend_of_a_joined_note
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr)
    (recipient' nf2' payer' sysProg' ix' ixLen' inRing' asset' : Ptr) (s s' s'' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF) (hn2 : nf2 ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf) (hrn2 : recipient + 80 ≤ nf2)
    (hjoin : HasSecondNote s (ix + 297))
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    spendWith pool recipient' nf2 nf2' payer' sysProg' progId ix' ixLen' inRing' asset' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ s s' hp hr hn hn2 hpr hrn hrn2 h).2 hjoin
    (shieldedPool_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

/-- **THEOREM (`shieldedPool_no_join_of_a_spent_note`)**: and a note that has been spent cannot
    then be the second note of a join. -/
theorem shieldedPool_no_join_of_a_spent_note
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr)
    (recipient' nf' payer' sysProg' ix' ixLen' inRing' asset' : Ptr) (s s' s'' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF) (hn2 : nf2 ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf) (hrn2 : recipient + 80 ≤ nf2)
    (hjoin : HasSecondNote s' (ix' + 297))
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    spendWith pool recipient' nf' nf payer' sysProg' progId ix' ixLen' inRing' asset' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ s s' hp hr hn hn2 hpr hrn hrn2 h).1
    ((shieldedPool_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).2 hjoin)

/-! ### Tokens -/

/-- The mint's check reads and changes nothing. -/
theorem requireMint_ok {mint tokProg : Ptr} {s s' : SvmState}
    (h : requireMint mint tokProg s = .ok () s') : s' = s := by
  unfold requireMint at h
  obtain ⟨_, s1, hDup, h1⟩ := bind_ok_elim h
  obtain ⟨owned, s2, hOwn, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hOr, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hLen, h4⟩ := bind_ok_elim h3
  have e1 : s1 = s := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hDup).2
  have e2 : s2 = s1 := by
    obtain ⟨b, hb, _⟩ := pubkeyEq_spec (AccountView.ownerPtr mint) (AccountView.keyPtr tokProg) s1
    rw [hb] at hOwn
    simp only [SvmStep.ok.injEq] at hOwn
    exact hOwn.2.symm
  have e3 : s3 = s2 := (require_ok hOr).2
  have e4 : s4 = s3 := dataLen_ok hLen
  have e5 : s' = s4 := (require_ok h4).2
  rw [e5, e4, e3, e2, e1]

/-- The steps of a spend of tokens before the proof check, read from the state the instruction
    started in: the nullifiers' accounts are unused, the account given as the pool's authority
    has the address the pool keeps, and the root is one the pool holds. Then the proof check. -/
theorem tokenSpendBefore_steps
    {pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr}
    {second : Bool} {s s' : SvmState}
    (h : tokenSpendBefore pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing second s = .ok () s') :
    OwnerIsSystem s nf ∧
    (second = true → OwnerIsSystem s nf2) ∧
    SameKey s (AccountView.keyPtr authority) (AccountView.dataPtr pool + offAuthority) ∧
    (∃ p ∈ rootEntries (AccountView.dataPtr pool + offRoots)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))).toNat,
      SameKey s p (ix + 233)) ∧
    ∃ root recipient' proof nullifier nullifier2 out1 out2 amount inRing' outRing asset sealed sa sv,
      verifySpend root recipient' proof nullifier nullifier2 out1 out2 amount inRing' outRing asset sealed sa =
        .ok () sv := by
  unfold tokenSpendBefore at h
  obtain ⟨_, s1, hLen, h1⟩ := bind_ok_elim h
  obtain ⟨_, s2, hPool, h2⟩ := bind_ok_elim h1
  obtain ⟨_, s3, hDone, h3⟩ := bind_ok_elim h2
  obtain ⟨_, s4, hDr, h4⟩ := bind_ok_elim h3
  obtain ⟨_, s5, hFresh, h5⟩ := bind_ok_elim h4
  obtain ⟨_, s6, hRd, h6⟩ := bind_ok_elim h5
  obtain ⟨_, s7, hPd, h7⟩ := bind_ok_elim h6
  obtain ⟨_, s8, hSg, h8⟩ := bind_ok_elim h7
  obtain ⟨_, s9, hSr, h9⟩ := bind_ok_elim h8
  obtain ⟨_, s10, hSys, h10⟩ := bind_ok_elim h9
  obtain ⟨_, s11, hVd, h11⟩ := bind_ok_elim h10
  obtain ⟨_, s12, hAd, h12⟩ := bind_ok_elim h11
  obtain ⟨_, s13, hTd, h13⟩ := bind_ok_elim h12
  obtain ⟨_, s14, hTok, h14⟩ := bind_ok_elim h13
  obtain ⟨_, s15, hMint, h15⟩ := bind_ok_elim h14
  obtain ⟨ours, s16, hOurs, h16⟩ := bind_ok_elim h15
  obtain ⟨_, s17, hOr, h17⟩ := bind_ok_elim h16
  obtain ⟨rootCount, s18, hRc, h18⟩ := bind_ok_elim h17
  obtain ⟨_, s19, hKnown, h19⟩ := bind_ok_elim h18
  obtain ⟨amount, s20, hAmt, h20⟩ := bind_ok_elim h19
  obtain ⟨asset, s21, hAlloc, h21⟩ := bind_ok_elim h20
  obtain ⟨_, s22, hHash, h22⟩ := bind_ok_elim h21
  obtain ⟨_, sv, hVer, _⟩ := bind_ok_elim h22
  have e1 : s1 = s := (require_ok hLen).2
  have e2 : s2 = s1 := requirePool_ok hPool
  have e3 : s3 = s2 := (readDataU64_ok hDone).2
  have e4 : s4 = s3 := (require_ok hDr).2
  have hs4 : s4 = s := by rw [e4, e3, e2, e1]
  rw [hs4] at hFresh
  obtain ⟨e5, hfresh, hfresh2⟩ := requireUnspent_ok hFresh
  have e6 : s6 = s5 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hRd).2
  have e7 : s7 = s6 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hPd).2
  have e8 : s8 = s7 := isSigner_ok hSg
  have e9 : s9 = s8 := (require_ok hSr).2
  have e10 : s10 = s9 := (CPI.checkSystemProg_sound sysProg s9 s10 hSys).1
  have e11 : s11 = s10 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hVd).2
  have e12 : s12 = s11 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hAd).2
  have e13 : s13 = s12 := ((AccountView.requireNonDup_ok_iff _ _ _ _).mp hTd).2
  have e14 : s14 = s13 := (CPI.checkTokenOr2022Prog_sound tokProg s13 s14 hTok).1
  have e15 : s15 = s14 := requireMint_ok hMint
  have hs15 : s15 = s := by rw [e15, e14, e13, e12, e11, e10, e9, e8, e7, e6, e5]
  rw [hs15] at hOurs
  obtain ⟨b, hb, hiff⟩ := pubkeyEq_spec (AccountView.keyPtr authority)
    (AccountView.dataPtr pool + offAuthority) s
  rw [hb] at hOurs
  simp only [SvmStep.ok.injEq] at hOurs
  have hours : SameKey s (AccountView.keyPtr authority) (AccountView.dataPtr pool + offAuthority) :=
    hiff.mp (by rw [hOurs.1]; exact (require_ok hOr).1)
  have e17 : s17 = s := by rw [(require_ok hOr).2, ← hOurs.2]
  rw [e17] at hRc
  obtain ⟨hrc, e18⟩ := readDataU64_ok hRc
  rw [e18] at hKnown
  subst hrc
  have hknown := (requireKnownRoot_ok _ _ _ _ s s19 rfl hKnown).2
  exact ⟨hfresh, hfresh2, hours, hknown, _, _, _, _, _, _, _, _, _, _, _, _, _, sv, hVer⟩

/-- A spend of tokens is its look for a second note, which changes nothing, then the steps
    before the mark, then the mark. -/
theorem spendTokenWith_parts
    {pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr}
    {s s' : SvmState}
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    ∃ second sb,
      (second = true ↔ HasSecondNote s (ix + 297)) ∧
      tokenSpendBefore pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
        inRing second s = .ok () sb ∧
      markSpent sysProg payer nf nf2 progId (ix + 129) (ix + 297) second sb = .ok () s' := by
  unfold spendTokenWith at h
  obtain ⟨second, s1, hSec, h1⟩ := bind_ok_elim h
  obtain ⟨_, sb, hBefore, hMark⟩ := bind_ok_elim h1
  obtain ⟨b, hb, hiff⟩ := hasSecondNote_spec (ix + 297) s
  rw [hb] at hSec
  simp only [SvmStep.ok.injEq] at hSec
  obtain ⟨hbsec, e1⟩ := hSec
  subst hbsec
  rw [← e1] at hBefore
  exact ⟨b, sb, hiff, hBefore, hMark⟩

/-- **THEOREM (`shieldedPool_token_spend_takes_only_unused_nullifier_accounts`)**: a spend of
    tokens succeeds only if, in the state the instruction started in, the system program still
    owns the nullifier's account, and the second nullifier's too when it joins two notes. -/
theorem shieldedPool_token_spend_takes_only_unused_nullifier_accounts
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (s s' : SvmState)
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    OwnerIsSystem s nf ∧ (HasSecondNote s (ix + 297) → OwnerIsSystem s nf2) := by
  obtain ⟨_, _, hsec, hBefore, _⟩ := spendTokenWith_parts h
  obtain ⟨hfresh, hfresh2, _⟩ := tokenSpendBefore_steps hBefore
  exact ⟨hfresh, fun h2 => hfresh2 (hsec.mpr h2)⟩

/-- **THEOREM (`shieldedPool_token_spend_marks_the_nullifiers`)**: a spend of tokens that succeeds
    leaves the nullifier's account marked, and the second nullifier's too when it joins two
    notes. Marking is its last step, so this needs no condition on where the accounts lie, and
    it holds whatever the token program did when it was called. -/
theorem shieldedPool_token_spend_marks_the_nullifiers
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (s s' : SvmState)
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    ¬ OwnerIsSystem s' nf ∧ (HasSecondNote s (ix + 297) → ¬ OwnerIsSystem s' nf2) := by
  obtain ⟨_, _, hsec, _, hMark⟩ := spendTokenWith_parts h
  obtain ⟨hmarked, hmarked2⟩ := markSpent_ok hMark
  exact ⟨hmarked, fun h2 => hmarked2 (hsec.mpr h2)⟩

/-- **THEOREM (`shieldedPool_token_spend_pays_from_the_pools_authority`)**: a spend of tokens
    succeeds only if the account it is given as the pool's authority has the address the pool
    account keeps, the root it names is one the pool holds, and the runtime's pairing function
    answered one for the pairing buffer. -/
theorem shieldedPool_token_spend_pays_from_the_pools_authority
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (s s' : SvmState)
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    SameKey s (AccountView.keyPtr authority) (AccountView.dataPtr pool + offAuthority) ∧
    (∃ p ∈ rootEntries (AccountView.dataPtr pool + offRoots)
        (s.readU64 (pool + (ABI.accDataOffset + offRootCount))).toNat,
      SameKey s p (ix + 233)) ∧
    ∃ pairing s1, PairingAnsweredOne pairing s1 := by
  obtain ⟨_, _, _, hBefore, _⟩ := spendTokenWith_parts h
  obtain ⟨_, _, hours, hknown, _, _, _, _, _, _, _, _, _, _, _, _, sa, sv, hVer⟩ := tokenSpendBefore_steps hBefore
  exact ⟨hours, hknown, verifySpend_ok _ _ _ _ _ _ _ _ _ _ _ _ sa sv hVer⟩

/-- **THEOREM (`shieldedPool_no_double_spend_of_tokens`)**: once a spend of tokens has taken a
    nullifier's account, no spend of tokens that names that account succeeds, whatever token it
    names and whatever proof it carries. -/
theorem shieldedPool_no_double_spend_of_tokens
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (recipient' nf2' payer' sysProg' vault' authority' mint' tokProg' ix' ixLen' inRing' : Ptr)
    (s s' s'' : SvmState)
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    spendTokenWith pool recipient' nf nf2' payer' sysProg' vault' authority' mint' tokProg' progId ix' ixLen'
      inRing' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_token_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ _ _ _ s s' h).1
    (shieldedPool_token_spend_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

/-- **THEOREM (`shieldedPool_no_double_spend_of_a_joined_token_note`)**: a token's note spent as
    the second note of a join cannot then be spent as the note of a spend of tokens. -/
theorem shieldedPool_no_double_spend_of_a_joined_token_note
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (recipient' nf2' payer' sysProg' vault' authority' mint' tokProg' ix' ixLen' inRing' : Ptr)
    (s s' s'' : SvmState)
    (hjoin : HasSecondNote s (ix + 297))
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    spendTokenWith pool recipient' nf2 nf2' payer' sysProg' vault' authority' mint' tokProg' progId ix' ixLen'
      inRing' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_token_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ _ _ _ s s' h).2 hjoin
    (shieldedPool_token_spend_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

/-- **THEOREM (`shieldedPool_no_spend_of_sol_after_a_spend_of_tokens`)**: a nullifier's account
    taken by a spend of tokens cannot then be taken by a spend of SOL. A note is spent once,
    whichever instruction spends it. -/
theorem shieldedPool_no_spend_of_sol_after_a_spend_of_tokens
    (pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen inRing : Ptr)
    (recipient' nf2' payer' sysProg' ix' ixLen' inRing' asset' : Ptr) (s s' s'' : SvmState)
    (h : spendTokenWith pool recipient nf nf2 payer sysProg vault authority mint tokProg progId ix ixLen
      inRing s = .ok () s') :
    spendWith pool recipient' nf nf2' payer' sysProg' progId ix' ixLen' inRing' asset' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_token_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ _ _ _ s s' h).1
    (shieldedPool_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

/-- **THEOREM (`shieldedPool_no_spend_of_tokens_after_a_spend_of_sol`)**: and the other way
    round, under the conditions of `shieldedPool_no_double_spend`. -/
theorem shieldedPool_no_spend_of_tokens_after_a_spend_of_sol
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr)
    (recipient' nf2' payer' sysProg' vault' authority' mint' tokProg' ix' ixLen' inRing' : Ptr)
    (s s' s'' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hn : nf ≤ 0x0000FFFFFFFFFFFF) (hn2 : nf2 ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient) (hrn : recipient + 80 ≤ nf) (hrn2 : recipient + 80 ≤ nf2)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    spendTokenWith pool recipient' nf nf2' payer' sysProg' vault' authority' mint' tokProg' progId ix' ixLen'
      inRing' s' ≠ .ok () s'' := by
  intro h2
  exact (shieldedPool_spend_marks_the_nullifiers _ _ _ _ _ _ _ _ _ _ _ s s' hp hr hn hn2 hpr hrn hrn2 h).1
    (shieldedPool_token_spend_takes_only_unused_nullifier_accounts _ _ _ _ _ _ _ _ _ _ _ _ _ _ s' s'' h2).1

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
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    s.readU64 (ix + 225) ≤ s.readU64 (pool + 72) ∧
    s.readU64 (recipient + 72) ≤ s.readU64 (recipient + 72) + s.readU64 (ix + 225) ∧
    s'.readU64 (pool + 72) = s.readU64 (pool + 72) - s.readU64 (ix + 225) ∧
    s'.readU64 (recipient + 72) = s.readU64 (recipient + 72) + s.readU64 (ix + 225) := by
  obtain ⟨_, _, _, _, _, _, _, _, hge, hov, _, _, _, _, _, hsettle⟩ := spendWith_steps h
  obtain ⟨hpool, hrec⟩ := settleSpend_balances hp hr hpr hsettle
  exact ⟨hge, hov, hpool, hrec⟩

/-- **THEOREM (`shieldedPool_spend_conserves_lamports`)**: so the two balances together are what
    they were. -/
theorem shieldedPool_spend_conserves_lamports
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    s'.readU64 (pool + 72) + s'.readU64 (recipient + 72) =
      s.readU64 (pool + 72) + s.readU64 (recipient + 72) := by
  obtain ⟨_, _, hpool, hrec⟩ :=
    shieldedPool_spend_moves_the_amount pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s s' hp hr hpr h
  rw [hpool, hrec]
  bv_decide

/-- **THEOREM (`shieldedPool_private_transfer_moves_no_lamports`)**: a spend that pays nothing
    out, which is a transfer between notes, leaves the pool's balance and the recipient's
    exactly as they were. -/
theorem shieldedPool_private_transfer_moves_no_lamports
    (pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset : Ptr) (s s' : SvmState)
    (hp : pool ≤ 0x0000FFFFFFFFFFFF) (hr : recipient ≤ 0x0000FFFFFFFFFFFF)
    (hpr : pool + 80 ≤ recipient)
    (hzero : s.readU64 (ix + 225) = 0)
    (h : spendWith pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s = .ok () s') :
    s'.readU64 (pool + 72) = s.readU64 (pool + 72) ∧
    s'.readU64 (recipient + 72) = s.readU64 (recipient + 72) := by
  obtain ⟨_, _, hpool, hrec⟩ :=
    shieldedPool_spend_moves_the_amount pool recipient nf nf2 payer sysProg progId ix ixLen inRing asset s s' hp hr hpr h
  rw [hzero] at hpool hrec
  exact ⟨by rw [hpool]; bv_decide, by rw [hrec]; bv_decide⟩

end Examples.ShieldedPool
