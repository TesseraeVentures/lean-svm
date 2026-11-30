/-
  Examples.Ring
  What a ring for `Examples.ShieldedPool` is made of. A ring is a program whose authority, a
  program address of its own, signs the pool's spends of its notes. This file has the parts
  every ring needs, and `Examples.TimelockRing` and `Examples.AllowlistRing` are two rings
  built from them.

  - `findAuthority`: the ring's authority is the program address with the seeds "ring" and the
    address of the ring's config account. The ring asks the runtime for it and its last seed
    when the config is written, so nobody supplies either.
  - `callPool`: the call into the pool with that authority signing. The pool's accounts go on
    as they came, in the pool's order, and the authority after them, where the pool looks for
    a ring's authority. So a ring serves a spend of SOL and a spend of tokens alike, and the
    spend's data goes on unchanged.
  - `requireListed`: one of the 32-byte entries of a list is a given one. A ring that keeps a
    list of who may hold its notes uses it, with a proof that it finds only what is there.
-/
import LeanSVM
import Examples.ShieldedPool

open LeanSVM
open LeanSVM.CPI (bind_ok_elim)
open Examples.ShieldedPool (SameKey pubkeyEq_spec rootEntries)

namespace Examples.Ring

/-- "ring" as the four bytes of a little-endian word: the first seed of a ring's authority. -/
abbrev authorityTag : UInt32 := 0x676e6972

/-- The most accounts of the pool's a spend through a ring passes on. A spend of tokens has
    eleven. -/
abbrev maxForwarded : UInt64 := 12

/-- The ring's authority for this config: the 32 bytes of its address are written at `out`, and
    its last seed is the answer. The runtime derives both from the seeds "ring" and the
    config's address, for this program. -/
@[noinline] def findAuthority (config progId out : Ptr) : SolanaM UInt8 := do
  -- two seeds as (address, length) at 0, the tag at 32, the last seed at 40
  let seeds ← stackAlloc 48
  storeU32 seeds 32 authorityTag
  storeU64 seeds 0 (seeds + 32)
  storeU64 seeds 8 4
  storeU64 seeds 16 (AccountView.keyPtr config)
  storeU64 seeds 24 32
  let rc ← tryFindProgramAddress seeds 2 progId out (seeds + 40)
  SolanaM.require (rc == 0) Err.invalidSeeds
  loadU8 seeds 40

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
    looks for a ring's authority. `bump` is the authority's last seed. -/
@[noinline] def callPool (config authority poolProgram first count ix ixLen : UInt64) (bump : UInt8) :
    SolanaM Unit := do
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
  -- The authority's seeds: "ring", the config's address, the last seed.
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

/-- One of the `remaining` 32-byte entries from `list` on is `item`. Otherwise the program ends
    with `err`. -/
def requireListed (list item remaining err : UInt64) : SolanaM Unit := do
  if h : remaining == 0 then SolanaM.fail err
  else
    let same ← pubkeyEq list item
    if same then return ()
    else requireListed (list + 32) item (remaining - 1) err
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

/-- **THEOREM (`requireListed_ok`)**: the scan of a list succeeds only if one of the entries it
    walks is the one asked about, and it changes nothing. -/
theorem requireListed_ok (n : Nat) : ∀ (list item remaining err : UInt64) (s s' : SvmState),
    remaining.toNat = n → requireListed list item remaining err s = .ok () s' →
    s' = s ∧ ∃ p ∈ rootEntries list n, SameKey s p item := by
  induction n with
  | zero =>
    intro list item remaining err s s' hn h
    have hz : remaining = 0 := UInt64.toNat_inj.mp (by rw [hn]; rfl)
    subst hz
    unfold requireListed at h
    simp [SolanaM.fail] at h
  | succ k ih =>
    intro list item remaining err s s' hn h
    have hne : (remaining == 0) = false := by
      apply beq_false_of_ne
      intro hz
      rw [hz] at hn
      have h0 : (0 : UInt64).toNat = 0 := rfl
      omega
    unfold requireListed at h
    simp only [hne, Bool.false_eq_true, ↓reduceDIte] at h
    obtain ⟨same, s1, hEq, hrest⟩ := bind_ok_elim h
    obtain ⟨b, hb, hiff⟩ := pubkeyEq_spec list item s
    rw [hb] at hEq
    simp only [SvmStep.ok.injEq] at hEq
    obtain ⟨hbsame, hs1⟩ := hEq
    subst hs1
    subst hbsame
    cases b with
    | true =>
      simp only [↓reduceIte, Pure.pure, SolanaM.pure, SvmStep.ok.injEq, true_and] at hrest
      exact ⟨hrest.symm, list, by simp [rootEntries], hiff.mp rfl⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hrest
      have h1 : (1 : UInt64).toNat = 1 := rfl
      have hk : (remaining - 1).toNat = k := by
        rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), h1]
        omega
      obtain ⟨hs', p, hp, hsame⟩ := ih (list + 32) item (remaining - 1) err s s' hk hrest
      exact ⟨hs', p, by simp only [rootEntries, List.mem_cons]; exact Or.inr hp, hsame⟩

end Examples.Ring
