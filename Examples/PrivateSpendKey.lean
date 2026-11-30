/-
  Examples.PrivateSpendKey
  The Groth16 verifying key of Examples.PrivateSpend, written by scripts/zk-fixtures.
  Do not edit by hand: run the command.

  FOR THIS EXAMPLE ONLY. The key comes from a setup run once on one machine, so whoever
  ran it could forge proofs it accepts.
-/
import LeanSVM

open LeanSVM

namespace Examples.PrivateSpendKey

/-- The key, copied from read-only data into the buffers the curve calls read: gamma, delta,
    and alpha with beta into the pairing buffer, IC[1] into the multiplication's input and
    IC[0] into the addition's. -/
@[noinline] def write (pairing mulIn addIn : Ptr) : SolanaM Unit := do
  constBytes (pairing + 256) "0e0c3dd823b20d632b38a93e41f743022a6e11abe57f7a29d3add113cc0a4d2c02f1d586671b0e4feeaa100dd1ba748335b3f62a47657b5339edf73d483ac1ef0de78252ecf8a7139c28e77ed65be7cd81fa3d4ff5253bb9a3f9f73c45f4b7da26402de5ab0e3cbdc2bc5170781866a4ed0cdb3f26a9ad4b1e9fa17fdc591164"
  constBytes (pairing + 448) "08c5c02c3794dee36ad4739ce558b5b2f1f1a52ed97de09ef170c98b3f899b9927061797270f671a274a51d8007e72549003bb0affd3bb6496d5d3c3543aa38402eb1ce35ae196ce8daded863c3350a1396ae78731c59a005ef2a31952b96f1d00bfcb26e199f28d9dea184166d753d665f006206349df634d04e3ab55f7cf0b"
  constBytes (pairing + 576) "0cbd97f9276ba03be06df41df3f666f602e778d63c71c2e1a60d834a6a4452e11a87a686453a006c76be4381264f98f2a7427db305c3c36607be752d103a901903bc8693fd8d5600ce4610646ed5b45331bc3326d7156376a2e7b2864d9dd38e035a739a289b0f77cd7f6f93765c702b033d7b713ac855e15822d2e07f232a2522258c5ef34aa42145fb8eb8f0a226a1f66534c0feeecb3e26da7d5f08975b0e14e2873f49a805a37ba705c3de9ef7695ca915713ec4a25cc89d33825873f0b3"
  constBytes mulIn "1d44c291344646fd265bf6d276912c78aa614d0ee60aba45a2ddc92b18677aa62653d64884723ed85573987d018a615be32da5a4b677f61cc8e6a58670f87226"
  constBytes (addIn + 64) "07561baee6c9b3d77c46014e2e3552d74430e9a96ef92a6b1fb6bf22318af6f91e9246b2d45a068bbbc05eb75ec9253b5aabcf58610899bff3e185e6bf64e8e1"

end Examples.PrivateSpendKey
