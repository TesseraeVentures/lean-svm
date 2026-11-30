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
  constBytes (pairing + 256) "00a38614284141d5ae69168905b1ebe553dcfb055ab85611cdfbaadc4734e8cf26b93efe948a87c12844b2dc9b900a66c98c5a4275cc6b4efcba156bf316d3820c7636175a6fd59379249ae7e1c98a9079ebabecf913651c520057fc80af1d88162c558f21a402e0c6e9e535cee4a7de789d463881370c7a98cda5da9f6c9ebe"
  constBytes (pairing + 448) "0f02be74d9cb3813c6baf056839d45f577faab29fe5358623d46b635d01c2c640d43e5d3c79a3523ae4719969921114dec06c3662d35f6df22af8a5c6d35799a258ddb290af608ca22a846071c34216fcf2bbab46753c4e19d28733bb458c03b0a08aa95832a8b17519eb8b4078e0e0582ba8352e10b7853dbac8ff72db77f17"
  constBytes (pairing + 576) "0e2233bdb723b8d286f91807f96e7168dff2bf6631ddb7dd3fa8e6dc14bcc87c141165692175266eef3315598156a85e70d73439ebc714a7e2a435c8aef3cd3622e22c0bb6b76b5fd0942d5899c8e5cecb4586d4a4f7a2dd53ecd2a6b6753a1903fe9b510a5dcf803ef86c1863ab82bae64b5c55931237710f5e3f777a926e9f213e3980f7ae5d099b1a94c36b1dd498679204fc061ebdbf85d13d2c8e84dda316e5da1c2625b510e062e4bdbd909f8a3cf59b97c3dcc85b35db6ad924d5f86f"
  constBytes mulIn "044f12c934a2114fed6388ce1860d69d5fcab2a15bab7269526088facca4b0020d5a5d0cf3a47cac45c2728afed5c01b1390406c3f44b9f4d11966a163284443"
  constBytes (addIn + 64) "0413cf01c18011bc74c77d307ead1db2b36815e9480f4bb659800cd2aef4815c17b2b11f352b9bd498d8591acd3b3b32ffb845b7661421e285548e9e16f4ac95"

end Examples.PrivateSpendKey
