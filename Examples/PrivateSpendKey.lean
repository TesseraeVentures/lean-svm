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
  constBytes (pairing + 256) "00a533d773b4541f933c3e4e9445e596b9a41a30aa718349e8f1c1e2511eecbd094de007dab378d07315c0a72d365421d7b0e42d7e5e2729b01b90a73287af991ebd05f9232429cf2f17b03c1ba5e3d863ce2f8b8cbb7d6bc06bd4dd1461bd971b86f568d98714be64bf78308016101ed42d5964be43f6478e405bc44f5492a3"
  constBytes (pairing + 448) "12738d0ad3982a6c0c27cb13cb7034e95deb74544c87470f0aae3c8f9b2f4acc2dd05f9e92bc852b5d859957176f9f82d8685dcfc60382c3509210204f5bf557229083fcd63a77e3e2211dbb0abc67c850b706a5dc749cc31a5c3f721994ad62121ad1794a66c49e17896cf77e9bc32539d7c6046386a8f1830035508c063222"
  constBytes (pairing + 576) "2f384254680e297dbd5b235d255c736f78d9070b7642063a3f8d4ffd8bb9dad50d0f645ce79f2ce702e86ed86f30c0f7a5765539d4394e97e4a6fb06e7d4a485205861f87cc8088f212ce8dcc113f9c169d62cbd52a2f28614f5f41de5b5d5b20defa942d51f509ae9980be257d7ad7ede9a4e94534a71ad291916da78c22d511ef5acbef2653e77d3637f4dcadb987c7275b3d62701fe54dc9019eb048187b70d71d786b480a12e719fbf39b00b0c36604dde61b1f617ab4f7180638bd57182"
  constBytes mulIn "28aa89c4b6e97eb0be764d330979f9f390fb3f1f445ec66c00c7f6dcf9dd72c025245d0bb340625bce49a5d6a27249872d102e100e964aefeb3ec3b5238e5857"
  constBytes (addIn + 64) "1f046c32626ef928aa63665d3f6f9c8f18a9b68d893af862b3e919d89fe9c21f2f51ef8ab3fad40e1469f17e08a88401a796dd8269dbff721b080daa740e83bc"

end Examples.PrivateSpendKey
