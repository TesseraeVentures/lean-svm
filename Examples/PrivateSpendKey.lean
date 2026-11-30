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
  constBytes (pairing + 256) "1bed4d05f3391a1577054267564a1cffe353ca75aeeccc185d5e3662d0d8d1002d5844d5c7fc1667425045098422deef12e4bc9cbeb25c80fd841e9cc3ec79271fa8d748e793a32dbe08d38800e23468aefe137da9442238e01126468879f7210878f4c2f8b8f582c04fb5906ecd4b0f09c05f63030070fb7cea82276aeca155"
  constBytes (pairing + 448) "135db7958683b19817d114c174a1047e660baa272bd916340aa645916aa124d10d2dcc65d0ebe4a030639423c9f5c51428dc9c346689d0a7c9da4e5cb40103de129400efc54bcf8d5d7cb7a77e6d1f8a29b130ebbe0d55715b994029b56d7dfa2acaf9690a25f52dd9e6ad20762283c055045d556c81a209ee76c352156b2ad8"
  constBytes (pairing + 576) "2abe7fcd35834085568955a6319fd0800e1d7bdc4ff6ced1191ba6916ab1336d1199b1ae56e1e0e343b9d11d3e36ae0605356cc5d051db078e540b60b802a29825230c644cf10abdfe57950bf11824e8dfd1fdbf933fd4acb99d4d54010216b518ac09129d6d8ca520784cdc0e9646d0c8be705544f5c720b8dc1d07df1dda28298d6d50c3f88f0c859cb1657ac257829e8c76adf394d5dd1620a990d21f70a010b6fea3b15e5b7164fc62bb1bfe323e15d02ba5750a376b65b438292ef75d8e"
  constBytes mulIn "2e1148d897a5aa9b9aca1f8aefbc90d658d35a0e5a68d9ad975f343dca39ba08187babf2ff8a8c48590f58d68a5a20fbef6a028916baa6eaa6f6a50d20f70ea8"
  constBytes (addIn + 64) "0e495f2540b96cb02ea7275bfbcf3404561c3873d495afba1dd4dbd5fd24eb1c2512b700cd2d93db1860db88dede6daf69a9899c86604f497feba438bf97a5a4"

end Examples.PrivateSpendKey
