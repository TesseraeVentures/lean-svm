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
  constBytes (pairing + 256) "1b74e7ba4ecf692c5e0db95cb05ea3c940c9ccc9562846b07d9ae77f4984dc6f0805849dc577a18f333345ec23320669c4b8d4c2ab4500a69cfc33ac8d1858bb2e870e55af815cf21f3af6c58d83c3838857da86987d5c5c429fb8e1959c03000244be1221f22bb29a58d4fcfe525f62fd42a91ee07b3c176e143b4d90e0225f"
  constBytes (pairing + 448) "17e23ffbc0fdc3c9b0837cc317d261eee4381c366c6e168826442ce0a55780e528c89aee81612c062d607a292eb24df39a0c39ca19e68fd5bac722023cfd1bce03f66dff458f2a0a73a56196e53d92bea2e90bea966d7770ef5d6861d43ab7c92027e04b8f70f7178ef3671bff7bd4cc1a5f92183a378f70d46810c436b65cbc"
  constBytes (pairing + 576) "0b8f5a95441b75977f87d3ad6620a8bb72195d3d1084a8617a3eb5eae0c7cc4e1ee42347d6aecd9151b25a99a34a0b2f80d8848a64be088daf5527e0250087fb183f4b10fb8ea5a4adc2819f154ec564623ebbfccdbdd6911385dfe1e82681f32cc9ea17b7f3649a51902d8e232a176e6af4535a00cac92b4317e5af8938a43c0b6adcaeee628e43a7bcdc3a814bec35a08f664a5c7ab1702162216de3013b4f27c7510e4b13c780d672c0487ffb50b0fdf71c60fccd996ce12328a1bf670e91"
  constBytes mulIn "08587a6619d4edfd0da196c7e728d6b33433bc69d4836d1f3addac39d8a28d7e1ba2dfe0f9765004e450355e01f579cb7e38e13228d79aba038597818fc7095a"
  constBytes (addIn + 64) "21f9234ba95747c532ebd43b46188817f2d61f496d20726e7659a2cb618381f306e7684ac3f3ef981697e74066991cde9729766cf98e5bb807d40cd663f80aa0"

end Examples.PrivateSpendKey
