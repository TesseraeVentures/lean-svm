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
  constBytes (pairing + 256) "2de7b87db199950d939172f576389aa360fea3ca6424a00a7017bd6989e193bf0a6baccfced9d9d7d57edc789cbd3389bdb770b86b421b89fed475035a8dbdb3224fd4447d8e8e6e989a75cf5a91f9cad2c9e5f1c92103a3977b2e238d471ad800a022e735b6091526d550a810855948f08a48dd710a2433106aba7043a8ebe3"
  constBytes (pairing + 448) "004b7c1c81c886bea7b36ebe9a2fb14a90803777f78b5a972fc06298bbbbf045156187e2ade824fb35e1945e6414529326ec17a70c72213518ebf18704a7e62d24c0f8ed534f7af43ab394e2771405c01e25196969eff34c18234a0d044b7121183ee3cf8b37414d714f56618cf9bbdd1da2e94b88187a3795fe83ff5cd6c20a"
  constBytes (pairing + 576) "22e3645970b9a1ea8a0d2227d18e87f1b64eaaf85d261a273604765893ca4f350a71aa8ed29738a826698b2068cf0ee31314cb74b0fade790bdccf5b3622c7062490f2c2e4f4f66d22932109243318d02519240c0759f9f9fb3ce85a3275c34c097a7bdaa876d9c5607d889f1bbe8b4021cf0d7ad01df67130b6ead4abce598c19cf7433aee19e18089ef7cd683cdc6fcb5d8adfa396b8fb575ee84a654e441719c4a36088353d134e8c5ba3c175fd5230905ccb4a3c340cbb108a57cc8e1f6e"
  constBytes mulIn "1276f5d6115810e4caf9a312d873d0351bc9eb413cf1d1e6591633d157071c6602e4a90c597b7ffe83bda5fd5f32f603b69bc3e3d60d470d3f6a6f019b7e3dcc"
  constBytes (addIn + 64) "1f10a1cfc1e62d3236d7167abb142ace98164b4204905d8f0fe1b4fd8c2c9b2e0d6d0d6a238edd57105e912718afac8771978859279ede71f517d48dc38018f5"

end Examples.PrivateSpendKey
