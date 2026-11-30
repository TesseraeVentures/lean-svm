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
  constBytes (pairing + 256) "2a0ba668b17eeff317b90ee9a5a46c03b9fb201847085a7d62bb782f7b7fe119104d03f8cbdc44e22c0ca6128d900b024f27e1ea63cb7111f9dc4471506bb36a121de7daf7225f84d5f4940ddd64a6799b69772186479a71724c67403db8d4d320a8ececaf69042708c6193be41ab27405a81e07e75435df0835aa9929fe39a4"
  constBytes (pairing + 448) "1125e4247fc21af87128d37f908a79463087ef5b15d60288acc5eea0488e98e81315d6d39f5be87197eb150079857a4102736a331bbe32ca375489a8aa39f19729674a6c98d27696da43a44f6fe58301a94f1b0d7f749780a1bab8f49b58b63b09d33e1db1d15af6d2779e657ea79bb5fc99f16785cf579289e9c0d6dc07275c"
  constBytes (pairing + 576) "298136c46c54491544a0600b8c919f8727c6299adc6c8c7a1d2fff981f4384c707f3f1208d6a8d8f68164723cfb18435d96e4dc2100b58d27b14fbb120cfbaa92098d6634e5c9bde7e871b74a3b0436224f492b03a0102399dd841e2a1578574073293eda81911bad111186952d87bb7d9efa743c43674ad3bdc9cef44f907ee163296f6dfdc90951c6e5dc10272d0c144cd54afcf1f6d5274a084c32982b2ea051d92da950097df71258472e72614cd763301ae54ee4901667d6b307bf1c7a1"
  constBytes mulIn "15eec0b85432e1dd1dd03581b4c768dcee2cda7573fd0ce18c443d6bb151ef011cc3a0a1911d3fd6520b54099803b581091874c6099e8fae4f46b3e48860b724"
  constBytes (addIn + 64) "05d92208bb169843ceb37b0a1d0ceb5002bc8e79edcc4fd8db2412291c7a07911db1665ab289ee9668b034b4ca4e7ebd9673af00e624acb1c876b92a63025084"

end Examples.PrivateSpendKey
