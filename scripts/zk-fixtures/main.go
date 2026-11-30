// Command zk-fixtures makes the keys and the proofs that Examples.PrivateSpend and
// Examples.ShieldedPool are tested with, and writes them where the examples and the LiteSVM runner
// read them:
//
//	Examples/PrivateSpendKey.lean            a Groth16 verifying key, as constants
//	svm-runner/src/private_spend_fixture.rs  one proof, with its commitment and nullifier
//	Examples/ShieldedPoolKey.lean            the pool's key, and its tree's empty hashes
//	svm-runner/src/shielded_pool_fixture.rs  deposits, and proofs of nine spends
//
// Both circuits are about a note that only its holder can spend. The holder keeps a secret. What
// the chain is shown of it is Poseidon(1, secret), and spending it shows Poseidon(2, secret), its
// nullifier.
//
//   - Spend proves knowledge of the secret behind a commitment. Its one public input is
//     Poseidon(commitment, nullifier).
//
//   - Transact is for a pool whose notes hold any amount of any asset. A note's leaf in the
//     pool's Merkle tree is Poseidon(amount, Poseidon(1, secret), ring, asset), where ring is zero
//     for a note in no ring, and asset is zero for SOL and Poseidon of the two halves of the
//     mint's address for a token. The proof spends one note of the tree, or joins two of the
//     same asset and ring, without saying which, pays any part of them out in the open (possibly
//     nothing), and leaves the rest in two new notes of the same asset whose amounts add up. Its
//     one public input is
//     Poseidon(root, nullifier, second nullifier, first new leaf, second new leaf, amount paid,
//     recipient, ring of the notes spent, ring of the new notes, asset). The second nullifier is
//     zero when one note is spent. With
//     nothing paid out it is a private transfer: the chain sees a nullifier and two leaves, and no
//     amount.
//
//     A note can belong to a ring: a program that decides when its notes move. The ring is in
//     the leaf, Poseidon(amount, holder's key, ring), and the ring of the note spent and the ring
//     of the two new notes are in the public input. The pool spends a ringed note only when the
//     ring's authority signs, which only the ring's program can make it do. Examples.TimelockRing
//     is such a program: its notes move only from a given slot on.
//
// The programs compute each public input on chain with sol_poseidon.
//
// THE KEYS ARE FOR THESE EXAMPLES ONLY. Each comes from a setup run once on one machine, with
// nobody else's randomness in it, so whoever ran it could forge proofs. Each run of this command
// makes new keys and new proofs, and the four files change together.
//
//	cd scripts/zk-fixtures && go run . ../..
package main

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark/backend/groth16"
	groth16bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	gnarksdk "github.com/helius-labs/zolana/sdk-libs/gnark-sdk"
	"github.com/iden3/go-iden3-crypto/poseidon"
)

const (
	holderDomain    = 1
	nullifierDomain = 2
	// depth is the pool's Merkle tree's: 2^20 notes.
	depth = 20
	// amountBits bounds a note's amount, the amount withdrawn and the change: lamports in a u64.
	amountBits = 64
)

// Spend proves knowledge of the secret behind a commitment, and that a nullifier is that
// secret's.
type Spend struct {
	PublicHash frontend.Variable `gnark:",public"`
	Secret     frontend.Variable
}

func (c *Spend) Define(api frontend.API) error {
	commitment := gnarksdk.Poseidon(api, holderDomain, c.Secret)
	nullifier := gnarksdk.Poseidon(api, nullifierDomain, c.Secret)
	api.AssertIsEqual(c.PublicHash, gnarksdk.Poseidon(api, commitment, nullifier))
	return nil
}

// Transact proves that a note is in the pool's tree, names its nullifier, pays Paid of it to one
// recipient and leaves the rest in two new notes.
type Transact struct {
	PublicHash frontend.Variable `gnark:",public"`
	Secret     frontend.Variable
	Amount     frontend.Variable
	Index      frontend.Variable
	Path       [depth]frontend.Variable
	// The second note, when Used2 is one. When it is zero the note holds nothing, is in no tree
	// and shows no nullifier.
	Used2       frontend.Variable
	Secret2     frontend.Variable
	Amount2     frontend.Variable
	Index2      frontend.Variable
	Path2       [depth]frontend.Variable
	Paid        frontend.Variable
	OutAmount1  frontend.Variable
	OutKey1     frontend.Variable
	OutKey2     frontend.Variable
	InRing      frontend.Variable
	OutRing     frontend.Variable
	Asset       frontend.Variable
	Root        frontend.Variable
	RecipientHi frontend.Variable
	RecipientLo frontend.Variable
}

// rootOf is the root of the tree that has this leaf at this index, given the nodes beside its
// path.
func rootOf(api frontend.API, leaf, index frontend.Variable, path [depth]frontend.Variable) frontend.Variable {
	node := leaf
	for level, bit := range api.ToBinary(index, depth) {
		left := api.Select(bit, path[level], node)
		right := api.Select(bit, node, path[level])
		node = gnarksdk.Poseidon(api, left, right)
	}
	return node
}

func (c *Transact) Define(api frontend.API) error {
	leaf := gnarksdk.Poseidon(api, c.Amount, gnarksdk.Poseidon(api, holderDomain, c.Secret), c.InRing, c.Asset)
	nullifier := gnarksdk.Poseidon(api, nullifierDomain, c.Secret)
	// The second note is of the same asset and in the same ring. It is another note: its
	// nullifier is not the first one's, so no note is counted twice in one spend.
	api.AssertIsBoolean(c.Used2)
	leaf2 := gnarksdk.Poseidon(api, c.Amount2, gnarksdk.Poseidon(api, holderDomain, c.Secret2), c.InRing, c.Asset)
	nullifier2 := gnarksdk.Poseidon(api, nullifierDomain, c.Secret2)
	api.AssertIsDifferent(nullifier, nullifier2)
	// A second note that is not used holds nothing.
	api.AssertIsEqual(api.Mul(api.Sub(1, c.Used2), c.Amount2), 0)
	// Nothing is made or lost: what is paid and the two new notes add up to the notes spent. All
	// five amounts are below 2^64, so no difference wrapped around the field.
	outAmount2 := api.Sub(api.Add(c.Amount, c.Amount2), c.Paid, c.OutAmount1)
	api.ToBinary(c.Amount, amountBits)
	api.ToBinary(c.Amount2, amountBits)
	api.ToBinary(c.Paid, amountBits)
	api.ToBinary(c.OutAmount1, amountBits)
	api.ToBinary(outAmount2, amountBits)
	// The two new notes are of the asset of the notes spent, so no asset turns into another.
	out1 := gnarksdk.Poseidon(api, c.OutAmount1, c.OutKey1, c.OutRing, c.Asset)
	out2 := gnarksdk.Poseidon(api, outAmount2, c.OutKey2, c.OutRing, c.Asset)
	api.AssertIsEqual(rootOf(api, leaf, c.Index, c.Path), c.Root)
	// A second note that is used is in the same tree.
	api.AssertIsEqual(api.Mul(c.Used2, api.Sub(rootOf(api, leaf2, c.Index2, c.Path2), c.Root)), 0)
	api.AssertIsEqual(c.PublicHash,
		gnarksdk.Poseidon(api, c.Root, nullifier, api.Mul(c.Used2, nullifier2), out1, out2, c.Paid,
			c.RecipientHi, c.RecipientLo, c.InRing, c.OutRing, c.Asset))
	return nil
}

func g1(p *curve.G1Affine) []byte {
	x, y := p.X.Bytes(), p.Y.Bytes()
	return append(x[:], y[:]...)
}

// g2 is a G2 point as the alt_bn128 calls take it: for each coordinate the imaginary part first.
func g2(p *curve.G2Affine) []byte {
	x1, x0, y1, y0 := p.X.A1.Bytes(), p.X.A0.Bytes(), p.Y.A1.Bytes(), p.Y.A0.Bytes()
	out := append(x1[:], x0[:]...)
	out = append(out, y1[:]...)
	return append(out, y0[:]...)
}

// g1Compressed is a G1 point as sol_alt_bn128_compression reads one: x, with the top bit set when
// y is the larger of the two roots.
func g1Compressed(p *curve.G1Affine) []byte {
	x := p.X.Bytes()
	if p.Y.LexicographicallyLargest() {
		x[0] |= 0x80
	}
	return x[:]
}

// g2Compressed is the same for G2: x's imaginary part first, the flag in its top bit.
func g2Compressed(p *curve.G2Affine) []byte {
	x1, x0 := p.X.A1.Bytes(), p.X.A0.Bytes()
	if p.Y.LexicographicallyLargest() {
		x1[0] |= 0x80
	}
	return append(x1[:], x0[:]...)
}

func field(v *big.Int) []byte {
	return v.FillBytes(make([]byte, 32))
}

func hexOf(b []byte) string {
	return fmt.Sprintf("%x", b)
}

func rustBytes(name string, b []byte) string {
	var s strings.Builder
	fmt.Fprintf(&s, "pub const %s: [u8; %d] = [", name, len(b))
	for i, v := range b {
		if i%16 == 0 {
			s.WriteString("\n   ")
		}
		fmt.Fprintf(&s, " 0x%02x,", v)
	}
	s.WriteString("\n];\n")
	return s.String()
}

func rustAmount(name string, lamports *big.Int) string {
	return fmt.Sprintf("pub const %s: u64 = %s;\n", name, lamports.String())
}

func hash(values ...*big.Int) *big.Int {
	out, err := poseidon.Hash(values)
	if err != nil {
		panic(err)
	}
	return out
}

// keyed is one circuit after its setup.
type keyed struct {
	ccs constraint.ConstraintSystem
	pk  groth16.ProvingKey
	vk  *groth16bn254.VerifyingKey
}

func setup(circuit frontend.Circuit) (*keyed, error) {
	ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, circuit)
	if err != nil {
		return nil, err
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		return nil, err
	}
	k := vk.(*groth16bn254.VerifyingKey)
	if len(k.G1.K) != 2 || len(k.CommitmentKeys) != 0 {
		return nil, fmt.Errorf("the examples take one public input and no commitment, and this key has %d and %d",
			len(k.G1.K)-1, len(k.CommitmentKeys))
	}
	return &keyed{ccs: ccs, pk: pk, vk: k}, nil
}

// prove proves the assignment, has gnark check the proof, and returns it as the programs take
// one: -A, B and C compressed.
func (k *keyed) prove(name string, assignment frontend.Circuit) (string, error) {
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return "", err
	}
	proof, err := groth16.Prove(k.ccs, k.pk, witness)
	if err != nil {
		return "", err
	}
	public, err := witness.Public()
	if err != nil {
		return "", err
	}
	if err := groth16.Verify(proof, k.vk, public); err != nil {
		return "", fmt.Errorf("gnark refuses its own proof: %w", err)
	}
	p := proof.(*groth16bn254.Proof)
	// The pairing check is e(-A, B) e(prepared, gamma) e(C, delta) e(alpha, beta) = 1, so the
	// proof carries -A.
	var negA curve.G1Affine
	negA.Neg(&p.Ar)
	return "/// -A, compressed.\n" + rustBytes(name+"_A", g1Compressed(&negA)) +
		"/// B, compressed.\n" + rustBytes(name+"_B", g2Compressed(&p.Bs)) +
		"/// C, compressed.\n" + rustBytes(name+"_C", g1Compressed(&p.Krs)), nil
}

// leanKey is the Lean function that copies the key into the buffers the curve calls read.
func (k *keyed) leanKey() string {
	v := k.vk
	return "/-- The key, copied from read-only data into the buffers the curve calls read: gamma, delta,\n" +
		"    and alpha with beta into the pairing buffer, IC[1] into the multiplication's input and\n" +
		"    IC[0] into the addition's. -/\n" +
		"@[noinline] def write (pairing mulIn addIn : Ptr) : SolanaM Unit := do\n" +
		"  constBytes (pairing + 256) \"" + hexOf(g2(&v.G2.Gamma)) + "\"\n" +
		"  constBytes (pairing + 448) \"" + hexOf(g2(&v.G2.Delta)) + "\"\n" +
		"  constBytes (pairing + 576) \"" + hexOf(append(g1(&v.G1.Alpha), g2(&v.G2.Beta)...)) + "\"\n" +
		"  constBytes mulIn \"" + hexOf(g1(&v.G1.K[1])) + "\"\n" +
		"  constBytes (addIn + 64) \"" + hexOf(g1(&v.G1.K[0])) + "\"\n"
}

func leanFile(name, what, body string) string {
	return "/-\n" +
		"  Examples." + name + "\n" +
		"  " + what + ", written by scripts/zk-fixtures.\n" +
		"  Do not edit by hand: run the command.\n\n" +
		"  FOR THIS EXAMPLE ONLY. The key comes from a setup run once on one machine, so whoever\n" +
		"  ran it could forge proofs it accepts.\n" +
		"-/\n" +
		"import LeanSVM\n\n" +
		"open LeanSVM\n\n" +
		"namespace Examples." + name + "\n\n" + body + "\nend Examples." + name + "\n"
}

func rustFile(what, body string) string {
	return "//! " + what + ", written by scripts/zk-fixtures.\n" +
		"//! Do not edit by hand: run the command.\n\n" + body
}

func write(root string, parts []string, text string) error {
	return os.WriteFile(filepath.Join(append([]string{root}, parts...)...), []byte(text), 0o644)
}

// tree is the pool's Merkle tree off chain: the leaves so far, and the hashes of empty subtrees.
type tree struct {
	leaves []*big.Int
	zeros  []*big.Int
}

func newTree() *tree {
	// A leaf nobody wrote is zero, and an empty subtree's hash is the hash of two empty subtrees
	// below it.
	zeros := make([]*big.Int, depth+1)
	zeros[0] = big.NewInt(0)
	for level := 0; level < depth; level++ {
		zeros[level+1] = hash(zeros[level], zeros[level])
	}
	return &tree{zeros: zeros}
}

func (t *tree) add(leaf *big.Int) int {
	t.leaves = append(t.leaves, leaf)
	return len(t.leaves) - 1
}

// rootAndPath is the tree's root, and the siblings from the leaf at index up to it.
func (t *tree) rootAndPath(index int) (*big.Int, [depth]frontend.Variable) {
	var path [depth]frontend.Variable
	nodes := append([]*big.Int(nil), t.leaves...)
	for level := 0; level < depth; level++ {
		sibling := index ^ 1
		if sibling < len(nodes) {
			path[level] = nodes[sibling]
		} else {
			path[level] = t.zeros[level]
		}
		next := make([]*big.Int, 0, (len(nodes)+1)/2)
		for i := 0; i < len(nodes); i += 2 {
			right := t.zeros[level]
			if i+1 < len(nodes) {
				right = nodes[i+1]
			}
			next = append(next, hash(nodes[i], right))
		}
		nodes = next
		index >>= 1
	}
	return nodes[0], path
}

func (t *tree) root() *big.Int {
	root, _ := t.rootAndPath(0)
	return root
}

// The pool keeps one account for each nullifier spent, at the program address with the seeds
// "null", the nullifier and one byte, 255. The byte is fixed, so a nullifier has one account and
// no other. About half of all nullifiers have no such address, because the hash lands on the
// curve, and a note with one of those could never be spent. So whoever makes a note picks its
// secret so that its nullifier has an address: nullifierAccount says if it has, and usable finds
// the next secret that does.
var (
	nullifierTag = []byte("null")
	curveP, _    = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)
	curveD, _    = new(big.Int).SetString("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3", 16)
)

// onCurve says if 32 bytes are a point of Ed25519, as the runtime decides it: the y they hold has
// an x.
func onCurve(b []byte) bool {
	le := make([]byte, 32)
	for i := range b {
		le[31-i] = b[i]
	}
	le[0] &= 0x7f
	y := new(big.Int).SetBytes(le)
	y.Mod(y, curveP)
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, curveP)
	v := new(big.Int).Mul(curveD, y2)
	v.Add(v, big.NewInt(1))
	v.Mod(v, curveP)
	x2 := new(big.Int).Mul(u, new(big.Int).ModInverse(v, curveP))
	x2.Mod(x2, curveP)
	if x2.Sign() == 0 {
		return true
	}
	half := new(big.Int).Rsh(new(big.Int).Sub(curveP, big.NewInt(1)), 1)
	return new(big.Int).Exp(x2, half, curveP).Cmp(big.NewInt(1)) == 0
}

// programAddress is the address a program's seeds derive, and if it is one: the hash must
// not be a point of the curve.
func programAddress(programID []byte, seeds ...[]byte) ([]byte, bool) {
	h := sha256.New()
	for _, seed := range seeds {
		h.Write(seed)
	}
	h.Write(programID)
	h.Write([]byte("ProgramDerivedAddress"))
	address := h.Sum(nil)
	return address, !onCurve(address)
}

// nullifierAccount is the address of a nullifier's account under the program, if it has one.
func nullifierAccount(programID []byte, nullifier *big.Int) ([]byte, bool) {
	return programAddress(programID, nullifierTag, field(nullifier), []byte{255})
}

// addressHash is an address as one field element: Poseidon of its two halves.
func addressHash(address []byte) *big.Int {
	return hash(new(big.Int).SetBytes(address[:16]), new(big.Int).SetBytes(address[16:]))
}

// ringOf is a ring as a note's leaf carries it: the hash of the address of the ring's authority.
func ringOf(authority []byte) *big.Int { return addressHash(authority) }

// assetOf is a token as a note's leaf carries it: the hash of its mint's address. SOL is zero.
func assetOf(mint []byte) *big.Int { return addressHash(mint) }

// usable is the first secret from this one on whose nullifier has an account.
func usable(programID []byte, secret *big.Int) *big.Int {
	for s := new(big.Int).Set(secret); ; s.Add(s, big.NewInt(1)) {
		if _, ok := nullifierAccount(programID, hash(big.NewInt(nullifierDomain), s)); ok {
			return s
		}
	}
}

func lamports(s string) *big.Int {
	v, _ := new(big.Int).SetString(s, 10)
	return v
}

func run(root string) error {
	// Public test values, not secrets anyone keeps.
	secret := lamports("123456789012345678901234567890")
	commitment := hash(big.NewInt(holderDomain), secret)
	nullifier := hash(big.NewInt(nullifierDomain), secret)

	// Examples.PrivateSpend
	spend, err := setup(&Spend{})
	if err != nil {
		return err
	}
	spendProof, err := spend.prove("PROOF", &Spend{PublicHash: hash(commitment, nullifier), Secret: secret})
	if err != nil {
		return err
	}
	if err := write(root, []string{"Examples", "PrivateSpendKey.lean"},
		leanFile("PrivateSpendKey", "The Groth16 verifying key of Examples.PrivateSpend", spend.leanKey())); err != nil {
		return err
	}
	if err := write(root, []string{"svm-runner", "src", "private_spend_fixture.rs"},
		rustFile("One proof for `Examples.PrivateSpend`, with the key in Examples/PrivateSpendKey.lean",
			spendProof+
				"/// Poseidon(1, secret).\n"+rustBytes("COMMITMENT", field(commitment))+
				"/// Poseidon(2, secret).\n"+rustBytes("NULLIFIER", field(nullifier)))); err != nil {
		return err
	}

	// Examples.ShieldedPool: someone else deposits 5 SOL, then the holder deposits 12.45 SOL and
	// withdraws 3.56 SOL of it. Of the 8.89 SOL left, the holder sends 2 SOL to a friend inside
	// the pool, with nothing paid out, and the friend withdraws it.
	pool, err := setup(&Transact{})
	if err != nil {
		return err
	}
	// Two addresses, as bytes written here. No key exists for either.
	address := func(first byte) []byte {
		out := make([]byte, 32)
		for i := range out {
			out[i] = first + byte(i)
		}
		return out
	}
	recipient := address(0xc0)
	friend := address(0x40)
	// The program's address in the runner, which the nullifiers' accounts are derived from.
	programID := address(0x50)
	key := func(secret *big.Int) *big.Int { return hash(big.NewInt(holderDomain), secret) }
	zero := big.NewInt(0)

	otherSecret := lamports("987654321098765432109876543210")
	// The three notes that are spent have secrets whose nullifiers have accounts.
	secret = usable(programID, lamports("111111111111111111111111111111"))
	changeSecret := usable(programID, lamports("555555555555555555555555555555"))
	friendSecret := usable(programID, lamports("444444444444444444444444444444"))
	keptSecret := usable(programID, lamports("333333333333333333333333333333"))
	otherAmount := lamports("5000000000")
	deposited := lamports("12450000000")
	withdrawn := lamports("3560000000")
	left := new(big.Int).Sub(deposited, withdrawn)
	sent := lamports("2000000000")
	kept := new(big.Int).Sub(left, sent)

	lateSecret := lamports("222222222222222222222222222222")
	lateAmount := lamports("1000000000")

	t := newTree()
	t.add(hash(otherAmount, key(otherSecret), zero, zero))
	rootAfterOne := t.root()
	noteIndex := t.add(hash(deposited, key(secret), zero, zero))
	rootAfterTwo := t.root()

	// built is one spend, proved against the tree as it was when it was built.
	type built struct {
		text       string
		out1, out2 *big.Int
	}
	// otherNote is the second note of a spend that joins two.
	type otherNote struct {
		secret, amount *big.Int
		index          int
	}
	// build proves one spend against the tree as it is now. The instruction names that root, and
	// the pool takes it for as long as it is one of the last roots it has had.
	build := func(name string, noteSecret, amount *big.Int, index int, paid, out1Amount, out1Key, out2Key *big.Int, to []byte, inRing, outRing, asset *big.Int, other *otherNote) (*built, error) {
		treeRoot, path := t.rootAndPath(index)
		spent := hash(big.NewInt(nullifierDomain), noteSecret)
		spentAccount, ok := nullifierAccount(programID, spent)
		if !ok {
			return nil, fmt.Errorf("%s: the note's nullifier has no account", name)
		}
		// With no second note, the circuit is given a note of nothing whose secret is another one.
		used2, secret2, amount2, index2 := 0, new(big.Int).Add(noteSecret, big.NewInt(1)), zero, 0
		spent2, spent2Text := zero, ""
		if other != nil {
			used2, secret2, amount2, index2 = 1, other.secret, other.amount, other.index
			spent2 = hash(big.NewInt(nullifierDomain), secret2)
			spent2Account, ok := nullifierAccount(programID, spent2)
			if !ok {
				return nil, fmt.Errorf("%s: the second note's nullifier has no account", name)
			}
			spent2Text = "/// The nullifier of the second note it spends.\n" + rustBytes(name+"_NULLIFIER2", field(spent2)) +
				"/// The address of that nullifier's account.\n" + rustBytes(name+"_NULLIFIER2_ACCOUNT", spent2Account)
		}
		_, path2 := t.rootAndPath(index2)
		out2Amount := new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Add(amount, amount2), paid), out1Amount)
		out1 := hash(out1Amount, out1Key, outRing, asset)
		out2 := hash(out2Amount, out2Key, outRing, asset)
		toHi := new(big.Int).SetBytes(to[:16])
		toLo := new(big.Int).SetBytes(to[16:])
		proof, err := pool.prove(name, &Transact{
			PublicHash:  hash(treeRoot, spent, spent2, out1, out2, paid, toHi, toLo, inRing, outRing, asset),
			Secret:      noteSecret,
			Amount:      amount,
			Index:       index,
			Path:        path,
			Used2:       used2,
			Secret2:     secret2,
			Amount2:     amount2,
			Index2:      index2,
			Path2:       path2,
			Paid:        paid,
			OutAmount1:  out1Amount,
			OutKey1:     out1Key,
			OutKey2:     out2Key,
			InRing:      inRing,
			OutRing:     outRing,
			Asset:       asset,
			Root:        treeRoot,
			RecipientHi: toHi,
			RecipientLo: toLo,
		})
		if err != nil {
			return nil, err
		}
		return &built{
			text: proof +
				"/// The nullifier of the note it spends.\n" + rustBytes(name+"_NULLIFIER", field(spent)) +
				"/// The address of that nullifier's account.\n" + rustBytes(name+"_NULLIFIER_ACCOUNT", spentAccount) +
				spent2Text +
				"/// The first new note's leaf.\n" + rustBytes(name+"_OUT1", field(out1)) +
				"/// The second new note's leaf.\n" + rustBytes(name+"_OUT2", field(out2)) +
				"/// The root it was proved against.\n" + rustBytes(name+"_ROOT", field(treeRoot)),
			out1: out1, out2: out2,
		}, nil
	}
	// The first spend, a withdrawal: 3.56 SOL of the 12.45 SOL note is paid out. The 8.89 SOL
	// left goes to a new note of the holder's, and a note of nothing beside it.
	first, err := build("FIRST", secret, deposited, noteIndex, withdrawn, left, key(changeSecret), key(lamports("1001")), recipient, zero, zero, zero, nil)
	if err != nil {
		return err
	}
	// Before it lands, someone else's deposit of 1 SOL does, and the root moves on. The proof is
	// still good: the pool remembers the root it was built against.
	t.add(hash(lateAmount, key(lateSecret), zero, zero))
	rootAfterLate := t.root()
	leftIndex := t.add(first.out1)
	t.add(first.out2)
	rootAfterFirst := t.root()
	// The second, a private transfer: nothing is paid out. 2 SOL of the 8.89 SOL note goes to a
	// note for the friend's key, and 6.89 SOL stays with the holder.
	second, err := build("SECOND", changeSecret, left, leftIndex, zero, sent, key(friendSecret), key(keptSecret), recipient, zero, zero, zero, nil)
	if err != nil {
		return err
	}
	friendIndex := t.add(second.out1)
	keptIndex := t.add(second.out2)
	rootAfterSecond := t.root()
	// The third: the friend withdraws all of their 2 SOL to their own address.
	third, err := build("THIRD", friendSecret, sent, friendIndex, sent, zero, key(lamports("1002")), key(lamports("1003")), friend, zero, zero, zero, nil)
	if err != nil {
		return err
	}
	t.add(third.out1)
	t.add(third.out2)
	rootAfterThird := t.root()

	// A ring. Examples.TimelockRing runs at a fixed address. Its authority is the program address
	// with the seeds "ring", the address of the ring's config account and one more byte: the
	// highest byte for which the address exists, which the config account keeps.
	timelockID := address(0x60)
	config := address(0x70)
	var authority []byte
	bump := 255
	for ; ; bump-- {
		if bump < 0 {
			return fmt.Errorf("the ring's authority has no address")
		}
		var ok bool
		if authority, ok = programAddress(timelockID, []byte("ring"), config, []byte{byte(bump)}); ok {
			break
		}
	}
	ring := ringOf(authority)
	// Someone deposits 4 SOL into the ring for a holder. The holder's proof spends that note and
	// takes all of it out of the ring to the recipient. The pool takes it only when the ring's
	// authority signs.
	lockedSecret := usable(programID, lamports("666666666666666666666666666666"))
	lockedAmount := lamports("4000000000")
	lockedIndex := t.add(hash(lockedAmount, key(lockedSecret), ring, zero))
	rootAfterLocked := t.root()
	fourth, err := build("FOURTH", lockedSecret, lockedAmount, lockedIndex, lockedAmount, zero, key(lamports("1004")), key(lamports("1005")), recipient, ring, zero, zero, nil)
	if err != nil {
		return err
	}
	t.add(fourth.out1)
	t.add(fourth.out2)
	rootAfterFourth := t.root()

	// Tokens. A token's notes carry its asset, the hash of its mint's address. Someone deposits
	// 250.75 of a token with six decimals and withdraws 100.25 of it to a token account. Then the
	// 150.5 left is split between two notes with nothing paid out.
	tokenMint := address(0x80)
	tokenRecipient := address(0x90)
	tokenAsset := assetOf(tokenMint)
	tokenSecret := usable(programID, lamports("777777777777777777777777777777"))
	tokenChangeSecret := usable(programID, lamports("888888888888888888888888888888"))
	tokenAmount := lamports("250750000")
	tokenPaid := lamports("100250000")
	tokenLeft := new(big.Int).Sub(tokenAmount, tokenPaid)
	tokenSent := lamports("50500000")
	tokenIndex := t.add(hash(tokenAmount, key(tokenSecret), zero, tokenAsset))
	rootAfterTokenDeposit := t.root()
	fifth, err := build("FIFTH", tokenSecret, tokenAmount, tokenIndex, tokenPaid, tokenLeft, key(tokenChangeSecret), key(lamports("1006")), tokenRecipient, zero, zero, tokenAsset, nil)
	if err != nil {
		return err
	}
	tokenLeftIndex := t.add(fifth.out1)
	t.add(fifth.out2)
	rootAfterFifth := t.root()
	tokenFirstSecret := usable(programID, lamports("121212121212121212121212121212"))
	tokenSecondSecret := usable(programID, lamports("343434343434343434343434343434"))
	sixth, err := build("SIXTH", tokenChangeSecret, tokenLeft, tokenLeftIndex, zero, tokenSent, key(tokenFirstSecret), key(tokenSecondSecret), tokenRecipient, zero, zero, tokenAsset, nil)
	if err != nil {
		return err
	}
	tokenFirstIndex := t.add(sixth.out1)
	tokenSecondIndex := t.add(sixth.out2)
	rootAfterSixth := t.root()
	// A second token, of the Token-2022 program and with nine decimals, deposited into the ring:
	// 77 of it. The holder's proof takes all of it out of the ring to a token account, which the
	// pool allows only through the ring.
	token22Mint := address(0xa0)
	token22Recipient := address(0xb0)
	token22Asset := assetOf(token22Mint)
	token22Secret := usable(programID, lamports("999999999999999999999999999999"))
	token22Amount := lamports("77000000000")
	token22Index := t.add(hash(token22Amount, key(token22Secret), ring, token22Asset))
	rootAfterToken22Deposit := t.root()
	seventh, err := build("SEVENTH", token22Secret, token22Amount, token22Index, token22Amount, zero, key(lamports("1009")), key(lamports("1010")), token22Recipient, ring, zero, token22Asset, nil)
	if err != nil {
		return err
	}
	t.add(seventh.out1)
	t.add(seventh.out2)
	rootAfterSeventh := t.root()

	// Joins. The holder kept a note of 6.89 SOL. Someone sends them 3.11 SOL more, as a deposit
	// to a key of theirs. One spend joins the two notes and pays out 10 SOL, which neither note
	// holds alone.
	joinSecret := usable(programID, lamports("565656565656565656565656565656"))
	joinAmount := lamports("3110000000")
	joinIndex := t.add(hash(joinAmount, key(joinSecret), zero, zero))
	rootAfterJoinDeposit := t.root()
	joined := new(big.Int).Add(kept, joinAmount)
	eighth, err := build("EIGHTH", keptSecret, kept, keptIndex, joined, zero, key(lamports("1011")), key(lamports("1012")), recipient, zero, zero, zero,
		&otherNote{secret: joinSecret, amount: joinAmount, index: joinIndex})
	if err != nil {
		return err
	}
	t.add(eighth.out1)
	t.add(eighth.out2)
	rootAfterEighth := t.root()
	// The two token notes of the sixth spend, 50.5 and 100, joined and paid out together.
	ninth, err := build("NINTH", tokenFirstSecret, tokenSent, tokenFirstIndex, tokenLeft, zero, key(lamports("1013")), key(lamports("1014")), tokenRecipient, zero, zero, tokenAsset,
		&otherNote{secret: tokenSecondSecret, amount: new(big.Int).Sub(tokenLeft, tokenSent), index: tokenSecondIndex})
	if err != nil {
		return err
	}
	t.add(ninth.out1)
	t.add(ninth.out2)
	rootAfterNinth := t.root()

	var emptyHashes []byte
	for level := 0; level < depth; level++ {
		emptyHashes = append(emptyHashes, field(t.zeros[level])...)
	}
	poolLean := pool.leanKey() + "\n" +
		"/-- The hashes of the empty subtrees of each height from 0 to 19, 32 bytes each: what a node's\n" +
		"    missing right-hand child is. -/\n" +
		"@[noinline] def writeEmptyHashes (dst : Ptr) : SolanaM Unit := do\n" +
		"  constBytes dst \"" + hexOf(emptyHashes) + "\"\n\n" +
		"/-- The root of the tree with no note in it. -/\n" +
		"@[noinline] def writeEmptyRoot (dst : Ptr) : SolanaM Unit := do\n" +
		"  constBytes dst \"" + hexOf(field(t.zeros[depth])) + "\"\n"
	if err := write(root, []string{"Examples", "ShieldedPoolKey.lean"},
		leanFile("ShieldedPoolKey", "The Groth16 verifying key of Examples.ShieldedPool and its tree's empty hashes", poolLean)); err != nil {
		return err
	}
	if err := write(root, []string{"svm-runner", "src", "shielded_pool_fixture.rs"},
		rustFile("Deposits and nine spends for `Examples.ShieldedPool`, with the key in Examples/ShieldedPoolKey.lean",
			"/// Someone else's deposit, at leaf 0: 5 SOL.\n"+rustAmount("OTHER_AMOUNT", otherAmount)+
				rustBytes("OTHER_KEY", field(key(otherSecret)))+
				"/// The holder's deposit, at leaf 1: 12.45 SOL.\n"+rustAmount("DEPOSITED", deposited)+
				rustBytes("HOLDER_KEY", field(key(secret)))+
				"/// The first spend pays out 3.56 SOL of it.\n"+rustAmount("WITHDRAWN", withdrawn)+
				"/// What is left in the holder's new note: 8.89 SOL.\n"+rustAmount("LEFT", left)+
				"/// The second spend pays out nothing and sends 2 SOL of that to a friend's note.\n"+rustAmount("SENT", sent)+
				"/// What the holder keeps: 6.89 SOL.\n"+rustAmount("KEPT", kept)+
				"/// Someone else's deposit that lands after the first proof is built: 1 SOL.\n"+rustAmount("LATE_AMOUNT", lateAmount)+
				rustBytes("LATE_KEY", field(key(lateSecret)))+
				"\n// The first spend: a withdrawal of 3.56 SOL to RECIPIENT.\n"+first.text+
				"\n// The second spend: a private transfer, nothing paid out.\n"+second.text+
				"\n// The third spend: the friend withdraws their 2 SOL to FRIEND.\n"+third.text+
				"\n// The ring: a deposit of 4 SOL into it, and the spend that takes it out.\n"+
				"/// Examples.TimelockRing's address.\n"+rustBytes("TIMELOCK_PROGRAM_ID", timelockID)+
				"/// The ring's config account.\n"+rustBytes("TIMELOCK_CONFIG", config)+
				"/// The ring's authority: the program address of the seeds \"ring\", the config's address and\n/// TIMELOCK_BUMP.\n"+rustBytes("TIMELOCK_AUTHORITY", authority)+
				fmt.Sprintf("/// The last seed of the authority's address.\npub const TIMELOCK_BUMP: u8 = %d;\n", bump)+
				"/// The ring as a leaf carries it: Poseidon of the two halves of the authority's address.\n"+rustBytes("RING", field(ring))+
				"/// The deposit into the ring.\n"+rustAmount("LOCKED_AMOUNT", lockedAmount)+
				rustBytes("LOCKED_KEY", field(key(lockedSecret)))+
				fourth.text+
				"\n// A token of the SPL Token program, with six decimals.\n"+
				"/// The mint's address.\n"+rustBytes("TOKEN_MINT", tokenMint)+
				"/// The token account the withdrawal pays.\n"+rustBytes("TOKEN_RECIPIENT", tokenRecipient)+
				"/// The deposit: 250.75 of the token.\n"+rustAmount("TOKEN_AMOUNT", tokenAmount)+
				rustBytes("TOKEN_KEY", field(key(tokenSecret)))+
				"/// The fifth spend pays out 100.25 of it.\n"+rustAmount("TOKEN_PAID", tokenPaid)+
				"/// What is left in the holder's new note: 150.5.\n"+rustAmount("TOKEN_LEFT", tokenLeft)+
				fifth.text+
				"\n// The sixth spend: the 150.5 split between two notes, nothing paid out.\n"+sixth.text+
				"\n// A token of the Token-2022 program, with nine decimals, deposited into the ring.\n"+
				"/// The mint's address.\n"+rustBytes("TOKEN22_MINT", token22Mint)+
				"/// The token account the withdrawal pays.\n"+rustBytes("TOKEN22_RECIPIENT", token22Recipient)+
				"/// The deposit into the ring: 77 of the token.\n"+rustAmount("TOKEN22_AMOUNT", token22Amount)+
				rustBytes("TOKEN22_KEY", field(key(token22Secret)))+
				seventh.text+
				"/// The root after the token's deposit.\n"+rustBytes("ROOT_AFTER_TOKEN_DEPOSIT", field(rootAfterTokenDeposit))+
				"/// The root after the fifth spend.\n"+rustBytes("ROOT_AFTER_FIFTH", field(rootAfterFifth))+
				"/// The root after the sixth spend.\n"+rustBytes("ROOT_AFTER_SIXTH", field(rootAfterSixth))+
				"/// The root after the second token's deposit into the ring.\n"+rustBytes("ROOT_AFTER_TOKEN22_DEPOSIT", field(rootAfterToken22Deposit))+
				"/// The root after the seventh spend.\n"+rustBytes("ROOT_AFTER_SEVENTH", field(rootAfterSeventh))+
				"\n// Joins: two notes spent as one.\n"+
				"/// A deposit of 3.11 SOL to a second key of the holder's.\n"+rustAmount("JOIN_AMOUNT", joinAmount)+
				rustBytes("JOIN_KEY", field(key(joinSecret)))+
				"/// What the eighth spend pays out: the 6.89 SOL the holder kept and the 3.11 SOL, 10 SOL.\n"+rustAmount("JOINED", joined)+
				eighth.text+
				"\n// The ninth spend joins the two token notes of the sixth and pays out TOKEN_LEFT.\n"+ninth.text+
				"/// The root after the deposit of 3.11 SOL.\n"+rustBytes("ROOT_AFTER_JOIN_DEPOSIT", field(rootAfterJoinDeposit))+
				"/// The root after the eighth spend.\n"+rustBytes("ROOT_AFTER_EIGHTH", field(rootAfterEighth))+
				"/// The root after the ninth spend.\n"+rustBytes("ROOT_AFTER_NINTH", field(rootAfterNinth))+
				"/// The root after the deposit into the ring.\n"+rustBytes("ROOT_AFTER_LOCKED", field(rootAfterLocked))+
				"/// The root after the ring's note is spent.\n"+rustBytes("ROOT_AFTER_FOURTH", field(rootAfterFourth))+
				"\n/// The root of the empty tree.\n"+rustBytes("EMPTY_ROOT", field(t.zeros[depth]))+
				"/// The root after the first deposit.\n"+rustBytes("ROOT_AFTER_ONE", field(rootAfterOne))+
				"/// The root after both deposits, which the first proof is for.\n"+rustBytes("ROOT_AFTER_TWO", field(rootAfterTwo))+
				"/// The root after the late deposit.\n"+rustBytes("ROOT_AFTER_LATE", field(rootAfterLate))+
				"/// The root after the first spend, which the second proof is for.\n"+rustBytes("ROOT_AFTER_FIRST", field(rootAfterFirst))+
				"/// The root after the second spend, which the third proof is for.\n"+rustBytes("ROOT_AFTER_SECOND", field(rootAfterSecond))+
				"/// The root after the third spend.\n"+rustBytes("ROOT_AFTER_THIRD", field(rootAfterThird))+
				"/// The address the holder's withdrawal pays. No key exists for it.\n"+rustBytes("RECIPIENT", recipient)+
				"/// The address the friend's withdrawal pays. No key exists for it.\n"+rustBytes("FRIEND", friend)+
				"/// The program's address, which the nullifiers' accounts are derived from.\n"+rustBytes("PROGRAM_ID", programID))); err != nil {
		return err
	}
	fmt.Printf("spend: %d constraints; transact: %d constraints; wrote four files\n",
		spend.ccs.GetNbConstraints(), pool.ccs.GetNbConstraints())
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: zk-fixtures <the repository's root>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
