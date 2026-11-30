// Command zk-fixtures makes the keys and the proofs that Examples.PrivateSpend and
// Examples.ShieldedPool are tested with, and writes them where the examples and the LiteSVM runner
// read them:
//
//	Examples/PrivateSpendKey.lean            a Groth16 verifying key, as constants
//	svm-runner/src/private_spend_fixture.rs  one proof, with its commitment and nullifier
//	Examples/ShieldedPoolKey.lean            the pool's key, and its tree's empty hashes
//	svm-runner/src/shielded_pool_fixture.rs  deposits, and proofs of twelve spends, with their notes sealed
//
// Both circuits are about a note that only its holder can spend.
//
//   - Spend proves knowledge of the secret behind a commitment, Poseidon(1, secret), and that a
//     nullifier is that secret's, Poseidon(2, secret). Its one public input is
//     Poseidon(commitment, nullifier).
//
//   - Transact is for a pool whose notes hold any amount of any asset, sent to addresses that are
//     used again and again. A holder has a secret, and their key is Poseidon(1, secret). Whoever
//     makes a note for them picks a number of their own, the note's blinding, and the note's owner
//     is Poseidon(key, blinding), so two notes for one holder do not look alike. A note's leaf in
//     the pool's Merkle tree is Poseidon(amount, owner, ring, asset, data), where ring is zero
//     for a note in no ring, asset is zero for SOL and Poseidon of the two halves of the mint's
//     address for a token, and data is a number of the ring's own, zero for a note that has none. Spending a note shows Poseidon(2, secret, the leaf's index), its
//     nullifier: the index is the note's own, so every note has its own nullifier, whatever
//     whoever made it chose.
//
//     The proof spends one note of the tree, or joins two of the same asset and ring, without
//     saying which, pays any part of them out in the open (possibly nothing), and leaves the rest
//     in two new notes of the same asset whose amounts add up. Its one public input is
//     Poseidon(root, nullifier, second nullifier, first new leaf, second new leaf, amount paid,
//     recipient, the rings and their data, asset, what goes with the spend). The rings and their
//     data are one number: Poseidon(ring of the notes spent, ring of the new notes, data of the
//     notes spent, data of the first new note, data of the second). The second nullifier is zero when one note is spent. With nothing paid out it is a
//     private transfer: the chain sees nullifiers and two leaves, and no amount.
//
//     What goes with the spend is the two new notes, encrypted to their holders, the fee of
//     whoever carries the spend to the chain, the account that fee is paid to, and the slot
//     after which the spend is no longer good, as one number: their SHA-256 with its first byte
//     cleared. The proof is bound to it, so whoever carries the spend can change none of them.
//     The amount paid, in the public input, is what the recipient gets and the fee together.
//
//     A note can belong to a ring: a program that decides when its notes move. The ring is in
//     the leaf, and the ring of the notes spent and the ring of the two new notes are in the
//     public input. The pool spends a ringed note only when the ring's authority signs, which
//     only the ring's program can make it do. Examples.TimelockRing is such a program: its notes
//     move only from a given slot on.
//
//     A note carries data for its ring, which the ring reads when the note is spent or made:
//     the pool shows it and gives it no meaning. Examples.AllowlistRing is a ring whose notes
//     name a member, the hash of a wallet's address. It moves a note only when that member signs
//     and is on its list, and lets new notes in the ring name only members.
//
// A note reaches its holder in the transaction that makes it. A holder's address is their key
// and an X25519 key. The note's amount and blinding are encrypted to that key with HPKE (RFC
// 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305), 88 bytes a note. The holder tries each note
// they see, and a note is theirs if it opens and its leaf is the one on chain. The key that
// reads is not the secret that spends.
//
// The programs compute each public input on chain with sol_poseidon.
//
// THE KEYS ARE FOR THESE EXAMPLES ONLY. Each comes from a setup run once on one machine, with
// nobody else's randomness in it, so whoever ran it could forge proofs. Each run of this command
// makes new keys and new proofs, and the four files change together.
//
//	cd scripts/zk-fixtures && go run . ../..
//
// go test, in the same folder, checks the sealing and the note model without making a proof.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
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
	Blinding   frontend.Variable
	Amount     frontend.Variable
	Index      frontend.Variable
	Path       [depth]frontend.Variable
	// The second note, when Used2 is one. When it is zero the note holds nothing, is in no tree
	// and shows no nullifier.
	Used2       frontend.Variable
	Secret2     frontend.Variable
	Blinding2   frontend.Variable
	Amount2     frontend.Variable
	Index2      frontend.Variable
	Path2       [depth]frontend.Variable
	Paid        frontend.Variable
	OutAmount1  frontend.Variable
	OutOwner1   frontend.Variable
	OutOwner2   frontend.Variable
	InRing      frontend.Variable
	OutRing     frontend.Variable
	InData      frontend.Variable
	OutData1    frontend.Variable
	OutData2    frontend.Variable
	Asset       frontend.Variable
	Root        frontend.Variable
	RecipientHi frontend.Variable
	RecipientLo frontend.Variable
	With        frontend.Variable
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
	owner := gnarksdk.Poseidon(api, gnarksdk.Poseidon(api, holderDomain, c.Secret), c.Blinding)
	leaf := gnarksdk.Poseidon(api, c.Amount, owner, c.InRing, c.Asset, c.InData)
	// The nullifier is the secret's and the leaf's index's, so no two notes share one.
	nullifier := gnarksdk.Poseidon(api, nullifierDomain, c.Secret, c.Index)
	// The second note is of the same asset, in the same ring and with the same data. It is another
	// note: its nullifier is not the first one's, so no note is counted twice in one spend.
	api.AssertIsBoolean(c.Used2)
	owner2 := gnarksdk.Poseidon(api, gnarksdk.Poseidon(api, holderDomain, c.Secret2), c.Blinding2)
	leaf2 := gnarksdk.Poseidon(api, c.Amount2, owner2, c.InRing, c.Asset, c.InData)
	nullifier2 := gnarksdk.Poseidon(api, nullifierDomain, c.Secret2, c.Index2)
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
	out1 := gnarksdk.Poseidon(api, c.OutAmount1, c.OutOwner1, c.OutRing, c.Asset, c.OutData1)
	out2 := gnarksdk.Poseidon(api, outAmount2, c.OutOwner2, c.OutRing, c.Asset, c.OutData2)
	// rootOf reads the index as 20 bits, so the index in the nullifier is a leaf's index.
	api.AssertIsEqual(rootOf(api, leaf, c.Index, c.Path), c.Root)
	// A second note that is used is in the same tree.
	api.AssertIsEqual(api.Mul(c.Used2, api.Sub(rootOf(api, leaf2, c.Index2, c.Path2), c.Root)), 0)
	// What goes with the spend is only bound here: the circuit says nothing else about it.
	// The rings and their data go in as one number, so that the public input stays within the
	// twelve values the runtime's Poseidon takes.
	rings := gnarksdk.Poseidon(api, c.InRing, c.OutRing, c.InData, c.OutData1, c.OutData2)
	api.AssertIsEqual(c.PublicHash,
		gnarksdk.Poseidon(api, c.Root, nullifier, api.Mul(c.Used2, nullifier2), out1, out2, c.Paid,
			c.RecipientHi, c.RecipientLo, rings, c.Asset, c.With))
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
		"//! Do not edit by hand: run the command.\n" +
		"#![allow(dead_code)]\n\n" + body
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
// "null" and the nullifier, and the highest last seed that gives an address, which is the one
// the runtime's own derivation answers. So every nullifier has one account and no other.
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

// findProgramAddress is the address the seeds derive for the program with the highest last seed
// that gives one, as the runtime finds it: it tries 255 down to 1 and never 0.
func findProgramAddress(programID []byte, seeds ...[]byte) ([]byte, byte) {
	for bump := 255; bump >= 1; bump-- {
		if address, ok := programAddress(programID, append(append([][]byte{}, seeds...), []byte{byte(bump)})...); ok {
			return address, byte(bump)
		}
	}
	panic("no last seed gives an address")
}

// nullifierAccount is the address of a nullifier's account under the program.
func nullifierAccount(programID []byte, nullifier *big.Int) []byte {
	address, _ := findProgramAddress(programID, nullifierTag, field(nullifier))
	return address
}

// addressHash is an address as one field element: Poseidon of its two halves.
func addressHash(address []byte) *big.Int {
	return hash(new(big.Int).SetBytes(address[:16]), new(big.Int).SetBytes(address[16:]))
}

// ringOf is a ring as a note's leaf carries it: the hash of the address of the ring's authority.
func ringOf(authority []byte) *big.Int { return addressHash(authority) }

// assetOf is a token as a note's leaf carries it: the hash of its mint's address. SOL is zero.
func assetOf(mint []byte) *big.Int { return addressHash(mint) }

// wallet is what someone who holds notes has: the secret that spends them, and the key that reads the
// notes sent to them. Their address is key() and the public half of view.
type wallet struct {
	secret *big.Int
	view   *ecdh.PrivateKey
}

// newHolder makes a holder from a name. These are test values, not secrets anyone keeps.
func newHolder(name string) wallet {
	seed := sha256.Sum256([]byte("zk-fixtures spends " + name))
	viewSeed := sha256.Sum256([]byte("zk-fixtures reads " + name))
	view, err := ecdh.X25519().NewPrivateKey(viewSeed[:])
	if err != nil {
		panic(err)
	}
	return wallet{secret: new(big.Int).SetBytes(seed[:31]), view: view}
}

func (h wallet) key() *big.Int { return hash(big.NewInt(holderDomain), h.secret) }

// note is a note as its holder knows it.
type note struct {
	holder      wallet
	amount      *big.Int
	blinding    *big.Int
	ring, asset *big.Int
	// data is the note's number for its ring, zero when it has none.
	data  *big.Int
	index int
}

// newNote is a note for a holder, with a blinding nobody else has used.
func newNote(to wallet, amount, ring, asset *big.Int) note {
	blinding, err := rand.Int(rand.Reader, ecc.BN254.ScalarField())
	if err != nil {
		panic(err)
	}
	return note{holder: to, amount: amount, blinding: blinding, ring: ring, asset: asset, data: big.NewInt(0), index: -1}
}

// carrying is the note with this data for its ring.
func (n note) carrying(data *big.Int) note {
	n.data = data
	return n
}

func (n note) owner() *big.Int { return hash(n.holder.key(), n.blinding) }
func (n note) leaf() *big.Int  { return hash(n.amount, n.owner(), n.ring, n.asset, n.data) }
func (n note) nullifier() *big.Int {
	return hash(big.NewInt(nullifierDomain), n.holder.secret, big.NewInt(int64(n.index)))
}

// sealedLen is the length of a note encrypted to its holder: 32 bytes of HPKE's encapsulated
// key, the 40 bytes of the amount and the blinding, and 16 of the cipher's tag.
const sealedLen = 88

var sealInfo = []byte("lean-svm shielded pool note")

// seal encrypts what a holder needs to spend a note, its amount and its blinding, to the key
// that reads their notes.
func (n note) seal() []byte {
	recipient, err := hpke.NewDHKEMPublicKey(n.holder.view.PublicKey())
	if err != nil {
		panic(err)
	}
	plain := make([]byte, 0, 40)
	plain = append(plain, n.amount.FillBytes(make([]byte, 8))...)
	plain = append(plain, field(n.blinding)...)
	sealed, err := hpke.Seal(recipient, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), sealInfo, plain)
	if err != nil {
		panic(err)
	}
	if len(sealed) != sealedLen {
		panic(fmt.Sprintf("a sealed note is %d bytes, not %d", len(sealed), sealedLen))
	}
	return sealed
}

// open is what a holder does with a note they see on chain: try their key on it. The note is
// theirs if it opens and the leaf it gives is the leaf on chain. The ring, the asset and the
// data are in the open on chain.
func (h wallet) open(sealed []byte, leaf, ring, asset, data *big.Int) (note, bool) {
	key, err := hpke.NewDHKEMPrivateKey(h.view)
	if err != nil {
		panic(err)
	}
	plain, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), sealInfo, sealed)
	if err != nil || len(plain) != 40 {
		return note{}, false
	}
	n := note{holder: h, amount: new(big.Int).SetBytes(plain[:8]), blinding: new(big.Int).SetBytes(plain[8:]), ring: ring, asset: asset, data: data, index: -1}
	return n, n.leaf().Cmp(leaf) == 0
}

// carried is what a spend says about being carried to the chain by someone else: their fee, the
// account it is paid to, and the last slot the spend is good in.
type carried struct {
	fee     *big.Int
	relayer []byte
	expiry  uint64
}

// noExpiry is the expiry of a spend that is good in any slot.
const noExpiry = ^uint64(0)

// with is what goes with a spend as one number: the SHA-256 of the two sealed notes, the fee,
// the expiry and the relayer's address, with its first byte cleared so that it is below the
// field's modulus. The fee and the expiry are eight bytes each, least significant first, as the
// instruction carries them.
func with(sealed1, sealed2 []byte, c carried) *big.Int {
	data := append(append([]byte{}, sealed1...), sealed2...)
	data = binary.LittleEndian.AppendUint64(data, c.fee.Uint64())
	data = binary.LittleEndian.AppendUint64(data, c.expiry)
	data = append(data, c.relayer...)
	sum := sha256.Sum256(data)
	sum[0] = 0
	return new(big.Int).SetBytes(sum[:])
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

	// Examples.ShieldedPool. Someone else deposits 5 SOL, then the holder deposits 12.45 SOL and
	// withdraws 3.56 SOL of it. Of the 8.89 SOL left, the holder sends 2 SOL to a friend inside
	// the pool, with nothing paid out, and the friend withdraws it. Then a ring, tokens and
	// joins. Every note is sent to its holder's address, encrypted, in the deposit or the spend
	// that makes it.
	pool, err := setup(&Transact{})
	if err != nil {
		return err
	}
	// Addresses, as bytes written here. No key exists for any.
	address := func(first byte) []byte {
		out := make([]byte, 32)
		for i := range out {
			out[i] = first + byte(i)
		}
		return out
	}
	recipient := address(0xc0)
	friendAddress := address(0x40)
	// The program's address in the runner, which the nullifiers' accounts are derived from.
	programID := address(0x50)
	zero := big.NewInt(0)

	other, holder, late, friend := newHolder("other"), newHolder("holder"), newHolder("late"), newHolder("friend")
	locked, tokenHolder, token22Holder := newHolder("locked"), newHolder("token"), newHolder("token22")
	everyone := []wallet{other, holder, late, friend, locked, tokenHolder, token22Holder}

	// read is every holder trying a sealed note against its leaf, as each would on seeing it on
	// chain. It opens for its holder, with the amount and the blinding it was made with, and for
	// nobody else.
	read := func(n note, sealed []byte) error {
		for _, h := range everyone {
			got, ok := h.open(sealed, n.leaf(), n.ring, n.asset, n.data)
			if ok != (h.secret.Cmp(n.holder.secret) == 0) {
				return fmt.Errorf("a sealed note opened for the wrong holder, or not for its own")
			}
			if ok && (got.amount.Cmp(n.amount) != 0 || got.blinding.Cmp(n.blinding) != 0) {
				return fmt.Errorf("a sealed note opened to another note")
			}
		}
		// One byte changed, and it opens for nobody.
		changed := append([]byte{}, sealed...)
		changed[sealedLen-1] ^= 1
		if _, ok := n.holder.open(changed, n.leaf(), n.ring, n.asset, n.data); ok {
			return fmt.Errorf("a changed sealed note still opened")
		}
		return nil
	}

	t := newTree()
	var consts []string
	// deposit makes a note for a holder and puts its leaf in the tree, as the pool does.
	depositCarrying := func(name, what string, to wallet, amount, ring, asset, data *big.Int) (note, error) {
		n := newNote(to, amount, ring, asset).carrying(data)
		n.index = t.add(n.leaf())
		sealed := n.seal()
		if err := read(n, sealed); err != nil {
			return n, fmt.Errorf("%s: %w", name, err)
		}
		consts = append(consts, "/// "+what+"\n"+rustAmount(name+"_AMOUNT", amount)+
			"/// Its owner: Poseidon(the holder's key, the note's blinding).\n"+rustBytes(name+"_OWNER", field(n.owner()))+
			"/// The note, encrypted to its holder.\n"+rustBytes(name+"_NOTE", sealed)+
			"/// Its data for its ring.\n"+rustBytes(name+"_DATA", field(data)))
		return n, nil
	}
	deposit := func(name, what string, to wallet, amount, ring, asset *big.Int) (note, error) {
		return depositCarrying(name, what, to, amount, ring, asset, zero)
	}

	// built is one spend, proved against the tree as it was when it was built.
	type built struct {
		text       string
		out1, out2 note
	}
	// build proves one spend against the tree as it is now. The instruction names that root, and
	// the pool takes it for as long as it is one of the last roots it has had. The payee gets
	// paid, and whoever carries the spend gets c.fee. The first new note is of out1Amount for
	// to1, and the second is of the rest for to2. With other, it joins two notes. outData is the
	// two new notes' data for their ring.
	build := func(name string, in note, paid, out1Amount *big.Int, to1, to2 wallet, payee []byte, outRing *big.Int, other *note, c carried, outData [2]*big.Int) (*built, error) {
		treeRoot, path := t.rootAndPath(in.index)
		spent := in.nullifier()
		// With no second note, the circuit is given a note of nothing whose secret is another one.
		used2 := 0
		second := note{holder: wallet{secret: new(big.Int).Add(in.holder.secret, big.NewInt(1))}, amount: zero, blinding: zero, index: 0}
		spent2, spent2Text := zero, ""
		if other != nil {
			if other.ring.Cmp(in.ring) != 0 || other.asset.Cmp(in.asset) != 0 || other.data.Cmp(in.data) != 0 {
				return nil, fmt.Errorf("%s: the two notes are not of one asset, one ring and the same data", name)
			}
			used2, second = 1, *other
			spent2 = other.nullifier()
			spent2Text = "/// The nullifier of the second note it spends.\n" + rustBytes(name+"_NULLIFIER2", field(spent2)) +
				"/// The address of that nullifier's account.\n" + rustBytes(name+"_NULLIFIER2_ACCOUNT", nullifierAccount(programID, spent2))
		}
		_, path2 := t.rootAndPath(second.index)
		out1 := newNote(to1, out1Amount, outRing, in.asset).carrying(outData[0])
		// What leaves the pool is what the payee gets and the fee. The circuit sees it as one amount.
		leaves := new(big.Int).Add(paid, c.fee)
		out2 := newNote(to2, new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Add(in.amount, second.amount), leaves), out1Amount), outRing, in.asset).carrying(outData[1])
		sealed1, sealed2 := out1.seal(), out2.seal()
		for _, made := range []struct {
			n      note
			sealed []byte
		}{{out1, sealed1}, {out2, sealed2}} {
			if err := read(made.n, made.sealed); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
		goesWith := with(sealed1, sealed2, c)
		toHi := new(big.Int).SetBytes(payee[:16])
		toLo := new(big.Int).SetBytes(payee[16:])
		proof, err := pool.prove(name, &Transact{
			PublicHash:  hash(treeRoot, spent, spent2, out1.leaf(), out2.leaf(), leaves, toHi, toLo, hash(in.ring, outRing, in.data, outData[0], outData[1]), in.asset, goesWith),
			Secret:      in.holder.secret,
			Blinding:    in.blinding,
			Amount:      in.amount,
			Index:       in.index,
			Path:        path,
			Used2:       used2,
			Secret2:     second.holder.secret,
			Blinding2:   second.blinding,
			Amount2:     second.amount,
			Index2:      second.index,
			Path2:       path2,
			Paid:        leaves,
			OutAmount1:  out1Amount,
			OutOwner1:   out1.owner(),
			OutOwner2:   out2.owner(),
			InRing:      in.ring,
			OutRing:     outRing,
			InData:      in.data,
			OutData1:    outData[0],
			OutData2:    outData[1],
			Asset:       in.asset,
			Root:        treeRoot,
			RecipientHi: toHi,
			RecipientLo: toLo,
			With:        goesWith,
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return &built{
			text: proof +
				"/// The nullifier of the note it spends.\n" + rustBytes(name+"_NULLIFIER", field(spent)) +
				"/// The address of that nullifier's account.\n" + rustBytes(name+"_NULLIFIER_ACCOUNT", nullifierAccount(programID, spent)) +
				spent2Text +
				"/// The first new note's leaf.\n" + rustBytes(name+"_OUT1", field(out1.leaf())) +
				"/// The second new note's leaf.\n" + rustBytes(name+"_OUT2", field(out2.leaf())) +
				"/// The root it was proved against.\n" + rustBytes(name+"_ROOT", field(treeRoot)) +
				"/// The two new notes, each encrypted to its holder.\n" + rustBytes(name+"_NOTES", append(append([]byte{}, sealed1...), sealed2...)) +
				"/// The fee of whoever carries it to the chain.\n" + rustAmount(name+"_FEE", c.fee) +
				"/// The account that fee is paid to.\n" + rustBytes(name+"_RELAYER", c.relayer) +
				fmt.Sprintf("/// The last slot it is good in.\npub const %s_EXPIRY: u64 = %d;\n", name, c.expiry) +
				"/// The data of the notes it spends, of its first new note and of its second, for their rings.\n" +
				rustBytes(name+"_DATA", append(append(field(in.data), field(outData[0])...), field(outData[1])...)),
			out1: out1, out2: out2,
		}, nil
	}
	// land puts a spend's two new leaves in the tree, as the pool does when it takes the spend.
	land := func(b *built) {
		b.out1.index = t.add(b.out1.leaf())
		b.out2.index = t.add(b.out2.leaf())
	}

	// Most spends here pay no fee and are good in any slot. The account a fee would go to is
	// still named, and the proof is bound to it.
	relayer := address(0xd0)
	free := carried{fee: zero, relayer: relayer, expiry: noExpiry}
	// And most notes carry no data for a ring.
	noData := [2]*big.Int{zero, zero}
	withdrawn := lamports("3560000000")
	sent := lamports("2000000000")
	if _, err := deposit("OTHER", "Someone else's deposit, at leaf 0: 5 SOL.", other, lamports("5000000000"), zero, zero); err != nil {
		return err
	}
	rootAfterOne := t.root()
	holderNote, err := deposit("HOLDER", "The holder's deposit, at leaf 1: 12.45 SOL.", holder, lamports("12450000000"), zero, zero)
	if err != nil {
		return err
	}
	rootAfterTwo := t.root()
	left := new(big.Int).Sub(holderNote.amount, withdrawn)
	kept := new(big.Int).Sub(left, sent)
	// The first spend, a withdrawal: 3.56 SOL of the 12.45 SOL note is paid out. The 8.89 SOL
	// left goes to a new note of the holder's, and a note of nothing beside it.
	first, err := build("FIRST", holderNote, withdrawn, left, holder, holder, recipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	// Before it lands, someone else's deposit of 1 SOL does, and the root moves on. The proof is
	// still good: the pool remembers the root it was built against.
	if _, err := deposit("LATE", "Someone else's deposit that lands after the first proof is built: 1 SOL.", late, lamports("1000000000"), zero, zero); err != nil {
		return err
	}
	rootAfterLate := t.root()
	land(first)
	rootAfterFirst := t.root()
	// The second, a private transfer: nothing is paid out. 2 SOL of the 8.89 SOL note goes to a
	// note for the friend's address, and 6.89 SOL stays with the holder.
	second, err := build("SECOND", first.out1, zero, sent, friend, holder, recipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	land(second)
	rootAfterSecond := t.root()
	// The third: the friend takes their 2 SOL out to their own address, and has no SOL to send a
	// transaction with. Someone else carries the spend to the chain for a fee of 0.005 SOL out
	// of the note, and has until slot 3,000 to do it.
	relayed := carried{fee: lamports("5000000"), relayer: relayer, expiry: 3000}
	third, err := build("THIRD", second.out1, new(big.Int).Sub(sent, relayed.fee), zero, friend, friend, friendAddress, zero, nil, relayed, noData)
	if err != nil {
		return err
	}
	land(third)
	rootAfterThird := t.root()

	// A ring. Examples.TimelockRing runs at a fixed address. Its authority is the program address
	// with the seeds "ring" and the address of the ring's config account, and the highest last
	// seed that gives one, which the config account keeps.
	timelockID := address(0x60)
	config := address(0x70)
	authority, bump := findProgramAddress(timelockID, []byte("ring"), config)
	ring := ringOf(authority)
	// Someone deposits 4 SOL into the ring for a holder. The holder's proof spends that note and
	// takes all of it out of the ring to the recipient. The pool takes it only when the ring's
	// authority signs.
	lockedNote, err := deposit("LOCKED", "The deposit into the ring: 4 SOL.", locked, lamports("4000000000"), ring, zero)
	if err != nil {
		return err
	}
	rootAfterLocked := t.root()
	fourth, err := build("FOURTH", lockedNote, lockedNote.amount, zero, locked, locked, recipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	land(fourth)
	rootAfterFourth := t.root()

	// Tokens. A token's notes carry its asset, the hash of its mint's address. Someone deposits
	// 250.75 of a token with six decimals and withdraws 100.25 of it to a token account. Then the
	// 150.25 left is split between two notes for the same address, with nothing paid out. The
	// withdrawal is carried by someone else, for a fee of 0.25 of the token to a token account of
	// theirs.
	tokenMint := address(0x80)
	tokenRecipient := address(0x90)
	tokenPaid := lamports("100250000")
	tokenNote, err := deposit("TOKEN", "The deposit: 250.75 of the token.", tokenHolder, lamports("250750000"), zero, assetOf(tokenMint))
	if err != nil {
		return err
	}
	tokenRelayed := carried{fee: lamports("250000"), relayer: address(0xe0), expiry: noExpiry}
	tokenLeft := new(big.Int).Sub(new(big.Int).Sub(tokenNote.amount, tokenPaid), tokenRelayed.fee)
	rootAfterTokenDeposit := t.root()
	fifth, err := build("FIFTH", tokenNote, tokenPaid, tokenLeft, tokenHolder, tokenHolder, tokenRecipient, zero, nil, tokenRelayed, noData)
	if err != nil {
		return err
	}
	land(fifth)
	rootAfterFifth := t.root()
	sixth, err := build("SIXTH", fifth.out1, zero, lamports("50250000"), tokenHolder, tokenHolder, tokenRecipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	land(sixth)
	rootAfterSixth := t.root()
	// A second token, of the Token-2022 program and with nine decimals, deposited into the ring:
	// 77 of it. The holder's proof takes all of it out of the ring to a token account, which the
	// pool allows only through the ring.
	token22Mint := address(0xa0)
	token22Recipient := address(0xb0)
	token22Note, err := deposit("TOKEN22", "The deposit into the ring: 77 of the second token.", token22Holder, lamports("77000000000"), ring, assetOf(token22Mint))
	if err != nil {
		return err
	}
	rootAfterToken22Deposit := t.root()
	seventh, err := build("SEVENTH", token22Note, token22Note.amount, zero, token22Holder, token22Holder, token22Recipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	land(seventh)
	rootAfterSeventh := t.root()

	// Joins. The holder kept a note of 6.89 SOL. Someone sends them 3.11 SOL more, as a deposit
	// to the same address. One spend joins the two notes and pays out 10 SOL, which neither note
	// holds alone.
	joinNote, err := deposit("JOIN", "A deposit of 3.11 SOL to the holder's address, which already has notes.", holder, lamports("3110000000"), zero, zero)
	if err != nil {
		return err
	}
	rootAfterJoinDeposit := t.root()
	joined := new(big.Int).Add(kept, joinNote.amount)
	eighth, err := build("EIGHTH", second.out2, joined, zero, holder, holder, recipient, zero, &joinNote, free, noData)
	if err != nil {
		return err
	}
	land(eighth)
	rootAfterEighth := t.root()
	// The two token notes of the sixth spend, 50.25 and 100, joined and paid out together.
	ninth, err := build("NINTH", sixth.out1, tokenLeft, zero, tokenHolder, tokenHolder, tokenRecipient, zero, &sixth.out2, free, noData)
	if err != nil {
		return err
	}
	land(ninth)
	rootAfterNinth := t.root()

	// An allow-list ring. Examples.AllowlistRing keeps a list of members. A member is a wallet,
	// and a note of the ring names one as its data: the hash of the wallet's address. The ring
	// moves a note only when the member it names signs and is on the list, and lets the new
	// notes of a spend stay in the ring only if they name members too. Members sign, so their
	// addresses have keys: test keys, made from seeds written here and in the runner.
	allowID := address(0x10)
	allowConfig := address(0x30)
	allowAuthority, allowBump := findProgramAddress(allowID, []byte("ring"), allowConfig)
	allowRing := ringOf(allowAuthority)
	memberAddress := func(seed byte) []byte {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	}
	aliceAddress, bobAddress, carolAddress := memberAddress(0xa1), memberAddress(0xb0), memberAddress(0xc0)
	alice, bob, carol := newHolder("alice"), newHolder("bob"), newHolder("carol")
	everyone = append(everyone, alice, bob, carol)
	// Someone deposits 6 SOL into the ring for Alice. Alice pays Bob 2.5 SOL inside the ring:
	// who pays whom is in the open, and how much is not. Bob takes his 2.5 SOL out of the ring.
	memberNote, err := depositCarrying("MEMBER", "A deposit of 6 SOL into the allow-list ring, for its member Alice.", alice, lamports("6000000000"), allowRing, zero, addressHash(aliceAddress))
	if err != nil {
		return err
	}
	rootAfterMemberDeposit := t.root()
	memberPaid := lamports("2500000000")
	tenth, err := build("TENTH", memberNote, zero, memberPaid, bob, alice, recipient, allowRing, nil, free,
		[2]*big.Int{addressHash(bobAddress), addressHash(aliceAddress)})
	if err != nil {
		return err
	}
	land(tenth)
	rootAfterTenth := t.root()
	eleventh, err := build("ELEVENTH", tenth.out1, memberPaid, zero, bob, bob, recipient, zero, nil, free, noData)
	if err != nil {
		return err
	}
	// Carol is not on the list. Alice's proof that pays her 1 SOL inside the ring is a good
	// proof, and the ring refuses it. It never lands.
	twelfth, err := build("TWELFTH", tenth.out2, zero, lamports("1000000000"), carol, alice, recipient, allowRing, nil, free,
		[2]*big.Int{addressHash(carolAddress), addressHash(aliceAddress)})
	if err != nil {
		return err
	}
	land(eleventh)
	rootAfterEleventh := t.root()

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
		rustFile("Deposits and twelve spends for `Examples.ShieldedPool`, with the key in Examples/ShieldedPoolKey.lean",
			"// The deposits. Each is a note for a holder's address, sent to them encrypted.\n"+strings.Join(consts, "")+
				"\n/// The first spend pays out 3.56 SOL of the holder's 12.45 SOL.\n"+rustAmount("WITHDRAWN", withdrawn)+
				"/// What is left in the holder's new note: 8.89 SOL.\n"+rustAmount("LEFT", left)+
				"/// The second spend pays out nothing and sends 2 SOL of that to a friend's note.\n"+rustAmount("SENT", sent)+
				"/// What the holder keeps: 6.89 SOL.\n"+rustAmount("KEPT", kept)+
				"\n// The first spend: a withdrawal of 3.56 SOL to RECIPIENT.\n"+first.text+
				"\n// The second spend: a private transfer, nothing paid out.\n"+second.text+
				"\n// The third spend: the friend takes their 2 SOL out to FRIEND, carried by someone else for THIRD_FEE.\n"+third.text+
				"\n// The ring, and the fourth spend, which takes its 4 SOL out.\n"+
				"/// Examples.TimelockRing's address.\n"+rustBytes("TIMELOCK_PROGRAM_ID", timelockID)+
				"/// The ring's config account.\n"+rustBytes("TIMELOCK_CONFIG", config)+
				"/// The ring's authority: the program address of the seeds \"ring\", the config's address and\n/// TIMELOCK_BUMP.\n"+rustBytes("TIMELOCK_AUTHORITY", authority)+
				fmt.Sprintf("/// The last seed of the authority's address.\npub const TIMELOCK_BUMP: u8 = %d;\n", bump)+
				"/// The ring as a leaf carries it: Poseidon of the two halves of the authority's address.\n"+rustBytes("RING", field(ring))+
				fourth.text+
				"\n// A token of the SPL Token program, with six decimals.\n"+
				"/// The mint's address.\n"+rustBytes("TOKEN_MINT", tokenMint)+
				"/// The token account the withdrawal pays.\n"+rustBytes("TOKEN_RECIPIENT", tokenRecipient)+
				"/// The fifth spend pays out 100.25 of the 250.75.\n"+rustAmount("TOKEN_PAID", tokenPaid)+
				"/// What is left in the holder's new note after the fee of 0.25: 150.25.\n"+rustAmount("TOKEN_LEFT", tokenLeft)+
				fifth.text+
				"\n// The sixth spend: the 150.25 split between two notes for one address, nothing paid out.\n"+sixth.text+
				"\n// A token of the Token-2022 program, with nine decimals, deposited into the ring.\n"+
				"/// The mint's address.\n"+rustBytes("TOKEN22_MINT", token22Mint)+
				"/// The token account the withdrawal pays.\n"+rustBytes("TOKEN22_RECIPIENT", token22Recipient)+
				seventh.text+
				"\n// Joins: two notes spent as one.\n"+
				"/// What the eighth spend pays out: the 6.89 SOL the holder kept and the 3.11 SOL, 10 SOL.\n"+rustAmount("JOINED", joined)+
				eighth.text+
				"\n// The ninth spend joins the two token notes of the sixth and pays out TOKEN_LEFT.\n"+ninth.text+
				"\n// The allow-list ring. Its members sign, so their addresses have test keys: each is the key\n"+
				"// of a seed of 32 equal bytes, 0xa1 for Alice, 0xb0 for Bob and 0xc0 for Carol.\n"+
				"/// Examples.AllowlistRing's address.\n"+rustBytes("ALLOW_PROGRAM_ID", allowID)+
				"/// The ring's config account.\n"+rustBytes("ALLOW_CONFIG", allowConfig)+
				"/// The ring's authority: the program address of the seeds \"ring\" and the config's address.\n"+rustBytes("ALLOW_AUTHORITY", allowAuthority)+
				fmt.Sprintf("/// The last seed of the authority's address.\npub const ALLOW_BUMP: u8 = %d;\n", allowBump)+
				"/// The ring as a leaf carries it.\n"+rustBytes("ALLOW_RING", field(allowRing))+
				"/// Alice's address. She is a member.\n"+rustBytes("ALICE_ADDRESS", aliceAddress)+
				"/// Bob's address. He is a member.\n"+rustBytes("BOB_ADDRESS", bobAddress)+
				"/// Carol's address. She is not.\n"+rustBytes("CAROL_ADDRESS", carolAddress)+
				"/// What Alice pays Bob inside the ring: 2.5 SOL.\n"+rustAmount("MEMBER_PAID", memberPaid)+
				"\n// The tenth spend: Alice pays Bob inside the ring, nothing paid out.\n"+tenth.text+
				"\n// The eleventh spend: Bob takes his 2.5 SOL out of the ring to RECIPIENT.\n"+eleventh.text+
				"\n// The twelfth spend, which the ring refuses: Alice pays Carol inside the ring.\n"+twelfth.text+
				"/// The root after the deposit into the allow-list ring.\n"+rustBytes("ROOT_AFTER_MEMBER_DEPOSIT", field(rootAfterMemberDeposit))+
				"/// The root after the tenth spend.\n"+rustBytes("ROOT_AFTER_TENTH", field(rootAfterTenth))+
				"/// The root after the eleventh spend.\n"+rustBytes("ROOT_AFTER_ELEVENTH", field(rootAfterEleventh))+
				"\n/// The root of the empty tree.\n"+rustBytes("EMPTY_ROOT", field(t.zeros[depth]))+
				"/// The root after the first deposit.\n"+rustBytes("ROOT_AFTER_ONE", field(rootAfterOne))+
				"/// The root after both deposits, which the first proof is for.\n"+rustBytes("ROOT_AFTER_TWO", field(rootAfterTwo))+
				"/// The root after the late deposit.\n"+rustBytes("ROOT_AFTER_LATE", field(rootAfterLate))+
				"/// The root after the first spend, which the second proof is for.\n"+rustBytes("ROOT_AFTER_FIRST", field(rootAfterFirst))+
				"/// The root after the second spend, which the third proof is for.\n"+rustBytes("ROOT_AFTER_SECOND", field(rootAfterSecond))+
				"/// The root after the third spend.\n"+rustBytes("ROOT_AFTER_THIRD", field(rootAfterThird))+
				"/// The root after the deposit into the ring.\n"+rustBytes("ROOT_AFTER_LOCKED", field(rootAfterLocked))+
				"/// The root after the ring's note is spent.\n"+rustBytes("ROOT_AFTER_FOURTH", field(rootAfterFourth))+
				"/// The root after the token's deposit.\n"+rustBytes("ROOT_AFTER_TOKEN_DEPOSIT", field(rootAfterTokenDeposit))+
				"/// The root after the fifth spend.\n"+rustBytes("ROOT_AFTER_FIFTH", field(rootAfterFifth))+
				"/// The root after the sixth spend.\n"+rustBytes("ROOT_AFTER_SIXTH", field(rootAfterSixth))+
				"/// The root after the second token's deposit into the ring.\n"+rustBytes("ROOT_AFTER_TOKEN22_DEPOSIT", field(rootAfterToken22Deposit))+
				"/// The root after the seventh spend.\n"+rustBytes("ROOT_AFTER_SEVENTH", field(rootAfterSeventh))+
				"/// The root after the deposit of 3.11 SOL.\n"+rustBytes("ROOT_AFTER_JOIN_DEPOSIT", field(rootAfterJoinDeposit))+
				"/// The root after the eighth spend.\n"+rustBytes("ROOT_AFTER_EIGHTH", field(rootAfterEighth))+
				"/// The root after the ninth spend.\n"+rustBytes("ROOT_AFTER_NINTH", field(rootAfterNinth))+
				"/// The address the holder's withdrawals pay. No key exists for it.\n"+rustBytes("RECIPIENT", recipient)+
				"/// The address the friend's withdrawal pays. No key exists for it.\n"+rustBytes("FRIEND", friendAddress)+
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
