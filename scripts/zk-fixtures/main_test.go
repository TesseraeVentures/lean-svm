package main

import (
	"math/big"
	"testing"
)

// A note sealed to a holder opens for that holder, to the amount and the blinding it was made
// with, and for nobody else. Changed on the way, it opens for nobody.
func TestASealedNoteOpensForItsHolderAndNobodyElse(t *testing.T) {
	alice, bob := newHolder("alice"), newHolder("bob")
	zero := big.NewInt(0)
	n := newNote(alice, big.NewInt(12_450_000_000), zero, zero)
	sealed := n.seal()
	if len(sealed) != sealedLen {
		t.Fatalf("a sealed note is %d bytes, not %d", len(sealed), sealedLen)
	}
	got, ok := alice.open(sealed, n.leaf(), n.ring, n.asset, n.data)
	if !ok || got.amount.Cmp(n.amount) != 0 || got.blinding.Cmp(n.blinding) != 0 {
		t.Fatal("the note did not open for its holder to what it was made with")
	}
	if _, ok := bob.open(sealed, n.leaf(), n.ring, n.asset, n.data); ok {
		t.Fatal("the note opened for someone else")
	}
	for _, at := range []int{0, 31, 32, sealedLen - 1} {
		changed := append([]byte{}, sealed...)
		changed[at] ^= 1
		if _, ok := alice.open(changed, n.leaf(), n.ring, n.asset, n.data); ok {
			t.Fatalf("the note still opened with byte %d changed", at)
		}
	}
	// A note that opens but is not the leaf on chain is not the holder's note.
	if _, ok := alice.open(sealed, big.NewInt(7), n.ring, n.asset, n.data); ok {
		t.Fatal("the note was taken for a leaf it is not")
	}
	// A note's data for its ring is in its leaf: with other data, it is another leaf.
	if n.carrying(big.NewInt(9)).leaf().Cmp(n.leaf()) == 0 {
		t.Fatal("a note's data is not in its leaf")
	}
	// Sealing twice gives two different texts, so the chain cannot tell two notes for one holder.
	if string(n.seal()) == string(sealed) {
		t.Fatal("sealing the same note twice gave the same bytes")
	}
}

// Two notes for one address do not look alike on chain, and each has its own nullifier.
func TestTwoNotesForOneAddressAreTwoNotes(t *testing.T) {
	alice := newHolder("alice")
	zero := big.NewInt(0)
	a := newNote(alice, big.NewInt(5), zero, zero)
	b := newNote(alice, big.NewInt(5), zero, zero)
	a.index, b.index = 3, 4
	if a.owner().Cmp(b.owner()) == 0 || a.leaf().Cmp(b.leaf()) == 0 {
		t.Fatal("two notes for one address look alike")
	}
	if a.nullifier().Cmp(b.nullifier()) == 0 {
		t.Fatal("two notes share a nullifier")
	}
	// The same leaf put in the tree twice is two notes, each spent once.
	c := a
	c.index = 9
	if c.leaf().Cmp(a.leaf()) != 0 || c.nullifier().Cmp(a.nullifier()) == 0 {
		t.Fatal("a leaf at two indices does not have two nullifiers")
	}
}

// What goes with a spend is below the field's modulus, and changes with either note and with
// each thing the spend says about being carried.
func TestWhatGoesWithASpendIsBoundToAllOfIt(t *testing.T) {
	one, two := make([]byte, sealedLen), make([]byte, sealedLen)
	c := carried{fee: big.NewInt(5_000_000), relayer: make([]byte, 32), expiry: 3000}
	base := with(one, two, c)
	if base.BitLen() > 248 {
		t.Fatal("it does not fit the field")
	}
	one[0] = 1
	if with(one, two, c).Cmp(base) == 0 {
		t.Fatal("it does not change with the first note")
	}
	one[0], two[sealedLen-1] = 0, 1
	if with(one, two, c).Cmp(base) == 0 {
		t.Fatal("it does not change with the second note")
	}
	two[sealedLen-1] = 0
	// Nor can whoever carries the spend raise their fee, name another account, or take longer.
	more := carried{fee: big.NewInt(5_000_001), relayer: c.relayer, expiry: c.expiry}
	other := carried{fee: c.fee, relayer: append([]byte{1}, make([]byte, 31)...), expiry: c.expiry}
	later := carried{fee: c.fee, relayer: c.relayer, expiry: 3001}
	for what, changed := range map[string]carried{"the fee": more, "the relayer": other, "the expiry": later} {
		if with(one, two, changed).Cmp(base) == 0 {
			t.Fatalf("it does not change with %s", what)
		}
	}
}

// The address the generator derives is a program address, and no higher last seed gives one.
func TestFindProgramAddressTakesTheHighestLastSeed(t *testing.T) {
	program := make([]byte, 32)
	program[0] = 0x50
	for i := 0; i < 20; i++ {
		seed := []byte{byte(i)}
		address, bump := findProgramAddress(program, []byte("null"), seed)
		if onCurve(address) {
			t.Fatal("the address is on the curve")
		}
		for higher := 255; higher > int(bump); higher-- {
			if _, ok := programAddress(program, []byte("null"), seed, []byte{byte(higher)}); ok {
				t.Fatalf("a higher last seed, %d, gives an address", higher)
			}
		}
	}
}
