// Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
//
// Merkle proof index semantics: characterization of the current contract.
// MerkleProof.Index is the first matching position in the generator's sorted
// leaf array. Neither verifier reads it, and VerifyMerkleProof checks
// membership against the root supplied in the proof. These tests pin that behaviour. They do not
// establish authenticated positional membership. Known-answer roots are the
// values the TypeScript SDK (main de61088) produces for the same inputs.

package attribution

import (
	"reflect"
	"strings"
	"testing"
)

func idxLeaves() (a, b, c, d string) {
	return strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
}

func cloneProof(p MerkleProof) MerkleProof {
	c := p
	c.Proof = append([]MerkleProofNode{}, p.Proof...)
	return c
}

func TestMerkleIndexNormalProofVerifies(t *testing.T) {
	a, b, c, d := idxLeaves()
	p := GenerateMerkleProof([]string{a, b, c, d}, b)
	if p == nil || p.Index != 1 || !VerifyMerkleProof(*p) {
		t.Fatalf("unexpected proof %+v", p)
	}
}

func TestMerkleIndexChangeDoesNotChangeMembership(t *testing.T) {
	a, b, c, d := idxLeaves()
	leaves := []string{a, b, c, d}
	root := BuildMerkleRoot(leaves)
	p := GenerateMerkleProof(leaves, b)
	for _, other := range []int{0, 2, 3, 99} {
		q := cloneProof(*p)
		q.Index = other
		if !VerifyMerkleProof(q) || !VerifyMerkleProofAgainstRoot(q, root) {
			t.Fatalf("index %d changed the membership result", other)
		}
	}
	if p.Index != 1 {
		t.Fatal("original proof mutated")
	}
}

func TestMerkleIndexOddPromotedLeaf(t *testing.T) {
	a, b, c, _ := idxLeaves()
	leaves := []string{a, b, c}
	root := BuildMerkleRoot(leaves)
	p := GenerateMerkleProof(leaves, c)
	if p.Index != 2 || len(p.Proof) != 1 || !VerifyMerkleProof(*p) {
		t.Fatalf("unexpected promoted-leaf proof %+v", p)
	}
	for _, other := range []int{0, 1, 7} {
		q := cloneProof(*p)
		q.Index = other
		if !VerifyMerkleProof(q) || !VerifyMerkleProofAgainstRoot(q, root) {
			t.Fatalf("index %d changed the membership result", other)
		}
	}
}

func TestMerkleIndexDuplicateHashesFirstSortedPosition(t *testing.T) {
	a, b, c, _ := idxLeaves()
	p := GenerateMerkleProof([]string{a, b, b, c}, b)
	if p.Index != 1 || !VerifyMerkleProof(*p) {
		t.Fatalf("unexpected duplicate proof %+v", p)
	}
	q := GenerateMerkleProof([]string{c, b, a, b}, b)
	if !reflect.DeepEqual(p, q) {
		t.Fatal("input order changed the proof")
	}
}

func TestMerkleIndexSingleLeafEmptyPath(t *testing.T) {
	a, b, _, _ := idxLeaves()
	p := GenerateMerkleProof([]string{a}, a)
	if len(p.Proof) != 0 || p.Index != 0 || p.Root != BuildMerkleRoot([]string{a}) {
		t.Fatalf("unexpected single-leaf proof %+v", p)
	}
	if !VerifyMerkleProof(*p) || !VerifyMerkleProofAgainstRoot(*p, BuildMerkleRoot([]string{a})) {
		t.Fatal("single-leaf proof rejected")
	}
	if VerifyMerkleProofAgainstRoot(*p, BuildMerkleRoot([]string{a, b})) {
		t.Fatal("empty path accepted against a multi-leaf root")
	}
	q := cloneProof(*p)
	q.Index = 5
	if !VerifyMerkleProof(q) {
		t.Fatal("index change flipped single-leaf result")
	}
}

func TestMerkleIndexNegativeControlsAndTrustedRoot(t *testing.T) {
	a, b, c, d := idxLeaves()
	p := GenerateMerkleProof([]string{a, b, c, d}, b)
	flipped := cloneProof(*p)
	if flipped.Proof[0].Position == "right" {
		flipped.Proof[0].Position = "left"
	} else {
		flipped.Proof[0].Position = "right"
	}
	if VerifyMerkleProof(flipped) {
		t.Fatal("flipped sibling side accepted")
	}
	tampered := cloneProof(*p)
	tampered.ReceiptHash = c
	if VerifyMerkleProof(tampered) {
		t.Fatal("tampered receipt hash accepted")
	}
	other := GenerateMerkleProof([]string{a, b, d}, b)
	if !VerifyMerkleProof(*other) {
		t.Fatal("proof from another tree should verify against its own embedded root")
	}
	if VerifyMerkleProofAgainstRoot(*other, BuildMerkleRoot([]string{a, b, c})) {
		t.Fatal("proof from another tree accepted against the committed root")
	}
}

func TestMerkleIndexHistoricalRootsUnchanged(t *testing.T) {
	a, b, c, _ := idxLeaves()
	known := []struct {
		name   string
		leaves []string
		root   string
	}{
		{"empty", nil, "2e1cfa82b035c26cbbbdae632cea070514eb8b773f616aaeaf668e2f0be8f10d"},
		{"single", []string{a}, "88df0645999a1bc9dec19086e862403750a069436d7ecf7775256f78279b3fcb"},
		{"two", []string{a, b}, "0213bc5332c31aab3d5a53644449e5b54d6f74acfb722a8f9eaea7c248cb8d95"},
		{"three", []string{a, b, c}, "5cc9a9352350c5a30daf9d4472af4e25dbd38ec249c9ca79dc27689580a43ee6"},
		{"dup", []string{a, b, b, c}, "f5f00d02ecbcf3caa4c089e3b40d0871e49157e139c88f9b55d8396a3cbbd5e4"},
	}
	for _, k := range known {
		if got := BuildMerkleRoot(k.leaves); got != k.root {
			t.Fatalf("%s root %s != %s", k.name, got, k.root)
		}
	}
	want := MerkleProof{
		ReceiptHash: c,
		Root:        "5cc9a9352350c5a30daf9d4472af4e25dbd38ec249c9ca79dc27689580a43ee6",
		Proof:       []MerkleProofNode{{Hash: "0213bc5332c31aab3d5a53644449e5b54d6f74acfb722a8f9eaea7c248cb8d95", Position: "left"}},
		Index:       2,
	}
	if got := GenerateMerkleProof([]string{a, b, c}, c); !reflect.DeepEqual(*got, want) {
		t.Fatalf("proof %+v != %+v", got, want)
	}
}
