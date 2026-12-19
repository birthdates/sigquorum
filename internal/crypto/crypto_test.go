package crypto

import (
	"testing"
)

func TestIdentitySignAndVerify(t *testing.T) {
	id, err := GenerateIdentity("n1")
	if err != nil {
		t.Fatalf("GenerateIdentity failed: %v", err)
	}
	reg := NewKeyRegistry()
	reg.Register(id.NodeID, id.PublicKey)

	payload := CanonicalBytes("RequestVote", "n1", "n2", 3, 1, []byte("body"))
	sig := id.Sign(payload)

	if err := reg.Verify("n1", 1, payload, sig, true); err != nil {
		t.Fatalf("expected valid signature, got error: %v", err)
	}
	// Replay must be rejected
	if err := reg.Verify("n1", 1, payload, sig, true); err == nil {
		t.Fatal("expected replay error for duplicate nonce")
	}
	// Forged signature must be rejected
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xFF
	if err := reg.Verify("n1", 2, payload, badSig, true); err == nil {
		t.Fatal("expected error for forged signature")
	}
	// Unknown sender must be rejected
	if err := reg.Verify("rogue", 1, payload, sig, false); err == nil {
		t.Fatal("expected error for unknown sender")
	}
}

func TestHashChainAndMerkleRoot(t *testing.T) {
	h1 := HashEntry(1, 1, "SET a=1", [32]byte{})
	h2 := HashEntry(2, 1, "SET b=2", h1)
	if h1 == h2 {
		t.Fatal("expected distinct hashes for distinct entries")
	}
	root1 := MerkleRoot([][32]byte{h1, h2})
	root2 := MerkleRoot([][32]byte{h1, h2})
	if root1 != root2 {
		t.Fatal("expected deterministic Merkle root")
	}
	h2Tampered := HashEntry(2, 1, "SET b=999", h1)
	if MerkleRoot([][32]byte{h1, h2Tampered}) == root1 {
		t.Fatal("expected Merkle root to change when leaf is tampered")
	}
}

func BenchmarkEd25519SignVerify(b *testing.B) {
	id, _ := GenerateIdentity("n1")
	reg := NewKeyRegistry()
	reg.Register(id.NodeID, id.PublicKey)
	payload := CanonicalBytes("AppendEntries", "n1", "n2", 1, 1, []byte("SET k=v"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sig := id.Sign(payload)
		if err := reg.Verify("n1", 0, payload, sig, false); err != nil {
			b.Fatal(err)
		}
	}
}
