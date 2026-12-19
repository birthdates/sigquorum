package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

var (
	ErrInvalidSignature = errors.New("cryptographic signature verification failed")
	ErrUnknownSender    = errors.New("unknown sender identity")
	ErrReplayDetected   = errors.New("replayed RPC nonce detected")
	ErrHashChainBroken  = errors.New("log entry hash chain integrity violation")
	ErrTamperedPayload  = errors.New("log entry payload hash mismatch")
)

// Identity holds a node's Ed25519 keypair and human-readable fingerprint.
type Identity struct {
	NodeID      string
	PublicKey   ed25519.PublicKey
	PrivateKey  ed25519.PrivateKey
	Fingerprint string
}

// GenerateIdentity creates a fresh Ed25519 keypair for a node.
func GenerateIdentity(nodeID string) (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key for %s: %w", nodeID, err)
	}
	sum := sha256.Sum256(pub)
	return &Identity{
		NodeID:      nodeID,
		PublicKey:   pub,
		PrivateKey:  priv,
		Fingerprint: hex.EncodeToString(sum[:4]),
	}, nil
}

// Sign computes an Ed25519 signature over the given canonical bytes.
func (id *Identity) Sign(payload []byte) []byte {
	return ed25519.Sign(id.PrivateKey, payload)
}

// KeyRegistry maps node IDs to trusted Ed25519 public keys and tracks nonces.
type KeyRegistry struct {
	mu      sync.RWMutex
	keys    map[string]ed25519.PublicKey
	seenSeq map[string]map[uint64]struct{}
}

// NewKeyRegistry creates an empty trusted key registry.
func NewKeyRegistry() *KeyRegistry {
	return &KeyRegistry{
		keys:    make(map[string]ed25519.PublicKey),
		seenSeq: make(map[string]map[uint64]struct{}),
	}
}

// Register adds a node's public key to the registry.
func (r *KeyRegistry) Register(nodeID string, pub ed25519.PublicKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make(ed25519.PublicKey, len(pub))
	copy(cp, pub)
	r.keys[nodeID] = cp
}

// PublicKey retrieves a registered public key.
func (r *KeyRegistry) PublicKey(nodeID string) (ed25519.PublicKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pub, ok := r.keys[nodeID]
	return pub, ok
}

// Verify checks the Ed25519 signature of a canonical message envelope.
func (r *KeyRegistry) Verify(senderID string, nonce uint64, canonical []byte, sig []byte, checkReplay bool) error {
	r.mu.RLock()
	pub, ok := r.keys[senderID]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSender, senderID)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, canonical, sig) {
		return fmt.Errorf("%w from %s", ErrInvalidSignature, senderID)
	}
	if checkReplay && nonce > 0 {
		r.mu.Lock()
		defer r.mu.Unlock()
		set := r.seenSeq[senderID]
		if set == nil {
			set = make(map[uint64]struct{})
			r.seenSeq[senderID] = set
		}
		if _, dup := set[nonce]; dup {
			return fmt.Errorf("%w from %s (nonce=%d)", ErrReplayDetected, senderID, nonce)
		}
		set[nonce] = struct{}{}
	}
	return nil
}

// CanonicalBytes builds a deterministic, length-prefixed byte slice for signing.
func CanonicalBytes(msgType, from, to string, term, nonce uint64, body []byte) []byte {
	h := sha256.New()
	writeField := func(s string) {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(len(s)))
		h.Write(b[:])
		h.Write([]byte(s))
	}
	var u [8]byte
	writeField(msgType)
	writeField(from)
	writeField(to)
	binary.BigEndian.PutUint64(u[:], term)
	h.Write(u[:])
	binary.BigEndian.PutUint64(u[:], nonce)
	h.Write(u[:])
	var bl [4]byte
	binary.BigEndian.PutUint32(bl[:], uint32(len(body)))
	h.Write(bl[:])
	h.Write(body)
	return h.Sum(nil)
}

// HashEntry computes the SHA-256 chain hash for a log entry.
func HashEntry(index, term uint64, command string, prevHash [32]byte) [32]byte {
	h := sha256.New()
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], index)
	h.Write(u[:])
	binary.BigEndian.PutUint64(u[:], term)
	h.Write(u[:])
	h.Write(prevHash[:])
	h.Write([]byte(command))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ShortHash returns an 8-hex-char prefix of a SHA-256 digest for display.
func ShortHash(h [32]byte) string {
	return hex.EncodeToString(h[:4])
}

// MerkleRoot computes a binary SHA-256 Merkle root over a list of entry hashes.
func MerkleRoot(hashes [][32]byte) [32]byte {
	if len(hashes) == 0 {
		return [32]byte{}
	}
	level := make([][32]byte, len(hashes))
	copy(level, hashes)
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			h := sha256.New()
			h.Write(left[:])
			h.Write(right[:])
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			next = append(next, sum)
		}
		level = next
	}
	return level[0]
}
