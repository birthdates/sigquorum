package sim

import (
	"fmt"

	"github.com/birthdates/sigquorum/internal/crypto"
)

// Node runs either Raft or Multi-Paxos with Ed25519 message authentication
// and SHA-256 hash-chained log integrity.
type Node struct {
	ID       string
	Identity *crypto.Identity
	Role     Role
	Alive    bool

	Term        uint64
	VotedFor    string
	LeaderID    string
	CommitIndex uint64
	LastApplied uint64
	Log         []LogEntry

	// Raft election / replication state
	electionTimer int
	nextElection  int
	heartbeatTick int
	votesReceived map[string]bool
	nextIndex     map[string]uint64
	matchIndex    map[string]uint64

	// Paxos state
	promisedBallot uint64
	acceptedBallot map[uint64]uint64
	acceptedValue  map[uint64]string
	promises       map[string]bool
	acceptCount    map[uint64]map[string]bool
	nextSlot       uint64

	// Security & telemetry
	nextNonce     uint64
	verifiedRPCs  uint64
	rejectedRPCs  uint64
	integrityOK   bool
	lastHeartbeat int
	lastSeenMsg   *Message
	forgeNext     bool
}

// NewNode constructs a live follower node with a freshly generated Ed25519 keypair.
func NewNode(id string, electionTimeout int) (*Node, error) {
	ident, err := crypto.GenerateIdentity(id)
	if err != nil {
		return nil, err
	}
	return &Node{
		ID:             id,
		Identity:       ident,
		Role:           RoleFollower,
		Alive:          true,
		votesReceived:  make(map[string]bool),
		nextIndex:      make(map[string]uint64),
		matchIndex:     make(map[string]uint64),
		acceptedBallot: make(map[uint64]uint64),
		acceptedValue:  make(map[uint64]string),
		promises:       make(map[string]bool),
		acceptCount:    make(map[uint64]map[string]bool),
		nextElection:   electionTimeout,
		nextSlot:       1,
		integrityOK:    true,
	}, nil
}

// LastLogInfo returns the index and term of the node's most recent log entry.
func (n *Node) LastLogInfo() (uint64, uint64) {
	if len(n.Log) == 0 {
		return 0, 0
	}
	last := n.Log[len(n.Log)-1]
	return last.Index, last.Term
}

// PrevHash returns the hash of the last entry (or zero hash for the genesis entry).
func (n *Node) PrevHash() [32]byte {
	if len(n.Log) == 0 {
		return [32]byte{}
	}
	return n.Log[len(n.Log)-1].Hash
}

// AppendCommand hashes and appends a new entry to the node's local log.
func (n *Node) AppendCommand(term uint64, cmd string) LogEntry {
	prevHash := n.PrevHash()
	idx := uint64(len(n.Log) + 1)
	entry := LogEntry{
		Index:    idx,
		Term:     term,
		Command:  cmd,
		PrevHash: prevHash,
		Hash:     crypto.HashEntry(idx, term, cmd, prevHash),
	}
	n.Log = append(n.Log, entry)
	return entry
}

// VerifyLogIntegrity validates the entire SHA-256 hash chain on this node.
func (n *Node) VerifyLogIntegrity() (bool, uint64) {
	var prev [32]byte
	for _, e := range n.Log {
		expected := crypto.HashEntry(e.Index, e.Term, e.Command, prev)
		if e.PrevHash != prev || e.Hash != expected || e.Tampered {
			n.integrityOK = false
			return false, e.Index
		}
		prev = e.Hash
	}
	n.integrityOK = true
	return true, 0
}

// MerkleRoot returns the hex prefix of the Merkle root over this node's log hashes.
func (n *Node) MerkleRoot() string {
	if len(n.Log) == 0 {
		return "00000000"
	}
	hashes := make([][32]byte, len(n.Log))
	for i, e := range n.Log {
		hashes[i] = e.Hash
	}
	return crypto.ShortHash(crypto.MerkleRoot(hashes))
}

// SignMessage attaches a monotonic nonce and Ed25519 signature to an outgoing message.
func (n *Node) SignMessage(m *Message) {
	n.nextNonce++
	m.Nonce = n.nextNonce
	payload := m.CanonicalPayload()
	sig := n.Identity.Sign(payload)
	if n.forgeNext {
		sig[0] ^= 0xFF
		m.Forged = true
		n.forgeNext = false
	}
	m.Signature = sig
}

// RecentLogStrings returns the last few log entries formatted for the UI.
func (n *Node) RecentLogStrings(limit int) []string {
	if len(n.Log) == 0 || limit <= 0 {
		return nil
	}
	start := len(n.Log) - limit
	if start < 0 {
		start = 0
	}
	out := make([]string, 0, len(n.Log)-start)
	for _, e := range n.Log[start:] {
		flag := "OK"
		if e.Tampered {
			flag = "TAMPERED"
		}
		out = append(out, fmt.Sprintf("#%d t=%d %s [%s %s]",
			e.Index, e.Term, e.Command, crypto.ShortHash(e.Hash), flag))
	}
	return out
}
