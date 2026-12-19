package sim

import (
	"fmt"
	"time"

	"github.com/birthdates/sigquorum/internal/crypto"
)

// ProtocolKind selects between Raft and Multi-Paxos consensus engines.
type ProtocolKind string

const (
	ProtocolRaft  ProtocolKind = "raft"
	ProtocolPaxos ProtocolKind = "paxos"
)

// Role describes a node's current consensus state.
type Role string

const (
	RoleFollower  Role = "FOLLOWER"
	RoleCandidate Role = "CANDIDATE"
	RoleLeader    Role = "LEADER"
	RoleDead      Role = "DEAD"
)

// MsgType identifies an RPC message kind across Raft and Multi-Paxos.
type MsgType string

const (
	MsgRequestVote     MsgType = "RequestVote"
	MsgRequestVoteResp MsgType = "RequestVoteResp"
	MsgAppendEntries   MsgType = "AppendEntries"
	MsgAppendResp      MsgType = "AppendResp"
	MsgPrepare         MsgType = "Prepare"
	MsgPromise         MsgType = "Promise"
	MsgAccept          MsgType = "Accept"
	MsgAccepted        MsgType = "Accepted"
)

// LogEntry is a replicated command chained with SHA-256 hashes.
type LogEntry struct {
	Index    uint64   `json:"index"`
	Term     uint64   `json:"term"`
	Command  string   `json:"command"`
	PrevHash [32]byte `json:"prev_hash"`
	Hash     [32]byte `json:"hash"`
	Tampered bool     `json:"tampered,omitempty"`
}

// Message is a cryptographically signed RPC envelope traversing the simulator network.
type Message struct {
	ID      uint64  `json:"id"`
	Type    MsgType `json:"type"`
	From    string  `json:"from"`
	To      string  `json:"to"`
	Term    uint64  `json:"term"`
	Nonce   uint64  `json:"nonce"`
	SendAt  int     `json:"send_at"`
	Deliver int     `json:"deliver_at"`

	// Raft fields
	LastLogIndex uint64     `json:"last_log_index,omitempty"`
	LastLogTerm  uint64     `json:"last_log_term,omitempty"`
	PrevLogIndex uint64     `json:"prev_log_index,omitempty"`
	PrevLogTerm  uint64     `json:"prev_log_term,omitempty"`
	LeaderCommit uint64     `json:"leader_commit,omitempty"`
	Entries      []LogEntry `json:"entries,omitempty"`
	VoteGranted  bool       `json:"vote_granted,omitempty"`
	Success      bool       `json:"success,omitempty"`
	MatchIndex   uint64     `json:"match_index,omitempty"`

	// Paxos fields
	Ballot  uint64 `json:"ballot,omitempty"`
	Slot    uint64 `json:"slot,omitempty"`
	Command string `json:"command,omitempty"`

	// Cryptographic security envelope
	Signature []byte `json:"signature"`
	Forged    bool   `json:"forged,omitempty"`
	Replayed  bool   `json:"replayed,omitempty"`
}

// CanonicalPayload returns the deterministic byte representation signed by Ed25519.
func (m *Message) CanonicalPayload() []byte {
	body := fmt.Sprintf("li=%d;lt=%d;pi=%d;pt=%d;lc=%d;vg=%t;ok=%t;mi=%d;b=%d;s=%d;c=%s;ne=%d",
		m.LastLogIndex, m.LastLogTerm, m.PrevLogIndex, m.PrevLogTerm, m.LeaderCommit,
		m.VoteGranted, m.Success, m.MatchIndex, m.Ballot, m.Slot, m.Command, len(m.Entries))
	for _, e := range m.Entries {
		body += fmt.Sprintf("|%d:%d:%s:%x", e.Index, e.Term, e.Command, e.Hash[:4])
	}
	return crypto.CanonicalBytes(string(m.Type), m.From, m.To, m.Term, m.Nonce, []byte(body))
}

// EventSeverity categorizes simulator audit events.
type EventSeverity string

const (
	SeverityInfo   EventSeverity = "INFO"
	SeverityCommit EventSeverity = "COMMIT"
	SeverityWarn   EventSeverity = "WARN"
	SeverityFault  EventSeverity = "FAULT"
	SeverityCrypto EventSeverity = "CRYPTO"
)

// Event records a state transition, RPC, fault injection, or cryptographic rejection.
type Event struct {
	Tick     int           `json:"tick"`
	Time     time.Time     `json:"time"`
	Severity EventSeverity `json:"severity"`
	NodeID   string        `json:"node_id"`
	Message  string        `json:"message"`
}

// Stats aggregates live simulation and security metrics.
type Stats struct {
	MessagesSent     uint64 `json:"messages_sent"`
	MessagesDropped  uint64 `json:"messages_dropped"`
	MessagesVerified uint64 `json:"messages_verified"`
	SigRejections    uint64 `json:"sig_rejections"`
	ReplayRejections uint64 `json:"replay_rejections"`
	TamperDetections uint64 `json:"tamper_detections"`
	ElectionsStarted uint64 `json:"elections_started"`
	CommandsCommitted uint64 `json:"commands_committed"`
	PartitionsActive int    `json:"partitions_active"`
}

// NodeSnapshot is a read-only view of a node for the TUI and persistence.
type NodeSnapshot struct {
	ID            string   `json:"id"`
	Fingerprint   string   `json:"fingerprint"`
	Role          Role     `json:"role"`
	Alive         bool     `json:"alive"`
	Term          uint64   `json:"term"`
	VotedFor      string   `json:"voted_for"`
	CommitIndex   uint64   `json:"commit_index"`
	LogLen        int      `json:"log_len"`
	MerkleRoot    string   `json:"merkle_root"`
	PartitionID   int      `json:"partition_id"`
	IntegrityOK   bool     `json:"integrity_ok"`
	LastHeartbeat int      `json:"last_heartbeat"`
	LeaderID      string   `json:"leader_id"`
	NextElection  int      `json:"next_election"`
	VerifiedRPCs  uint64   `json:"verified_rpcs"`
	RejectedRPCs  uint64   `json:"rejected_rpcs"`
	RecentLog     []string `json:"recent_log"`
}

// Snapshot captures the entire simulator state for saving/loading and undo/redo.
type Snapshot struct {
	Protocol   ProtocolKind   `json:"protocol"`
	Tick       int            `json:"tick"`
	Stats      Stats          `json:"stats"`
	Nodes      []NodeSnapshot `json:"nodes"`
	Partitions map[string]int `json:"partitions"`
	Events     []Event        `json:"events"`
	InFlight   int            `json:"in_flight"`
}
