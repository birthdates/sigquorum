package sim

import (
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/birthdates/sigquorum/internal/crypto"
)

const (
	maxEvents        = 160
	heartbeatPeriod  = 3
	baseLatency      = 1
	maxLatencyJitter = 2
)

// TopologyAction records a reversible topology change for undo/redo.
type TopologyAction struct {
	Partitions map[string]int
	Alive      map[string]bool
}

// Engine drives the distributed consensus simulation, network, and security layer.
type Engine struct {
	mu       sync.RWMutex
	rng      *rand.Rand
	Protocol ProtocolKind
	Tick     int

	nodes      map[string]*Node
	nodeOrder  []string
	keys       *crypto.KeyRegistry
	partitions map[string]int // nodeID -> partition group id (0 = default)
	inFlight   []*Message
	events     []Event
	stats      Stats
	nextMsgID  uint64

	dropRate     float64
	strictCrypto bool
	replayCheck  bool

	undoStack []TopologyAction
	redoStack []TopologyAction
}

// NewEngine creates a new simulator with `count` nodes running the given protocol.
func NewEngine(protocol ProtocolKind, count int, seed int64) (*Engine, error) {
	if count < 3 {
		count = 3
	}
	if count > 9 {
		count = 9
	}
	if protocol != ProtocolRaft && protocol != ProtocolPaxos {
		protocol = ProtocolRaft
	}
	e := &Engine{
		rng:          rand.New(rand.NewSource(seed)),
		Protocol:     protocol,
		nodes:        make(map[string]*Node, count),
		keys:         crypto.NewKeyRegistry(),
		partitions:   make(map[string]int, count),
		strictCrypto: true,
		replayCheck:  true,
	}
	for i := 1; i <= count; i++ {
		id := fmt.Sprintf("n%d", i)
		timeout := 7 + e.rng.Intn(7)
		n, err := NewNode(id, timeout)
		if err != nil {
			return nil, err
		}
		e.nodes[id] = n
		e.nodeOrder = append(e.nodeOrder, id)
		e.keys.Register(id, n.Identity.PublicKey)
		e.partitions[id] = 0
	}
	e.recordEvent(SeverityInfo, "cluster", fmt.Sprintf("initialized %d-node %s cluster with Ed25519 keys", count, protocol))
	return e, nil
}

// NodeIDs returns the ordered slice of node identifiers.
func (e *Engine) NodeIDs() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make([]string, len(e.nodeOrder))
	copy(cp, e.nodeOrder)
	return cp
}

// SetProtocol switches between Raft and Multi-Paxos cleanly while keeping nodes and keys.
func (e *Engine) SetProtocol(p ProtocolKind) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p == e.Protocol {
		return
	}
	e.Protocol = p
	e.inFlight = nil
	for _, id := range e.nodeOrder {
		n := e.nodes[id]
		if n.Alive {
			n.Role = RoleFollower
		}
		n.VotedFor = ""
		n.LeaderID = ""
		n.electionTimer = 0
		n.nextElection = 7 + e.rng.Intn(7)
		n.votesReceived = make(map[string]bool)
		n.promises = make(map[string]bool)
	}
	e.recordEvent(SeverityInfo, "cluster", fmt.Sprintf("switched consensus protocol to %s", p))
}

// ToggleStrictCrypto turns Ed25519 verification on/off.
func (e *Engine) ToggleStrictCrypto() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.strictCrypto = !e.strictCrypto
	state := "ENABLED"
	if !e.strictCrypto {
		state = "DISABLED"
	}
	e.recordEvent(SeverityCrypto, "security", "Ed25519 RPC verification "+state)
	return e.strictCrypto
}

// StrictCrypto reports whether Ed25519 signature verification is enabled.
func (e *Engine) StrictCrypto() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.strictCrypto
}

// SetDropRate configures simulated packet loss in [0, 1].
func (e *Engine) SetDropRate(rate float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if rate < 0 {
		rate = 0
	}
	if rate > 0.8 {
		rate = 0.8
	}
	e.dropRate = rate
}

func (e *Engine) captureTopology() TopologyAction {
	parts := make(map[string]int, len(e.partitions))
	for k, v := range e.partitions {
		parts[k] = v
	}
	alive := make(map[string]bool, len(e.nodes))
	for k, n := range e.nodes {
		alive[k] = n.Alive
	}
	return TopologyAction{Partitions: parts, Alive: alive}
}

func (e *Engine) applyTopology(act TopologyAction) {
	for id, g := range act.Partitions {
		e.partitions[id] = g
	}
	for id, isAlive := range act.Alive {
		n, ok := e.nodes[id]
		if !ok {
			continue
		}
		if isAlive && !n.Alive {
			n.Alive = true
			n.Role = RoleFollower
			n.electionTimer = 0
			n.nextElection = 7 + e.rng.Intn(7)
		} else if !isAlive && n.Alive {
			n.Alive = false
			n.Role = RoleDead
		}
	}
	e.updatePartitionCount()
}

func (e *Engine) pushUndo() {
	e.undoStack = append(e.undoStack, e.captureTopology())
	if len(e.undoStack) > 32 {
		e.undoStack = e.undoStack[1:]
	}
	e.redoStack = nil
}

// Undo reverts the last topology change (kill/restart/partition/heal).
func (e *Engine) Undo() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.undoStack) == 0 {
		return false
	}
	e.redoStack = append(e.redoStack, e.captureTopology())
	last := e.undoStack[len(e.undoStack)-1]
	e.undoStack = e.undoStack[:len(e.undoStack)-1]
	e.applyTopology(last)
	e.recordEvent(SeverityInfo, "cluster", "undid last topology change")
	return true
}

// Redo reapplies a previously undone topology change.
func (e *Engine) Redo() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.redoStack) == 0 {
		return false
	}
	e.undoStack = append(e.undoStack, e.captureTopology())
	last := e.redoStack[len(e.redoStack)-1]
	e.redoStack = e.redoStack[:len(e.redoStack)-1]
	e.applyTopology(last)
	e.recordEvent(SeverityInfo, "cluster", "redid topology change")
	return true
}

// KillNode crashes a node immediately.
func (e *Engine) KillNode(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	if !n.Alive {
		return nil
	}
	e.pushUndo()
	n.Alive = false
	n.Role = RoleDead
	e.recordEvent(SeverityFault, nodeID, "node KILLED (crash fault injected)")
	return nil
}

// RestartNode brings a crashed node back online as a follower.
func (e *Engine) RestartNode(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	if n.Alive {
		return nil
	}
	e.pushUndo()
	n.Alive = true
	n.Role = RoleFollower
	n.electionTimer = 0
	n.nextElection = 7 + e.rng.Intn(7)
	n.LeaderID = ""
	e.recordEvent(SeverityInfo, nodeID, "node RESTARTED as follower")
	return nil
}

// ToggleNode kills an alive node or restarts a dead one.
func (e *Engine) ToggleNode(nodeID string) error {
	e.mu.RLock()
	n, ok := e.nodes[nodeID]
	alive := ok && n.Alive
	e.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	if alive {
		return e.KillNode(nodeID)
	}
	return e.RestartNode(nodeID)
}

// PartitionSplit splits the cluster into two isolated network groups.
func (e *Engine) PartitionSplit() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pushUndo()
	mid := len(e.nodeOrder) / 2
	for i, id := range e.nodeOrder {
		if i < mid {
			e.partitions[id] = 1
		} else {
			e.partitions[id] = 2
		}
	}
	e.updatePartitionCount()
	e.recordEvent(SeverityFault, "network", fmt.Sprintf("split-brain partition injected (%d vs %d)", mid, len(e.nodeOrder)-mid))
}

// IsolateNode puts a single node into its own isolated partition group.
func (e *Engine) IsolateNode(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.nodes[nodeID]; !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	e.pushUndo()
	maxGroup := 0
	for _, g := range e.partitions {
		if g > maxGroup {
			maxGroup = g
		}
	}
	e.partitions[nodeID] = maxGroup + 1
	e.updatePartitionCount()
	e.recordEvent(SeverityFault, nodeID, "node ISOLATED into separate network partition")
	return nil
}

// HealPartitions restores full mesh connectivity across all nodes.
func (e *Engine) HealPartitions() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pushUndo()
	for _, id := range e.nodeOrder {
		e.partitions[id] = 0
	}
	e.updatePartitionCount()
	e.recordEvent(SeverityInfo, "network", "all network partitions HEALED")
}

// ForgeNextMessage causes the given node to corrupt its next outgoing Ed25519 signature.
func (e *Engine) ForgeNextMessage(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	n.forgeNext = true
	e.recordEvent(SeverityCrypto, nodeID, "armed forged Ed25519 signature on next RPC")
	return nil
}

// ReplayLastMessage re-injects the most recent RPC seen by a node to test replay defense.
func (e *Engine) ReplayLastMessage(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	if n.lastSeenMsg == nil {
		return fmt.Errorf("node %s has not received any RPC yet", nodeID)
	}
	cp := *n.lastSeenMsg
	cp.ID = e.allocMsgID()
	cp.SendAt = e.Tick
	cp.Deliver = e.Tick + 1
	cp.Replayed = true
	e.inFlight = append(e.inFlight, &cp)
	e.recordEvent(SeverityCrypto, nodeID, fmt.Sprintf("replayed %s RPC (nonce=%d) from %s", cp.Type, cp.Nonce, cp.From))
	return nil
}

// TamperLogEntry mutates the command of a node's latest log entry without recomputing its hash.
func (e *Engine) TamperLogEntry(nodeID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.nodes[nodeID]
	if !ok {
		return fmt.Errorf("unknown node %q", nodeID)
	}
	if len(n.Log) == 0 {
		return fmt.Errorf("node %s has an empty log", nodeID)
	}
	idx := len(n.Log) - 1
	n.Log[idx].Command += ":CORRUPT"
	n.Log[idx].Tampered = true
	n.integrityOK = false
	e.stats.TamperDetections++
	e.recordEvent(SeverityCrypto, nodeID, fmt.Sprintf("tampered log entry #%d — SHA-256 hash chain BROKEN", n.Log[idx].Index))
	return nil
}

// SubmitCommand submits a client write command to the current leader.
func (e *Engine) SubmitCommand(cmd string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var leader *Node
	for _, id := range e.nodeOrder {
		n := e.nodes[id]
		if n.Alive && n.Role == RoleLeader {
			leader = n
			break
		}
	}
	if leader == nil {
		return "", fmt.Errorf("no healthy leader available to accept %q", cmd)
	}
	if e.Protocol == ProtocolRaft {
		entry := leader.AppendCommand(leader.Term, cmd)
		e.recordEvent(SeverityInfo, leader.ID, fmt.Sprintf("accepted client cmd %q at #%d (t=%d)", cmd, entry.Index, entry.Term))
		e.broadcastAppendEntries(leader)
		return leader.ID, nil
	}
	// Multi-Paxos path
	slot := leader.nextSlot
	leader.nextSlot++
	leader.AppendCommand(leader.Term, cmd)
	leader.acceptCount[slot] = map[string]bool{leader.ID: true}
	e.recordEvent(SeverityInfo, leader.ID, fmt.Sprintf("proposing Paxos slot #%d cmd=%q (ballot=%d)", slot, cmd, leader.Term))
	for _, peerID := range e.nodeOrder {
		if peerID == leader.ID {
			continue
		}
		e.send(leader, peerID, &Message{
			Type:    MsgAccept,
			From:    leader.ID,
			To:      peerID,
			Term:    leader.Term,
			Ballot:  leader.Term,
			Slot:    slot,
			Command: cmd,
		})
	}
	return leader.ID, nil
}

// Step advances the simulation by one discrete tick.
func (e *Engine) Step() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Tick++

	// 1. Advance node timers (elections & heartbeats).
	for _, id := range e.nodeOrder {
		n := e.nodes[id]
		if !n.Alive {
			continue
		}
		if n.Role == RoleLeader {
			n.heartbeatTick++
			if n.heartbeatTick >= heartbeatPeriod {
				n.heartbeatTick = 0
				if e.Protocol == ProtocolRaft {
					e.broadcastAppendEntries(n)
				} else {
					e.broadcastPaxosHeartbeat(n)
				}
			}
			continue
		}
		n.electionTimer++
		if n.electionTimer >= n.nextElection {
			e.startElection(n)
		}
	}

	// 2. Deliver due in-flight RPCs.
	remaining := e.inFlight[:0]
	var due []*Message
	for _, m := range e.inFlight {
		if m.Deliver <= e.Tick {
			due = append(due, m)
		} else {
			remaining = append(remaining, m)
		}
	}
	e.inFlight = remaining

	for _, m := range due {
		e.deliverMessage(m)
	}
}

// RunTicks advances the simulator by `n` discrete ticks.
func (e *Engine) RunTicks(n int) {
	for i := 0; i < n; i++ {
		e.Step()
	}
}

func (e *Engine) quorum() int {
	return (len(e.nodeOrder) / 2) + 1
}

func (e *Engine) canReach(from, to string) bool {
	return e.partitions[from] == e.partitions[to]
}

func (e *Engine) allocMsgID() uint64 {
	e.nextMsgID++
	return e.nextMsgID
}

func (e *Engine) send(from *Node, to string, m *Message) {
	m.ID = e.allocMsgID()
	m.From = from.ID
	m.To = to
	m.SendAt = e.Tick
	m.Deliver = e.Tick + baseLatency + e.rng.Intn(maxLatencyJitter)
	from.SignMessage(m)
	e.stats.MessagesSent++

	if !e.canReach(from.ID, to) {
		e.stats.MessagesDropped++
		return
	}
	if e.dropRate > 0 && e.rng.Float64() < e.dropRate {
		e.stats.MessagesDropped++
		return
	}
	e.inFlight = append(e.inFlight, m)
}

func (e *Engine) deliverMessage(m *Message) {
	dst, ok := e.nodes[m.To]
	if !ok || !dst.Alive {
		return
	}
	if !e.canReach(m.From, m.To) {
		e.stats.MessagesDropped++
		return
	}

	// Cryptographic verification gate
	if e.strictCrypto {
		err := e.keys.Verify(m.From, m.Nonce, m.CanonicalPayload(), m.Signature, e.replayCheck)
		if err != nil {
			dst.rejectedRPCs++
			if m.Replayed {
				e.stats.ReplayRejections++
				e.recordEvent(SeverityCrypto, dst.ID, fmt.Sprintf("REJECTED replayed %s from %s (nonce=%d)", m.Type, m.From, m.Nonce))
			} else {
				e.stats.SigRejections++
				e.recordEvent(SeverityCrypto, dst.ID, fmt.Sprintf("REJECTED invalid Ed25519 sig on %s from %s", m.Type, m.From))
			}
			return
		}
		dst.verifiedRPCs++
		e.stats.MessagesVerified++
	}
	cp := *m
	dst.lastSeenMsg = &cp

	switch e.Protocol {
	case ProtocolRaft:
		e.handleRaft(dst, m)
	case ProtocolPaxos:
		e.handlePaxos(dst, m)
	}
}

func (e *Engine) startElection(n *Node) {
	n.Term++
	n.Role = RoleCandidate
	n.VotedFor = n.ID
	n.LeaderID = ""
	n.electionTimer = 0
	n.nextElection = 7 + e.rng.Intn(7)
	n.votesReceived = map[string]bool{n.ID: true}
	n.promises = map[string]bool{n.ID: true}
	e.stats.ElectionsStarted++

	if e.Protocol == ProtocolRaft {
		lastIdx, lastTerm := n.LastLogInfo()
		e.recordEvent(SeverityWarn, n.ID, fmt.Sprintf("started Raft election for term %d", n.Term))
		for _, peerID := range e.nodeOrder {
			if peerID == n.ID {
				continue
			}
			e.send(n, peerID, &Message{
				Type:         MsgRequestVote,
				Term:         n.Term,
				LastLogIndex: lastIdx,
				LastLogTerm:  lastTerm,
			})
		}
	} else {
		e.recordEvent(SeverityWarn, n.ID, fmt.Sprintf("sent Paxos Prepare for ballot %d", n.Term))
		for _, peerID := range e.nodeOrder {
			if peerID == n.ID {
				continue
			}
			e.send(n, peerID, &Message{
				Type:   MsgPrepare,
				Term:   n.Term,
				Ballot: n.Term,
			})
		}
	}
}

func (e *Engine) becomeLeader(n *Node) {
	n.Role = RoleLeader
	n.LeaderID = n.ID
	n.heartbeatTick = 0
	lastIdx, _ := n.LastLogInfo()
	for _, peerID := range e.nodeOrder {
		n.nextIndex[peerID] = lastIdx + 1
		n.matchIndex[peerID] = 0
	}
	e.recordEvent(SeverityCommit, n.ID, fmt.Sprintf("elected %s LEADER for term %d", e.Protocol, n.Term))
	if e.Protocol == ProtocolRaft {
		e.broadcastAppendEntries(n)
	} else {
		e.broadcastPaxosHeartbeat(n)
	}
}

func (e *Engine) broadcastAppendEntries(leader *Node) {
	for _, peerID := range e.nodeOrder {
		if peerID == leader.ID {
			continue
		}
		nextIdx := leader.nextIndex[peerID]
		if nextIdx == 0 {
			nextIdx = 1
		}
		prevIdx := nextIdx - 1
		var prevTerm uint64
		if prevIdx > 0 && int(prevIdx) <= len(leader.Log) {
			prevTerm = leader.Log[prevIdx-1].Term
		}
		var entries []LogEntry
		if int(prevIdx) < len(leader.Log) {
			entries = append(entries, leader.Log[prevIdx:]...)
		}
		e.send(leader, peerID, &Message{
			Type:         MsgAppendEntries,
			Term:         leader.Term,
			PrevLogIndex: prevIdx,
			PrevLogTerm:  prevTerm,
			LeaderCommit: leader.CommitIndex,
			Entries:      entries,
		})
	}
}

func (e *Engine) broadcastPaxosHeartbeat(leader *Node) {
	for _, peerID := range e.nodeOrder {
		if peerID == leader.ID {
			continue
		}
		e.send(leader, peerID, &Message{
			Type:         MsgAccept,
			Term:         leader.Term,
			Ballot:       leader.Term,
			LeaderCommit: leader.CommitIndex,
		})
	}
}

func (e *Engine) handleRaft(dst *Node, m *Message) {
	switch m.Type {
	case MsgRequestVote:
		grant := false
		if m.Term > dst.Term {
			dst.Term = m.Term
			dst.Role = RoleFollower
			dst.VotedFor = ""
		}
		lastIdx, lastTerm := dst.LastLogInfo()
		upToDate := m.LastLogTerm > lastTerm || (m.LastLogTerm == lastTerm && m.LastLogIndex >= lastIdx)
		if m.Term == dst.Term && (dst.VotedFor == "" || dst.VotedFor == m.From) && upToDate {
			dst.VotedFor = m.From
			dst.electionTimer = 0
			grant = true
		}
		e.send(dst, m.From, &Message{
			Type:        MsgRequestVoteResp,
			Term:        dst.Term,
			VoteGranted: grant,
		})

	case MsgRequestVoteResp:
		if m.Term > dst.Term {
			dst.Term = m.Term
			dst.Role = RoleFollower
			dst.VotedFor = ""
			return
		}
		if dst.Role == RoleCandidate && m.Term == dst.Term && m.VoteGranted {
			dst.votesReceived[m.From] = true
			if len(dst.votesReceived) >= e.quorum() {
				e.becomeLeader(dst)
			}
		}

	case MsgAppendEntries:
		if m.Term < dst.Term {
			e.send(dst, m.From, &Message{Type: MsgAppendResp, Term: dst.Term, Success: false})
			return
		}
		if m.Term >= dst.Term {
			dst.Term = m.Term
			dst.Role = RoleFollower
			dst.LeaderID = m.From
			dst.electionTimer = 0
			dst.lastHeartbeat = e.Tick
		}
		if len(m.Entries) > 0 {
			for _, entry := range m.Entries {
				if int(entry.Index) <= len(dst.Log) {
					dst.Log[entry.Index-1] = entry
				} else {
					dst.Log = append(dst.Log, entry)
				}
			}
			ok, badIdx := dst.VerifyLogIntegrity()
			if !ok {
				e.stats.TamperDetections++
				e.recordEvent(SeverityCrypto, dst.ID, fmt.Sprintf("hash chain mismatch at #%d", badIdx))
			}
		}
		if m.LeaderCommit > dst.CommitIndex {
			lastIdx, _ := dst.LastLogInfo()
			if m.LeaderCommit < lastIdx {
				dst.CommitIndex = m.LeaderCommit
			} else {
				dst.CommitIndex = lastIdx
			}
		}
		lastIdx, _ := dst.LastLogInfo()
		e.send(dst, m.From, &Message{
			Type:       MsgAppendResp,
			Term:       dst.Term,
			Success:    true,
			MatchIndex: lastIdx,
		})

	case MsgAppendResp:
		if m.Term > dst.Term {
			dst.Term = m.Term
			dst.Role = RoleFollower
			return
		}
		if dst.Role == RoleLeader && m.Success {
			if m.MatchIndex > dst.matchIndex[m.From] {
				dst.matchIndex[m.From] = m.MatchIndex
				dst.nextIndex[m.From] = m.MatchIndex + 1
			}
			e.advanceRaftCommit(dst)
		}
	}
}

func (e *Engine) advanceRaftCommit(leader *Node) {
	lastIdx, _ := leader.LastLogInfo()
	for idx := leader.CommitIndex + 1; idx <= lastIdx; idx++ {
		count := 1
		for _, peerID := range e.nodeOrder {
			if peerID == leader.ID {
				continue
			}
			if leader.matchIndex[peerID] >= idx {
				count++
			}
		}
		if count >= e.quorum() && leader.Log[idx-1].Term == leader.Term {
			leader.CommitIndex = idx
			e.stats.CommandsCommitted++
			e.recordEvent(SeverityCommit, leader.ID, fmt.Sprintf("committed #%d %q (quorum %d/%d)", idx, leader.Log[idx-1].Command, count, len(e.nodeOrder)))
		}
	}
}

func (e *Engine) handlePaxos(dst *Node, m *Message) {
	switch m.Type {
	case MsgPrepare:
		if m.Ballot > dst.promisedBallot {
			dst.promisedBallot = m.Ballot
			dst.Term = m.Ballot
			dst.Role = RoleFollower
			dst.electionTimer = 0
			e.send(dst, m.From, &Message{Type: MsgPromise, Term: m.Ballot, Ballot: m.Ballot, Success: true})
		}
	case MsgPromise:
		if dst.Role == RoleCandidate && m.Ballot == dst.Term && m.Success {
			dst.promises[m.From] = true
			if len(dst.promises) >= e.quorum() {
				e.becomeLeader(dst)
			}
		}
	case MsgAccept:
		if m.Ballot >= dst.promisedBallot {
			dst.promisedBallot = m.Ballot
			dst.Term = m.Ballot
			dst.Role = RoleFollower
			dst.LeaderID = m.From
			dst.electionTimer = 0
			dst.lastHeartbeat = e.Tick
			if m.Command != "" {
				dst.acceptedBallot[m.Slot] = m.Ballot
				dst.acceptedValue[m.Slot] = m.Command
				dst.AppendCommand(m.Ballot, m.Command)
				e.send(dst, m.From, &Message{
					Type:    MsgAccepted,
					Term:    m.Ballot,
					Ballot:  m.Ballot,
					Slot:    m.Slot,
					Command: m.Command,
					Success: true,
				})
			}
			if m.LeaderCommit > dst.CommitIndex {
				dst.CommitIndex = m.LeaderCommit
			}
		}
	case MsgAccepted:
		if dst.Role == RoleLeader && m.Success && m.Slot > 0 {
			if dst.acceptCount[m.Slot] == nil {
				dst.acceptCount[m.Slot] = map[string]bool{dst.ID: true}
			}
			dst.acceptCount[m.Slot][m.From] = true
			if len(dst.acceptCount[m.Slot]) >= e.quorum() && m.Slot > dst.CommitIndex {
				dst.CommitIndex = m.Slot
				e.stats.CommandsCommitted++
				e.recordEvent(SeverityCommit, dst.ID, fmt.Sprintf("Paxos committed slot #%d %q", m.Slot, m.Command))
			}
		}
	}
}

func (e *Engine) updatePartitionCount() {
	groups := make(map[int]struct{})
	for _, g := range e.partitions {
		groups[g] = struct{}{}
	}
	if len(groups) <= 1 {
		e.stats.PartitionsActive = 0
	} else {
		e.stats.PartitionsActive = len(groups)
	}
}

func (e *Engine) recordEvent(sev EventSeverity, nodeID, msg string) {
	ev := Event{
		Tick:     e.Tick,
		Time:     time.Now(),
		Severity: sev,
		NodeID:   nodeID,
		Message:  msg,
	}
	e.events = append(e.events, ev)
	if len(e.events) > maxEvents {
		e.events = e.events[len(e.events)-maxEvents:]
	}
}

// Snapshot returns a thread-safe read-only snapshot of the cluster.
func (e *Engine) Snapshot() Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	nodes := make([]NodeSnapshot, 0, len(e.nodeOrder))
	for _, id := range e.nodeOrder {
		n := e.nodes[id]
		nodes = append(nodes, NodeSnapshot{
			ID:            n.ID,
			Fingerprint:   n.Identity.Fingerprint,
			Role:          n.Role,
			Alive:         n.Alive,
			Term:          n.Term,
			VotedFor:      n.VotedFor,
			CommitIndex:   n.CommitIndex,
			LogLen:        len(n.Log),
			MerkleRoot:    n.MerkleRoot(),
			PartitionID:   e.partitions[id],
			IntegrityOK:   n.integrityOK,
			LastHeartbeat: n.lastHeartbeat,
			LeaderID:      n.LeaderID,
			NextElection:  n.nextElection,
			VerifiedRPCs:  n.verifiedRPCs,
			RejectedRPCs:  n.rejectedRPCs,
			RecentLog:     n.RecentLogStrings(4),
		})
	}
	parts := make(map[string]int, len(e.partitions))
	for k, v := range e.partitions {
		parts[k] = v
	}
	events := make([]Event, len(e.events))
	copy(events, e.events)
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	return Snapshot{
		Protocol:   e.Protocol,
		Tick:       e.Tick,
		Stats:      e.stats,
		Nodes:      nodes,
		Partitions: parts,
		Events:     events,
		InFlight:   len(e.inFlight),
	}
}
