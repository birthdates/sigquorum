package sim

import (
	"testing"
)

func TestRaftElectionAndCommit(t *testing.T) {
	e, err := NewEngine(ProtocolRaft, 5, 42)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	e.RunTicks(20)
	leader, err := e.SubmitCommand("SET x=1")
	if err != nil {
		t.Fatalf("expected elected leader, got error: %v", err)
	}
	if leader == "" {
		t.Fatal("expected non-empty leader ID")
	}
	e.RunTicks(10)
	snap := e.Snapshot()
	if snap.Stats.CommandsCommitted == 0 {
		t.Fatal("expected at least one committed command")
	}
	if snap.Stats.MessagesVerified == 0 {
		t.Fatal("expected verified Ed25519 RPCs")
	}
}

func TestPaxosElectionAndCommit(t *testing.T) {
	e, err := NewEngine(ProtocolPaxos, 5, 7)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	e.RunTicks(40)
	if _, err := e.SubmitCommand("PAXOS a=1"); err != nil {
		t.Fatalf("expected Paxos leader, got error: %v", err)
	}
	e.RunTicks(12)
	if e.Snapshot().Stats.CommandsCommitted == 0 {
		t.Fatal("expected Paxos commit")
	}
}

func TestPartitionKillUndoRedoAndCryptoFaults(t *testing.T) {
	e, err := NewEngine(ProtocolRaft, 5, 99)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	e.RunTicks(18)
	_, _ = e.SubmitCommand("SET vault=ok")
	e.RunTicks(8)

	// Kill + Undo + Redo
	if err := e.KillNode("n1"); err != nil {
		t.Fatal(err)
	}
	if !e.Undo() {
		t.Fatal("expected undo to succeed")
	}
	if !e.Redo() {
		t.Fatal("expected redo to succeed")
	}

	// Partition & Heal
	e.PartitionSplit()
	if e.Snapshot().Stats.PartitionsActive == 0 {
		t.Fatal("expected active partitions")
	}
	e.HealPartitions()
	if e.Snapshot().Stats.PartitionsActive != 0 {
		t.Fatal("expected partitions healed")
	}

	// Forged signature & replay & tamper
	_ = e.ForgeNextMessage("n2")
	e.RunTicks(8)
	_ = e.ReplayLastMessage("n3")
	e.RunTicks(6)
	_ = e.TamperLogEntry("n4")

	snap := e.Snapshot()
	if snap.Stats.TamperDetections == 0 {
		t.Fatal("expected tamper detection counter > 0")
	}
}

func BenchmarkRaftTick(b *testing.B) {
	e, _ := NewEngine(ProtocolRaft, 5, 42)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.Step()
	}
}
