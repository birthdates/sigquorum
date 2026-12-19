package scenarios

import (
	"fmt"

	"github.com/birthdates/sigquorum/internal/sim"
)

// Scenario is a pluggable fault-injection script that runs against an Engine.
type Scenario struct {
	Name        string
	Description string
	Run         func(e *sim.Engine) error
}

// Builtin returns all bundled consensus and security scenarios.
func Builtin() []Scenario {
	return []Scenario{
		{
			Name:        "split-brain",
			Description: "Elect leader, submit writes, inject a split-brain network partition, then heal.",
			Run: func(e *sim.Engine) error {
				e.RunTicks(16)
				_, _ = e.SubmitCommand("SET vault=alpha")
				e.RunTicks(8)
				e.PartitionSplit()
				e.RunTicks(14)
				e.HealPartitions()
				e.RunTicks(12)
				return nil
			},
		},
		{
			Name:        "byzantine-forgery",
			Description: "Inject a forged Ed25519 signature, a replayed RPC, and a tampered log entry.",
			Run: func(e *sim.Engine) error {
				e.RunTicks(16)
				_, _ = e.SubmitCommand("TRANSFER 50 alice->bob")
				e.RunTicks(8)
				ids := e.NodeIDs()
				_ = e.ForgeNextMessage(ids[0])
				e.RunTicks(6)
				_ = e.ReplayLastMessage(ids[1])
				e.RunTicks(6)
				_ = e.TamperLogEntry(ids[2%len(ids)])
				e.RunTicks(6)
				return nil
			},
		},
		{
			Name:        "rolling-restart",
			Description: "Crash and restart nodes sequentially while committing replicated writes.",
			Run: func(e *sim.Engine) error {
				e.RunTicks(16)
				for i, id := range e.NodeIDs() {
					_, _ = e.SubmitCommand(fmt.Sprintf("TX step=%d", i+1))
					_ = e.KillNode(id)
					e.RunTicks(8)
					_ = e.RestartNode(id)
					e.RunTicks(6)
				}
				return nil
			},
		},
		{
			Name:        "paxos-duel",
			Description: "Switch to Multi-Paxos, commit proposals, isolate a node, and heal.",
			Run: func(e *sim.Engine) error {
				e.SetProtocol(sim.ProtocolPaxos)
				e.RunTicks(18)
				_, _ = e.SubmitCommand("PAXOS key=v1")
				e.RunTicks(8)
				ids := e.NodeIDs()
				_ = e.IsolateNode(ids[0])
				_, _ = e.SubmitCommand("PAXOS key=v2")
				e.RunTicks(12)
				e.HealPartitions()
				e.RunTicks(10)
				return nil
			},
		},
	}
}

// Find looks up a built-in scenario by name.
func Find(name string) (Scenario, bool) {
	for _, s := range Builtin() {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}
