package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/birthdates/sigquorum/internal/scenarios"
	"github.com/birthdates/sigquorum/internal/sim"
	"github.com/birthdates/sigquorum/internal/store"
	"github.com/birthdates/sigquorum/internal/tui"
)

var version = "v0.1.0"

func main() {
	protocolFlag := flag.String("protocol", "raft", "consensus protocol: raft or paxos")
	nodesFlag := flag.Int("nodes", 5, "number of cluster nodes (3-9)")
	seedFlag := flag.Int64("seed", 42, "deterministic RNG seed")
	scenarioFlag := flag.String("scenario", "", "run a built-in scenario (split-brain, byzantine-forgery, rolling-restart, paxos-duel)")
	headlessFlag := flag.Bool("headless", false, "run without interactive TUI and print summary")
	ticksFlag := flag.Int("ticks", 40, "number of ticks to run in headless mode")
	themeFlag := flag.String("theme", "cyber", "TUI color theme: cyber, amber, emerald")
	snapshotFlag := flag.String("snapshot", "", "path for saving JSON snapshots (default ~/.sigquorum/snapshot.json)")
	versionFlag := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("sigquorum %s\n", version)
		return
	}

	proto := sim.ProtocolKind(strings.ToLower(*protocolFlag))
	if proto != sim.ProtocolRaft && proto != sim.ProtocolPaxos {
		fmt.Fprintf(os.Stderr, "error: unsupported protocol %q (use 'raft' or 'paxos')\n", *protocolFlag)
		os.Exit(1)
	}

	engine, err := sim.NewEngine(proto, *nodesFlag, *seedFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: failed to initialize simulator: %v\n", err)
		os.Exit(1)
	}

	if *scenarioFlag != "" {
		sc, ok := scenarios.Find(*scenarioFlag)
		if !ok {
			fmt.Fprintf(os.Stderr, "error: unknown scenario %q\n", *scenarioFlag)
			os.Exit(1)
		}
		if err := sc.Run(engine); err != nil {
			fmt.Fprintf(os.Stderr, "error: scenario %s failed: %v\n", sc.Name, err)
			os.Exit(1)
		}
	} else {
		// Preload a live cluster with an elected leader and initial signed commits.
		engine.RunTicks(16)
		_, _ = engine.SubmitCommand("INIT cluster=sigquorum")
		engine.RunTicks(6)
		_, _ = engine.SubmitCommand("POLICY ed25519=strict")
		engine.RunTicks(4)
	}

	if *headlessFlag {
		if *scenarioFlag == "" {
			engine.RunTicks(*ticksFlag)
		}
		snap := engine.Snapshot()
		fmt.Printf("sigquorum %s | protocol=%s | tick=%d\n", version, snap.Protocol, snap.Tick)
		fmt.Printf("verified=%d sig_reject=%d replay_block=%d tamper=%d committed=%d dropped=%d\n",
			snap.Stats.MessagesVerified, snap.Stats.SigRejections, snap.Stats.ReplayRejections,
			snap.Stats.TamperDetections, snap.Stats.CommandsCommitted, snap.Stats.MessagesDropped)
		for _, n := range snap.Nodes {
			fmt.Printf("  %s %-9s key=%s term=%d commit=%d log=%d merkle=%s P%d integrity=%t\n",
				n.ID, n.Role, n.Fingerprint, n.Term, n.CommitIndex, n.LogLen, n.MerkleRoot, n.PartitionID, n.IntegrityOK)
		}
		if *snapshotFlag != "" {
			if err := store.SaveSnapshot(*snapshotFlag, snap); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("saved snapshot to %s\n", *snapshotFlag)
		}
		return
	}

	model := tui.New(engine, *themeFlag, *snapshotFlag)
	p := tea.NewProgram(model, tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: TUI exited with error: %v\n", err)
		os.Exit(1)
	}
}
