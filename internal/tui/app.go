package tui

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/birthdates/sigquorum/internal/sim"
	"github.com/birthdates/sigquorum/internal/store"
)

type tickMsg time.Time

type theme struct {
	name      string
	accent    lipgloss.Color
	leader    lipgloss.Color
	candidate lipgloss.Color
	follower  lipgloss.Color
	dead      lipgloss.Color
	crypto    lipgloss.Color
	fault     lipgloss.Color
	muted     lipgloss.Color
}

var themes = []theme{
	{
		name:      "cyber",
		accent:    lipgloss.Color("#38BDF8"),
		leader:    lipgloss.Color("#22C55E"),
		candidate: lipgloss.Color("#FACC15"),
		follower:  lipgloss.Color("#60A5FA"),
		dead:      lipgloss.Color("#EF4444"),
		crypto:    lipgloss.Color("#E879F9"),
		fault:     lipgloss.Color("#FB7185"),
		muted:     lipgloss.Color("#64748B"),
	},
	{
		name:      "amber",
		accent:    lipgloss.Color("#F59E0B"),
		leader:    lipgloss.Color("#10B981"),
		candidate: lipgloss.Color("#FBBF24"),
		follower:  lipgloss.Color("#93C5FD"),
		dead:      lipgloss.Color("#F43F5E"),
		crypto:    lipgloss.Color("#C084FC"),
		fault:     lipgloss.Color("#FB923C"),
		muted:     lipgloss.Color("#78716C"),
	},
	{
		name:      "emerald",
		accent:    lipgloss.Color("#34D399"),
		leader:    lipgloss.Color("#4ADE80"),
		candidate: lipgloss.Color("#FDE047"),
		follower:  lipgloss.Color("#38BDF8"),
		dead:      lipgloss.Color("#F87171"),
		crypto:    lipgloss.Color("#F472B6"),
		fault:     lipgloss.Color("#FCA5A5"),
		muted:     lipgloss.Color("#6B7280"),
	},
}

// Model is the Bubble Tea model for the sigquorum interactive dashboard.
type Model struct {
	engine       *sim.Engine
	selected     int
	paused       bool
	showHelp     bool
	themeIdx     int
	cmdCounter   int
	statusBanner string
	width        int
	height       int
	snapshotPath string
}

// New creates a new TUI model bound to the given simulation engine.
func New(engine *sim.Engine, themeName, snapshotPath string) Model {
	idx := 0
	for i, th := range themes {
		if strings.EqualFold(th.name, themeName) {
			idx = i
			break
		}
	}
	if snapshotPath == "" {
		snapshotPath = store.DefaultSnapshotPath()
	}
	return Model{
		engine:       engine,
		themeIdx:     idx,
		snapshotPath: snapshotPath,
		statusBanner: "Press ? for help | space pause | x kill/restart | p split-brain | f forge sig | m Raft/Paxos",
	}
}

func tickCmd() tea.Cmd {
	return tea.Tick(260*time.Millisecond, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m Model) Init() tea.Cmd {
	return tickCmd()
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if !m.paused {
			m.engine.Step()
		}
		return m, tickCmd()

	case tea.KeyMsg:
		ids := m.engine.NodeIDs()
		selectedID := ids[m.selected%len(ids)]

		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "?":
			m.showHelp = !m.showHelp
		case " ":
			m.paused = !m.paused
			if m.paused {
				m.statusBanner = "Simulation PAUSED (press '.' to step or space to resume)"
			} else {
				m.statusBanner = "Simulation RUNNING"
			}
		case ".":
			m.engine.Step()
			m.statusBanner = fmt.Sprintf("Stepped to tick %d", m.engine.Tick)
		case "j", "down":
			m.selected = (m.selected + 1) % len(ids)
		case "k", "up":
			m.selected = (m.selected - 1 + len(ids)) % len(ids)
		case "x":
			if err := m.engine.ToggleNode(selectedID); err != nil {
				m.statusBanner = err.Error()
			} else {
				m.statusBanner = fmt.Sprintf("Toggled node %s alive/dead", selectedID)
			}
		case "p":
			m.engine.PartitionSplit()
			m.statusBanner = "Injected split-brain network partition"
		case "i":
			if err := m.engine.IsolateNode(selectedID); err != nil {
				m.statusBanner = err.Error()
			} else {
				m.statusBanner = fmt.Sprintf("Isolated node %s", selectedID)
			}
		case "h":
			m.engine.HealPartitions()
			m.statusBanner = "Healed all network partitions"
		case "f":
			_ = m.engine.ForgeNextMessage(selectedID)
			m.statusBanner = fmt.Sprintf("Armed forged Ed25519 signature on %s", selectedID)
		case "r":
			if err := m.engine.ReplayLastMessage(selectedID); err != nil {
				m.statusBanner = err.Error()
			} else {
				m.statusBanner = fmt.Sprintf("Replayed last RPC to %s", selectedID)
			}
		case "t":
			if err := m.engine.TamperLogEntry(selectedID); err != nil {
				m.statusBanner = err.Error()
			} else {
				m.statusBanner = fmt.Sprintf("Tampered latest log entry on %s", selectedID)
			}
		case "c":
			m.cmdCounter++
			cmd := fmt.Sprintf("SET k%d=v%d", m.cmdCounter, m.cmdCounter)
			leader, err := m.engine.SubmitCommand(cmd)
			if err != nil {
				m.statusBanner = err.Error()
			} else {
				m.statusBanner = fmt.Sprintf("Submitted %q to leader %s", cmd, leader)
			}
		case "m":
			if m.engine.Protocol == sim.ProtocolRaft {
				m.engine.SetProtocol(sim.ProtocolPaxos)
				m.statusBanner = "Switched protocol to Multi-Paxos"
			} else {
				m.engine.SetProtocol(sim.ProtocolRaft)
				m.statusBanner = "Switched protocol to Raft"
			}
		case "v":
			on := m.engine.ToggleStrictCrypto()
			if on {
				m.statusBanner = "Strict Ed25519 verification ENABLED"
			} else {
				m.statusBanner = "Strict Ed25519 verification DISABLED"
			}
		case "u":
			if m.engine.Undo() {
				m.statusBanner = "Undid last topology change"
			} else {
				m.statusBanner = "Nothing to undo"
			}
		case "U":
			if m.engine.Redo() {
				m.statusBanner = "Redid topology change"
			} else {
				m.statusBanner = "Nothing to redo"
			}
		case "s":
			if err := store.SaveSnapshot(m.snapshotPath, m.engine.Snapshot()); err != nil {
				m.statusBanner = "Save failed: " + err.Error()
			} else {
				m.statusBanner = "Saved snapshot to " + m.snapshotPath
			}
		case "T":
			m.themeIdx = (m.themeIdx + 1) % len(themes)
			m.statusBanner = "Theme switched to " + themes[m.themeIdx].name
		}
	}
	return m, nil
}

func (m Model) View() string {
	th := themes[m.themeIdx]
	snap := m.engine.Snapshot()

	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(th.accent)
	mutedStyle := lipgloss.NewStyle().Foreground(th.muted)
	cryptoStyle := lipgloss.NewStyle().Foreground(th.crypto)
	faultStyle := lipgloss.NewStyle().Foreground(th.fault)
	boxStyle := lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(th.muted).Padding(0, 1)

	stateBadge := "RUNNING"
	if m.paused {
		stateBadge = "PAUSED"
	}
	verifyBadge := "ED25519:ON"
	if !m.engine.StrictCrypto() {
		verifyBadge = "ED25519:OFF"
	}

	header := fmt.Sprintf("%s  │  %s  │  tick=%d  │  %s  │  %s  │  theme=%s",
		titleStyle.Render("SIGQUORUM"),
		strings.ToUpper(string(snap.Protocol)),
		snap.Tick,
		stateBadge,
		cryptoStyle.Render(verifyBadge),
		th.name,
	)

	statsLine := fmt.Sprintf(
		"Verified: %d  │  SigReject: %d  │  ReplayBlock: %d  │  Tamper: %d  │  Committed: %d  │  Dropped: %d  │  InFlight: %d  │  Partitions: %d",
		snap.Stats.MessagesVerified,
		snap.Stats.SigRejections,
		snap.Stats.ReplayRejections,
		snap.Stats.TamperDetections,
		snap.Stats.CommandsCommitted,
		snap.Stats.MessagesDropped,
		snap.InFlight,
		snap.Stats.PartitionsActive,
	)

	var nodeRows []string
	for i, n := range snap.Nodes {
		cursor := " "
		if i == m.selected {
			cursor = "▸"
		}
		var roleColor lipgloss.Color
		switch n.Role {
		case sim.RoleLeader:
			roleColor = th.leader
		case sim.RoleCandidate:
			roleColor = th.candidate
		case sim.RoleDead:
			roleColor = th.dead
		default:
			roleColor = th.follower
		}
		roleTag := lipgloss.NewStyle().Bold(true).Foreground(roleColor).Render(fmt.Sprintf("%-9s", n.Role))
		integrity := lipgloss.NewStyle().Foreground(th.leader).Render("CHAIN:OK")
		if !n.IntegrityOK {
			integrity = faultStyle.Render("TAMPERED")
		}
		part := fmt.Sprintf("P%d", n.PartitionID)
		line := fmt.Sprintf("%s %-3s %s  key=%s  t=%-2d  commit=%-2d  log=%-2d  merkle=%s  %s  %s  ok=%d/rej=%d",
			cursor, n.ID, roleTag, n.Fingerprint, n.Term, n.CommitIndex, n.LogLen, n.MerkleRoot, part, integrity, n.VerifiedRPCs, n.RejectedRPCs)
		nodeRows = append(nodeRows, line)
	}

	nodesPanel := boxStyle.Render(titleStyle.Render("Cluster Topology & Crypto State") + "\n" + strings.Join(nodeRows, "\n"))

	var evLines []string
	start := len(snap.Events) - 10
	if start < 0 {
		start = 0
	}
	for _, ev := range snap.Events[start:] {
		sevStyle := mutedStyle
		switch ev.Severity {
		case sim.SeverityCommit:
			sevStyle = lipgloss.NewStyle().Foreground(th.leader)
		case sim.SeverityCrypto:
			sevStyle = cryptoStyle
		case sim.SeverityFault:
			sevStyle = faultStyle
		case sim.SeverityWarn:
			sevStyle = lipgloss.NewStyle().Foreground(th.candidate)
		}
		evLines = append(evLines, fmt.Sprintf("[t=%03d] %s %-8s %s", ev.Tick, sevStyle.Render(fmt.Sprintf("%-6s", ev.Severity)), ev.NodeID, ev.Message))
	}
	eventsPanel := boxStyle.Render(titleStyle.Render("Audit & Security Log") + "\n" + strings.Join(evLines, "\n"))

	footer := mutedStyle.Render(m.statusBanner)

	if m.showHelp {
		help := boxStyle.Copy().BorderForeground(th.accent).Render(
			titleStyle.Render("Keyboard Shortcuts") + "\n" +
				"  space     pause / resume           .       step 1 tick\n" +
				"  j / k     select node              x       kill / restart node\n" +
				"  p         split-brain partition    i       isolate selected node\n" +
				"  h         heal all partitions      c       submit client write\n" +
				"  f         forge Ed25519 signature  r       replay last RPC\n" +
				"  t         tamper latest log entry  v       toggle Ed25519 verify\n" +
				"  m         switch Raft / Paxos      u / U   undo / redo topology\n" +
				"  s         save snapshot JSON       T       cycle theme\n" +
				"  ?         toggle this help         q       quit",
		)
		return strings.Join([]string{header, statsLine, help, footer}, "\n")
	}

	return strings.Join([]string{header, statsLine, nodesPanel, eventsPanel, footer}, "\n")
}
