# sigquorum

[![CI](https://github.com/birthdates/sigquorum/actions/workflows/ci.yml/badge.svg)](https://github.com/birthdates/sigquorum/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](https://go.dev/)

**sigquorum** is an interactive **Raft & Multi-Paxos** consensus simulator written in Go with **cryptographic authentication and security** built directly into every RPC and log entry. Kill nodes, inject split-brain network partitions, forge Ed25519 signatures, replay captured RPCs, and tamper with hash-chained logs—all from a live terminal dashboard.

```text
sigquorum v0.1.0 | protocol=raft | tick=42
verified=103 sig_reject=1 replay_block=1 tamper=1 committed=1 dropped=0
  n1 FOLLOWER  key=22947f64 term=1 commit=1 log=1 merkle=f0d3916e P0 integrity=true
  n2 FOLLOWER  key=58307b1f term=1 commit=1 log=1 merkle=f0d3916e P0 integrity=true
  n3 FOLLOWER  key=117a7258 term=1 commit=1 log=1 merkle=f0d3916e P0 integrity=false
  n4 LEADER    key=5e2de551 term=1 commit=1 log=1 merkle=f0d3916e P0 integrity=true
  n5 FOLLOWER  key=f21fba21 term=1 commit=1 log=1 merkle=f0d3916e P0 integrity=true
```

## Why I built this

Most consensus visualizers assume a friendly network where every `AppendEntries` or `Accept` arrives honestly. In real distributed systems—and security-sensitive control planes—you need to understand both **crash/partition faults** and **cryptographic integrity**: how nodes authenticate peers with Ed25519, reject replayed nonces, and detect tampered replicated logs using SHA-256 hash chains and Merkle roots.

## Features

| Area | Capability |
| :--- | :--- |
| **Dual Consensus Engines** | Switch live between **Raft** (`RequestVote` / `AppendEntries`) and **Multi-Paxos** (`Prepare` / `Promise` / `Accept` / `Accepted`) with `m`. |
| **Ed25519 RPC Auth** | Every node generates an Ed25519 keypair; all RPCs are deterministically canonicalized, signed, and verified on receipt. |
| **Replay Protection** | Per-sender monotonic nonce tracking rejects replayed RPC envelopes in real time. |
| **Log Integrity** | Every committed entry is chained with SHA-256 (`prevHash` → `hash`) and summarized with a live binary **Merkle root**. |
| **Fault Injection** | Crash/restart nodes, inject split-brain network partitions, isolate single nodes, forge signatures, replay RPCs, and tamper log entries. |
| **Undo / Redo & Snapshots** | Undo/redo topology changes (`u` / `U`) and persist cluster snapshots as JSON (`s` → `~/.sigquorum/snapshot.json`). |
| **Built-in Scenarios** | Run `split-brain`, `byzantine-forgery`, `rolling-restart`, or `paxos-duel` in interactive or `--headless` mode. |
| **Interactive TUI** | Bubble Tea + Lipgloss dashboard with 3 color themes (`cyber`, `amber`, `emerald`), live event log, and `?` help overlay. |

## Quick Start

```bash
# Run the live interactive TUI (preloaded 5-node Raft cluster)
make run

# Run a headless security fault-injection demo
make demo

# Run tests and race detector
make test

# Run reproducible benchmarks
make bench
```

Or directly with `go run`:

```bash
go run ./cmd/sigquorum --protocol paxos --nodes 5 --theme emerald
go run ./cmd/sigquorum --headless --scenario split-brain
go run ./cmd/sigquorum --headless --scenario byzantine-forgery --snapshot demo.snapshot.json
```

## Keyboard Shortcuts

| Key | Action | Key | Action |
| :--- | :--- | :--- | :--- |
| `space` | Pause / resume simulation | `.` | Step 1 tick |
| `j` / `k` (or `↑`/`↓`) | Select node | `x` | Kill / restart selected node |
| `p` | Inject split-brain partition | `i` | Isolate selected node |
| `h` | Heal all partitions | `c` | Submit client write command |
| `f` | Forge Ed25519 signature | `r` | Replay last RPC to node |
| `t` | Tamper latest log entry | `v` | Toggle strict Ed25519 verify |
| `m` | Switch Raft ↔ Multi-Paxos | `u` / `U` | Undo / redo topology change |
| `s` | Save JSON snapshot | `T` | Cycle color theme |
| `?` | Toggle help overlay | `q` | Quit |

## Benchmarks

Measured on Apple M1 (`darwin/arm64`) using `go test -bench=. -benchmem ./...`:

| Benchmark | Iterations | Latency | Memory | Allocations |
| :--- | ---: | ---: | ---: | ---: |
| `BenchmarkEd25519SignVerify-8` | 18,162 | `63.66 µs/op` | `0 B/op` | `0 allocs/op` |
| `BenchmarkRaftTick-8` | 6,507 | `175.43 µs/op` | `2,508 B/op` | `24 allocs/op` |

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) for full terms.
