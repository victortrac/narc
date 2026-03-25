# Auditor

Auditor is a local-first Linux security tool that uses eBPF to watch sensitive file access, preserve execution context, and stop suspicious outbound network activity before it leaves your machine.

It is built for developer workstations that routinely hold high-value material such as SSH keys, cloud credentials, `.env` files, kubeconfig, shell history, Docker auth, and wallet data. When an unknown process touches sensitive material, Auditor does not just log the read and move on. It keeps following that process lineage, tracks derived files, and applies that context to later network egress.

## Why Auditor Is Valuable

- Secrets rarely leak in a single step. Auditor watches the full chain: read, child process, derived file, outbound connect.
- It turns workstation compromise from a silent event into a visible, reviewable decision point.
- It keeps policy local. The daemon binds to `127.0.0.1`, stores decisions on disk, and exposes a local authenticated UI.
- It is practical for day-to-day development. Policies are hostname-aware for network destinations, the watchlist is editable in-app, and the UI keeps live events visible while you work.

## Current Release Scope

The code in this repository currently provides:

- Sensitive file monitoring through an eBPF LSM `file_open` hook.
- Taint propagation for watched-file reads, tainted child processes, and files created by tainted processes.
- Public network monitoring for tainted processes through an eBPF LSM `socket_connect` hook.
- Hostname-backed network policies and network watchlist entries.
- A local web UI with:
  - pending prompts
  - a persistent live-events pane
  - searchable event history
  - taint state panels
  - watchlist editing
  - policy CRUD with inline undo for delete
- Persistent local state in `~/.config/auditor/` for auth, watchlist, policies, config, and taint state.

## Requirements

- Linux with kernel 5.7+.
- BPF LSM enabled: `CONFIG_BPF_LSM=y` and `bpf` present in the active LSM list.
- BTF available at `/sys/kernel/btf/vmlinux`.
- Go 1.22+.
- `clang` and `llvm` (only needed for `go generate`; pre-built BPF artifacts are checked in).
- `setcap`/`getcap` available for the capability bootstrap flow.

## Build

Build the daemon and embedded UI:

```bash
make build
```

Run the test suite:

```bash
go test ./...
```

## Run

Start Auditor in the foreground:

```bash
./auditor start
```

On first run, Auditor will request `sudo` once so it can apply the required Linux capabilities to the binary and restart itself. After that, the same binary should start without another privilege prompt.

Useful commands:

```bash
./auditor status
./auditor ui
```

The UI is served at `http://127.0.0.1:8844`. `auditor status` and `auditor ui` use a `#token=...` bootstrap URL, and the browser strips that fragment after load so the token only stays in memory for the session. The local auth token is stored at `~/.config/auditor/auth_token`.

## Install

To copy the binary into `/usr/local/bin` manually:

```bash
sudo install -m 755 ./auditor /usr/local/bin/auditor
```

## Configuration

Auditor stores its local state in `~/.config/auditor/`:

- `auth_token`: local API/UI bearer token
- `config.json`: daemon settings
- `watchlist.toml`: file and network watchlist entries
- `taint-state.json`: live and historical taint state plus derived watched files

## Architecture

The runtime is split into three pieces:

- eBPF programs enforce or observe file and network activity in-kernel.
- A Go daemon resolves process and hostname context, persists policy and taint state, and translates kernel events into operator-facing actions.
- An embedded static web app exposes prompts, events, settings, and policy management over a localhost-only API and WebSocket stream.

## Development Notes

- `make build` runs `go generate ./internal/bpf/` before compiling.
- The generated BPF artifacts are checked into the repository.
- A pre-built `vmlinux.h` from the [libbpf/vmlinux.h](https://github.com/libbpf/vmlinux.h) project (kernel 6.19, x86) is checked in. CO-RE ensures the compiled BPF programs work across kernel versions with BTF support. To regenerate from your running kernel instead: `bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/bpf/vmlinux.h`.
- Static assets live in `web/static`.

