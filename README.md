# NARC

**Network and Access Runtime Control**

https://github.com/user-attachments/assets/b8c75c41-2d60-43b8-8892-f50398a107c8

NARC is an eBPF-powered Linux security daemon that catches supply-chain attacks before they exfiltrate your secrets. It watches sensitive files (SSH keys, cloud creds, `.env`, kubeconfig, wallet data), taints any process that reads them, and blocks suspicious network egress from tainted processes — all locally, with no cloud dependency.

```
                              ┌─────────────────────────────────┐
                              │         YOUR WORKSTATION        │
                              │                                 │
  ~/.ssh/id_ed25519  ─┐       │  ┌───────────┐                  │
  ~/.aws/credentials ─┼──▶ NARC │ WATCHLIST │                  │
  .env ───────────────┘   (eBPF) │ file_open │                  │
                              │  └─────┬─────┘                  │
                              │        │ read detected          │
                              │        ▼                        │
                              │  ┌───────────┐                  │
                              │  │  TAINTED  │                  │
                              │  │  PROCESS  │ ◀─── npm install│
                              │  └──┬────┬───┘      (malicious  │
                              │     │    │          dependency) │
                              │     │    │                      │
                              │     ▼    ▼                      │
                              │  fork() connect()               │
                              │     │    │                      │
                              │     ▼    ▼                      │
                              │  ┌───────────┐  ┌────────────┐  │
                              │  │  CHILD IS │  │   RULES    │  │
                              │  │  ALSO     │  │            │  │
                              │  │  TAINTED  │  │ ✓ allow    │──┼──▶ api.github.com
                              │  │ (implicit)│  │ ✗ deny     │──┼──✗ evil.example.com
                              │  └───────────┘  │ ? prompt   │  │
                              │                 └────────────┘  │
                              └─────────────────────────────────┘
```

## Why This Matters

A compromised `npm` package or `pip` dependency reads your `~/.aws/credentials` and `curl`s it to an attacker's server. This has happened — [axios via plain-crypto-js](https://socket.dev/blog/axios-npm-package-compromised), [litellm via PyPI](https://x.com/karpathy/status/2036487306585268612) — and traditional tools miss it because the read and the exfiltration happen in separate steps.

NARC connects those steps. It taints the process on read, follows forks and derived files, and intercepts the outbound connection. You get a prompt before anything leaves your machine.

## What It Does
Narc lets you define a watchlist for:
- **files**: examples: `~/.aws/config`, `~/**/wallet.dat`
- **network hostnames**: example: `api.openai.com:443`
- **executables**: example: `/usr/bin/curl`

Any time a file, network hostname, or executable in your watchlist is read, requested, or run, Narc logs the event in the audit history.  You can one-click create policies around these events to block requests or edit the ~/.config/narc/watchlist.yaml` directly.

Example `~/.config/narc/watchlist.yaml`:
*id is an optional field that narc will auto-generate if omitted. ids need to be globally unique*

```yaml
files:
    # watch access to anything in ~/.ssh
    - id: db6043af
      path: ~/.ssh/

    # deny reads from any executable to ~/.aws/credentials
    - id: 008ccf64
      path: ~/.aws/credentials
      rules:
        - id: 1
          executable: '*'
          decision: deny
          enabled: true

    # deny by default access to ~/.config/gcloud but allow the gcloud python CLI access
    - id: 3da7a644
      path: /home/victor/.config/gcloud/*
      rules:
        - id: 2
          executable: '*'
          decision: deny
        - id: 3
          executable: /home/victor/bin/google-cloud-sdk/platform/bundledpythonunix/bin/python3
          decision: allow
          no_taint: true

network:
    # block curl from making requests to github.com
    - id: 308981da
      destination: github.com:443
      rules:
        - id: e268d5b0
          executable: /usr/bin/curl
          decision: deny

    # watch requests to registry.npmjs.org from any process
    - id: 812ab543
      destination: registry.npmjs.org:443

executables:
    # Block nc from making any connections
    - id: bb8d8f78
      path: /usr/bin/nc
      rules:
        - id: 4b9a912e
          resource: '*'
          type: network
          decision: deny
          enabled: true

    # block /usr/bin/cat from reading /tmp/1.txt
    - id: 906778b8
      path: /usr/bin/cat
      rules:
        - id: 7833ce9a
          resource: /tmp/1.txt
          type: file
          decision: deny
          enabled: true
```


- **File monitoring** — eBPF LSM `file_open` hook watches sensitive file reads
- **Taint propagation & exemptions** — taints flow to child processes and files written by tainted processes; trusted file rules (`no_taint: true`) and one-click untainting let legitimate tools avoid or clear taint
- **Network gating** — eBPF LSM `socket_connect` hook intercepts public connections from tainted processes
- **Hostname-aware rules** — allow/deny/prompt policies per destination hostname
- **Local web UI** — live event stream, pending prompts, Taint Graph (live tainted processes, derived files, and one-click untaint / Allow & Trust controls), watchlist editing, and policy management
- **Zero trust, fully local** — daemon on `127.0.0.1`, all state on disk, token-authenticated UI

## Run

Start NARC in the foreground:

```bash
./narc start
```

On first run as a non-root user, NARC will request `sudo` once so it can apply the required Linux capabilities to the binary and restart itself. After that, the same binary should start without another privilege prompt. NARC will ask for a sudo password every time the binary is replaced or upgraded.

> **Security warning:** Running NARC with file capabilities (`cap_bpf,cap_perfmon,cap_sys_admin=ep`) under your login UID or from a user-writable directory is convenient for local testing, **not** a strong security boundary against same-UID supply-chain malware. See [Security Model & Hardened Deployment](#security-model--hardened-deployment) below for running NARC as an isolated root-owned `systemd` service.

Useful commands if narc is running in the background:

```bash
# Show current narc status, including the local admin UI URL and token
./narc status

# Show status without printing the #token=... fragment (safer for scripts/shared terminals)
./narc status --no-token

# Launch the local UI
./narc ui
```

The UI is served at `http://127.0.0.1:8844`. `narc status` and `narc ui` use a `#token=...` bootstrap URL, and the browser strips that fragment after load so the token only stays in memory for the session. The local auth token is stored at `~/.config/narc/auth_token` (or `<config-dir>/auth_token`). Treat `#token=...` URLs as sensitive secrets—anyone with the token can control NARC via the local API.

## Install

Install the binary into a root-owned, non-user-writable directory:

```bash
# install narc system-wide (recommended)
sudo install -o root -g root -m 0755 ./narc /usr/local/bin/narc
```

> **Warning:** Do **not** grant Linux file capabilities (`setcap`) to a binary placed in a user-writable directory (such as `~/bin/narc`). Any process running as your user can replace or tamper with files in user-writable directories, and keeping the daemon under the same UID allows same-UID malware to read `auth_token`, edit `config.yaml`/`watchlist.yaml`, or terminate the daemon.

## Security Model & Hardened Deployment

To defend against **same-UID supply-chain malware** (for example, a malicious `npm` or `pip` package running as your desktop user), NARC must be privilege-separated from your user account:

- **Do not rely on same-UID file capabilities** (`setcap`) or a user-writable `~/.config/narc` directory when defending against same-UID attackers. A same-UID process can read `~/.config/narc/auth_token`, modify `watchlist.yaml` or `config.yaml`, call the local API to pause enforcement, or send `SIGTERM`/`SIGKILL` to the daemon.
- **Run NARC as a root-owned `systemd` service** with a dedicated root-owned configuration/state directory (`0700` directory, `0600` files) and a root-owned binary (`/usr/local/bin/narc`, no file capabilities needed when started as root):

```bash
# 1. Install the binary as root
sudo install -o root -g root -m 0755 ./narc /usr/local/bin/narc

# 2. Create a dedicated root-owned config/state directory
sudo install -d -o root -g root -m 0700 /etc/narc
```

Create `/etc/systemd/system/narc.service`:

```ini
[Unit]
Description=NARC — Network and Access Runtime Control
After=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/narc start --config-dir /etc/narc
Restart=on-failure
RestartSec=3
ProtectSystem=full
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now narc.service

# Check status or retrieve the bootstrap URL as root
sudo /usr/local/bin/narc --config-dir /etc/narc status
```

With this layout, unprivileged user processes cannot read `/etc/narc/auth_token`, modify `/etc/narc/watchlist.yaml` or `/etc/narc/config.yaml`, signal the daemon, or attach to it.

## Configuration

By default, NARC stores its local state in `~/.config/narc/` (or the path passed to `--config-dir`, e.g. `/etc/narc` for hardened deployments) with restrictive permissions (`0700` directory, `0600` files):

- `auth_token`: local API/UI bearer token
- `config.yaml`: daemon settings
- `watchlist.yaml`: file and network watchlist entries
- `taint-state.json`: live and historical taint state plus derived watched files

The Watchlist supports wilcards and recursive globbing, so these are all valid:
- `~/.aws/credentials`
- `~/.azure/**` 
- `~/**/.env`

Note: The more recursive globs you have in the watchlist, the longer it takes for NARC to start.

## Architecture

The runtime is split into three pieces:

- eBPF programs enforce or observe file and network activity in-kernel.
- A Go daemon resolves process and hostname context, persists policy and taint state, and translates kernel events into operator-facing actions.
- An embedded static web app exposes prompts, events, settings, and policy management over a localhost-only API and WebSocket stream.

## Build Requirements

- Linux with kernel 5.10+.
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

## Development Notes

- `make build` runs `go generate ./internal/bpf/` before compiling.
- The generated BPF artifacts are checked into the repository.
- A pre-built `vmlinux.h` from the [libbpf/vmlinux.h](https://github.com/libbpf/vmlinux.h) project (kernel 6.19, x86) is checked in. CO-RE ensures the compiled BPF programs work across kernel versions with BTF support. To regenerate from your running kernel instead: `bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/bpf/vmlinux.h`.
- Static assets live in `web/static`.
