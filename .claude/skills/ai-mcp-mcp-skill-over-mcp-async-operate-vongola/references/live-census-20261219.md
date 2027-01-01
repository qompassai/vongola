# Vongola — live census of record, 2026-12-19 (GQ-05 refresh)

Every load-bearing fact in SKILL.md traces to one of these
artefacts, read live in the refresh act: primo artefacts via
read-only commands over `~/workspace/bin/primo-ssh` (cat, ls,
rg, git log/status — no service was started, stopped, or
restarted; vongola is production serving), and hatch records
for the Oracle box, which was not probed directly. Nothing
here comes from the pre-refresh skill.

## Artefacts read

1. **primo `/opt/vongola/` layout**
   - `bin/vongola-mcp` (Dec 15 23:00, sha256
     `7410235977dd052971d7a3d5b33d5d98c03fa5527ef0e21fae9f2d1fdc982f4a`)
     plus predecessors `.bak-20261213-refresh`,
     `.bak-20261215-pre-name-convention`, `.bak-20261215-xdg`.
     `config/` is empty; `tools/` is empty. **No gateway
     daemon binary under `/opt/vongola`** — the primo daemon
     lives elsewhere (item 4).
   - The binary was NOT invoked with `--version` or any flag:
     estate binaries of this class ignore unknown args and
     serve stdio. Version authority is the specs pair + tree.

2. **primo `/opt/vongola/specs/agent-card.json`**
   - `name`: Vongola; `version`: `0.2.0`; provider Qompass AI.
   - Invocation: command `/opt/vongola/bin/vongola-mcp`, args
     [], transport stdio, implementation rmcp, protocolEra
     2026-07-28, registryName `ai.qompass/vongola`;
     generatedFrom gunsmith 0.7.0, 2026-12-15, sourceCommit
     `2271b96`.
   - Tools (5, exactly): `cert_status`, `log_counters`,
     `routes_list`, `tls_stats`, `upstream_health`.
   - Card prose: "Five read-only tools over a running vongola
     daemon … no tool changes anything … Vongola does not
     expose an A2A endpoint."

3. **primo `/opt/vongola/specs/server.json`**
   - `name`: `ai.qompass/vongola`, top-level `version`:
     `0.2.0`, packages[0] `vongola-mcp` version `0.2.0`,
     transport stdio; generated-from gunsmith 0.7.0,
     2026-12-15, sourceCommit `2271b96`. **The 0.1.1 reading
     the old skill taught as live drift is gone.**

4. **primo daemon state (staging)**
   - Daemon binary: primo `~/.local/bin/vongola` (Dec 7,
     sha256 `e7408a859e6623181bb63687816c2826cda21403a6333ce488cfec61a49a3b22`)
     — predates both the box WASM-gzip patch and the XFF cure.
   - Unit file primo `~/.config/systemd/user/vongola-staging.service`:
     "Vongola staging gateway (live subject for vongola-mcp)",
     `ExecStart=%h/.local/bin/vongola serve --config
     %h/.config/vongola/staging.yaml`,
     `EnvironmentFile=%h/.config/vongola/staging.env`.
     `systemctl --user is-enabled` → enabled; `is-active` →
     active (read-only queries only).
   - Config primo `~/.config/vongola/staging.yaml` (a second
     copy `vongola.yaml`, Dec 15, sits beside it): node
     `staging-node`, profile hosting, admin listener
     `127.0.0.1:19092`, http `127.0.0.1:18080`, https
     `127.0.0.1:18443`, one route `staging.local` with
     `self_signed_fallback: true`, `admin_token_env:
     VONGOLA_STAGING_OPERATOR_TOKEN`. This is a loopback
     staging gateway, not the production edge.

5. **primo mirror `~/.GH/Qompass/vongola`**
   - Checked out on branch `pax/vongola-apps-20261209`, HEAD
     `2271b96` ("chore(agents): adopt .agents/.claude
     conventions", 2026-12-13) — the sourceCommit both specs
     cite. Working tree dirty: `server.json` and
     `.well-known/agent-card.json` modified (the uncommitted
     gunsmith regeneration; the working-tree copies match
     the /opt specs pair exactly).
   - Local `main` is at `1daaee0` and `origin/main` at
     `bf1f13c` — neither is the checked-out HEAD, and neither
     is the specs' sourceCommit. No `pax/xff-attribution-*`
     branch exists in the mirror (local or remote).
   - `server.json` in the working tree reads 0.2.0 (item 3's
     twin). Crate versions: `crates/vongola` 0.2.0,
     `crates/vongola-mcp` 0.2.0, `crates/vongola-ech` 0.1.0.
     Workspace members: vongola, vongola-ech, vongola-mcp —
     vongola-ech is a member with its own version (the D-302
     publish note is satisfied in the tree); default member
     is vongola alone; workspace edition 2024.
   - `crates/vongola-mcp/src/tools.rs`: the complete tool
     table is the same five tools; "There are no mutating
     tools, and none can be added without changing this
     table." `main.rs`: `vongola-mcp [--config PATH]`,
     default config `./vongola.yaml`. `daemon.rs`: the only
     data path is HTTP GETs against the daemon's admin
     listener (`/api/state`, `/metrics`), endpoint resolved
     from the daemon's own config file on every call, admin
     address must be loopback, token read from the env var
     the config names; an unreadable daemon yields the
     structured error code `daemon.unavailable`, never a
     remembered or invented value.
   - `crates/vongola-mcp/src/app.rs` + mirror log `61d2cec`:
     the server also serves ONE MCP Apps resource,
     `ui://vongola/edge-status` (SEP-1865), rendered at read
     time from live daemon data, linked from a backing tool
     via `_meta.ui.resourceUri`. The agent card does not
     list this surface.
   - `crates/vongola/src/static_site.rs` (mirror HEAD):
     `is_textual()` admits `text/*`, `application/json`,
     `application/xml`, `image/svg+xml` for gzip —
     **`application/wasm` is NOT in the set**. The WASM-gzip
     cure does not exist in this lineage (item 7).
   - README: "Vongola is Qompass AI's reverse proxy and web
     server — a clean-room rewrite on Pingora 0.9.0. It hosts
     qompass.ai"; TLS 1.3 only with ML-KEM hybrid,
     live-negotiated `X25519MLKEM768`; system OpenSSL ≥ 3.5;
     never a Tor exit node, enforced in config validation;
     proxy chains fail closed.

6. **Caller wiring on primo (checked 2026-12-19)**
   - Diver: primo `~/.config/nvim/lua/ai/mcp/declared_servers.lua`
     carries `name = 'vongola'`, `command =
     '/home/phaedrus/.local/bin/vongola-mcp'`, enabled.
   - Rose: primo `~/.config/rose/mcpservers.json5` carries a
     `vongola` entry with the same command.
   - Both wire primo `~/.local/bin/vongola-mcp` (Nov 15,
     sha256 `01854c1dce4a0a5139d4a11f5b8c7d0143a1146c1419b5ef047ac499b27f9a9b`)
     — NOT the /opt install of record (Dec 15). The old
     skill's "not wired in diver or rose (checked
     2026-11-03)" is stale on both halves.
   - **Superseded (2026-12-22):** the wiring state above is
     the census of its date. On 2026-12-22 diver and rose
     were repointed to `/opt/vongola/bin/vongola-mcp` and
     the `~/.local/bin/vongola-mcp` shadow was removed
     under a sealed supersession (hatch
     `~/workspace/config-tooling-item9-repoint-20261222/RECORD.md`).
     Current wiring of record lives in SKILL.md.

7. **Production daemon — the Oracle box (hatch records, box
   not probed in this act)**
   - The production vongola daemon runs on the Oracle box
     and serves qompass.ai: hatch `~/memory/2026-12-17.md`
     (built-in Let's Encrypt client, live certs for
     qompass.ai + keys.qompass.ai, config
     `/etc/vongola/vongola.yaml`, ACME store
     `/var/lib/vongola/acme/`) and hatch
     `~/workspace/bunker-front-broadside-20261218/RECORD.md`
     (bunker.qompass.ai routes fronted through it; Broadside
     deployed at it 2026-12-18; live probes qompass.ai 200).
     Caddy has been stopped since October — Broadside's
     shipped wiring assumed Caddy logs and had to be adapted
     to vongola's. Any Caddy-era claim about the edge is
     stale by definition.
   - WASM-gzip cure (2026-12-09/10, hatch
     `~/memory/2026-12-10.md`): `is_textual` renamed
     `is_compressible` with `application/wasm` added, +29/−4
     in `crates/vongola/src/static_site.rs`, regression test,
     nix rebuild 134/134, committed LOCALLY on box main as
     `217ce40` (no push), installed on the box (binary sha256
     `f67cbff3…` at install); WASM wire size 1,625,055 B,
     down from 4,380,676 B. The primo mirror still lacks it
     (item 5) — named divergence, porting is a separate act.
   - XFF cure (2026-12-18, bunker record): branch
     `pax/xff-attribution-20261218`, commit `b93655a`, in box
     worktree `~/vongola-xff`; deployed as box
     `/usr/local/bin/vongola` sha256 `52a7f714…`. Its push
     and a release tag (e.g. `v0.1.1-pq1`) are Owner acts,
     still pending; the branch is absent from the primo
     mirror (item 5).

8. **Pending Owner items (hatch `~/MEMORY.md` + topics)**
   - CORS design: pending Matt's ruling, nothing added
     meanwhile. Design of record (hatch
     `~/memory/topics/infrastructure-and-accounts.md`
     §"Vongola CORS + PQ"; research hatch
     `~/workspace/vongola-cors-research-20261211/RESEARCH.md`):
     per-route opt-in `cors:` block, silent by default,
     credentials+wildcard rejected at config validation, no
     origin-reflection/regex/null/private-network knobs;
     atlas main route carries no CORS, a sibling route
     scoped to the six interop artifacts carries `origins:
     any`, GET/HEAD only.
   - XFF push + release tag (item 7).
   - Mirror disposition: which branch/dirty-file state the
     next /opt refresh or release builds from is not stated
     in any record read (L13 EVALUATE, still open).
