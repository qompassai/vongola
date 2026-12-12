# Capability doc — vongola

- **Server:** vongola-mcp 0.2.0 (`ai.qompass/vongola`)
- **Implementation:** rmcp
- **Protocol era:** 2026-07-28
- **Transport:** stdio
- **Surface of record:**
  - The installed server at `/opt/vongola/bin/vongola-mcp` (gunsmith specs generated from source commit `5f49f37`)
  - This repo's source at the installed lineage (see the divergence note in §6)
- **Probe basis:** LIVE probe of the installed server, 2026-12-11 — `server/discover`, `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`, `ping`, `tools/call` for all five tools, and `resources/read` of the board resource
- **Evidence rule:** every claim below traces to that live probe or to source in this tree — file named where it matters.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.
- **Domain:**
  - Read-only operator instrumentation for a running vongola daemon (the estate's TLS gateway / reverse proxy)
  - Five read-only, argument-free tools over the daemon's loopback admin surfaces (`/api/state`, `/metrics`): routes, certificates, TLS statistics, upstream health, and log counters
  - No tool changes anything — there is no write surface at all

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — vongola

    - **Server:** vongola-mcp 0.2.0 (`ai.qompass/vongola`)
    - **Implementation:** rmcp
    - **Protocol era:** 2026-07-28
    - **Transport:** stdio
    - **Surface of record:** the installed server at `/opt/vongola/bin/vongola-mcp` (probe date 2026-12-11)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Use vongola only for the live status of a running vongola TLS gateway — routes, certificates, TLS handshakes, upstream health, log counters: call the one tool that matches the question; no tool changes anything.\n…\nroutes_list also links the edge-status dashboard (ui://vongola/edge-status), which renders the same five datasets; prefer the plain tools when you need values, not a view."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as vongola enters it):
    ```json
    "resources": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** declared `{}`
    - **Recommended:** keep `{}`
    - **Why:** `list_resources` returns exactly one resource and `read_resource` renders it from live state; no `subscribe` (no update notifications exist) and no `listChanged` (the list is static per build).
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one tool's row, and the profile it comes from):
    ```markdown
    | cert_status | T | unset → T (default) → F | T | F | Per-SNI certificate expiry read over /api/state. |
    ```
    ```json
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "edge" },
          "argument": { "name": "note", "value": "cer" } } }

    ← { "result": { "completion": {
          "values": ["cert_status"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as vongola's doc states it):
    ```markdown
    - **Verdict: none.** Live probes return `prompts: []` and `resourceTemplates: []`, the single resource is a fixed URI with no template variables, and every tool is argument-free — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration):
    ```json
    "outputSchema": { "type": "object", "properties": { "count": { "type": "integer" }, "routes": { "type": "array" } }, "required": ["count", "routes"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. `instructions` carries no rules.**
      - The current string is a 114-char description on one line: no call/skip pairing, no failure behaviour, no launch requirement.
      - Fix: set the §1 string in `get_info` (the `INSTRUCTIONS` const in `crates/vongola-mcp/src/server.rs`). One string, no surface change.
    ```

---

## 1. Instructions

- **Current state: present, but description-only.**
  - A live `server/discover` against the installed server returns an `instructions` string of 114 chars on one line:
    - "Read-only view of a running vongola daemon (routes, certificates, TLS, upstreams, logs). No tool changes anything."
  - In source it is the `INSTRUCTIONS` const in `crates/vongola-mcp/src/server.rs`, set via `.with_instructions(INSTRUCTIONS)` in `get_info`.
  - It carries the read-only rule, but:
    - No call rules paired with skip rules (which of the five tools answers which question; when not to call at all)
    - No failure behaviour (the typed `isError` codes, the `-32602` protocol-error channel)
    - No launch requirement (the config-file resolution every call depends on — the failure this lane hit live, §6 gap 1's evidence)
- **Counts (recommended string):** 1,882 chars total; first line 211 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Use vongola only for the live status of a running vongola TLS gateway — routes, certificates, TLS handshakes, upstream health, log counters: call the one tool that matches the question; no tool changes anything.\nVongola is read-only operator instrumentation for the vongola daemon (a TLS reverse proxy). Its five tools are argument-free and each call re-reads the daemon fresh — nothing is cached, remembered, or defaulted.\nCall routes_list for configured routes, upstreams, chains, and SNI names; cert_status for per-certificate expiry (anything inside 30 days is flagged); tls_stats for handshake groups, PQ-hybrid share, classical-fallback rate, and failures; upstream_health for per-upstream up/down and latency; log_counters for log lines by level and source, including dropped lines.\nIf the question is not about the running daemon's live edge state, do not call vongola at all: configuration questions are answered from vongola.yaml and this repo's docs, and history questions from bloch.\nEvery call resolves the daemon endpoint from the config file the server was launched with (default ./vongola.yaml in its working directory, or --config PATH) and reads only loopback admin surfaces; launch the server from the daemon's directory or with --config, or every call fails the same way.\nA tool failure is an isError result carrying {error: {code, message}} — config.unreadable, config.invalid, daemon.metric_missing, daemon.malformed_state, and their kin. Read the code by name and report it; never invent, remember, or zero-fill a value the daemon did not supply.\nAn unknown tool name or any non-empty argument object is a protocol error (-32602), not a tool failure: fix the call instead of retrying it.\nroutes_list also links the edge-status dashboard (ui://vongola/edge-status), which renders the same five datasets; prefer the plain tools when you need values, not a view."
```

- **Drafting notes:**
  - DRAFT ONLY — the string above is a recommendation; the installed server still serves the 114-char string.
  - Every rule in it is verified against the live surface or source:
    - Argument-free contract and `-32602` on unknown names / non-empty arguments: `call_domain` in `crates/vongola-mcp/src/server.rs`
    - Fresh reads, no caching, loopback-only admin path, token never echoed: `crates/vongola-mcp/src/daemon.rs` module docs and `ConfigSource`
    - Config resolution and the `--config` default (`./vongola.yaml`): `crates/vongola-mcp/src/main.rs` (`USAGE`)
    - Failure codes named: `crates/vongola-mcp/src/daemon.rs` (`config.unreadable`, `config.invalid`, `config.admin_disabled`, `config.too_large`) and `crates/vongola-mcp/src/tools.rs` (`daemon.metric_missing`, `daemon.malformed_state`, `daemon.malformed_metrics`)

## 2. Capability declarations

- **Source:** the live `server/discover` result (installed server, 2026-12-11).
- **Current declarations, as returned:**

```json
"capabilities": {
  "extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } },
  "resources": {},
  "tools": {}
}
```

- **Net:**
  - The declared set is honest and fully backed (see the divergence note in §6: the backing code is on the installed lineage, not on local `main`).
  - The capability-class gaps are elsewhere: the rule-less `instructions` (§1) and the unset `destructiveHint` (§3).

### completions

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: live `prompts/list` returns `[]` and `resources/templates/list` returns `[]` (see §4).
  - Every tool is argument-free, so there is not even a tool-argument surface (and completions do not apply to tool arguments in any case).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — vongola enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server offers no experimental, non-standard capability.
  - Everything it does is in the era's core surface or the one declared extension.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (vongola enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** `io.modelcontextprotocol/ui` with `mimeTypes: ["text/html;profile=mcp-app"]`
- **Recommended:** keep, unchanged
- **Why:**
  - Backed in code: `crates/vongola-mcp/src/app.rs` serves the edge-status dashboard as the `ui://vongola/edge-status` resource (`UI_EXTENSION_ID`, `extension_settings()`), wired in `get_info` (`crates/vongola-mcp/src/server.rs`).
  - `routes_list`'s tool definition carries the `_meta.ui.resourceUri` link (the primary tool, `app::PRIMARY_TOOL`).
  - Verified live: the extension is in the discover result, the resource is in `resources/list`, the link is on the tool, and `resources/read` returns the rendered dashboard.
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter:**

```json
"extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server emits no `notifications/message`; diagnostics go to stderr (e.g. the `--config` usage error in `main.rs`).
  - Logging is also deprecated in the 2026-07-28 era.
  - Nothing to declare.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (vongola enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server defines no prompts (live `prompts/list` → `[]`).
  - Its guidance to callers belongs in `instructions` (§1), not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (vongola enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: `list_resources` returns exactly one resource (the edge-status dashboard, `app::dashboard_resource()`) and `read_resource` renders it from live daemon state at read time; any other URI is a typed refusal (`-32602`, "unknown resource").
  - No `subscribe` — no resource-update notifications exist.
  - No `listChanged` — the list is one static entry per build; both flags correctly absent.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter:**

```json
"resources": {}
```

### tools

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: 5 tools served from the compiled-in table (`tools::TOOLS` in `crates/vongola-mcp/src/tools.rs`, converted by `tool_definitions()` in `server.rs`).
  - No `listChanged` — the tool list cannot change within a build, so the flag's absence is accurate.
  - Note the catalog gate of record: commit `3c1d403` ("gate the MCP catalog (tools/list) on the operator read check") is on local `main`; the installed build served the full catalog to this lane's probe.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter:**

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server — **5 tools**, and every one carries the same three hints explicitly, with `destructiveHint` unset on all five.
- **In source:** one literal annotation object in `tool_definitions()` (`crates/vongola-mcp/src/server.rs`):
  - `{"idempotentHint": true, "openWorldHint": false, "readOnlyHint": true}` — no `destructiveHint` key exists anywhere in the tree.
- **Defaults:** "spec default" applies to exactly one hint on every tool: `destructiveHint` (default **true** when omitted).
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the current profile (as served live):**

```json
"annotations": { "readOnlyHint": true, "idempotentHint": true, "openWorldHint": false }
```

- **What you enter — the recommended profile (the §6 gap-2 fix; does not exist in source yet):**

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### Reads — the whole surface

- **Verdict:** the three set hints are correct for all five tools; the one unset hint should be set explicitly (recommended column).
- **Why:** each tool is a pure read — fresh loopback GETs against the daemon's `/api/state` and/or `/metrics`, shaped server-side, with nothing written, cached, or defaulted (`crates/vongola-mcp/src/tools.rs` module docs) — so readOnly T, idempotent T (no effect on the environment at all), openWorld F (the domain is one local daemon) are exact.
- **On the unset hint:** `destructiveHint` is meaningful only when `readOnlyHint` is false, so the spec default (true) does not misdescribe any vongola tool's behaviour — but a client that renders or logs the raw hint set sees "destructive: default-true" on a read-only surface, and the fix is one key in one literal.

| Tool | readOnly | destructive | idempotent | openWorld | Justification (from the tool definitions) |
|---|---|---|---|---|---|
| cert_status | T | unset → T (default) → **F** | T | F | Per-SNI certificate subject, issuer, notAfter, days remaining; flags anything inside 30 days (`CERT_WARN_DAYS`). Read over `/api/state`. |
| log_counters | T | unset → T (default) → **F** | T | F | Emitted log lines by level and source, plus dropped lines. Read over `/metrics`; a missing series is `daemon.metric_missing`, never a zero. |
| routes_list | T | unset → T (default) → **F** | T | F | Configured routes with upstreams, chains, and SNI names. Read over `/api/state`; also the Apps board's primary tool (the `_meta.ui` link is not an annotation concern). |
| tls_stats | T | unset → T (default) → **F** | T | F | Handshakes by negotiated group, classical-fallback rate, failures by class. Read over `/metrics`. |
| upstream_health | T | unset → T (default) → **F** | T | F | Per-upstream health (up/down/unknown) and latency summary from the daemon's histogram. Read over `/api/state` + `/metrics`. |

- **openWorld F is correct for all 5:** vongola interacts only with the one daemon its config names, over loopback only — a non-loopback admin address is refused before a socket is opened (`crates/vongola-mcp/src/daemon.rs`).
- **Structural note:** because the annotations are one shared literal in `tool_definitions()`, the `destructiveHint` correction is a single-site change — no per-tool work.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - Live probes of the installed server return `prompts: []` and `resourceTemplates: []`.
  - The single resource is a fixed URI (`ui://vongola/edge-status`) with no template variables.
  - Every tool is argument-free (`inputSchema` is the empty object with `additionalProperties: false`), so there is no tool-argument surface either — and completions do not apply to tool arguments in any case.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - None arises: unlike an id-argument server, vongola has no server-held set a caller ever picks from — no ids, no names, no arguments at all.
  - If vongola ever grows prompts (e.g. an "edge" prompt taking a focus argument), that argument becomes the first real candidate, completing from the five tool names / five dashboard sections.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — vongola serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "edge" },
      "argument": { "name": "note", "value": "cer" } } }

← { "result": { "completion": {
      "values": ["cert_status"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The finding inverts the usual gap, as with bloch:**
  - Every one of the 5 tools already returns `structuredContent` on success.
  - None declares an `outputSchema`.
- **In source:** `call_tool` (`crates/vongola-mcp/src/server.rs`) sets `structured_content = Some(value)` on every success, alongside the pretty-printed JSON text.
  - Unusually, failures also carry structured content: a tool failure is an `isError` result whose text and `structuredContent` are the same typed body, `{"error": {"code", "message"}}` (`tool_error_body`).
  - Protocol faults (unknown tool, non-empty arguments) stay JSON-RPC errors (`-32602`) with no structured content — correctly so.
- **Verified live:** all five `tools/call` results in this lane's probe (the `config.unreadable` failure shape, from a working directory with no `./vongola.yaml`) carried `structuredContent`; no tool in `tools/list` carries `outputSchema`.
  - Success-shape emission is source-verified; this lane did not stand up a daemon to capture a live success payload, and the sketches below are pinned from the handlers in `crates/vongola-mcp/src/tools.rs`, not from a live success.
- **Recommendation:** declare `outputSchema` — the emission already exists; the declaration is what lets clients validate and consume the payload as data.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — routes_list** (the primary tool; the board's backing dataset)
  - Shape per the handler's return value in `tools.rs`, plus the `fetched_at_unix` stamp `call()` adds to every result.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "count": { "type": "integer" }, "generated_at_unix": { "type": ["number", "null"] }, "fetched_at_unix": { "type": "integer" }, "routes": { "type": "array", "items": { "type": "object", "properties": { "name": {}, "host": {}, "sni_names": { "type": "array" }, "upstreams": {}, "chain": {}, "onion": {}, "static": {} } } } }, "required": ["count", "routes", "fetched_at_unix"] }
```

- **Candidate 2 — cert_status** (the expiry verdict operators act on)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "certificates": { "type": "array", "items": { "type": "object", "properties": { "host": {}, "subject": {}, "issuer": {}, "not_after": {}, "not_after_unix": {}, "days_remaining": { "type": ["number", "null"] }, "expired": { "type": ["boolean", "null"] }, "expiring_soon": { "type": ["boolean", "null"] }, "self_signed": {}, "fingerprint_sha256": {} } } }, "expiring_soon": { "type": "array" }, "warn_days": { "type": "number" }, "generated_at_unix": {}, "fetched_at_unix": { "type": "integer" } }, "required": ["certificates", "expiring_soon", "fetched_at_unix"] }
```

- **Candidate 3 — tls_stats** (the PQ-posture readout)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "handshakes_by_group": { "type": "object" }, "handshakes_total": { "type": "number" }, "hybrid_pq": { "type": "number" }, "classical_fallback": { "type": "number" }, "fallback_rate": { "type": ["number", "null"] }, "failures_by_class": { "type": "object" }, "failures_total": { "type": "number" }, "failure_rate": { "type": ["number", "null"] }, "fetched_at_unix": { "type": "integer" } }, "required": ["handshakes_by_group", "handshakes_total", "fetched_at_unix"] }
```

- **Candidate 4 — upstream_health** (up/down counts plus per-upstream latency summaries)
  - Leading fields per the handler; the per-upstream latency object is the `latency_summary` shape (`count`, `mean_ms`, `p50_le_ms`, `p90_le_ms`, `p99_le_ms`).
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "upstreams": { "type": "array", "items": { "type": "object", "properties": { "upstream": { "type": "string" }, "healthy": { "type": ["boolean", "null"] }, "latency": {} } } }, "fetched_at_unix": { "type": "integer" } }, "required": ["upstreams", "fetched_at_unix"] }
```

- **Candidate 5 — log_counters** (the smallest stable shape)
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "by_level": { "type": "object" }, "by_level_and_source": { "type": "object" }, "dropped_log_lines": { "type": "number" }, "errors_and_warnings": { "type": "number" }, "fetched_at_unix": { "type": "integer" } }, "required": ["by_level", "dropped_log_lines", "fetched_at_unix"] }
```

- **What stays text: nothing on the success path — and the error body is already structured.**
  - All five success payloads are stable, self-describing JSON; all five should declare.
  - The failure body (`{"error": {"code", "message"}}`) already rides `structuredContent` under `isError`; no separate error schema is proposed — the `code` string is the machine-readable part, as with bloch's named refusals.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. `instructions` carries no rules.**
  - The current string is a 114-char description on one line: no call/skip pairing, no failure behaviour, and — the costly omission — no launch requirement.
  - Evidence of the cost, from this lane's own probe: launched by the card invocation (`args: []`) from a working directory with no `./vongola.yaml`, every tool call failed identically with `config.unreadable` — a failure the string never warns about, on a server whose only job is answering when the daemon is up.
  - Fix: set the §1 string (1,882 chars, first line 211) in the `INSTRUCTIONS` const in `crates/vongola-mcp/src/server.rs`. One string, no surface change. DRAFT ONLY in this doc.
- **2. `destructiveHint` is unset on all 5 tools.**
  - The shared annotation literal in `tool_definitions()` sets three hints and omits the fourth, so every tool inherits the spec default **true** for destructive.
  - The hint is meaningful only when `readOnlyHint` is false, so no behaviour is misdescribed — but the raw hint set a client displays says "destructive by default" about a surface whose entire contract is "no tool changes anything."
  - Fix: add `"destructiveHint": false` to the one literal (§3). One key, one site.
- **3. `outputSchema` declared on 0 of 5 tools while all 5 already return `structuredContent`.**
  - The payload discipline exists — on success and, unusually, on failure too; the declaration doesn't.
  - Fix: pin each tool's return shape from `crates/vongola-mcp/src/tools.rs` and declare it (§5). Pure declaration work against an existing behaviour.
- **4. DIVERGENCE — the installed surface is not reproducible from local `main`.**
  - The installed 0.2.0 was generated from `5f49f37` (the `pax/vongola-apps-20261209` lineage), which is an ancestor of `origin/main` (`018fb95`) but NOT of local `main` (`3c1d403`).
  - Local `main`'s `crates/vongola-mcp/src/` has no `app.rs`: a rebuild from local `main` silently drops the `io.modelcontextprotocol/ui` extension declaration, the `ui://vongola/edge-status` board resource, and `routes_list`'s `_meta.ui` link, while the /opt specs keep advertising them.
  - This doc's branch is therefore based on `origin/main`, whose tree reproduces the installed surface; fast-forwarding local `main` is an Owner act, named here, not done by this lane.
- **5. `ping` answers `-32601` instead of an empty result.**
  - Verified live: the era guard forwards frames to the SDK, and the SDK surface answers `ping` with method-not-found.
  - Minor — most clients tolerate it — but it is the one era-surface wart on an otherwise clean probe (prompts/list and resources/templates/list both answer proper empty lists, unlike much of the fleet).
  - Fix: answer `ping` with `{}` in the handler/guard path.
- **6. The card invocation states no `--config`.**
  - The agent card's invocation is `/opt/vongola/bin/vongola-mcp` with `args: []`, and the binary's default config path is `./vongola.yaml` relative to its working directory (`main.rs`).
  - A client-config generator wiring the server from the card alone produces a server whose every call fails `config.unreadable` unless the client's cwd happens to be the daemon's directory.
  - Fix: state the `--config PATH` requirement (or the cwd requirement) in the card's invocation params at the next gunsmith regeneration; the §1 string already warns callers in the meantime.
- **Everything else probed needs no work:**
  - The capability declarations (tools, resources, the ui extension)
  - The remaining three annotation hints on all five tools
  - The absence of completions and prompts
  - The structured error body — already the fleet's best failure shape: typed, named, and carried in `structuredContent`
