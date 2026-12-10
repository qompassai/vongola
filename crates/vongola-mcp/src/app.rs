// #################################################################
// /qompassai/vongola/crates/vongola-mcp/src/app.rs
// Qompass AI — vongola-mcp MCP Apps surface
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Qompass AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
// #################################################################

//! The MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`),
//! following the gunsmith pilot pattern of record.
//!
//! One read-only App: the edge status dashboard. The server
//! advertises the Apps extension in its capabilities, declares
//! the dashboard as an ordinary `ui://` resource carrying the
//! Apps MIME type, and links it from `routes_list` (the primary
//! backing tool) via the tool definition's `_meta.ui.resourceUri`.
//! The HTML is a single self-contained file (no external origins
//! — the resource's `_meta.ui.csp` allows none) rendered at read
//! time from a fresh snapshot of the daemon: every section is a
//! live call to one of the server's own read-only tools
//! (`routes_list`, `cert_status`, `upstream_health`, `tls_stats`,
//! `log_counters`). A section whose tool cannot read the daemon
//! renders that tool's typed error in place — the dashboard
//! never invents, caches, or zeroes a value, mirroring the tools'
//! own contract.
//!
//! Graceful degradation is structural, not a fallback path:
//! every backing tool keeps returning its complete result as
//! ordinary text whether or not the client declared the
//! extension. The App is an enhancement for hosts that render
//! it, never the only path to the data.
//!
//! Bound on read cost: one resource read performs exactly the
//! five tool calls above (each a bounded loopback GET pair
//! against the daemon's admin listener, with the daemon
//! client's own connect/IO timeouts); it spawns nothing and
//! starts no sessions.

use rmcp::model::{MetaObject, Resource};
use serde_json::{Map, Value, json};

use crate::daemon::Source;
use crate::tools;

/// The Apps extension identifier (SEP-1865).
pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

/// The one Apps resource this server serves.
pub const DASHBOARD_URI: &str = "ui://vongola/edge-status";

/// The Apps profile MIME type the dashboard is served as.
pub const APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// The primary backing tool: the dashboard's headline section
/// and the tool whose definition carries the `_meta.ui` link.
pub const PRIMARY_TOOL: &str = "routes_list";

/// The dashboard's sections, as (payload key, backing tool).
/// Every tool is argument-free and read-only; the render is
/// exactly these five live calls, in table order.
const SECTIONS: &[(&str, &str)] = &[
    ("routes", "routes_list"),
    ("certificates", "cert_status"),
    ("upstreams", "upstream_health"),
    ("tls", "tls_stats"),
    ("logs", "log_counters"),
];

/// The settings object advertised for the extension: the MIME
/// types this server can serve as Apps.
pub fn extension_settings() -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert(
        "mimeTypes".to_string(),
        json!(["text/html;profile=mcp-app"]),
    );
    settings
}

/// The resource-level `_meta` for the dashboard: the Apps `ui`
/// object. The page is fully self-contained, so the CSP allows
/// no external origins of any kind and no host permissions are
/// requested.
pub fn resource_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": [],
            },
            "permissions": {},
        }),
    );
    meta
}

/// The tool-level `_meta` linking a tool to its App resource.
pub fn tool_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert("ui".to_string(), json!({"resourceUri": DASHBOARD_URI}));
    meta
}

/// The dashboard as a listable resource.
pub fn dashboard_resource() -> Resource {
    let mut resource = Resource::new(DASHBOARD_URI, "edge-status");
    resource.title = Some("Edge status dashboard".to_string());
    resource.description = Some(
        "Vongola's edge status rendered as an MCP App: the route table, \
         certificate status, upstream health, TLS statistics, and log \
         counters, read live from the daemon at read time. The same data \
         is available as ordinary text from the routes_list, cert_status, \
         upstream_health, tls_stats, and log_counters tools."
            .to_string(),
    );
    resource.mime_type = Some(APP_MIME_TYPE.to_string());
    resource.meta = Some(resource_ui_meta());
    resource
}

/// One dashboard section: the tool's value, or its typed error
/// body — the same `{code, message}` shape a failed tool call
/// carries, so a down daemon reads as a down daemon.
fn section(source: &dyn Source, tool: &str) -> Value {
    match tools::call(source, tool) {
        Ok(value) => value,
        Err(error) => json!({"error": {"code": error.code, "message": error.message}}),
    }
}

/// Render the dashboard HTML from a fresh live snapshot: one
/// call per backing tool, taken at read time. The render itself
/// never fails — a section that cannot be read carries its
/// error in the payload instead of failing the page.
pub fn render_dashboard(source: &dyn Source) -> String {
    let mut payload = Map::new();
    for (key, tool) in SECTIONS {
        payload.insert((*key).to_string(), section(source, tool));
    }
    payload.insert(
        "generated_by".to_string(),
        json!("vongola-mcp edge-status (MCP Apps)"),
    );
    embed_payload(&Value::Object(payload))
}

/// Embed a JSON payload in the page. The payload rides in an
/// `application/json` script block; `<` is escaped so a route
/// name, host, or error string can never close the block early.
fn embed_payload(payload: &Value) -> String {
    let raw = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let safe = raw.replace('<', "\\u003c");
    PAGE.replace("__EDGE_PAYLOAD__", &safe)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Vongola — edge status</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
  h1 { font-size: 1.15rem; margin: 0 0 .25rem; }
  h2 { font-size: 1rem; margin: 1.1rem 0 .4rem; }
  .sub { color: #555; font-size: .85rem; margin-bottom: .75rem; }
  .chips { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .9rem; }
  .chip { border: 1px solid #bbb; border-radius: 999px; padding: .15rem .6rem; font-size: .8rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #ddd; text-align: left; padding: .3rem .45rem; vertical-align: top; }
  .ok { color: #146c2e; }
  .bad { color: #b3261e; }
  .warn { color: #9a6a00; }
  .err { color: #b3261e; font-size: .85rem; }
  .empty { color: #555; font-size: .85rem; }
</style>
</head>
<body>
<h1>Edge status</h1>
<div class="sub" id="sub">Loading edge status…</div>
<div class="chips" id="chips"></div>
<h2>Routes</h2>
<div id="routes"></div>
<h2>Certificates</h2>
<div id="certs"></div>
<h2>Upstream health</h2>
<div id="upstreams"></div>
<h2>TLS</h2>
<div id="tls"></div>
<h2>Log counters</h2>
<div id="logs"></div>
<script type="application/json" id="edge-data">__EDGE_PAYLOAD__</script>
<script>
"use strict";
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
  });
}
function errBox(el, section) {
  el.innerHTML = '<div class="err">' + esc(section.error.code) + ": " +
    esc(section.error.message) + "</div>";
  return true;
}
function render(payload) {
  var routes = payload.routes || {};
  var certs = payload.certificates || {};
  var ups = payload.upstreams || {};
  document.getElementById("sub").textContent =
    "routes " + (routes.count == null ? "—" : routes.count) +
    " · upstreams up " + (ups.up == null ? "—" : ups.up) +
    " / down " + (ups.down == null ? "—" : ups.down) +
    " · certs expiring soon " + ((certs.expiring_soon || []).length);
  var chips = document.getElementById("chips");
  chips.innerHTML = "";
  [["routes", routes], ["certificates", certs], ["upstreams", ups],
   ["tls", payload.tls || {}], ["logs", payload.logs || {}]].forEach(function (pair) {
    var span = document.createElement("span");
    span.className = "chip";
    span.textContent = pair[0] + (pair[1].error ? ": unavailable" : ": live");
    chips.appendChild(span);
  });
  var rEl = document.getElementById("routes");
  if (routes.error) { errBox(rEl, routes); }
  else if (!(routes.routes || []).length) { rEl.innerHTML = '<div class="empty">No routes.</div>'; }
  else {
    var t = "<table><thead><tr><th>Name</th><th>Host</th><th>SNI</th><th>Upstreams</th></tr></thead><tbody>";
    routes.routes.forEach(function (r) {
      t += "<tr><td>" + esc(r.name) + "</td><td>" + esc(r.host) + "</td><td>" +
        esc((r.sni_names || []).join(", ")) + "</td><td>" +
        esc(((r.upstreams || []).length)) + "</td></tr>";
    });
    rEl.innerHTML = t + "</tbody></table>";
  }
  var cEl = document.getElementById("certs");
  if (certs.error) { errBox(cEl, certs); }
  else {
    var ct = "<table><thead><tr><th>Host</th><th>Subject</th><th>Not after</th><th>Days</th><th></th></tr></thead><tbody>";
    (certs.certificates || []).forEach(function (c) {
      ct += "<tr><td>" + esc(c.host) + "</td><td>" + esc(c.subject) + "</td><td>" +
        esc(c.not_after) + "</td><td>" + esc(c.days_remaining) + "</td>" +
        '<td class="' + (c.expired ? "bad" : (c.expiring_soon ? "warn" : "ok")) + '">' +
        (c.expired ? "expired" : (c.expiring_soon ? "expiring soon" : "ok")) + "</td></tr>";
    });
    cEl.innerHTML = ct + "</tbody></table>";
  }
  var uEl = document.getElementById("upstreams");
  if (ups.error) { errBox(uEl, ups); }
  else {
    var ut = "<table><thead><tr><th>Upstream</th><th>Health</th><th>Mean ms</th></tr></thead><tbody>";
    (ups.upstreams || []).forEach(function (u) {
      ut += "<tr><td>" + esc(u.upstream) + "</td>" +
        '<td class="' + (u.healthy === true ? "ok" : (u.healthy === false ? "bad" : "")) + '">' +
        (u.healthy === true ? "up" : (u.healthy === false ? "down" : "unknown")) + "</td><td>" +
        esc(u.latency && u.latency.mean_ms != null ? u.latency.mean_ms : "") + "</td></tr>";
    });
    uEl.innerHTML = ut + "</tbody></table>";
  }
  var tEl = document.getElementById("tls");
  var tls = payload.tls || {};
  if (tls.error) { errBox(tEl, tls); }
  else {
    tEl.innerHTML = '<div class="empty">handshakes ' + esc(tls.handshakes_total) +
      " · hybrid PQ " + esc(tls.hybrid_pq) +
      " · classical fallback " + esc(tls.classical_fallback) +
      " · failures " + esc(tls.failures_total) + "</div>";
  }
  var lEl = document.getElementById("logs");
  var logs = payload.logs || {};
  if (logs.error) { errBox(lEl, logs); }
  else {
    lEl.innerHTML = '<div class="empty">errors + warnings ' + esc(logs.errors_and_warnings) +
      " · dropped lines " + esc(logs.dropped_log_lines) + "</div>";
  }
}
var initial = JSON.parse(document.getElementById("edge-data").textContent);
render(initial);
// MCP Apps bridge (SEP-1865): when a host renders this page, it
// answers ui/initialize over postMessage; the app may then ask
// the host to call routes_list and push the fresh result back
// as ui/notifications/tool-result. If no host answers, the
// embedded snapshot above stands — degradation is the default.
(function () {
  if (window.parent === window) return;
  var nextId = 1;
  var pending = {};
  window.addEventListener("message", function (ev) {
    var msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id != null && pending[msg.id]) {
      var done = pending[msg.id];
      delete pending[msg.id];
      done(msg.result);
    } else if (msg.method === "ui/notifications/tool-result") {
      var content = (msg.params && msg.params.content) || [];
      for (var i = 0; i < content.length; i++) {
        if (content[i].type === "text") {
          try {
            var fresh = Object.assign({}, initial, {routes: JSON.parse(content[i].text)});
            render(fresh);
          } catch (e) { /* keep the embedded snapshot */ }
        }
      }
    }
  });
  function send(method, params) {
    return new Promise(function (resolve) {
      var id = nextId++;
      pending[id] = resolve;
      window.parent.postMessage({jsonrpc: "2.0", id: id, method: method, params: params}, "*");
    });
  }
  send("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "vongola-edge-status", version: "1"},
    appCapabilities: {}
  }).then(function () {
    return send("tools/call", {name: "routes_list", arguments: {}});
  }).then(function (result) {
    var content = (result && result.content) || [];
    for (var i = 0; i < content.length; i++) {
      if (content[i].type === "text") {
        try {
          var fresh = Object.assign({}, initial, {routes: JSON.parse(content[i].text)});
          render(fresh);
        } catch (e) { /* keep the embedded snapshot */ }
      }
    }
  }).catch(function () { /* embedded snapshot stands */ });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{Fixture, live_fixture};

    fn down() -> Fixture {
        Fixture {
            metrics: None,
            state: None,
        }
    }

    #[test]
    fn payload_cannot_close_the_script_block() {
        let payload = json!({"x": "</script><script>alert(1)</script>"});
        let page = embed_payload(&payload);
        // The only literal closing script tags are the template's own two.
        assert_eq!(page.matches("</script>").count(), 2);
        assert!(page.contains("\\u003c/script>"));
    }

    #[test]
    fn dashboard_resource_carries_the_apps_shape() {
        let resource = dashboard_resource();
        assert_eq!(resource.uri, DASHBOARD_URI);
        assert_eq!(resource.mime_type.as_deref(), Some(APP_MIME_TYPE));
        let meta = resource.meta.expect("resource _meta");
        let ui = meta.get("ui").expect("ui object");
        assert_eq!(ui["csp"]["connectDomains"], json!([]));
        assert_eq!(ui["csp"]["resourceDomains"], json!([]));
        assert_eq!(ui["csp"]["frameDomains"], json!([]));
        assert_eq!(ui["csp"]["baseUriDomains"], json!([]));
        assert_eq!(ui["permissions"], json!({}));
    }

    #[test]
    fn extension_settings_name_the_apps_mime_type() {
        let settings = extension_settings();
        assert_eq!(settings["mimeTypes"], json!([APP_MIME_TYPE]));
    }

    #[test]
    fn dashboard_renders_the_live_fixture() {
        let html = render_dashboard(&live_fixture());
        assert!(html.contains("Edge status"), "page title present");
        // Live fixture data is in the payload: the route host and
        // the soon-expiring certificate host.
        assert!(html.contains("\"host\":\"a.test\""), "route in payload");
        assert!(
            html.contains("\"host\":\"soon.test\""),
            "certificate in payload"
        );
        assert!(
            !html.contains("src=\"http"),
            "no external resources: the CSP promise is kept by construction"
        );
    }

    #[test]
    fn dashboard_renders_a_down_daemon_as_typed_errors() {
        // A read with the daemon down still returns a complete
        // page: every section carries the tool's typed error
        // instead of failing the render or inventing values.
        let html = render_dashboard(&down());
        assert!(html.contains("daemon.unavailable"), "{html}");
        assert!(html.contains("id=\"edge-data\""), "payload block present");
    }
}
