// #################################################################
// /qompassai/vongola/crates/vongola-mcp/tests/apps.rs
// Qompass AI — vongola-mcp MCP Apps protocol proof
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

//! The MCP Apps surface's protocol proof (SEP-1865).
//!
//! A scripted client drives the real binary over stdio through
//! two sessions. The server is spawned with `--config` pointing
//! at the repo's example config (admin listener 127.0.0.1:9091);
//! no daemon is running, so every backing tool answers with the
//! recorded `daemon.unavailable` tool error and the dashboard
//! renders that typed error per section — both deterministic, which is
//! what the byte-identical comparison needs.
//!
//! - Session A declares `io.modelcontextprotocol/ui` in its client
//!   capabilities: discover must advertise the extension back, the dashboard
//!   must be listable and readable as the one `ui://` resource with the Apps
//!   MIME type and the no-external-origins CSP, and `routes_list`'s definition
//!   must carry the `_meta.ui.resourceUri` link.
//! - Session B withholds the extension: the `routes_list` text result must be
//!   BYTE-IDENTICAL to session A's — the App is an enhancement, never the only
//!   path to the data.
//!
//! Plus the adversarial half: an unknown `ui://` URI is a typed
//! refusal (`-32602`, naming the URI), and a URI-less
//! `resources/read` is refused at the guard.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

fn ui_caps() -> Value {
    json!({"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}})
}

fn vongola_bin() -> &'static str { env!("CARGO_BIN_EXE_vongola-mcp") }

fn example_config() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/qompass.yaml")
        .canonicalize()
        .expect("example config exists")
}

/// The `_meta` fragment for a raw frame: the modern protocol
/// version, a client identity, and the given client capabilities.
fn meta(caps: &Value) -> String {
    format!(
        r#""_meta": {{"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": {{"name": "apps-test", "version": "0"}}, "io.modelcontextprotocol/clientCapabilities": {caps}}}"#
    )
}

struct RawServer {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl RawServer {
    fn spawn() -> RawServer {
        let mut child = Command::new(vongola_bin())
            .arg("--config")
            .arg(example_config())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn vongola-mcp server");
        let stdin = child.stdin.take().expect("server stdin");
        let stdout = BufReader::new(child.stdout.take().expect("server stdout"));
        RawServer {
            child,
            stdin,
            stdout,
        }
    }

    /// Send raw lines; read exactly `expect` frames. Returns them
    /// in arrival order (callers correlate by id).
    fn exchange(&mut self, lines: &[String], expect: usize) -> Vec<Value> {
        for line in lines {
            self.stdin.write_all(line.as_bytes()).expect("write frame");
            self.stdin.write_all(b"\n").expect("write newline");
        }
        self.stdin.flush().expect("flush");
        let mut frames = Vec::new();
        for _ in 0..expect {
            let mut line = String::new();
            let read = self.stdout.read_line(&mut line).expect("read frame");
            assert!(read > 0, "server closed stdout unexpectedly");
            frames.push(serde_json::from_str(&line).expect("server frame is JSON"));
        }
        frames
    }

    fn rpc(&mut self, id: i64, method: &str, params: String) -> Value {
        let frame =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{{params}}}}}"#);
        let frames = self.exchange(&[frame], 1);
        by_id(&frames, id).clone()
    }

    fn discover(&mut self, id: i64, caps: &Value) -> Value {
        let frame = self.rpc(id, "server/discover", meta(caps));
        assert!(frame.get("result").is_some(), "discover failed: {frame}");
        frame["result"].clone()
    }

    fn shutdown(mut self) {
        drop(self.stdin);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    assert!(status.success(), "server exit not clean: {status}");
                    return;
                }
                Ok(None) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "server did not exit on EOF"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e) => panic!("wait failed: {e}"),
            }
        }
    }
}

fn by_id(frames: &[Value], id: i64) -> &Value {
    frames
        .iter()
        .find(|f| f["id"] == json!(id))
        .unwrap_or_else(|| panic!("no frame with id {id} in {frames:?}"))
}

/// The raw text result of `routes_list` — compared byte-for-byte
/// across sessions. With no daemon running the call is a
/// well-formed `isError` result carrying the typed
/// `daemon.unavailable` body, identical in both sessions.
fn call_routes(srv: &mut RawServer, id: i64, caps: &Value) -> String {
    let frame = srv.rpc(
        id,
        "tools/call",
        format!(r#""name":"routes_list","arguments":{{}}, {}"#, meta(caps)),
    );
    assert!(frame.get("error").is_none(), "routes_list errored: {frame}");
    assert_eq!(frame["result"]["isError"], true, "daemon is down: {frame}");
    frame["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_string()
}

#[test]
fn apps_session_negotiates_fetches_and_falls_back() {
    // Session A — the client declares the Apps extension.
    let mut a = RawServer::spawn();
    let discovered = a.discover(1, &ui_caps());
    let extensions = &discovered["capabilities"]["extensions"];
    assert_eq!(
        extensions["io.modelcontextprotocol/ui"]["mimeTypes"],
        json!(["text/html;profile=mcp-app"]),
        "discover advertises the Apps extension: {discovered}"
    );
    assert!(
        discovered["capabilities"]["resources"].is_object(),
        "resources capability advertised: {discovered}"
    );

    let frame = a.rpc(2, "resources/list", meta(&ui_caps()));
    let resources = frame["result"]["resources"]
        .as_array()
        .expect("resources array")
        .clone();
    assert_eq!(resources.len(), 1, "exactly the dashboard resource");
    let resource = &resources[0];
    assert_eq!(resource["uri"], "ui://vongola/edge-status");
    assert_eq!(resource["mimeType"], "text/html;profile=mcp-app");
    assert_eq!(
        resource["_meta"]["ui"]["csp"]["connectDomains"],
        json!([]),
        "resource _meta.ui carries the no-external-origins CSP"
    );
    assert_eq!(resource["_meta"]["ui"]["csp"]["resourceDomains"], json!([]));
    assert_eq!(resource["_meta"]["ui"]["permissions"], json!({}));

    let frame = a.rpc(
        3,
        "resources/read",
        format!(r#""uri":"ui://vongola/edge-status", {}"#, meta(&ui_caps())),
    );
    let contents = frame["result"]["contents"]
        .as_array()
        .expect("contents array")
        .clone();
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["mimeType"], "text/html;profile=mcp-app");
    let html = contents[0]["text"].as_str().expect("html text");
    assert!(html.contains("Edge status"), "page title present: {html}");
    assert!(
        html.contains("daemon.unavailable"),
        "dashboard renders the live down-state page: {html}"
    );
    assert!(html.contains("id=\"edge-data\""), "payload block present");

    let frame = a.rpc(4, "tools/list", meta(&ui_caps()));
    let tools = frame["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    let primary = tools
        .iter()
        .find(|t| t["name"] == "routes_list")
        .expect("routes_list served");
    assert_eq!(
        primary["_meta"]["ui"]["resourceUri"], "ui://vongola/edge-status",
        "the backing tool's definition links its App resource"
    );
    for tool in &tools {
        if tool["name"] != "routes_list" {
            assert!(
                tool["_meta"]["ui"].is_null(),
                "only routes_list carries the link: {tool}"
            );
        }
    }

    let text_a = call_routes(&mut a, 5, &ui_caps());
    assert!(text_a.contains("daemon.unavailable"), "{text_a}");
    a.shutdown();

    // Session B — the client withholds the extension entirely.
    let mut b = RawServer::spawn();
    b.discover(1, &json!({}));
    let text_b = call_routes(&mut b, 2, &json!({}));
    assert_eq!(
        text_a, text_b,
        "the routes_list text is byte-identical with and without the extension"
    );
    b.shutdown();
}

#[test]
fn unknown_resource_read_is_a_typed_refusal() {
    let mut srv = RawServer::spawn();
    srv.discover(1, &json!({}));
    let frame = srv.rpc(
        2,
        "resources/read",
        format!(r#""uri":"ui://vongola/nope", {}"#, meta(&json!({}))),
    );
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "invalid params: {frame}");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or("")
            .contains("ui://vongola/nope"),
        "message names the URI: {frame}"
    );
    srv.shutdown();
}

#[test]
fn read_without_uri_is_refused_at_the_guard() {
    let mut srv = RawServer::spawn();
    srv.discover(1, &json!({}));
    let frame = srv.rpc(2, "resources/read", meta(&json!({})));
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "guard params error: {frame}");
    assert_eq!(error["message"], "resources/read requires a uri");
    srv.shutdown();
}
