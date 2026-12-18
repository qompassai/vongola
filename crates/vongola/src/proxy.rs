// #################################################################
// /qompassai/vongola/crates/vongola/src/proxy.rs
// Qompass AI — Vongola clean-room proxy core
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

//! The HTTPS data path (Pingora ProxyHttp): SNI has already
//! selected a certificate at the TLS layer; here requests are
//! routed by host/path to static content, a chained fetch, or a
//! pooled upstream — with auth, body bounds, security headers,
//! request IDs, and metrics on every path.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use pingora::Result;
use pingora::http::ResponseHeader;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::config::{Config, CorsConfig, Route};
use crate::state::State;
use crate::static_site::StaticCache;
use crate::upstream::{RouteRuntime, select_upstream};

pub struct Ctx {
    pub host: String,
    pub request_id: String,
    pub route_name: String,
    pub started: Instant,
    pub status: u16,
    /// Selected upstream as "route/address" (the health-map key).
    pub upstream: String,
    /// Set when an upstream peer is selected; read when its
    /// response header arrives (upstream latency histogram).
    pub upstream_started: Option<Instant>,
}

pub struct VongolaProxy {
    pub runtime: Arc<RouteRuntime>,
    pub state: Arc<State>,
    pub static_caches: BTreeMap<String, StaticCache>,
}

impl VongolaProxy {
    pub fn new(state: Arc<State>) -> VongolaProxy {
        let config = state.config_snapshot();
        let mut static_caches = BTreeMap::new();
        for route in &config.routes {
            if route.static_root.is_some() {
                static_caches.insert(route.display_name(), StaticCache::new());
            }
        }
        VongolaProxy {
            runtime: Arc::new(RouteRuntime::new(&config)),
            state,
            static_caches,
        }
    }

    fn cache_for(&self, route: &Route) -> StaticCache {
        // StaticCache is not Clone; per-request fallback is a
        // fresh cache when the map lacks the route (post-reload
        // routes). The startup map covers configured routes.
        let _ = route;
        StaticCache::new()
    }
}

fn request_host(session: &Session) -> String {
    let req = session.req_header();
    if let Some(host) = req.headers.get("host").and_then(|v| v.to_str().ok()) {
        return host.split(':').next().unwrap_or("").to_lowercase();
    }
    req.uri.host().unwrap_or("").to_lowercase()
}

fn now_unix() -> u64 { crate::dashboard::unix_now() }

async fn write_json(session: &mut Session, status: u16, value: serde_json::Value) {
    let body = serde_json::to_vec(&value).unwrap_or_default();
    let _ = session
        .respond_error_with_body(status, Bytes::from(body))
        .await;
}

#[async_trait]
impl ProxyHttp for VongolaProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx {
            host: String::new(),
            request_id: String::new(),
            route_name: String::new(),
            started: Instant::now(),
            status: 0,
            upstream: String::new(),
            upstream_started: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let config = self.state.config_snapshot();
        let host = request_host(session);
        ctx.host = host.clone();
        let (path, query, method, headers_snapshot) = {
            let req = session.req_header();
            (
                req.uri.path().to_string(),
                req.uri.query().unwrap_or("").to_string(),
                req.method.to_string(),
                req.headers.clone(),
            )
        };
        ctx.request_id = headers_snapshot
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.state.next_request_id());

        // www -> apex redirect (hosting profile).
        if let Some(apex) = host.strip_prefix("www.")
            && let Some(route) = config.routes.iter().find(|r| r.host == apex)
            && route.redirect_www_to_apex
            && route.additional_hosts.contains(&host)
        {
            let https_port = config
                .listeners
                .https
                .bind
                .rsplit(':')
                .next()
                .unwrap_or("4433");
            let authority = if https_port == "443" {
                apex.to_string()
            } else {
                format!("{apex}:{https_port}")
            };
            let location = format!(
                "https://{authority}{}",
                session
                    .req_header()
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or(&path)
            );
            // 301, matching the reference edge's permanent
            // www redirect exactly.
            let mut header = ResponseHeader::build(301, Some(2))?;
            header.insert_header("Location", location)?;
            header.insert_header("X-Request-Id", ctx.request_id.clone())?;
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(Bytes::new()), true)
                .await?;
            ctx.status = 308;
            ctx.route_name = route.display_name();
            return Ok(true);
        }

        let Some(route) = config.route_for(&host, &path).cloned() else {
            ctx.status = 404;
            write_json(
                session,
                404,
                serde_json::json!({"error": {"code": "route.not_found", "host": host, "path": path}}),
            )
            .await;
            return Ok(true);
        };
        ctx.route_name = route.display_name();

        // CORS preflight, terminated at the gateway on routes
        // declaring a policy. A preflight is an OPTIONS carrying
        // both Origin and Access-Control-Request-Method. One
        // naming a method the policy does not grant is not
        // answered here: it falls through to the upstream
        // exactly as on a route without a policy, so an
        // ungranted method (a POST toward an upload endpoint,
        // say) gains nothing from the policy's existence.
        if let Some(cors) = &route.cors
            && method == "OPTIONS"
            && headers_snapshot.contains_key("origin")
            && let Some(requested) = headers_snapshot
                .get("access-control-request-method")
                .and_then(|v| v.to_str().ok())
            && let Some(preflight) = cors_preflight_headers(cors, requested)
        {
            ctx.status = 204;
            let mut header = ResponseHeader::build(204, Some(preflight.len() + 2))?;
            for (name, value) in &preflight {
                header.insert_header(name.clone(), value.clone())?;
            }
            header.insert_header("X-Request-Id", ctx.request_id.clone())?;
            header.insert_header("Content-Length", 0)?;
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(Bytes::new()), true)
                .await?;
            return Ok(true);
        }

        // A2A agent card on this host.
        if path == crate::a2a::AGENT_CARD_PATH && (route.a2a_enabled || config.a2a.enabled) {
            match crate::a2a::signed_card(&config, &host, &format!("https://{host}/")) {
                Ok(card) => {
                    ctx.status = 200;
                    let body = serde_json::to_vec(&card).unwrap_or_default();
                    let mut header = ResponseHeader::build(200, Some(2))?;
                    header.insert_header("Content-Type", "application/json")?;
                    header.insert_header("Content-Length", body.len())?;
                    session
                        .write_response_header(Box::new(header), false)
                        .await?;
                    session
                        .write_response_body(Some(Bytes::from(body)), true)
                        .await?;
                }
                Err(message) => {
                    ctx.status = 500;
                    write_json(
                        session,
                        500,
                        serde_json::json!({"error": {"code": "a2a.sign_failed", "message": message}}),
                    )
                    .await;
                }
            }
            return Ok(true);
        }

        // Body bound, checked from Content-Length before any
        // upstream work.
        if let Some(length) = headers_snapshot
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && length > route.max_body_bytes
        {
            ctx.status = 413;
            write_json(
                    session,
                    413,
                    serde_json::json!({"error": {"code": "request.body_too_large", "limit": route.max_body_bytes}}),
                )
                .await;
            return Ok(true);
        }

        // Authentication (basic / JWT / OAuth2 session).
        if !route.auth.is_empty()
            && let Some(handled) = self
                .check_auth(session, ctx, &config, &route, &path, &query)
                .await
        {
            return Ok(handled);
        }

        // Static hosting.
        if route.static_root.is_some() {
            let header_value =
                |name: &str| headers_snapshot.get(name).and_then(|v| v.to_str().ok());
            let request = crate::static_site::StaticRequest {
                accept_gzip: header_value("accept-encoding")
                    .map(|v| v.contains("gzip"))
                    .unwrap_or(false),
                if_modified_since: header_value("if-modified-since"),
                if_none_match: header_value("if-none-match"),
                if_range: header_value("if-range"),
                method: &method,
                range: header_value("range"),
            };
            let cache = self
                .static_caches
                .get(&route.display_name())
                .map(|_| self.cache_for(&route));
            let _ = cache;
            let owned_cache = StaticCache::new();
            let cache_ref = self
                .static_caches
                .get(&route.display_name())
                .unwrap_or(&owned_cache);
            let response = crate::static_site::serve(&route, cache_ref, &path, &request);
            if response.from_cache {
                self.state
                    .metrics
                    .cache_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else if response.status == 200 {
                self.state
                    .metrics
                    .cache_misses
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            ctx.status = response.status;
            let mut header = ResponseHeader::build(response.status, Some(12))?;
            if !response.content_type.is_empty() {
                header.insert_header("Content-Type", response.content_type.clone())?;
            }
            if let Some(location) = &response.location {
                let location = if query.is_empty() {
                    location.clone()
                } else {
                    format!("{location}?{query}")
                };
                header.insert_header("Location", location)?;
            }
            header.insert_header("Cache-Control", response.cache_control.clone())?;
            header.insert_header(
                "Content-Length",
                response.content_length.unwrap_or(response.body.len()),
            )?;
            if let Some(etag) = &response.etag {
                header.insert_header("ETag", etag.clone())?;
            }
            if let Some(last_modified) = &response.last_modified {
                header.insert_header("Last-Modified", last_modified.clone())?;
            }
            if let Some(content_range) = &response.content_range {
                header.insert_header("Content-Range", content_range.clone())?;
            }
            if response.accept_ranges {
                header.insert_header("Accept-Ranges", "bytes")?;
            }
            header.insert_header("X-Request-Id", ctx.request_id.clone())?;
            if response.from_cache {
                header.insert_header("X-Vongola-Cache", "HIT")?;
            } else {
                header.insert_header("X-Vongola-Cache", "MISS")?;
            }
            if let Some(encoding) = &response.content_encoding {
                header.insert_header("Content-Encoding", encoding.clone())?;
            }
            if route.security_headers {
                insert_security_headers(&mut header, route.content_security_policy.as_deref())?;
            }
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(Bytes::from(response.body)), true)
                .await?;
            return Ok(true);
        }

        // Chained egress: fetch through the chain, fail closed.
        if !route.chain.is_empty() {
            let mut body = Vec::new();
            while let Ok(Some(chunk)) = session.read_request_body().await {
                body.extend_from_slice(&chunk);
                if body.len() as u64 > route.max_body_bytes {
                    ctx.status = 413;
                    write_json(
                        session,
                        413,
                        serde_json::json!({"error": {"code": "request.body_too_large"}}),
                    )
                    .await;
                    return Ok(true);
                }
            }
            let headers: Vec<(String, String)> = headers_snapshot
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap_or("").to_string()))
                .collect();
            let path_and_query = if query.is_empty() {
                path.clone()
            } else {
                format!("{path}?{query}")
            };
            match crate::chain::fetch_via_chain(
                &config,
                &route,
                &method,
                &path_and_query,
                &headers,
                &body,
            )
            .await
            {
                Ok((status, upstream_headers, upstream_body)) => {
                    ctx.status = status;
                    let mut header =
                        ResponseHeader::build(status, Some(upstream_headers.len() + 4))?;
                    for (name, value) in &upstream_headers {
                        let lowered = name.to_lowercase();
                        if lowered == "connection"
                            || lowered == "transfer-encoding"
                            || lowered == "content-length"
                        {
                            continue;
                        }
                        let _ = header.insert_header(name.clone(), value.clone());
                    }
                    header.insert_header("Content-Length", upstream_body.len())?;
                    header.insert_header("X-Request-Id", ctx.request_id.clone())?;
                    if route.security_headers {
                        insert_security_headers(
                            &mut header,
                            route.content_security_policy.as_deref(),
                        )?;
                    }
                    session
                        .write_response_header(Box::new(header), false)
                        .await?;
                    session
                        .write_response_body(Some(Bytes::from(upstream_body)), true)
                        .await?;
                }
                Err(error) => {
                    self.state
                        .metrics
                        .chain_failures
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    log::warn!(
                        "chain: route {} failed closed: {}",
                        route.display_name(),
                        error
                    );
                    ctx.status = 502;
                    write_json(
                        session,
                        502,
                        serde_json::json!({"error": {"code": error.code, "hop": error.hop_index, "message": error.message}}),
                    )
                    .await;
                }
            }
            return Ok(true);
        }

        Ok(false)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let config = self.state.config_snapshot();
        let Some(route) = config
            .routes
            .iter()
            .find(|r| r.display_name() == ctx.route_name)
        else {
            return Err(pingora::Error::explain(
                pingora::ErrorType::ConnectError,
                "route vanished between filter and peer selection",
            ));
        };
        let Some(upstream) = select_upstream(&self.state, &self.runtime, route) else {
            return Err(pingora::Error::explain(
                pingora::ErrorType::ConnectError,
                "no healthy upstream available",
            ));
        };
        ctx.upstream = format!("{}/{}", route.display_name(), upstream.address);
        ctx.upstream_started = Some(Instant::now());
        let sni = upstream.sni.clone().unwrap_or_else(|| route.host.clone());
        let mut peer = HttpPeer::new(upstream.address.clone(), upstream.tls, sni);
        peer.options.connection_timeout = Some(std::time::Duration::from_secs(5));
        peer.options.total_connection_timeout = Some(std::time::Duration::from_secs(10));
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_request.insert_header("X-Request-Id", ctx.request_id.clone())?;
        upstream_request.insert_header("X-Forwarded-Host", ctx.host.clone())?;
        upstream_request.insert_header("X-Forwarded-Proto", "https")?;
        // This edge is the first hop, so it stamps the true
        // downstream peer as X-Forwarded-For, replacing any
        // client-supplied value. Upstreams that log or act on
        // the client address — the Broadside canary receipts at
        // the Bunker front among them — must see the real peer,
        // never the loopback hop. Non-IP peers (unix sockets)
        // get no header rather than a fabricated one.
        let client_ip = match session.as_downstream().client_addr() {
            Some(pingora::protocols::l4::socket::SocketAddr::Inet(addr)) => {
                Some(addr.ip().to_string())
            }
            _ => None,
        };
        if let Some(ip) = client_ip {
            upstream_request.insert_header("X-Forwarded-For", ip)?;
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        ctx.status = upstream_response.status.as_u16();
        if let Some(started) = ctx.upstream_started.take() {
            self.state
                .metrics
                .record_upstream_latency(&ctx.upstream, started.elapsed().as_millis() as u64);
        }
        upstream_response.remove_header("server");
        upstream_response.insert_header("X-Request-Id", ctx.request_id.clone())?;
        let config = self.state.config_snapshot();
        if let Some(route) = config
            .routes
            .iter()
            .find(|r| r.display_name() == ctx.route_name)
        {
            if route.security_headers {
                insert_security_headers(
                    upstream_response,
                    route.content_security_policy.as_deref(),
                )?;
            }
            if let Some(cors) = &route.cors {
                let req = session.req_header();
                // A preflight the gateway did not terminate
                // (its method is ungranted) must not gain a
                // grant on the way back out.
                let ungranted_preflight = req.method.as_str() == "OPTIONS"
                    && req.headers.contains_key("access-control-request-method");
                apply_cors_response_headers(
                    upstream_response,
                    cors,
                    req.method.as_str(),
                    ungranted_preflight,
                )?;
            }
        }
        Ok(())
    }

    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        let status = if ctx.status != 0 {
            ctx.status
        } else if error.is_some() {
            502
        } else {
            session
                .response_written()
                .map(|response| response.status.as_u16())
                .unwrap_or(0)
        };
        let latency_ms = ctx.started.elapsed().as_millis() as u64;
        if status != 0 {
            self.state.metrics.record_request(
                if ctx.route_name.is_empty() {
                    "unmatched"
                } else {
                    &ctx.route_name
                },
                status,
                latency_ms,
            );
        }
        log::info!(
            "access: {} {} -> {} in {}ms",
            ctx.request_id,
            ctx.host,
            status,
            latency_ms
        );
    }
}

/// Permissions-Policy value for the hosting security header
/// set: every powerful feature denied.
const PERMISSIONS_POLICY: &str =
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";

/// Emit the hosting security header set (SPEC: parity with the
/// reference edge configuration). Insert replaces, so an
/// upstream's own values never survive next to ours; the Server
/// header is suppressed entirely. The CSP value is site config,
/// passed verbatim; None emits no CSP header.
fn insert_security_headers(
    header: &mut ResponseHeader,
    content_security_policy: Option<&str>,
) -> Result<()> {
    header.remove_header("Server");
    if let Some(policy) = content_security_policy {
        header.insert_header("Content-Security-Policy", policy)?;
    }
    header.insert_header("Cross-Origin-Opener-Policy", "same-origin")?;
    header.insert_header("Cross-Origin-Resource-Policy", "same-origin")?;
    header.insert_header("Permissions-Policy", PERMISSIONS_POLICY)?;
    header.insert_header("Referrer-Policy", "strict-origin-when-cross-origin")?;
    header.insert_header(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    )?;
    header.insert_header("X-Content-Type-Options", "nosniff")?;
    header.insert_header("X-Frame-Options", "DENY")?;
    Ok(())
}

/// Headers for a gateway-terminated CORS preflight (the
/// response half lives in apply_cors_response_headers). None
/// when the requested method is outside the policy's grants —
/// the caller then lets the request fall through unanswered by
/// the gateway. No Access-Control-Allow-Credentials is ever
/// part of the set: the schema has no credentials knob, which
/// is what makes the wildcard origin safe (see CorsConfig).
fn cors_preflight_headers(
    cors: &CorsConfig,
    requested_method: &str,
) -> Option<Vec<(String, String)>> {
    if !cors.allow_methods.iter().any(|m| m == requested_method) {
        return None;
    }
    Some(vec![
        (
            "Access-Control-Allow-Origin".to_string(),
            cors.allow_origin.clone(),
        ),
        (
            "Access-Control-Allow-Methods".to_string(),
            cors.allow_methods.join(", "),
        ),
        (
            "Access-Control-Max-Age".to_string(),
            cors.max_age_secs.to_string(),
        ),
        (
            "Vary".to_string(),
            "Origin, Access-Control-Request-Method".to_string(),
        ),
    ])
}

/// CORS response headers for a route declaring a policy.
/// Access-Control-Allow-Origin rides only on responses to
/// granted methods — a response to any other method (a CLI
/// POST upload, say) is left untouched, matching the preflight
/// grants exactly. It is also withheld from the response to an
/// ungranted preflight: OPTIONS is itself a granted method,
/// but a preflight the gateway let fall through must not come
/// back wearing a grant. Cross-Origin-Resource-Policy is
/// scoped to the route: insert_security_headers pins it to
/// same-origin, which would independently block the
/// cross-origin reads the policy exists to allow, so on a
/// policy route it is replaced with cross-origin. Insert
/// replaces, so an upstream's own values never survive next
/// to ours.
fn apply_cors_response_headers(
    header: &mut ResponseHeader,
    cors: &CorsConfig,
    method: &str,
    ungranted_preflight: bool,
) -> Result<()> {
    if !ungranted_preflight && cors.allow_methods.iter().any(|m| m == method) {
        header.insert_header("Access-Control-Allow-Origin", cors.allow_origin.clone())?;
    }
    header.insert_header("Cross-Origin-Resource-Policy", "cross-origin")?;
    Ok(())
}

impl VongolaProxy {
    /// Returns Some(true) when the request was fully handled
    /// (redirect written or an error response sent), Some(false)
    /// never, and None when authentication passed.
    async fn check_auth(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        config: &Config,
        route: &Route,
        path: &str,
        query: &str,
    ) -> Option<bool> {
        let authorization = session
            .req_header()
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        // OAuth2: redirect dance + session cookie.
        if let Some(oauth) = &route.auth.oauth2 {
            let state_secret = std::env::var(&oauth.state_secret_env).unwrap_or_default();
            let cookie_header = session
                .req_header()
                .headers
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            if let Some(token) = cookie_value(&cookie_header, crate::oauth::SESSION_COOKIE)
                && crate::auth::check_jwt(
                    state_secret.as_bytes(),
                    None,
                    Some(&format!("Bearer {token}")),
                    now_unix(),
                )
                .is_some()
            {
                return None;
            }
            if path == oauth.redirect_path {
                let params = parse_query(query);
                let code = params.get("code").cloned().unwrap_or_default();
                let state_value = params.get("state").cloned().unwrap_or_default();
                if let Some(return_to) =
                    crate::oauth::verify_state(state_secret.as_bytes(), &state_value, now_unix())
                {
                    let client_secret = std::env::var(&oauth.client_secret_env).unwrap_or_default();
                    let redirect_uri = format!("https://{}{}", ctx.host, oauth.redirect_path);
                    match crate::oauth::exchange_code(
                        &oauth.token_url,
                        &oauth.client_id,
                        &client_secret,
                        &code,
                        &redirect_uri,
                    )
                    .await
                    {
                        Ok(_access_token) => {
                            // The access token is used to mint the
                            // session and is then dropped — never
                            // logged, never stored client-side.
                            let session_jwt = crate::auth::mint_jwt(
                                state_secret.as_bytes(),
                                &serde_json::json!({"exp": now_unix() + 3600, "sub": "oauth2-user"}),
                            );
                            let mut header =
                                ResponseHeader::build(302, Some(3)).expect("response header");
                            let _ = header.insert_header("Location", return_to);
                            let _ = header.insert_header(
                                "Set-Cookie",
                                format!(
                                    "{}={session_jwt}; HttpOnly; Secure; Path=/; SameSite=Lax",
                                    crate::oauth::SESSION_COOKIE
                                ),
                            );
                            let _ = session.write_response_header(Box::new(header), false).await;
                            let _ = session.write_response_body(Some(Bytes::new()), true).await;
                            ctx.status = 302;
                            return Some(true);
                        }
                        Err(message) => {
                            log::warn!("oauth2: token exchange failed: {message}");
                            ctx.status = 502;
                            write_json(
                                session,
                                502,
                                serde_json::json!({"error": {"code": "oauth2.exchange_failed"}}),
                            )
                            .await;
                            return Some(true);
                        }
                    }
                }
                ctx.status = 400;
                write_json(
                    session,
                    400,
                    serde_json::json!({"error": {"code": "oauth2.state_invalid"}}),
                )
                .await;
                return Some(true);
            }
            // Not authenticated: start the dance.
            let return_to = session
                .req_header()
                .uri
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let state_value =
                crate::oauth::create_state(state_secret.as_bytes(), &return_to, now_unix());
            let redirect_uri = format!("https://{}{}", ctx.host, oauth.redirect_path);
            let location = crate::oauth::authorize_url(
                &oauth.authorize_url,
                &oauth.client_id,
                &redirect_uri,
                &state_value,
            );
            if let Ok(mut header) = ResponseHeader::build(302, Some(2)) {
                let _ = header.insert_header("Location", location);
                let _ = session.write_response_header(Box::new(header), false).await;
                let _ = session.write_response_body(Some(Bytes::new()), true).await;
            }
            ctx.status = 302;
            return Some(true);
        }
        // Basic / JWT.
        let jwt_secret = route
            .auth
            .jwt
            .as_ref()
            .and_then(|jwt| std::env::var(&jwt.secret_env).ok());
        let _ = config;
        if crate::auth::check_route_auth(
            &route.auth,
            authorization.as_deref(),
            jwt_secret.as_deref().map(|s| s.as_bytes()),
            now_unix(),
        ) {
            return None;
        }
        ctx.status = 401;
        if let Ok(mut header) = ResponseHeader::build(401, Some(2)) {
            let _ = header.insert_header("WWW-Authenticate", "Basic realm=\"vongola\"");
            let _ = header.insert_header("Content-Type", "application/json");
            let body = Bytes::from_static(b"{\"error\":{\"code\":\"auth.required\"}}");
            let _ = header.insert_header("Content-Length", body.len());
            let _ = session.write_response_header(Box::new(header), false).await;
            let _ = session.write_response_body(Some(body), true).await;
        }
        Some(true)
    }
}

fn cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{name}=")) {
            return Some(value.to_string());
        }
    }
    None
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            map.insert(key.to_string(), percent_decode(value));
        }
    }
    map
}

fn percent_decode(text: &str) -> String {
    let bytes = text.replace('+', " ").into_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_security_header_set_normative() {
        let csp = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'";
        let mut header = ResponseHeader::build(200, Some(9)).unwrap();
        insert_security_headers(&mut header, Some(csp)).unwrap();
        let get = |name: &str| {
            header
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(get("content-security-policy").as_deref(), Some(csp));
        assert_eq!(
            get("cross-origin-opener-policy").as_deref(),
            Some("same-origin")
        );
        assert_eq!(
            get("cross-origin-resource-policy").as_deref(),
            Some("same-origin")
        );
        assert_eq!(
            get("permissions-policy").as_deref(),
            Some(
                "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
            )
        );
        assert_eq!(
            get("referrer-policy").as_deref(),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            get("strict-transport-security").as_deref(),
            Some("max-age=31536000; includeSubDomains")
        );
        assert_eq!(get("x-content-type-options").as_deref(), Some("nosniff"));
        assert_eq!(get("x-frame-options").as_deref(), Some("DENY"));
        assert!(get("server").is_none());
    }

    #[test]
    fn validation_security_headers_without_csp() {
        let mut header = ResponseHeader::build(200, Some(8)).unwrap();
        insert_security_headers(&mut header, None).unwrap();
        assert!(header.headers.get("content-security-policy").is_none());
        assert_eq!(
            header
                .headers
                .get("x-frame-options")
                .map(|v| v.to_str().unwrap()),
            Some("DENY")
        );
    }

    #[test]
    fn adversarial_security_headers_replace_conflicts() {
        let mut header = ResponseHeader::build(200, Some(9)).unwrap();
        header
            .insert_header("X-Frame-Options", "SAMEORIGIN")
            .unwrap();
        header
            .insert_header("Strict-Transport-Security", "max-age=1")
            .unwrap();
        header
            .insert_header("Content-Security-Policy", "default-src *")
            .unwrap();
        header.insert_header("Server", "Caddy").unwrap();
        insert_security_headers(&mut header, Some("default-src 'self'")).unwrap();
        let all = |name: &str| header.headers.get_all(name).iter().count();
        assert_eq!(all("x-frame-options"), 1);
        assert_eq!(all("content-security-policy"), 1);
        assert_eq!(
            header
                .headers
                .get("content-security-policy")
                .map(|v| v.to_str().unwrap()),
            Some("default-src 'self'")
        );
        assert_eq!(
            header
                .headers
                .get("strict-transport-security")
                .map(|v| v.to_str().unwrap()),
            Some("max-age=31536000; includeSubDomains")
        );
        assert!(header.headers.get("server").is_none());
    }

    fn keys_cors() -> CorsConfig {
        CorsConfig {
            allow_methods: vec!["GET".to_string(), "HEAD".to_string(), "OPTIONS".to_string()],
            allow_origin: "*".to_string(),
            max_age_secs: 86_400,
        }
    }

    #[test]
    fn validation_cors_preflight_grants_listed_method() {
        let headers =
            cors_preflight_headers(&keys_cors(), "GET").expect("GET is granted by the keys policy");
        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("Access-Control-Allow-Origin"), Some("*"));
        assert_eq!(
            get("Access-Control-Allow-Methods"),
            Some("GET, HEAD, OPTIONS")
        );
        assert_eq!(get("Access-Control-Max-Age"), Some("86400"));
        // The fence that makes the wildcard safe: no credentials
        // header exists in the set, ever.
        assert!(get("Access-Control-Allow-Credentials").is_none());
    }

    #[test]
    fn adversarial_cors_preflight_refuses_unlisted_method() {
        // A preflight for POST (the VKS upload shape) is not
        // granted: the gateway does not answer it.
        assert!(cors_preflight_headers(&keys_cors(), "POST").is_none());
        assert!(cors_preflight_headers(&keys_cors(), "PUT").is_none());
        assert!(cors_preflight_headers(&keys_cors(), "DELETE").is_none());
    }

    #[test]
    fn validation_cors_response_headers_on_granted_method() {
        let mut header = ResponseHeader::build(200, Some(10)).unwrap();
        insert_security_headers(&mut header, None).unwrap();
        apply_cors_response_headers(&mut header, &keys_cors(), "GET", false).unwrap();
        let get = |name: &str| {
            header
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_string())
        };
        assert_eq!(get("access-control-allow-origin").as_deref(), Some("*"));
        // Route-scoped: the security set's same-origin value is
        // replaced, exactly once.
        assert_eq!(
            get("cross-origin-resource-policy").as_deref(),
            Some("cross-origin")
        );
        assert_eq!(
            header
                .headers
                .get_all("cross-origin-resource-policy")
                .iter()
                .count(),
            1
        );
        assert!(
            header
                .headers
                .get("access-control-allow-credentials")
                .is_none()
        );
    }

    #[test]
    fn adversarial_cors_response_headers_withhold_origin_on_ungranted_preflight() {
        // OPTIONS is a granted method, but this response answers
        // a preflight whose requested method (POST) was not
        // granted and which the gateway let fall through: it
        // must not come back wearing Access-Control-Allow-
        // Origin, or the fall-through would read as a grant.
        let mut header = ResponseHeader::build(200, Some(10)).unwrap();
        insert_security_headers(&mut header, None).unwrap();
        apply_cors_response_headers(&mut header, &keys_cors(), "OPTIONS", true).unwrap();
        assert!(header.headers.get("access-control-allow-origin").is_none());
        // A plain (non-preflight) OPTIONS response is a granted
        // method's response and does carry the origin.
        let mut header = ResponseHeader::build(200, Some(10)).unwrap();
        apply_cors_response_headers(&mut header, &keys_cors(), "OPTIONS", false).unwrap();
        assert_eq!(
            header
                .headers
                .get("access-control-allow-origin")
                .map(|v| v.to_str().unwrap()),
            Some("*")
        );
    }

    #[test]
    fn adversarial_cors_response_headers_withhold_origin_on_ungranted_method() {
        let mut header = ResponseHeader::build(200, Some(10)).unwrap();
        insert_security_headers(&mut header, None).unwrap();
        apply_cors_response_headers(&mut header, &keys_cors(), "POST", false).unwrap();
        // No grant on the response either: a cross-origin POST
        // response stays unreadable to browsers.
        assert!(header.headers.get("access-control-allow-origin").is_none());
        // CORP scoping is route-level, not method-level.
        assert_eq!(
            header
                .headers
                .get("cross-origin-resource-policy")
                .map(|v| v.to_str().unwrap()),
            Some("cross-origin")
        );
    }
}
