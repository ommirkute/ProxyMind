//! Codec (encode/decode), Diff and Token analyzer.

use crate::access::Perm;
use pm_policy::{Actor, ActorKind, Tier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Authorization, Result, Service, ServiceError};

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
// `default` makes every field optional to serde; the schema still lists what a call needs.
#[schemars(extend("required" = ["input"]))]
pub struct DecodeRequest {
    /// The text to encode or decode.
    pub input: String,
    /// Operations in order; empty means smart decode.
    pub ops: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
// `default` makes every field optional to serde; the schema still lists what a call needs.
#[schemars(extend("required" = ["exchange_id", "locator"]))]
pub struct TokenAnalyzerRequest {
    /// The request that issues a token (e.g. a login or a page setting a cookie).
    pub exchange_id: i64,
    /// Where the token is: cookie:<name>, header:<name>, json:/pointer or between:<start>|<end>.
    pub locator: String,
    /// How many tokens to collect (default 100, 10–500).
    #[schemars(range(min = 10, max = 500))]
    pub samples: Option<usize>,
    /// Send with this test identity's credentials (names from the identities list; "anonymous" for none).
    pub identity: Option<String>,
    /// Run a previously approved request. All other fields must be identical.
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TokenAnalyzerResult {
    /// Statistics only: the tokens themselves are live secrets and aren't returned.
    Done {
        requests: usize,
        found: usize,
        analysis: pm_tools::token_analyzer::Analysis,
        exchange_ids: Vec<i64>,
    },
    PendingApproval {
        approval_id: String,
        summary: String,
        reasons: Vec<String>,
    },
    Denied {
        reasons: Vec<String>,
    },
}

fn text_of(raw: &[u8], max: usize) -> String {
    let t = String::from_utf8_lossy(raw);
    if t.len() <= max {
        return t.into_owned();
    }
    let mut cut = max;
    while !t.is_char_boundary(cut) {
        cut -= 1;
    }
    t[..cut].to_string()
}

/// A change to a request in the Replay editor (nothing is sent).
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestTransform {
    /// GET ⇄ POST, moving the parameters between query and body.
    ChangeMethod { raw: String },
    /// Re-encode the body's parameters.
    ConvertBody { raw: String, to: pm_tools::reqedit::BodyEncoding },
}

impl Service {
    /// Rewrites a request's text (method or body encoding); nothing is sent.
    pub fn request_transform(&self, t: &RequestTransform) -> Result<Value> {
        let (RequestTransform::ChangeMethod { raw } | RequestTransform::ConvertBody { raw, .. }) = t;
        if raw.len() > pm_tools::codec::MAX_OUTPUT {
            return Err(ServiceError::Invalid("request larger than 4 MB".into()));
        }
        let out = match t {
            RequestTransform::ChangeMethod { raw } => pm_tools::reqedit::change_method(raw),
            RequestTransform::ConvertBody { raw, to } => pm_tools::reqedit::convert_body(raw, *to),
        }
        .map_err(ServiceError::Invalid)?;
        Ok(json!({ "raw": out }))
    }

    /// Encodes/decodes locally (nothing is sent).
    pub fn decode(&self, req: &DecodeRequest) -> Result<Value> {
        if req.input.len() > pm_tools::codec::MAX_OUTPUT {
            return Err(ServiceError::Invalid("input larger than 4 MB".into()));
        }
        let steps = if req.ops.is_empty() {
            pm_tools::codec::smart_decode(&req.input)
        } else {
            pm_tools::codec::chain(&req.ops, &req.input).map_err(|e| ServiceError::Invalid(e.to_string()))?
        };
        Ok(json!({ "steps": steps, "ops": pm_tools::codec::OPS }))
    }

    /// Compares two recorded exchanges: a semantic response diff and line
    /// diffs of the requests and responses (secrets hidden for agents).
    pub fn compare_exchanges(&self, actor: &Actor, a: i64, b: i64) -> Result<Value> {
        self.require_actor(actor, Perm::HistoryRead)?;
        let get = |id: i64| -> Result<pm_store::Exchange> {
            self.store.read(|db| db.get_exchange(id))?.ok_or_else(|| ServiceError::NotFound(format!("exchange {id}")))
        };
        let (ea, eb) = (get(a)?, get(b)?);
        let redact = |s: String, host: &str| match self.redactor_for(actor) {
            Some(r) => r.redact_from(&s, host),
            None => s,
        };
        let (ha, hb) = (ea.summary.host.as_str(), eb.summary.host.as_str());
        let req_a = redact(text_of(&ea.request, 200_000), ha);
        let req_b = redact(text_of(&eb.request, 200_000), hb);
        let resp_a = redact(ea.response.as_deref().map(|r| text_of(r, 200_000)).unwrap_or_default(), ha);
        let resp_b = redact(eb.response.as_deref().map(|r| text_of(r, 200_000)).unwrap_or_default(), hb);
        let semantic = match (&ea.response, &eb.response) {
            (Some(x), Some(y)) => {
                let d = pm_diff::diff(x, y, &Default::default());
                json!({ "similarity": d.similarity, "summary": d.summary, "differences": d.differences })
            }
            _ => Value::Null,
        };
        let mut out = json!({
            "a": a, "b": b,
            "response_semantic": semantic,
            "request_lines": pm_tools::linediff::diff(&req_a, &req_b),
            "response_lines": pm_tools::linediff::diff(&resp_a, &resp_b),
        });
        if actor.kind == ActorKind::Agent {
            out["notice"] = json!(pm_ai::UNTRUSTED_NOTICE);
        }
        Ok(out)
    }

    /// Line diffs for an exchange that rules or the intercept editor changed, one entry per changed message:
    /// `{phase, from_label, to_label, lines}` where `lines` has the shape of `compare_exchanges`. The request goes
    /// from the client's (`request_original`) to the one sent to the server; the response from the server's to the
    /// one delivered to the client. Empty when nothing changed. Redacted for agents.
    pub fn change_diffs(&self, actor: &Actor, ex: &pm_store::Exchange) -> Vec<Value> {
        if self.require_actor(actor, Perm::HistoryRead).is_err() {
            return Vec::new();
        }
        let host = ex.summary.host.as_str();
        let redact = |s: String| match self.redactor_for(actor) {
            Some(r) => r.redact_from(&s, host),
            None => s,
        };
        let mut out = Vec::new();
        if let Some(orig) = &ex.request_original {
            let lines =
                pm_tools::linediff::diff(&redact(text_of(orig, 200_000)), &redact(text_of(&ex.request, 200_000)));
            out.push(json!({
                "phase": "request", "from_label": "as the browser sent it", "to_label": "as sent to the server",
                "lines": lines,
            }));
        }
        if let (Some(server), Some(delivered)) = (&ex.response, &ex.response_delivered) {
            let lines =
                pm_tools::linediff::diff(&redact(text_of(server, 200_000)), &redact(text_of(delivered, 200_000)));
            out.push(json!({
                "phase": "response", "from_label": "as the server sent it", "to_label": "as delivered to the browser",
                "lines": lines,
            }));
        }
        out
    }

    /// Analyses pasted tokens (nothing is sent).
    pub fn token_analyzer_analyze(&self, tokens: &[String]) -> Result<pm_tools::token_analyzer::Analysis> {
        if tokens.len() < 2 || tokens.len() > 100_000 {
            return Err(ServiceError::Invalid("give 2 to 100000 tokens".into()));
        }
        Ok(pm_tools::token_analyzer::analyze(tokens))
    }

    /// Re-sends a token-issuing request and analyses the tokens it returns.
    pub async fn token_analyzer_run(&self, actor: &Actor, req: TokenAnalyzerRequest) -> Result<TokenAnalyzerResult> {
        self.require_actor(actor, Perm::HistoryRead)?;
        let samples = req.samples.unwrap_or(100).clamp(10, 500);
        if !["cookie:", "header:", "json:", "between:"].iter().any(|p| req.locator.starts_with(p)) {
            return Err(ServiceError::Invalid(
                "locator: cookie:<name>, header:<name>, json:/pointer or between:<a>|<b>".into(),
            ));
        }
        let ex = self
            .store
            .read(|db| db.get_exchange(req.exchange_id))?
            .ok_or_else(|| ServiceError::NotFound(format!("exchange {}", req.exchange_id)))?;
        let raw = self.redactor_of(actor).redact_from(&String::from_utf8_lossy(&ex.request), &ex.summary.host);
        let endpoint = pm_replay::Endpoint::new(&ex.summary.scheme, &ex.summary.host, ex.summary.port);
        let out = self.outgoing(actor, endpoint, raw.as_bytes(), true)?;
        // Many copies of a state-changing request (a login) is intrusive.
        let tier = Tier::for_http_request(&out.raw).0.max(Tier::ActiveSafe);
        let extra = json!({ "token_analyzer": { "samples": samples, "locator": req.locator } });
        match self.gate_send_with(
            actor,
            "token_analyzer_run",
            &out,
            req.identity.as_deref(),
            true,
            req.approval_id.as_deref(),
            Some(tier),
            extra,
        )? {
            Authorization::Allowed { .. } => {}
            Authorization::Denied { reasons } => return Ok(TokenAnalyzerResult::Denied { reasons }),
            Authorization::PendingApproval { approval_id, summary, reasons } => {
                return Ok(TokenAnalyzerResult::PendingApproval {
                    approval_id,
                    summary: format!("token analyzer ×{samples}: {summary}"),
                    reasons,
                });
            }
        }
        let mut tokens = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..samples {
            let (sent, _) = self.send_as(actor, &out, req.identity.as_deref(), true, "token_analyzer").await?;
            ids.push(sent.exchange_id);
            if let Some(t) = sent
                .response
                .as_deref()
                .and_then(|r| pm_tools::token_analyzer::extract(&String::from_utf8_lossy(r), &req.locator))
            {
                tokens.push(t);
            }
        }
        if tokens.len() < 2 {
            return Err(ServiceError::Invalid(format!(
                "found the token in {} of {samples} responses; check the locator",
                tokens.len()
            )));
        }
        Ok(TokenAnalyzerResult::Done {
            requests: samples,
            found: tokens.len(),
            analysis: pm_tools::token_analyzer::analyze(&tokens),
            exchange_ids: ids,
        })
    }
}
