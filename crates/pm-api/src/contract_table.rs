//! The route table behind `docs/api/openapi.json` (ADR-0019): one row for every method of every route that
//! `routes::api()` registers. The test `route_table_matches_router` compares this table with the router's source,
//! so a route cannot be added, renamed or removed in one place only.
//!
//! The operation id is the handler's name in `routes.rs`. A request type names the Rust type the handler reads;
//! a response type is the service type the handler returns. Handlers that build their JSON on the spot (`json!`)
//! or return `serde_json::Value` are described as untyped JSON with the keys the handler actually writes.

use pm_service::api_types::*;
use pm_service::pm_store::HistoryFilter;
use pm_service::*;

use crate::auth_api::{
    EnrolBeginBody, EnrolConfirmBody, InviteAcceptBody, InviteCreateBody, InviteCreated, InviteView, LoginBody,
    LoginResponse, MeResponse, MemberRoleBody, MemberView, OkResponse, PasswordBody, PreferencesBody,
    PreferencesResponse, RecoveryCodesResponse, RevokeAllBody, RevokedResponse, SecondFactorBody, SessionView,
    SetupBody, StateResponse, TotpConfirmBody, TotpEnrolmentResponse, UserView,
};
use crate::contracts::{Operation, op};
use crate::egress_api::EgressView;
use crate::export_api::{ProjectExportBody, ProjectSealBody, ProjectUnsealBody};
use crate::import_api::ProjectImportedView;
use crate::lifecycle_api::{
    AdminProjectView, ProjectArchiveBody, ProjectCreateBody, ProjectDeleteBody, ProjectQuotaBody, ProjectRenameBody,
    ProjectSuspendBody,
};
use crate::oidc_api::{
    OidcCallbackQuery, OidcIdentityView, OidcInviteBody, OidcLinkBody, OidcProviderBody, OidcProviderView,
    OidcStartQuery, OidcStartResponse, OidcTestResponse,
};
use crate::passkey_api::{
    EnrolLinkBody, EnrolLinkInfo, EnrolLinkPasskeyBody, EnrolLinkPasswordBody, EnrolmentLinkCreated,
    InvitePasskeyOptionsBody, LoginOptionsBody, NewAccountPasskeyBody, PasskeyAddBody, PasskeyAdded, PasskeyLoginBody,
    PasskeyOptionsResponse, PasskeyRenameBody, PasskeyRequiredBody, PasskeyRequiredResponse, PasskeyView,
    SetupPasskeyOptionsBody,
};
use crate::project::ProjectView;
use crate::routes::{BytesQuery, EventsQuery};
use crate::tokens_api::{TokenCreateBody, TokenCreated, TokenView, TokensQuery};

const ZIP: &str = "application/zip";

/// Every operation of the API, in the order of the router.
#[rustfmt::skip]
pub fn operations() -> Vec<Operation> {
    vec![
        op("get", "/status", "status", "Version, project, who you are, the engagement and its counters.")
            .json("Object with `version`, `project`, `you_are`, `engagement`, `in_scope` (list of patterns), `counters` and `safe_mode` (true while this installation does not trust the project)."),
        op("get", "/roe", "roe_get", "The rules of engagement as text and as parsed.").out::<RoeView>(),
        op("put", "/roe", "roe_put", "Replace the rules of engagement.").body::<RoeBody>().out::<RoeView>(),
        op("get", "/setup", "setup", "How to point a browser at the proxy: address, CA availability and fingerprint.")
            .json("Object with `proxy`, `ca_available`, `ca_sha256` and `browser_available`."),
        op("get", "/setup/mobile", "setup_mobile", "How a phone or tablet reaches ProxyMind's setup page: URLs on the LAN, a QR code (SVG) of the first, and the CA fingerprint.")
            .out::<MobileSetup>(),
        op("get", "/ca.pem", "ca_pem", "The proxy's CA certificate (PEM) as a download.")
            .download("application/x-pem-file", "The CA certificate."),
        op("post", "/browser/open", "browser_open", "Open the built-in browser through the proxy.")
            .body::<pm_service::BrowserOpenRequest>().out::<BrowserOpened>(),
        op("post", "/roe/check", "roe_check", "Parse rules of engagement text without saving it.")
            .body::<RoeBody>().json("The parse result of the text (what is in and out of scope, and any problems)."),
        op("get", "/events", "events", "Server-sent events: counters, or typed events for the topics asked for.")
            .query::<EventsQuery>().sse(),
        op("get", "/exchanges", "exchanges", "Search recorded exchanges, newest first.").query::<HistoryFilter>().out::<ExchangePage>(),
        op("get", "/exchanges/{id}", "exchange", "One exchange: summary, request and response text, and a model-safe view.")
            .query::<BytesQuery>()
            .json("Object with `summary`, `request`, `response`, `request_body` / `response_body` (the decoded body text: de-chunked, decompressed, markup kept; null when absent or binary), `view`, `request_protobuf` / `response_protobuf` (gRPC and Protobuf bodies as editable text, one `@message` per gRPC message, with `grpc-status` / `grpc-message` when present; absent for other traffic), plus `request_truncated` / `response_truncated` when cut and `request_b64` / `response_b64` with `bytes=1`. When rules or an edit in the intercept queue changed the traffic, `request` is what was sent to the server and `response` is what the server sent, as always; `request_original` is the request as the client sent it and `response_delivered` is the response as delivered to the client (text, cut by `max` like the others, with `*_truncated`; also `request_original_b64` / `response_delivered_b64` with `bytes=1`; each absent when unchanged). `changes` lists what changed them (`phase`, `by` rule, intercept or hook, `name`, optional `note`; empty when nothing did). `diffs` has one line diff per changed message (`phase`, `from_label`, `to_label`, `lines` in the shape of `/tools/compare`): the request from the client's to the one sent, the response from the server's to the delivered one. The `view` carries `request_original` and `response_delivered` too, redacted and marked untrusted for agents."),
        op("post", "/search", "search", "Search recorded traffic for text or a regular expression.")
            .body::<SearchRequest>().out::<SearchResult>(),
        op("post", "/search/ws", "search_ws", "Search recorded WebSocket messages.").body::<WsSearchRequest>().out::<WsSearchResult>(),
        op("get", "/sitemap", "sitemap", "Hosts and paths seen in recorded traffic.").query::<SiteQuery>().out::<Vec<SiteView>>(),
        op("get", "/exchanges/{id}/ws", "ws_messages", "Messages of one recorded WebSocket connection.").query::<WsQuery>().out::<WsPage>(),
        op("put", "/exchanges/{id}/annotation", "annotate", "Set the highlight and comment of an exchange.")
            .body::<AnnotationBody>().out::<pm_service::pm_store::ExchangeSummary>(),
        op("get", "/ws/history", "ws_history", "Recorded WebSocket messages across connections.").query::<WsHistoryQuery>().out::<WsHistoryPage>(),
        op("get", "/ui/{key}", "ui_get", "A value the web UI saved under this key.").json_any("Whatever JSON was saved (null if nothing)."),
        op("put", "/ui/{key}", "ui_put", "Save a value for the web UI under this key.")
            .any_body("Any JSON value, up to the UI state size limit.").json("Object with `saved` (the key)."),
        op("get", "/exchanges/{id}/curl", "exchange_curl", "The exchange as a cURL command.").json("Object with `command`."),
        op("get", "/exchanges/{id}/code", "exchange_code", "The exchange as a code snippet.").query::<CodeQuery>().json("Object with `code`."),
        op("post", "/tools/code", "tools_code", "A request as a code snippet.").body::<CodeBody>().json("Object with `code`."),
        op("get", "/match-replace/presets", "rules_presets", "Ready-made match-and-replace rules.").out::<Vec<pm_service::pm_proxy::presets::Preset>>(),
        op("post", "/import/har", "import_har", "Import a HAR document as recorded traffic.").body::<ImportRequest>().out::<ImportResult>(),
        op("post", "/export/har", "export_har", "Export recorded traffic as a HAR download.")
            .body::<ExportRequest>().download("application/json", "The HAR document."),
        op("post", "/tools/curl", "tools_curl", "Turn a cURL command into a raw request.").body::<CurlBody>().out::<CurlParsed>(),
        op("post", "/ws/replay", "ws_replay", "Replay a recorded WebSocket session with edited messages.")
            .body::<WsReplayRequest>().out::<WsReplayResult>(),
        op("get", "/streams", "streams_list", "Raw TCP and TLS streams the proxy relayed and recorded, newest first.")
            .query::<pm_service::pm_store::StreamFilter>().out::<StreamPage>(),
        op("get", "/streams/{id}", "stream_get", "One recorded stream with its first chunks (base64 plus a text preview each).")
            .query::<StreamChunksQuery>().out::<StreamDetail>(),
        op("get", "/streams/{id}/chunks", "stream_chunks", "A page of one stream's chunks, oldest first.")
            .query::<StreamChunksQuery>().out::<StreamChunkPage>(),
        op("post", "/streams/{id}/replay", "stream_replay", "Replay a stream to the same target (optionally with edited chunks) and record the result as a new stream.")
            .body::<StreamReplayRequest>().out::<StreamReplayResult>(),
        op("post", "/race", "race", "Send the same request several times at once.").body::<RaceRequest>().out::<RaceResult>(),
        op("post", "/replay/group", "replay_group", "Send a group of requests in order or in parallel.").body::<GroupRequest>().out::<GroupResult>(),
        op("post", "/fuzzer", "fuzzer", "Run a fuzzer attack and wait for the result.").body::<FuzzerRequest>().out::<FuzzerResult>(),
        op("get", "/fuzzer/attacks", "attacks_list", "Fuzzer attacks started in the background.").out::<Vec<AttackSummary>>(),
        op("post", "/fuzzer/attacks", "attack_start", "Start a fuzzer attack in the background.").body::<FuzzerRequest>().out::<FuzzerStart>(),
        op("get", "/fuzzer/attacks/{id}", "attack_status", "Status and result rows of a background attack.")
            .id_is_string().query::<FromQuery>().out::<AttackView>(),
        op("post", "/fuzzer/attacks/{id}/{action}", "attack_control", "Pause, resume or stop a background attack (`action`).")
            .id_is_string().json("Object with `status` (the attack's new status)."),
        op("post", "/crawl", "crawl", "Crawl a site and record what it finds.").body::<CrawlRequest>().out::<CrawlResult>(),
        op("post", "/discover", "discover", "Look for files and folders by trying words.").body::<DiscoverRequest>().out::<DiscoverResult>(),
        op("post", "/tools/decode", "tools_decode", "Encode or decode text locally.").body::<DecodeRequest>()
            .json("Object with `steps` (each decoding step) and `ops` (the available operations)."),
        op("post", "/tools/protobuf/decode", "tools_protobuf_decode", "Decode a gRPC or Protobuf body into editable text, without a schema.")
            .body::<ProtobufDecodeRequest>().out::<ProtobufDecoded>(),
        op("post", "/tools/protobuf/encode", "tools_protobuf_encode", "Encode edited Protobuf text back into body bytes (framed for gRPC if asked).")
            .body::<ProtobufEncodeRequest>().out::<ProtobufEncoded>(),
        op("post", "/tools/request-transform", "tools_request_transform", "Change the method or body encoding of a request text.")
            .body::<RequestTransform>().json("Object with `raw` (the rewritten request)."),
        op("post", "/tools/compare", "tools_compare", "Compare two recorded exchanges.").body::<CompareBody>()
            .json("A semantic response diff and a line diff of the two exchanges."),
        op("post", "/tools/token-analyzer", "tools_token_analyzer", "Collect tokens by sending a request repeatedly, then analyze them.")
            .body::<TokenAnalyzerRequest>().out::<TokenAnalyzerResult>(),
        op("post", "/tools/token-analyzer/analyze", "tools_token_analyzer_analyze", "Analyze tokens you already have.")
            .body::<TokensBody>().out::<pm_service::pm_tools::token_analyzer::Analysis>(),
        op("get", "/openapi", "openapi_get", "The API description imported into the model.").json_any("The stored import summary, or null."),
        op("post", "/openapi/import", "openapi_import", "Import an OpenAPI description of the target.")
            .body::<OpenApiImportRequest>().out::<OpenApiImportResult>(),
        op("get", "/graphql", "graphql_get", "The GraphQL schema imported into the model.").json_any("The stored import summary, or null."),
        op("post", "/graphql/import", "graphql_import", "Import a GraphQL schema (pasted, from an exchange, or by introspection).")
            .body::<GraphQlImportRequest>().out::<GraphQlImportResult>(),
        op("post", "/replay", "replay", "Send a request, as recorded or edited, through the policy gate.")
            .body::<ReplayRequest>().out::<ReplayResult>(),
        op("get", "/approvals", "approvals", "Approval requests, newest first (`status=all` or none: every status). A person sees all of them; an agent, CI or plugin token sees only its own.")
            .query::<StatusQuery>().out::<Vec<ApprovalRow>>(),
        op("post", "/approvals/{id}/{decision}", "decide", "Approve or deny a request (`decision` is `approve` or `deny`).")
            .id_is_string().out::<ApprovalRow>(),
        op("get", "/identities", "identities", "Saved identities (sessions to test as).").out::<Vec<IdentityInfo>>(),
        op("post", "/identities/capture", "identity_capture", "Save the credentials of a recorded exchange as an identity.")
            .body::<CaptureBody>().out::<IdentityInfo>(),
        op("put", "/identities/{name}/hosts", "identity_hosts", "Replace the hosts an identity's credentials may be sent to (people only). Each host covers itself and its subdomains; a send as the identity toward any other host is refused. An empty list stops it being applied anywhere.")
            .body::<IdentityHostsBody>().out::<IdentityInfo>(),
        op("post", "/identities/{name}/check", "identity_check", "Check whether an identity is still logged in.").out::<IdentityCheck>(),
        op("post", "/identities/record-login", "identity_record_login", "Record a login flow from exchanges so it can be repeated.")
            .body::<RecordLoginBody>().out::<LoginRecording>(),
        op("post", "/identities/{name}/learn-logged-out", "identity_learn_logged_out", "Learn what a logged-out response looks like for an identity.")
            .out::<LoggedOutLearned>(),
        op("get", "/history/mark", "history_mark", "The id of the newest exchange, to mark a point in time.").json("Object with `id`."),
        op("post", "/authz/check", "authz_check", "Replay one recorded request as several identities and classify the responses.")
            .body::<AuthzCheckRequest>().out::<AuthzReport>(),
        op("get", "/authz/results", "authz_results", "Stored access-control results.").query::<ExchangeQuery>().out::<Vec<pm_service::pm_store::AuthzRow>>(),
        op("get", "/authz/candidates", "authz_candidates", "Recorded requests worth an access-control check.").out::<Vec<pm_service::pm_model::AuthzCandidate>>(),
        op("post", "/authz/matrix", "authz_matrix", "Test every operation as every identity.").body::<AuthzMatrixRequest>().out::<AuthzMatrix>(),
        op("get", "/model/snapshots", "model_snapshots", "Saved snapshots of the application model.").out::<Vec<SnapshotInfo>>(),
        op("post", "/model/snapshots", "model_snapshot_save", "Save a snapshot of the application model.").body::<SnapshotBody>().out::<SnapshotInfo>(),
        op("get", "/model/changes", "model_changes", "What changed in the model since a snapshot.").query::<ChangesQuery>().out::<ModelChanges>(),
        op("get", "/model", "model", "The application model built from recorded traffic.").query::<ModelFilter>()
            .json("Object with the model's operations and, with `include_objects`, its objects."),
        op("get", "/coverage", "coverage", "Which operations have been tested.").query::<CoverageQuery>().out::<pm_service::pm_ledger::Coverage>(),
        op("get", "/scan/issues", "scan_issues", "Passive scan: issues found in recorded traffic.").query::<ScanFilter>().out::<Vec<ScanIssue>>(),
        op("post", "/scan/active", "scan_active", "Active scan of one recorded request.").body::<ActiveScanRequest>().out::<ActiveScanResult>(),
        op("get", "/scan/tasks", "scan_tasks_list", "Background scan tasks.").out::<Vec<ScanTaskView>>(),
        op("post", "/scan/tasks", "scan_task_start", "Start a crawl-and-audit background task.").body::<ScanTaskRequest>().out::<ScanTaskView>(),
        op("get", "/scan/tasks/{id}", "scan_task_status", "Status of a background scan task.").id_is_string().out::<ScanTaskView>(),
        op("post", "/scan/tasks/{id}/cancel", "scan_task_cancel", "Cancel a scan task.").id_is_string().out::<ScanTaskView>(),
        op("post", "/scan/tasks/{id}/pause", "scan_task_pause", "Pause a scan task.").id_is_string().out::<ScanTaskView>(),
        op("post", "/scan/tasks/{id}/resume", "scan_task_resume", "Resume a paused scan task.").id_is_string().out::<ScanTaskView>(),
        op("get", "/collaborator", "collaborator_status", "State of the out-of-band listeners.").out::<CollaboratorStatus>(),
        op("post", "/collaborator/listener", "collaborator_listen", "Start the out-of-band HTTP listener.").body::<ListenBody>().out::<CollaboratorStatus>(),
        op("post", "/collaborator/smtp", "collaborator_smtp", "Start the out-of-band SMTP listener.").body::<SmtpBody>().out::<CollaboratorStatus>(),
        op("get", "/collaborator/payloads", "collaborator_payloads", "Payloads created so far.").query::<CollabQuery>().out::<Vec<CollaboratorPayload>>(),
        op("post", "/collaborator/payloads", "collaborator_payload", "Create an out-of-band payload.").body::<PayloadBody>().out::<CollaboratorPayload>(),
        op("get", "/collaborator/interactions", "collaborator_interactions", "Calls the listeners received.")
            .query::<CollabQuery>().out::<Vec<CollaboratorInteraction>>(),
        op("get", "/collaborator/probes", "collaborator_probes", "Probes sent with out-of-band payloads.").query::<ProbesQuery>().out::<Vec<CollaboratorProbe>>(),
        op("get", "/organizer", "organizer_list", "Exchanges kept in the organizer.").query::<OrganizerQuery>().out::<Vec<OrganizerItem>>(),
        op("post", "/organizer", "organizer_add", "Keep an exchange in the organizer.").body::<OrganizerAdd>().out::<OrganizerItem>(),
        op("patch", "/organizer/{id}", "organizer_update", "Change the status or note of an organizer item.").body::<OrganizerUpdate>().out::<OrganizerItem>(),
        op("delete", "/organizer/{id}", "organizer_delete", "Remove an item from the organizer.").json("Object with `deleted` (the id)."),
        op("get", "/comments", "comments_list", "The comments on an exchange, a finding or a scanner lead, oldest first, as the caller may see them: a viewer only the ones for everyone, with secrets replaced by placeholders; an agent's wrapped as untrusted content.")
            .query::<CommentsQuery>().out::<Vec<CommentView>>(),
        op("get", "/comments/counts", "comment_counts", "How many live comments each of up to 500 exchanges, findings or leads has, as the caller may see them.")
            .query::<CommentCountsQuery>().out::<CommentCounts>(),
        op("post", "/comments", "comment_add", "Add a comment. A comment for everyone that holds a secret is refused with `422 secret_in_shared_comment` and a redacted `preview`; send it again with `accept_redacted` to store the redacted text.")
            .body::<NewCommentRequest>().out::<CommentView>(),
        op("post", "/comments/check", "comment_check", "Whether a text would be refused as a comment for everyone because it holds a secret, and what it would be stored as. Stores nothing.")
            .body::<CommentCheckRequest>().out::<CommentCheck>(),
        op("patch", "/comments/{id}", "comment_edit", "Change a comment's text or audience (its author only; a new revision is kept).")
            .body::<CommentEdit>().out::<CommentView>(),
        op("delete", "/comments/{id}", "comment_delete", "Delete a comment to a tombstone (its author or an owner). With `purge=true` (an owner, fresh sign-in on a server) the text of every revision is blanked as well.")
            .query::<CommentDeleteQuery>().json("Object with `deleted` (the id) and `purged`."),
        op("get", "/assignments", "assignments_list", "Who holds which finding or Organizer item, most recently changed first; `assignee=me&state=open,in_progress` is the caller's own work. Owners and testers only (people, not tokens of agents).")
            .query::<AssignmentsQuery>().out::<Vec<AssignmentView>>(),
        op("get", "/assignments/members", "assignments_members", "The members an item can be assigned to: owners and testers of the project. Owners and testers only.")
            .out::<Vec<AssignableMember>>(),
        op("put", "/assignments/{kind}/{id}", "assignment_set", "Assign, reassign or unassign a finding (`kind` finding) or an Organizer item (`organizer`) and move its state: `assignee` is a member's handle (an owner or tester, else `422 assignee_not_assignable`), `unassign` frees it, `state` is open, in_progress, review or done. Owners and testers only.")
            .body::<AssignmentSet>().out::<AssignmentView>(),
        op("get", "/presence", "presence_list", "Who is here now, one row per person with the pages, findings or exchanges their open tabs show, and whether presence is on for the project. Owners and testers who are people only (a viewer, an agent or a token neither appears nor sees).")
            .out::<PresenceList>(),
        op("put", "/presence", "presence_set", "Say what one tab is looking at, when it changes: `presence_id` from the `hello` event of the event stream, a `page` from the fixed list (`null` while the tab is hidden) and perhaps an `object` of kind exchange or finding. Never a URL or a title: a page outside the list is `422 presence_page`, an unknown key is refused, two updates a second for a tab and thirty a minute for a person are the limit (`429 presence_rate`). An id that is not the caller's, or is gone, is 404. Owners and testers who are people only.")
            .body::<PresenceUpdate>().json("Object with `ok`."),
        op("put", "/presence/settings", "presence_settings_set", "An owner's switch for presence in the whole project (on by default once the project has two working members). Off empties presence at once; on shows from the streams opened afterwards. Audited.")
            .body::<PresenceSettings>().out::<PresenceState>(),
        op("get", "/comments/{id}/history", "comment_history", "Every revision of a comment: for its author while it lives, and for an owner always.")
            .out::<Vec<CommentRevisionView>>(),
        op("post", "/engage/comments", "engage_comments", "Comments found in recorded responses.").body::<EngageFilter>().out::<Vec<FoundComment>>(),
        op("post", "/engage/scripts", "engage_scripts", "Scripts found in recorded responses.").body::<EngageFilter>().out::<Vec<FoundScript>>(),
        op("post", "/engage/js-endpoints", "engage_js_endpoints", "Endpoints referenced from recorded JavaScript.").body::<EngageFilter>().out::<Vec<FoundEndpoint>>(),
        op("post", "/engage/logic", "engage_logic", "Business-logic leads from recorded traffic.").body::<EngageFilter>().out::<LogicReport>(),
        op("post", "/traffic/triage", "traffic_triage", "Rank recorded exchanges by how interesting they look.").body::<TriageBody>().out::<Vec<TriageItem>>(),
        op("get", "/memory", "memory_list", "Notes remembered about targets.").query::<HostQuery>().out::<Vec<Memory>>(),
        op("delete", "/memory/{id}", "memory_delete", "Forget a remembered note.").json("Object with `deleted` (the id)."),
        op("get", "/update", "update_get", "Update-check settings and the last answer.").out::<UpdateStatus>(),
        op("put", "/update", "update_set", "Turn the daily update check on or off.").body::<UpdateSet>().out::<UpdateStatus>(),
        op("get", "/skills", "skills_list", "Built-in and custom skills (prompt recipes).").out::<Vec<Skill>>(),
        op("post", "/skills/{name}", "skill_get", "Fill a skill's template with arguments.")
            .body::<std::collections::BTreeMap<String, String>>().json("Object with `skill` and `text` (the filled template)."),
        op("post", "/update/check", "update_check", "Check for a new version now.").body::<UpdateCheck>().out::<UpdateStatus>(),
        op("post", "/recon/dns", "recon_dns", "Look up DNS records of a host.").body::<ReconDns>().out::<DnsReport>(),
        op("post", "/recon/wayback", "recon_wayback", "List captures of a host in the web archive.").body::<ReconWayback>().out::<WaybackReport>(),
        op("post", "/engage/analyze", "engage_analyze", "Summary analysis of a target's recorded traffic.").body::<EngageFilter>().out::<TargetAnalysis>(),
        op("post", "/engage/references", "engage_references", "Exchanges that reference the response of this one.")
            .body::<EngageExchange>().out::<Vec<pm_service::pm_store::ExchangeSummary>>(),
        op("post", "/engage/csrf", "engage_csrf", "A CSRF proof-of-concept page for a recorded request.").body::<EngageExchange>().json("Object with `html`."),
        op("post", "/engage/clickjacking", "engage_clickjacking", "Whether a recorded page can be framed, with a proof-of-concept page.")
            .body::<EngageExchange>().out::<pm_service::pm_tools::engage::Clickjacking>(),
        op("get", "/plugins", "plugins", "Installed plugins and their state.").out::<PluginsView>(),
        op("post", "/plugins/check", "plugin_check", "Run a plugin check on a recorded exchange.").body::<PluginCheckRequest>().out::<PluginCheckResult>(),
        op("put", "/plugins/{name}", "plugin_set", "Turn a plugin on or off.").body::<PluginSet>().out::<PluginsView>(),
        op("post", "/plugins/{name}/accept", "plugin_accept", "A person accepts the permissions a version 2 plugin declares (and the plugin turns on).").out::<PluginsView>(),
        op("put", "/plugins/{name}/hooks/{kind}", "plugin_hook_set", "Turn a plugin's request or response hook on or off, reorder it, pause or resume it.").body::<PluginHookSet>().out::<PluginsView>(),
        op("get", "/plugins/{name}/panels/{panel}", "plugin_panel", "The data of a plugin panel.").query::<PanelQuery>().out::<pm_service::pm_plugin::panel::PanelData>(),
        op("get", "/scan/profiles", "scan_profiles", "Scan profiles, built-in and saved.").out::<Vec<ScanProfile>>(),
        op("post", "/scan/profiles", "scan_profile_save", "Save a scan profile.").body::<ScanProfile>().out::<Vec<ScanProfile>>(),
        op("get", "/scan/custom-checks", "custom_checks", "Saved custom checks.").out::<Vec<SavedCustomCheck>>(),
        op("post", "/scan/custom-checks", "custom_check_save", "Save a custom check written as YAML.").body::<CheckYaml>().out::<SavedCustomCheck>(),
        op("delete", "/scan/custom-checks/{id}", "custom_check_delete", "Delete a custom check.").id_is_string().json("Object with `deleted` (true if it existed)."),
        op("post", "/scan/custom", "custom_scan", "Run custom checks against recorded traffic.").body::<CustomScanRequest>().out::<CustomScanResult>(),
        op("post", "/dom/test", "dom_test", "Render a recorded page in the browser and look for DOM-based problems.").body::<DomTestRequest>().out::<DomTestResult>(),
        op("delete", "/scan/profiles/{name}", "scan_profile_delete", "Delete a saved scan profile.").json("Object with `deleted` (true if it existed)."),
        op("get", "/scan/schedules", "scan_schedules", "Scheduled scans.").out::<Vec<ScanSchedule>>(),
        op("post", "/scan/schedules", "scan_schedule_save", "Save a scheduled scan.").body::<ScanSchedule>().out::<ScanSchedule>(),
        op("delete", "/scan/schedules/{id}", "scan_schedule_delete", "Delete a scheduled scan.").json("Object with `deleted` (true if it existed)."),
        op("post", "/scan/schedules/{id}/run", "scan_schedule_run", "Run a scheduled scan now.").out::<ScanTaskView>(),
        op("get", "/hypotheses", "hypotheses", "Hypotheses to test, newest first.").query::<StatusQuery>().out::<Vec<pm_service::pm_ledger::Hypothesis>>(),
        op("get", "/findings", "findings", "Findings, optionally of one status.").query::<StatusQuery>().json_list("Findings; each is an object (id, title, severity, status, evidence and more)."),
        op("post", "/findings", "finding_create", "Record a finding.").body::<NewFinding>().json("The new finding as an object."),
        op("get", "/findings/{id}", "finding", "One finding.").json("The finding as an object."),
        op("patch", "/findings/{id}", "finding_update", "Update a finding. The body must still carry `id` (the handler overwrites it with the path id).")
            .body::<FindingUpdate>().json("The updated finding as an object."),
        op("post", "/findings/{id}/retest", "finding_retest", "Send the finding's request again and compare.").out::<Retest>(),
        op("post", "/findings/{id}/prove", "finding_prove", "Try to prove a finding with a proof oracle.").out::<FindingProve>(),
        op("post", "/findings/prove", "findings_prove_all", "Try to prove every unproven finding.").out::<ProveSweep>(),
        op("get", "/library", "library", "The built-in issue library (names, descriptions, remediation).").out::<Vec<pm_service::pm_scan::library::IssueType>>(),
        op("get", "/report/templates", "report_templates", "Report templates, built-in and saved.").out::<Vec<ReportTemplate>>(),
        op("post", "/report/templates", "report_template_save", "Save a report template.").body::<ReportTemplate>().out::<Vec<ReportTemplate>>(),
        op("delete", "/report/templates/{name}", "report_template_delete", "Delete a saved report template.").json("Object with `deleted` (true if it existed)."),
        op("post", "/proofs", "proof_run", "Run a proof oracle and store the result.").body::<ProofRequest>().out::<ProofResult>(),
        op("get", "/proofs/{id}", "proof", "A stored proof result.").json("The stored proof as an object."),
        op("post", "/proofs/{id}/rerun", "proof_rerun", "Run a stored proof again.").out::<ProofResult>(),
        op("get", "/audit", "audit", "The audit log, newest first.").query::<LimitQuery>().out::<Vec<pm_service::pm_store::AuditRecord>>(),
        op("get", "/audit/verify", "audit_verify", "Check the audit log: hash chain (versions 1 and 2), the keyed chain when a key is set, stored checkpoints.")
            .out::<AuditVerification>(),
        op("post", "/audit/checkpoint", "audit_checkpoint", "Write a signed checkpoint of the audit log (head hash, count, time); people only. Export it and keep it elsewhere.")
            .out::<pm_service::pm_policy::checkpoint::Checkpoint>(),
        op("get", "/audit/checkpoints", "audit_checkpoints", "The signed checkpoints stored in the project, oldest first.")
            .out::<Vec<pm_service::pm_policy::checkpoint::Checkpoint>>(),
        op("get", "/report", "report", "Render the report; always a download.").query::<ReportQuery>()
            .download("text/markdown, text/html", "The rendered report; the content type follows `format`."),
        op("get", "/evidence/pack", "evidence_pack", "A signed evidence pack (ZIP); its fingerprint is in the `X-Evidence-Fingerprint` header.")
            .query::<PackQuery>().download(ZIP, "The evidence pack."),
        op("get", "/evidence/fingerprint", "evidence_fingerprint", "The fingerprint of the signing key.").json("Object with `fingerprint`."),
        op("post", "/evidence/verify", "evidence_verify", "Check an evidence pack.")
            .raw_body(ZIP, "The evidence pack (ZIP file bytes).").out::<EvidenceVerification>(),
        op("get", "/coverage/proof", "coverage_proof", "Proof status per operation and identity.").out::<CoverageProof>(),
        op("get", "/regress", "regress_list", "Regression tests made from proven findings.").out::<RegressionExport>(),
        op("get", "/regress/export", "regress_export", "The regression tests as a ZIP (tests, README, example CI workflow).")
            .download(ZIP, "The regression test pack."),
        op("get", "/intercept", "intercept_state", "Intercept settings and the held queue.").out::<InterceptState>(),
        op("put", "/intercept/settings", "intercept_settings", "Change what the proxy holds.").body::<pm_service::pm_proxy::InterceptSettings>().out::<InterceptState>(),
        op("post", "/intercept/forward-all", "intercept_forward_all", "Forward everything held.").json("Object with `forwarded` (how many)."),
        op("post", "/intercept/{id}/forward", "intercept_forward", "Forward one held message, optionally edited.").body::<ForwardBody>().json("Object with `forwarded` (the id)."),
        op("post", "/intercept/{id}/drop", "intercept_drop", "Drop one held message.").json("Object with `dropped` (the id)."),
        op("get", "/match-replace", "rules_get", "Match-and-replace rules.").json("Object with `rules` (list of rules)."),
        op("put", "/match-replace", "rules_put", "Replace all match-and-replace rules.").body::<RulesBody>().json("Object with `rules` (the stored list)."),
        op("get", "/network", "network_get", "Outgoing network settings (ordered upstream rules, client certificates, host overrides). Proxy passwords show as `********`.").out::<pm_service::pm_replay::NetConfig>(),
        op("put", "/network", "network_put", "Change the outgoing network settings.").body::<pm_service::pm_replay::NetConfig>().out::<pm_service::pm_replay::NetConfig>(),
        op("post", "/network/upstream/resolve", "network_resolve", "Which upstream rule decides how a host is reached (saved rules, or a draft passed in `rules`). Sends nothing.")
            .body::<UpstreamResolveRequest>().out::<UpstreamResolution>(),
        op("get", "/proxy/listeners", "listeners_get", "Proxy listeners and their state.").out::<ListenersView>(),
        op("put", "/proxy/listeners", "listeners_put", "Replace the proxy listeners.").body::<ListenersBody>().out::<ListenersView>(),
        op("get", "/history/recording", "recording_get", "What the proxy records.").out::<RecordingSettings>(),
        op("put", "/history/recording", "recording_put", "Change what the proxy records.").body::<RecordingSettings>().out::<RecordingSettings>(),
        op("get", "/devices", "devices_get", "Client addresses (phones, tablets) seen in history, with their names and counts.").out::<DevicesView>(),
        op("put", "/devices/{addr}", "device_put", "Give a client address a name, e.g. Pixel 8.").body::<DeviceNameBody>().out::<DeviceView>(),
        op("delete", "/devices/{addr}", "device_delete", "Remove a device's name.").json("Object with `deleted` (the address)."),
        op("get", "/session", "session_get", "Session handling: cookie jar, macros and rules.").out::<SessionView>(),
        op("put", "/session", "session_put", "Change session handling.").body::<SessionConfig>().out::<SessionView>(),
        op("get", "/session/jar", "session_jar", "Cookies in the jar.").json("Object with `cookies` (list of cookies)."),
        op("delete", "/session/jar", "session_jar_clear", "Empty the cookie jar.").json("Object with `cleared`."),
        op("post", "/session/macros/{name}/run", "session_macro_run", "Run a session macro.").out::<MacroRun>(),
        op("get", "/project/trust", "project_trust", "Whether this installation trusts the project file (`trusted` or `safe_mode`), what safe mode holds back and why, and everything the file would switch on (listeners, upstream and rewrite rules, schedules, triggers, session macros, the assistant URL, the rules of engagement) for a person to review. Anyone may read it.").out::<TrustView>(),
        op("post", "/project/trust", "project_trust_confirm", "Trust the project's current settings in this installation: listeners start, schedules and triggers run (as the person confirming), rules and network settings apply. Pass the `digest` from the review to confirm exactly what was read. People only; audited, a refusal too.").body::<TrustConfirmRequest>().out::<TrustView>(),
        op("patch", "/project", "project_rename", "Rename the project (its display name; the file is not touched). Owners only, people only, with a fresh sign-in. Server mode; audited in the security log and the project's chain.").body::<ProjectRenameBody>().out::<ProjectView>(),
        op("delete", "/project", "project_delete", "Delete the project. Owners only, people only, with a fresh sign-in, and the project's name typed in `confirm_name`. Answers 202 with the state `deleting`: the project closes, a last snapshot is taken, the deletion is written to the server's security log with the chain's last head, and the directory goes to the server's trash for `trash_days` (a server administrator can restore it at the console); at expiry the trash and every backup are removed. Works on an archived project. Server mode.").body::<ProjectDeleteBody>().out::<ProjectView>(),
        op("post", "/project/archive", "project_archive", "Archive the project: it closes, its schedules and triggers stop, nothing opens it, and its tokens and requests get the uniform 404 until it is unarchived; it stays listed with its state. Owners only, people only, with a fresh sign-in; `confirm: true` is required. Server mode.").body::<ProjectArchiveBody>().out::<ProjectView>(),
        op("post", "/project/unarchive", "project_unarchive", "Make an archived project active again. Owners only, people only, with a fresh sign-in. Works on a project that is not open. Server mode.").out::<ProjectView>(),
        op("post", "/capture", "capture_upload", "Server mode, capture tokens (`pm3_capture_`): replicate a tester's local project to this one (ADR-0023 step 7). The body is a stream of length-prefixed frames (`application/vnd.proxymind.capture`: the 8-byte magic `PMCAP\\x01\\0\\0`, then per record a big-endian u32 header length, a JSON header with `kind` (`exchange`, `ws_message`, `stream`), `instance`, `local_id` and `parts` (the byte lengths that follow, `null` for an absent part), and the raw bytes of the parts: request, response, request as sent, response as delivered). Raw bytes never pass through JSON: they are stored exactly as sent. The server works the method, path, host, port and status out of the bytes (what the client claimed is compared and ignored, a correction is counted), stamps `source` capture, the token's actor and the uploader's address, clamps the time, and with the project's `in_scope_only` setting (default on) drops records out of scope and counts them. A record is identified by the token, `instance` and `local_id`: one handled before inserts nothing (a retry after a cut connection is safe). Records are committed in batches as they arrive. A request carries at most `max_capture_batch` bytes (32 MiB) unless it holds one record; a record over `max_capture_record` (64 MiB) is refused whole and reported. A token has a rate (`429` with `Retry-After`); a project at its quota answers `507`. The answer is a report with `acked_through` per instance: where the uploader's cursor goes. A capture token can call this and `GET /capture/cursor` and nothing else.")
            .raw_body("application/vnd.proxymind.capture", "The upload frames.").out::<pm_service::capture::CaptureReport>(),
        op("get", "/capture/cursor", "capture_cursor", "Server mode, capture tokens: the highest local id of each kind (`exchange`, `ws_message`, `stream`) this token's uploads have had handled, per instance (or for the instance in the query). The token reads its own cursor and nothing else.")
            .query::<crate::capture_api::CursorQuery>().out::<pm_service::capture::CaptureCursor>(),
        op("get", "/capture", "capture_info", "Server mode: the project's capture settings and the uploaders that have used it (actor, instance, what was stored, dropped, refused and corrected, the last address and time). Owners and testers.")
            .out::<pm_service::capture::CaptureInfo>(),
        op("put", "/capture", "capture_settings", "Server mode, owners: set whether captured records out of scope are dropped (`in_scope_only`, default true). Audited.")
            .body::<pm_service::capture::CaptureSettings>().out::<pm_service::capture::CaptureSettings>(),
        op("get", "/capture/sync", "capture_sync", "On a tester's machine: where the capture sync to a project server stands: whether it is set up (`proxymind capture set`), what waits (exchanges, WebSocket messages, streams past the cursors), when the server last answered and the last error. A project server answers `available: false`.")
            .out::<pm_service::capture_sync::CaptureSyncStatus>(),
        op("post", "/project/export", "project_export", "Export the whole project file as a download (`application/vnd.proxymind.project`; a `.pmlock`, `application/vnd.proxymind.project-sealed`, when `passphrase` is given). Owners only, people only, with a fresh sign-in; a tester and a viewer get 403 (they keep HAR, cURL, the evidence pack and the regression zip, and redacted reports). Identity credentials, session macros, upstream proxy passwords and workflow secrets are scrubbed unless `secrets` is true, which also needs a second sign-in (the first request answers 403 `second_sign_in_required`; sign in again and repeat it within fifteen minutes). Recorded traffic is never changed. The export is recorded in the project's chain and the security log, and the response carries the chain's signed checkpoint in `X-ProxyMind-Checkpoint` (base64 of its JSON) and the file's SHA-256 in `X-ProxyMind-Export-SHA256`. One export at a time per project. Server mode.")
            .body::<ProjectExportBody>().download("application/vnd.proxymind.project,application/vnd.proxymind.project-sealed", "The project file."),
        op("post", "/project/seal", "project_seal", "Seal the project at rest: it is archived, its file becomes a passphrase-protected `.pmlock` (Argon2id, ChaCha20-Poly1305) that was opened again to prove it decrypts, and its plaintext and backups are removed. Owners only, people only, with a fresh sign-in. The server never stores the passphrase: lose it and the project cannot be opened. Works on a project that is not open. Server mode.")
            .body::<ProjectSealBody>().out::<ProjectView>(),
        op("post", "/project/unseal", "project_unseal", "Unseal a sealed project: the file is decrypted, checked (opens, integrity, its own project id) and put back, and the project is `archived` (unarchive it to use it). Owners only, people only, with a fresh sign-in. Five wrong passphrases in a quarter of an hour stop further tries for a while. Works on a project that is not open. Server mode.")
            .body::<ProjectUnsealBody>().out::<ProjectView>(),
        op("get", "/integrations", "integrations_list", "Configured integrations (Jira, GitHub, GitLab, Slack, webhooks) with the state of their secrets, whether they came with a project file and need review, and the last error. Secrets are never returned. People only.").out::<Vec<IntegrationView>>(),
        op("get", "/integrations/{name}", "integration_get", "One integration. People only.").id_is_string().out::<IntegrationView>(),
        op("put", "/integrations/{name}", "integration_put", "Create or replace an integration; secrets (token, webhook_url, signing_secret, header values) are write-only and go to the user's private secrets file or an `env:NAME` reference, never the project. Saving it enabled here is what lets it send in this installation. People only; audited.").id_is_string().body::<IntegrationInput>().out::<IntegrationView>(),
        op("delete", "/integrations/{name}", "integration_delete", "Delete an integration with its saved secrets, trust and delivery log. People only; audited.").id_is_string().json("Object with `deleted` (the name)."),
        op("put", "/integrations/{name}/enabled", "integration_enabled", "Turn an integration on or off. Turning it on here, as a person, is what makes an integration that came with a project file send. People only; audited.").id_is_string().body::<IntegrationEnabledBody>().out::<IntegrationView>(),
        op("post", "/integrations/{name}/test", "integration_test", "Test an integration: read the tracker's project, post a test message to Slack, or send a `test` event to a webhook. Recorded in the delivery log. People only.").id_is_string().out::<pm_service::pm_store::DeliveryRow>(),
        op("get", "/integrations/{name}/deliveries", "integration_deliveries", "The last deliveries of an integration (status, HTTP status, attempts, host; never bodies or secrets), newest first. People only.").id_is_string().query::<DeliveriesQuery>().out::<Vec<pm_service::pm_store::DeliveryRow>>(),
        op("post", "/findings/{id}/issue", "finding_issue", "Create (or with `update`, refresh) the finding's issue in a Jira, GitHub or GitLab integration, with redacted text and reproduction. The issue's key and URL are kept on the finding as `issue_links`. People only; audited.").body::<SendFindingBody>().out::<IssueLink>(),
        op("get", "/workflows", "workflows_list", "Saved workflows (chains of match, extract, transform, send and assert steps).").out::<Vec<Workflow>>(),
        op("post", "/workflows", "workflow_create", "Save a new workflow. People only; audited.").body::<WorkflowInput>().out::<Workflow>(),
        op("get", "/workflows/runs", "workflow_runs", "Recent workflow runs, newest first.").query::<WorkflowRunsQuery>().out::<Vec<WorkflowRun>>(),
        op("get", "/workflows/runs/{id}", "workflow_run_get", "One workflow run: its steps, variables, sent exchanges and assertions.").out::<WorkflowRun>(),
        op("get", "/workflows/{id}", "workflow_get", "One workflow, by id or name.").id_is_string().out::<Workflow>(),
        op("put", "/workflows/{id}", "workflow_update", "Replace a workflow's name, description and steps. Turns its trigger off when the steps change. People only; audited.").id_is_string().body::<WorkflowInput>().out::<Workflow>(),
        op("delete", "/workflows/{id}", "workflow_delete", "Delete a workflow and its runs. People only; audited.").id_is_string().json("Object with `deleted` (the id or name given)."),
        op("put", "/workflows/{id}/trigger", "workflow_trigger", "Turn the per-exchange trigger on or off, with its per-minute cap. People only; audited.").id_is_string().body::<WorkflowTriggerBody>().out::<Workflow>(),
        op("post", "/workflows/{id}/run", "workflow_run", "Run a workflow on a recorded exchange, or continue a run that waits for an approval. Every send goes through the policy gate.").id_is_string().body::<WorkflowRunBody>().out::<WorkflowRun>(),
        op("get", "/assistant", "assistant_state", "Assistant settings, key status and recent chats.")
            .json("Object with `config`, `local`, `cloud_models_allowed`, `problem`, `acts_as`, `key` and `chats`."),
        op("put", "/assistant/config", "assistant_config", "Change the assistant's settings.").body::<AssistantConfig>().out::<AssistantConfig>(),
        op("put", "/assistant/key", "model_key_set", "Store a model API key.").body::<KeyBody>().out::<KeyStatus>(),
        op("delete", "/assistant/key/{name}", "model_key_remove", "Remove a stored model API key.").out::<KeyStatus>(),
        op("get", "/assistant/chats/{id}", "assistant_chat", "One assistant chat with its messages.").out::<Chat>(),
        op("post", "/assistant/send", "assistant_send", "Send a message to the assistant and wait for its turn.").body::<SendBody>().out::<pm_assistant::Turn>(),
        op("post", "/assistant/models", "assistant_models", "Models the server in these settings offers.")
            .body::<AssistantConfig>().json("Object with `models` (list of names)."),
        op("post", "/findings/{id}/explain", "finding_explain", "Ask the assistant to explain a finding.").body::<ExplainBody>().json("Object with `explanation` (Markdown)."),
        op("get", "/ai-scan", "ai_scan_list", "AI scans, newest first.").out::<Vec<AiScan>>(),
        op("post", "/ai-scan", "ai_scan_start", "Start an AI scan.").body::<AiScanRequest>().out::<AiScan>(),
        op("get", "/ai-scan/prompt", "ai_scan_prompt", "The system prompt a scan would get, with the default target.").json("Object with `target` and `prompt`."),
        op("get", "/ai-scan/{id}", "ai_scan_get", "One AI scan.").out::<AiScan>(),
        op("post", "/ai-scan/{id}/stop", "ai_scan_stop", "Stop an AI scan.").out::<AiScan>(),
        op("post", "/ai-scan/{id}/message", "ai_scan_message", "Send a message to a running AI scan.").body::<AiScanMessage>().out::<AiScan>(),
        op("get", "/attack-paths", "attack_paths", "Attack paths, optionally of one scan.").query::<ScanQuery>().out::<Vec<AttackPath>>(),
        op("post", "/attack-paths", "attack_path_create", "Record an attack path.").body::<NewAttackPath>().out::<AttackPath>(),
        op("delete", "/attack-paths/{id}", "attack_path_delete", "Delete an attack path.").json("Object with `deleted` (the id)."),
        op("get", "/attack-graph", "attack_graph", "Attack paths merged into a graph.").query::<ScanQuery>().out::<AttackGraph>(),
        // Tokens (ADR-0022 step 5): both modes; people only, a token cannot manage tokens.
        op("get", "/tokens", "tokens_list", "Your `pm3_` tokens (never their secrets); in server mode owners may pass `all=true` for everyone's. A token cannot call this.").query::<TokensQuery>().out::<Vec<TokenView>>(),
        op("post", "/tokens", "token_create", "Make a `pm3_` token for an agent, CI job or plugin. The secret is in the answer once. In server mode owners may make one for another user (`for_user`), which needs a fresh sign-in. A token cannot call this.").body::<TokenCreateBody>().out::<TokenCreated>(),
        op("delete", "/tokens/{id}", "token_revoke", "Revoke a token: it stops working at its next request. In server mode revoking someone else's needs an owner and a fresh sign-in. A token cannot call this.").id_is_string().json("Object with `ok`."),
        op("post", "/mcp", "mcp_endpoint", "MCP over HTTP: one JSON-RPC message (or a batch) in, the response out, 204 for a notification. Runs the same tools as `proxymind mcp` as the request's actor (a token's `agent:<name>`), never an actor named in the message. This is what `proxymind mcp --server` talks to.").any_body("A JSON-RPC 2.0 request or notification, or an array of them.").json_any("The JSON-RPC response (or an array of responses); no body (204) for a notification."),
        // Server mode (ADR-0022): these answer 404 unless the server runs with accounts. The first seven work without a session.
        op("get", "/projects", "projects_list", "The projects you are a member of (the one this server serves, today) with your role and which one the legacy paths mean. Never opens a project. A token sees the project it belongs to.").server().out::<Vec<ProjectView>>(),
        op("post", "/projects", "projects_create", "Server mode, server administrators: create a project and name its first owner (an existing account; the administrator by default). The rules of engagement are required (YAML with at least one `include`). Refused when the server holds its most projects or its disk is below the free-space watermark.").server().body::<ProjectCreateBody>().out::<AdminProjectView>(),
        op("post", "/projects/import", "projects_import", "Server mode, server administrators (a person, with a fresh sign-in): import a project file as a new project by REBUILD (ADR-0023 section 8). The body is the file (`application/vnd.proxymind.project`, or a sealed `.pmlock` with its passphrase in the `X-ProxyMind-Passphrase` header), streamed to disk, at most `max_import_bytes` (2 GiB by default). Query: `name` (required), `owner` (a username; the administrator by default), `max_bytes`. The file is never opened as a project: it is read in quarantine, its schema must be exactly what this release makes, and a new file is written row by row from validated values, with a new project id, listeners, plugins, schedules, triggers and integrations off or dropped, the assistant's address reset, and the file's audit log kept whole as a read-only segment. The new project has no trust record, so it opens in safe mode until an owner confirms it. The answer says what was dropped, switched off or reset. A file that is not acceptable is refused with 422 `import_rejected`. One import at a time.").server().raw_body("application/vnd.proxymind.project,application/vnd.proxymind.project-sealed", "The project file.").out::<ProjectImportedView>(),
        op("get", "/admin/projects", "admin_projects", "Server mode, server administrators: every project's id, name, state, size, quota, last activity and active owners. Metadata only, never content or counters. An administrator cannot read, export or delete a project through the API.").server().out::<Vec<AdminProjectView>>(),
        op("post", "/admin/projects/{id}/suspend", "admin_project_suspend", "Server mode, server administrators: suspend a project for an incident: the server closes it and will not open it; its members get the uniform 404. Needs a fresh sign-in; audited in the security log and the project's chain.").server().id_is_string().body::<ProjectSuspendBody>().out::<AdminProjectView>(),
        op("post", "/admin/projects/{id}/unsuspend", "admin_project_unsuspend", "Server mode, server administrators: lift a suspension; the project returns to the state it was in (active or archived). Needs a fresh sign-in.").server().id_is_string().out::<AdminProjectView>(),
        op("put", "/admin/projects/{id}/quota", "admin_project_quota", "Server mode, server administrators: set a project's storage quota in bytes. At 90% an event and a security-log entry; at 100% recording and writes stop (`507 storage_quota`) while reads and deletes keep working. Needs a fresh sign-in.").server().id_is_string().body::<ProjectQuotaBody>().out::<AdminProjectView>(),
        op("get", "/auth/state", "auth_state", "Server mode: whether the server still waits for its first owner, and whether setup is served here.").server().out::<StateResponse>(),
        op("post", "/auth/setup", "auth_setup", "Server mode: claim the first owner account with the one-time setup token. Answers like the password step (`enrolment_required`).").server().body::<SetupBody>().out::<LoginResponse>(),
        op("post", "/auth/login", "auth_login", "Server mode: the password step. Answers `authenticated` (session cookie set), `second_factor_required` or `enrolment_required` with a pending token.").server().body::<LoginBody>().out::<LoginResponse>(),
        op("post", "/auth/login/second-factor", "auth_login_second_factor", "Server mode: finish signing in with a TOTP code or a recovery code.").server().body::<SecondFactorBody>().out::<LoginResponse>(),
        op("post", "/auth/login/enrol", "auth_login_enrol", "Server mode: start the first TOTP enrolment of an account that must have a second factor. Returns the secret once.").server().body::<EnrolBeginBody>().out::<TotpEnrolmentResponse>(),
        op("post", "/auth/login/enrol/confirm", "auth_login_enrol_confirm", "Server mode: confirm the first enrolment with a code. Signs in and returns the recovery codes once.").server().body::<EnrolConfirmBody>().out::<LoginResponse>(),
        op("post", "/auth/invite/accept", "auth_invite_accept", "Server mode: accept an invite (choose a username and password); continues like the password step.").server().body::<InviteAcceptBody>().out::<LoginResponse>(),
        op("get", "/auth/me", "auth_me", "Server mode: the signed-in account, its role on this project and its session.").server().out::<MeResponse>(),
        op("put", "/auth/preferences", "auth_preferences", "Server mode: the signed-in person's own preferences (a session only, not a token): `presence_share` says whether they appear in a project's presence (on by default). Turning it off removes them from presence at once; the answer is the preferences as they are now.").server().body::<PreferencesBody>().out::<PreferencesResponse>(),
        op("post", "/auth/logout", "auth_logout", "Server mode: end this session.").server().out::<OkResponse>(),
        op("get", "/auth/sessions", "auth_sessions", "Server mode: the signed-in user's live sessions.").server().out::<Vec<SessionView>>(),
        op("post", "/auth/sessions/revoke-all", "auth_sessions_revoke_all", "Server mode: sign out everywhere (optionally keeping this session).").server().body::<RevokeAllBody>().out::<RevokedResponse>(),
        op("delete", "/auth/sessions/{reference}", "auth_session_revoke", "Server mode: end one of the user's sessions by its reference.").server().out::<OkResponse>(),
        op("post", "/auth/password", "auth_password", "Server mode: change the password. Needs a fresh sign-in; ends the other sessions and renews this one.").server().body::<PasswordBody>().out::<OkResponse>(),
        op("post", "/auth/totp/begin", "auth_totp_begin", "Server mode: start enrolling an authenticator (TOTP). Needs a fresh sign-in. Returns the secret once.").server().out::<TotpEnrolmentResponse>(),
        op("post", "/auth/totp/confirm", "auth_totp_confirm", "Server mode: confirm the enrolment with a code; returns new recovery codes once. Needs a fresh sign-in.").server().body::<TotpConfirmBody>().out::<RecoveryCodesResponse>(),
        op("post", "/auth/totp/disable", "auth_totp_disable", "Server mode: turn the authenticator off (refused for accounts that must keep one) and end all sessions. Needs a fresh sign-in.").server().out::<OkResponse>(),
        op("post", "/auth/recovery-codes", "auth_recovery_codes", "Server mode: make ten new recovery codes; the old ones stop working. Needs a fresh sign-in.").server().out::<RecoveryCodesResponse>(),
        op("get", "/auth/users", "auth_users", "Server mode, server admins: every account with its role on this project.").server().out::<Vec<UserView>>(),
        op("post", "/auth/users/{id}/disable", "auth_user_disable", "Server mode, server admins: disable an account and end its sessions. Needs a fresh sign-in.").server().id_is_string().out::<OkResponse>(),
        op("post", "/auth/users/{id}/enable", "auth_user_enable", "Server mode, server admins: enable an account again. Needs a fresh sign-in.").server().id_is_string().out::<OkResponse>(),
        op("post", "/auth/users/{id}/reset-second-factor", "auth_user_reset_second_factor", "Server mode, server admins: remove an account's second factor and end its sessions. Needs a fresh sign-in.").server().id_is_string().out::<OkResponse>(),
        op("get", "/auth/members", "auth_members", "Server mode, owners of the project: its members with their roles.").out::<Vec<MemberView>>(),
        op("put", "/auth/members/{user_id}", "auth_member_set", "Server mode, owners of the project: give a member a role. A demotion ends their sessions and narrows their tokens; the last owner cannot be demoted. Needs a fresh sign-in.").body::<MemberRoleBody>().out::<OkResponse>(),
        op("delete", "/auth/members/{user_id}", "auth_member_remove", "Server mode, owners of the project: remove a member, ending their sessions and revoking their tokens; the last owner cannot be removed. Needs a fresh sign-in.").out::<OkResponse>(),
        op("get", "/auth/invites", "auth_invites", "Server mode: invites (all for server admins, this project's for its owners).").server().out::<Vec<InviteView>>(),
        op("post", "/auth/invites", "auth_invite_create", "Server mode: invite someone to this project with a role. Needs a fresh sign-in. The token is shown once.").server().body::<InviteCreateBody>().out::<InviteCreated>(),
        op("delete", "/auth/invites/{id}", "auth_invite_revoke", "Server mode: revoke an unused invite. Needs a fresh sign-in.").server().id_is_string().out::<OkResponse>(),
        op("post", "/auth/passkey/login/options", "passkey_login_options", "Server mode: the options for signing in with a passkey. With a username they list that account's passkeys (decoys for a name that has none); without, the authenticator offers its own.").server().body::<LoginOptionsBody>().out::<PasskeyOptionsResponse>(),
        op("post", "/auth/passkey/login", "passkey_login", "Server mode: sign in with a passkey (user verification required). Throttled and audited like a password sign-in; sets the session cookie.").server().body::<PasskeyLoginBody>().out::<LoginResponse>(),
        op("post", "/auth/setup/passkey/options", "setup_passkey_options", "Server mode: first step of setup with a passkey: the options. Nothing is made and the setup token is not used yet.").server().body::<SetupPasskeyOptionsBody>().out::<PasskeyOptionsResponse>(),
        op("post", "/auth/setup/passkey", "setup_passkey", "Server mode: finish setup with a passkey: creates the first owner (no password) and signs in.").server().body::<NewAccountPasskeyBody>().out::<LoginResponse>(),
        op("post", "/auth/invite/passkey/options", "invite_passkey_options", "Server mode: first step of accepting an invite with a passkey: the options.").server().body::<InvitePasskeyOptionsBody>().out::<PasskeyOptionsResponse>(),
        op("post", "/auth/invite/passkey", "invite_passkey", "Server mode: finish accepting an invite with a passkey (no password) and sign in.").server().body::<NewAccountPasskeyBody>().out::<LoginResponse>(),
        op("post", "/auth/enrol-link/info", "enrol_link_info", "Server mode: whom a one-time enrolment link is for, if it is still valid.").server().body::<EnrolLinkBody>().out::<EnrolLinkInfo>(),
        op("post", "/auth/enrol-link/passkey/options", "enrol_link_passkey_options", "Server mode: first step of redeeming an enrolment link with a passkey: the options.").server().body::<EnrolLinkBody>().out::<PasskeyOptionsResponse>(),
        op("post", "/auth/enrol-link/passkey", "enrol_link_passkey", "Server mode: redeem an enrolment link with a passkey. Every earlier way to sign in is removed; signs in.").server().body::<EnrolLinkPasskeyBody>().out::<LoginResponse>(),
        op("post", "/auth/enrol-link/password", "enrol_link_password", "Server mode: redeem an enrolment link with a new password. Every earlier way to sign in is removed; answers `enrolment_required` (an authenticator follows).").server().body::<EnrolLinkPasswordBody>().out::<LoginResponse>(),
        op("get", "/auth/passkeys", "passkeys_list", "Server mode: the signed-in account's passkeys (name, created, last used; no key material).").server().out::<Vec<PasskeyView>>(),
        op("post", "/auth/passkeys", "passkeys_add", "Server mode: add a passkey (finish an enrolment). Needs a fresh sign-in; gives the session a new id.").server().body::<PasskeyAddBody>().out::<PasskeyAdded>(),
        op("post", "/auth/passkeys/options", "passkeys_options", "Server mode: the options for adding a passkey, bound to this account and session. Needs a fresh sign-in.").server().out::<PasskeyOptionsResponse>(),
        op("put", "/auth/passkeys/{id}", "passkey_rename", "Server mode: rename a passkey.").server().body::<PasskeyRenameBody>().id_is_string().out::<OkResponse>(),
        op("delete", "/auth/passkeys/{id}", "passkey_remove", "Server mode: remove a passkey and end the account's other sessions. Needs a fresh sign-in; refused for the last second factor of an account that needs one, or the last passkey while the server requires one.").server().id_is_string().out::<OkResponse>(),
        op("put", "/auth/settings/passkey-required", "passkey_required_set", "Server mode, server admins: require every account to have a passkey, or stop requiring it. Needs a fresh sign-in and, to turn it on, a passkey on the administrator's own account.").server().body::<PasskeyRequiredBody>().out::<PasskeyRequiredResponse>(),
        op("get", "/auth/settings/egress", "egress_get", "Server mode, server admins: the egress floor's settings: what an administrator saved, what the command line added, every network refused now and the server's own addresses refused.").server().out::<EgressView>(),
        op("put", "/auth/settings/egress", "egress_set", "Server mode, server admins: replace the egress floor's settings (`deny` more networks, `upstream_allow` proxy hosts, `integrations_allow_private`). The built-in floor (loopback, link-local and cloud metadata addresses, the server's own addresses) cannot be lifted. Needs a fresh sign-in; audited; applies at once to every sender.").server().body::<pm_service::pm_policy::FloorConfig>().out::<EgressView>(),
        op("post", "/auth/users/{id}/enrolment-link", "user_enrolment_link", "Server mode, server admins and project owners: a one-time link (an hour) that replaces how someone signs in; ends their sessions and revokes their tokens. Needs a fresh sign-in. The token is shown once.").server().id_is_string().out::<EnrolmentLinkCreated>(),
        op("get", "/auth/oidc/callback", "oidc_callback", "Server mode: where an identity provider sends the browser back. Checks the state cookie and the `state`, the `iss` parameter, the code exchange (PKCE) and the ID token, then signs in, links or refuses; answers a redirect, to `next` (with a session cookie) or with `oidc_error=<code>`. Public.").server().query::<OidcCallbackQuery>().json("A 302 redirect; no body."),
        op("get", "/auth/oidc/identities", "oidc_identities", "Server mode: the identities linked to the signed-in account (provider, email as shown, when linked and last used).").server().out::<Vec<OidcIdentityView>>(),
        op("delete", "/auth/oidc/identities/{id}", "oidc_identity_remove", "Server mode: unlink an identity. Needs a fresh sign-in; refused for the last way to sign in; ends the other sessions.").server().id_is_string().out::<OkResponse>(),
        op("get", "/auth/oidc/providers", "oidc_providers", "Server mode, server admins: the configured identity providers. The client secret is shown as `********`, never returned.").server().out::<Vec<OidcProviderView>>(),
        op("post", "/auth/oidc/providers", "oidc_provider_create", "Server mode, server admins: add an identity provider. Needs a fresh sign-in that was not made through a provider. A group may map to tester or viewer, never owner.").server().body::<OidcProviderBody>().out::<OidcProviderView>(),
        op("put", "/auth/oidc/providers/{id}", "oidc_provider_update", "Server mode, server admins: change an identity provider (leave the secret out or send `********` to keep it). Needs a fresh sign-in that was not made through a provider.").server().body::<OidcProviderBody>().id_is_string().out::<OidcProviderView>(),
        op("delete", "/auth/oidc/providers/{id}", "oidc_provider_delete", "Server mode, server admins: delete an identity provider and unlink the identities made through it. Needs a fresh sign-in that was not made through a provider.").server().id_is_string().out::<OkResponse>(),
        op("post", "/auth/oidc/providers/{id}/test", "oidc_provider_test", "Server mode, server admins: fetch the provider's discovery document and keys now and say what was found (endpoints, keys, `iss` parameter support). Audited.").server().id_is_string().out::<OidcTestResponse>(),
        op("get", "/auth/oidc/{provider}/start", "oidc_start", "Server mode: begin signing in with an identity provider (authorization code with PKCE S256): sets the short-lived state cookie and redirects to the provider. Public.").server().query::<OidcStartQuery>().json("A 302 redirect to the provider; no body."),
        op("post", "/auth/oidc/{provider}/link", "oidc_link", "Server mode: begin linking an identity to the signed-in account. Needs a fresh sign-in. Sets the state cookie; answers the provider's URL.").server().body::<OidcLinkBody>().out::<OidcStartResponse>(),
        op("post", "/auth/oidc/{provider}/invite", "oidc_invite", "Server mode: begin redeeming an invite by signing in with an identity provider (not for an owner invite). Sets the state cookie; answers the provider's URL. Public.").server().body::<OidcInviteBody>().out::<OidcStartResponse>(),
    ]
}
