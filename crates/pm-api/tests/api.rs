//! The API over real HTTP: security checks and the main flows, with the legacy `/api/v1/<route>` paths. The suite
//! itself is `api/suite.rs`, which `api_project.rs` runs again with `/api/v1/projects/{project_id}/<route>` (ADR-0023).

const PROJECT_PREFIX: bool = false;

include!("api/suite.rs");
