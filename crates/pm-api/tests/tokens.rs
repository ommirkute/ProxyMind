//! `pm3_` tokens in single-user mode, with the legacy `/api/v1/<route>` paths. The suite itself is
//! `tokens/suite.rs`, which `tokens_project.rs` runs again with the canonical project paths (ADR-0023).

const PROJECT_PREFIX: bool = false;

include!("tokens/suite.rs");
