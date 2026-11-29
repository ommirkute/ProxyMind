//! The token suite of `tokens/suite.rs` with every project route addressed as
//! `/api/v1/projects/{project_id}/<route>` (ADR-0023): a token's reach is the same under both forms.

const PROJECT_PREFIX: bool = true;

include!("tokens/suite.rs");
