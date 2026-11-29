//! The API suite of `api/suite.rs` with every project route addressed as `/api/v1/projects/{project_id}/<route>`
//! (ADR-0023): the same flows, the same answers.

const PROJECT_PREFIX: bool = true;

include!("api/suite.rs");
