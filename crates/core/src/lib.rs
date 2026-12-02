//! RepoGuard core — поиск утёкших ключей, токенов и паролей и уязвимых зависимостей.
//!
//! Цепочка: [`rules::RuleSet`] (правила gitleaks + свои) → [`detect::Detector`] (текст → находки)
//! → [`engine::run_scan`] (папка или клон, история git, зависимости) → [`model::ScanReport`].

pub mod advice;
pub mod config;
pub mod dangerous;
pub mod deps;
pub mod detect;
pub mod binary;
pub mod engine;
pub mod repoignore;
pub mod entropy;
pub mod files;
pub mod infra;
pub mod fix;
pub mod gore;
pub mod history;
pub mod keyvalue;
pub mod iac;
pub mod kics;
pub mod mcp;
pub mod misconfig;
pub mod model;
pub mod msg;
pub mod progress;
pub mod report;
pub mod rules;
pub mod sast;
pub mod sbom;
pub mod source;
pub mod staged;
pub mod summary;
pub mod util;
pub mod website;

pub use detect::Detector;
pub use engine::{run_scan, ScanOptions, ScanRequest, Target};
pub use model::{Finding, ScanReport, Severity, VulnFinding};
pub use msg::{Msg, Note};
pub use progress::{Cancelled, Progress, ProgressEvent, Silent, Stage};
pub use rules::RuleSet;
