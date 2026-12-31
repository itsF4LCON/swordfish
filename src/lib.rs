pub mod detect;
pub mod diff;
pub mod entropy;
pub mod github;
pub mod gitlab;
pub mod history;
pub mod html;
pub mod redact;
pub mod remediate;
pub mod report;
pub mod rules;
pub mod sarif;
pub mod scan;
pub mod timeline;
pub mod trace;
pub mod verify;

pub use scan::{
    scan, scan_directory, scan_staged, ScanOptions, ScanResult, Stats, DEFAULT_MAX_BLOB_SIZE,
};
pub use trace::{trace, TraceFormat, TraceOptions};
