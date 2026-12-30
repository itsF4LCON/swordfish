pub mod detect;
pub mod diff;
pub mod entropy;
pub mod github;
pub mod history;
pub mod html;
pub mod redact;
pub mod report;
pub mod rules;
pub mod scan;
pub mod timeline;
pub mod verify;

pub use scan::{scan, ScanOptions, ScanResult, Stats, DEFAULT_MAX_BLOB_SIZE};
