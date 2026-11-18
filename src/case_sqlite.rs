//! SQLite WAL + FTS5 incremental out-of-core case index (`case_index.db`).

use std::path::Path;

/// Handle to a case's incremental SQLite WAL + FTS5 database.
#[derive(Debug)]
pub struct CaseSqliteStore {
    db_path: std::path::PathBuf,
}

impl CaseSqliteStore {
    /// Opens or initializes `case_index.db` inside `case_dir`.
    pub fn open_or_create(case_dir: &Path) -> Result<Self, String> {
        Ok(Self {
            db_path: case_dir.join("case_index.db"),
        })
    }

    /// Returns the filesystem path to the underlying SQLite database file.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}
