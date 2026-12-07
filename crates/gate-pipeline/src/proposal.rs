use std::path::PathBuf;

/// Something an AI coding agent has proposed, before it touches disk or
/// executes. Relative paths are resolved against the harness's current
/// directory (which must itself be inside the pinned workspace root).
/// `gate-pipeline` only produces evidence about it; `host` decides.
#[derive(Debug, Clone)]
pub enum Proposal {
    /// Create/overwrite/edit a file. `content` is the full resulting file
    /// content when the adapter can reconstruct it, `None` when it can't
    /// (the path is still checked; content checks are skipped).
    FileWrite {
        path: PathBuf,
        content: Option<String>,
    },
    /// Read or search a path (file or directory).
    FileRead {
        path: PathBuf,
    },
    ShellCommand {
        command: String,
    },
}
