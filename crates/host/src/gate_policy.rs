use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::broker::CapabilityDecision;

/// Resolves `path` (relative paths are taken relative to `base`) to an
/// absolute, symlink-free path, even if the path doesn't exist yet.
///
/// Walks up to the nearest existing ancestor, canonicalizes that, and
/// re-appends the not-yet-existing tail. The tail must be plain names only:
/// a `..` there can't be resolved against a real directory and is refused,
/// and so is any tail component that exists as a *dangling symlink* (it
/// would let a write escape to wherever the link points).
pub fn resolve_path(base: &Path, path: &Path) -> io::Result<PathBuf> {
    let joined = if path.is_absolute() { path.to_path_buf() } else { base.join(path) };
    let components: Vec<Component<'_>> = joined.components().collect();

    for split in (0..=components.len()).rev() {
        let prefix: PathBuf = components[..split].iter().collect();
        if prefix.as_os_str().is_empty() {
            continue;
        }
        let Ok(mut resolved) = std::fs::canonicalize(&prefix) else { continue };

        let mut tail: Vec<OsString> = Vec::new();
        for component in &components[split..] {
            match component {
                Component::Normal(name) => tail.push(name.to_os_string()),
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "'..' after a not-yet-existing path component cannot be resolved safely",
                    ))
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "unexpected root component in path tail"))
                }
            }
        }
        for name in tail {
            resolved.push(name);
            // canonicalize failed for this component, so if *anything* exists
            // here it is a dangling symlink.
            if std::fs::symlink_metadata(&resolved).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is a dangling symlink", resolved.display()),
                ));
            }
        }
        return Ok(resolved);
    }

    Err(io::Error::new(io::ErrorKind::NotFound, "no existing ancestor directory could be resolved"))
}

/// Deterministic containment check: grants only if `proposed_path` (relative
/// paths taken relative to `workspace_root`), once fully resolved, stays
/// inside `workspace_root`. See CONTEXT.md sections 2 and 3.
pub fn evaluate_file_write(workspace_root: &Path, proposed_path: &Path) -> CapabilityDecision {
    evaluate_containment(workspace_root, workspace_root, proposed_path)
}

/// Like `evaluate_file_write`, but relative paths are resolved against
/// `base` (e.g. the harness's current directory) instead of the root.
pub fn evaluate_containment(workspace_root: &Path, base: &Path, proposed_path: &Path) -> CapabilityDecision {
    let canonical_root = match std::fs::canonicalize(workspace_root) {
        Ok(root) => root,
        Err(e) => {
            return CapabilityDecision::Denied {
                reason: format!("workspace root {} could not be resolved: {e}", workspace_root.display()),
            }
        }
    };

    let canonical_proposed = match resolve_path(base, proposed_path) {
        Ok(p) => p,
        Err(e) => {
            return CapabilityDecision::Denied {
                reason: format!("proposed path {} could not be resolved: {e}", proposed_path.display()),
            }
        }
    };

    if canonical_proposed.starts_with(&canonical_root) {
        CapabilityDecision::Granted
    } else {
        CapabilityDecision::Denied {
            reason: format!(
                "proposed path resolves to {} which is outside the workspace root {}",
                canonical_proposed.display(),
                canonical_root.display()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_path_inside_workspace_is_allowed() {
        let workspace = tempfile::tempdir().unwrap();
        let proposed = workspace.path().join("file.txt");
        std::fs::write(&proposed, "hello").unwrap();
        assert_eq!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Granted);
    }

    #[test]
    fn relative_path_is_resolved_against_the_root_not_the_process_cwd() {
        let workspace = tempfile::tempdir().unwrap();
        assert_eq!(evaluate_file_write(workspace.path(), Path::new("src/new.rs")), CapabilityDecision::Granted);
        assert!(matches!(
            evaluate_file_write(workspace.path(), Path::new("../escape.txt")),
            CapabilityDecision::Denied { .. }
        ));
    }

    #[test]
    fn parent_traversal_outside_workspace_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let proposed = workspace.path().join("..").join("escaped.txt");
        assert!(matches!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn traversal_through_a_nonexistent_directory_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let proposed = workspace.path().join("nope").join("..").join("..").join("escaped.txt");
        assert!(matches!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Denied { .. }));
    }

    #[test]
    #[cfg(unix)]
    fn symlink_inside_workspace_pointing_outside_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();
        let link_path = workspace.path().join("link");
        std::os::unix::fs::symlink(outside.path(), &link_path).unwrap();
        let proposed = link_path.join("secret.txt");
        assert!(matches!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Denied { .. }));
    }

    #[test]
    #[cfg(unix)]
    fn dangling_symlink_pointing_outside_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link_path = workspace.path().join("dangling");
        std::os::unix::fs::symlink(outside.path().join("not-yet-created"), &link_path).unwrap();
        assert!(matches!(evaluate_file_write(workspace.path(), &link_path), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn absolute_path_outside_workspace_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let proposed = outside.path().join("file.txt");
        std::fs::write(&proposed, "x").unwrap();
        assert!(matches!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Denied { .. }));
    }

    #[test]
    fn nonexistent_file_with_parent_inside_workspace_is_allowed() {
        let workspace = tempfile::tempdir().unwrap();
        let proposed = workspace.path().join("new_file.txt");
        assert_eq!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Granted);
    }

    #[test]
    fn nonexistent_nested_directories_inside_workspace_are_allowed() {
        let workspace = tempfile::tempdir().unwrap();
        let proposed = workspace.path().join("newdir").join("deeper").join("newfile.txt");
        assert_eq!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Granted);
    }

    #[test]
    fn nonexistent_file_with_parent_outside_workspace_is_denied() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let proposed = outside.path().join("newdir").join("new_file.txt");
        assert!(matches!(evaluate_file_write(workspace.path(), &proposed), CapabilityDecision::Denied { .. }));
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        fn segment() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("..".to_string()),
                Just(".".to_string()),
                Just("sub".to_string()),
                Just("missing".to_string()),
                "[a-z]{1,6}",
            ]
        }

        proptest! {
            /// Whatever the relative path, a Granted decision always means
            /// the fully resolved path is inside the root.
            #[test]
            fn granted_paths_always_resolve_inside_the_root(segs in proptest::collection::vec(segment(), 1..8)) {
                let parent = tempfile::tempdir().unwrap();
                let root = parent.path().join("root");
                std::fs::create_dir_all(root.join("sub")).unwrap();
                let rel: PathBuf = segs.iter().collect();
                if evaluate_file_write(&root, &rel) == CapabilityDecision::Granted {
                    let resolved = resolve_path(&root, &rel).unwrap();
                    prop_assert!(resolved.starts_with(std::fs::canonicalize(&root).unwrap()));
                }
            }
        }
    }
}
