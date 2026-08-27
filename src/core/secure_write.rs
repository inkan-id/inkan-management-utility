//! Atomic-write helper for every user-facing output file.
//!
//! Every output the utility writes — sponsor JSONs, READMEs, encrypted
//! key files, plaintext hot-signer files, NEXT-STEPS.txt — passes
//! through `write_secret_atomic`, which:
//!
//! - Creates a `tempfile::NamedTempFile` in the **same directory** as the
//!   final target, so the rename is atomic across power loss / crash.
//! - On Unix, the tempfile is created with mode `0o600` (NamedTempFile's
//!   default), so the final file inherits owner-only permissions instead
//!   of the user's umask (which on most Linux distributions is 0o022,
//!   producing world-readable 0o644 files).
//! - Writes the content, `flush`-es the buffer, and `fsync`-s the file.
//! - Atomically renames into place with `persist_noclobber`, which uses
//!   `O_EXCL`-equivalent semantics — if the target already exists,
//!   the call fails instead of clobbering. Symlinks at the target also
//!   refuse to be followed because the rename target is the literal
//!   path, not a path resolved via existing entry.
//! - `fsync`-s the parent directory so the rename itself is durable
//!   (best-effort; failures here are silently ignored).
//!
//! Callers that want auto-uniqueness (`foo.json`, `foo (1).json`, …) can
//! call `crate::core::util::unique_path(target)` first and pass the resulting
//! path here.

use anyhow::{anyhow, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// `fs::create_dir_all`-equivalent that, on Unix, sets mode 0o700 on
/// every NEW directory created in the chain. Existing directories are
/// untouched (matching `fs::create_dir_all`'s "create-or-no-op"
/// semantics — we don't tighten permissions on dirs we didn't create).
///
/// Use this for any directory that will hold private keys, plaintext
/// signer files, encrypted key bundles, sponsor bundles, or decrypted
/// outputs. The default `fs::create_dir_all` inherits the user's umask
/// (typically 0o022 → directories end up 0o755 / world-readable),
/// leaking metadata like identity names, operation types, timestamps,
/// and `..._HOT_UNENCRYPTED.txt`-style filenames to other local users
/// even when individual files are 0o600.
pub fn create_secret_dir_all(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    // Recurse into parents first so we can apply 0o700 only to dirs
    // we actually create, not to pre-existing parents.
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            create_secret_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("creating secret dir {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        // Windows / other: POSIX mode bits don't apply. The directory
        // inherits the parent's ACL, which on Windows is the user's
        // profile ACL by default — already user-private in normal
        // single-user setups.
        fs::create_dir(path)
            .with_context(|| format!("creating secret dir {}", path.display()))?;
    }
    Ok(())
}

/// Strict, non-recursive sibling of `create_secret_dir_all`. Creates
/// `path` as a fresh directory with mode 0o700 (Unix) or
/// parent-ACL-inherited (Windows). FAILS if anything already exists at
/// `path` — file, directory, symlink, anything. The parent of `path`
/// must already exist; this function does not create parents.
///
/// Use this when the caller has just confirmed via `unique_path` (or
/// similar) that the target should not exist, and wants the
/// directory-creation step itself to atomically reject any race that
/// prepared the path in between. The point is to close the TOCTOU
/// window between the existence check and the create call: on Unix,
/// `mkdir(2)` is atomic — either it creates the directory with the
/// requested mode, or it returns EEXIST. There is no "directory exists
/// but with the wrong permissions" state that this function can land in.
///
/// Counterpart to `create_secret_dir_all`, which is idempotent (returns
/// Ok if the path already exists, leaving its permissions untouched).
/// That idempotence is correct for "may pre-exist" callers (encrypt
/// output dir, decrypt output dir, etc.) but wrong for "must not
/// pre-exist" callers (the timestamped subfolders produced by Build /
/// Pay / Quick-KPR flows).
pub fn create_secret_dir_strict(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .with_context(|| format!("creating secret dir {} (strict)", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
            .with_context(|| format!("creating secret dir {} (strict)", path.display()))?;
    }
    Ok(())
}

/// Atomic, fsync-ed, owner-only-permission write. See module docs.
pub fn write_secret_atomic(target: &Path, content: &[u8]) -> Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("target has no parent dir: {}", target.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent dir {}", parent.display()))?;

    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating tempfile in {}", parent.display()))?;

    tmp.write_all(content)
        .with_context(|| format!("writing tempfile for {}", target.display()))?;
    tmp.flush()
        .with_context(|| format!("flushing tempfile for {}", target.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("fsync tempfile for {}", target.display()))?;

    // Atomic-rename. `persist_noclobber` refuses to overwrite an existing
    // target file, defending against TOCTOU between caller's existence
    // check and the rename.
    tmp.persist_noclobber(target).map_err(|e| {
        anyhow!(
            "atomic rename to {} failed: {}",
            target.display(),
            e.error
        )
    })?;

    // Best-effort durability for the rename itself.
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(target.to_path_buf())
}

#[cfg(test)]
mod strict_create_tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn happy_path_creates_dir_with_0o700() {
        let parent = tempdir().unwrap();
        let target = parent.path().join("Test_Unpaid_2026_05_11_14_30_45");
        create_secret_dir_strict(&target).expect("strict create should succeed");
        assert!(target.is_dir(), "directory should now exist");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected mode 0o700, got {mode:o}");
        }
    }

    #[test]
    fn rejects_pre_existing_directory() {
        let parent = tempdir().unwrap();
        let target = parent.path().join("racy_subfolder");
        fs::create_dir(&target).unwrap();
        let result = create_secret_dir_strict(&target);
        assert!(
            result.is_err(),
            "strict create should refuse to land into a pre-existing dir"
        );
    }

    #[test]
    fn rejects_pre_existing_regular_file() {
        let parent = tempdir().unwrap();
        let target = parent.path().join("racy_subfolder");
        // Drop a regular file at the target path. Strict create must
        // not land on top of it or otherwise treat it as valid.
        fs::write(&target, b"some content").unwrap();
        let result = create_secret_dir_strict(&target);
        assert!(
            result.is_err(),
            "strict create should refuse to use a regular file at the target path"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_pre_existing_symlink() {
        let parent = tempdir().unwrap();
        let real = parent.path().join("real_dir");
        fs::create_dir(&real).unwrap();
        let target = parent.path().join("symlink_at_target");
        std::os::unix::fs::symlink(&real, &target).unwrap();

        let result = create_secret_dir_strict(&target);
        assert!(
            result.is_err(),
            "strict create should refuse to follow a symlink at the target path"
        );
    }

    #[test]
    fn errors_when_parent_directory_missing() {
        let parent = tempdir().unwrap();
        // Build a target whose immediate parent does not exist.
        let target = parent.path().join("nonexistent_parent").join("child");
        let result = create_secret_dir_strict(&target);
        assert!(
            result.is_err(),
            "strict create should error when parent dir is missing (non-recursive)"
        );
    }

    #[test]
    fn idempotent_helper_still_short_circuits_on_existing_dir() {
        // Sanity-check the existing idempotent helper to confirm the
        // semantic split between strict and non-strict is preserved.
        let parent = tempdir().unwrap();
        let target = parent.path().join("idempotent_subfolder");
        fs::create_dir(&target).unwrap();
        create_secret_dir_all(&target)
            .expect("idempotent helper should accept a pre-existing dir without error");
    }
}
