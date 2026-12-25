//! Collision-free, no-overwrite batch output planning and atomic hard-link publication.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::paths::worker_path;
use crate::sync_util::uuid_v4;

pub struct OutputPlan {
    reported_path: String,
    target: PathBuf,
}

#[cfg(target_os = "macos")]
fn dir_is_case_insensitive(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn pathconf(path: *const core::ffi::c_char, name: core::ffi::c_int) -> core::ffi::c_long;
    }
    const PC_CASE_SENSITIVE: core::ffi::c_int = 11;
    let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
        return true;
    };
    let val = unsafe { pathconf(cpath.as_ptr(), PC_CASE_SENSITIVE) };
    // pathconf returns 1 for case-sensitive volumes, 0 for case-insensitive
    // (default APFS), and -1 on error (treat unknown conservatively as insensitive).
    val != 1
}

fn collision_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        path.to_string_lossy().to_ascii_lowercase()
    }
    #[cfg(target_os = "macos")]
    {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if dir_is_case_insensitive(parent) {
            path.to_string_lossy().to_ascii_lowercase()
        } else {
            path.to_string_lossy().into_owned()
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.to_string_lossy().into_owned()
    }
}

pub fn plan_outputs(paths: &[String], output_dir: Option<&str>) -> Vec<Result<OutputPlan, String>> {
    if let Some(dir) = output_dir {
        if let Err(e) = std::fs::create_dir_all(dir) {
            return paths
                .iter()
                .map(|_| Err(format!("Cannot create output directory: {e}")))
                .collect();
        }
    }

    let plans: Vec<Result<OutputPlan, String>> = paths
        .iter()
        .map(|path| {
            let output = match output_dir {
                Some(dir) => {
                    let filename = Path::new(path)
                        .file_name()
                        .ok_or_else(|| format!("Input has no file name: {path}"))?;
                    Path::new(dir).join(format!("{}.i64", filename.to_string_lossy()))
                }
                None => PathBuf::from(format!("{path}.i64")),
            };
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent = std::fs::canonicalize(parent).map_err(|e| {
                format!("Cannot resolve output directory for {}: {e}", output.display())
            })?;
            let filename = output
                .file_name()
                .ok_or_else(|| "Output has no file name".to_string())?;
            Ok(OutputPlan {
                reported_path: output.to_string_lossy().into_owned(),
                target: parent.join(filename),
            })
        })
        .collect();

    let mut counts: HashMap<String, usize> = HashMap::new();
    for plan in plans.iter().flatten() {
        *counts.entry(collision_key(&plan.target)).or_insert(0) += 1;
    }

    plans
        .into_iter()
        .map(|plan| {
            let plan = plan?;
            if counts[&collision_key(&plan.target)] > 1 {
                return Err(format!(
                    "Output collision: multiple inputs target {}. Use separate output directories.",
                    plan.reported_path
                ));
            }
            match std::fs::symlink_metadata(&plan.target) {
                Ok(_) => Err(format!(
                    "Output already exists: {}. Refusing to overwrite it.",
                    plan.reported_path
                )),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(plan),
                Err(e) => Err(format!("Cannot inspect output {}: {e}", plan.reported_path)),
            }
        })
        .collect()
}

impl OutputPlan {
    pub fn stage(self) -> Result<StagedOutput, String> {
        let parent = self
            .target
            .parent()
            .ok_or_else(|| "Output has no parent directory".to_string())?;
        let directory = parent.join(format!(".ida-hive-output-{}", uuid_v4()));
        std::fs::create_dir(&directory)
            .map_err(|e| format!("Cannot create database staging directory: {e}"))?;
        let file = directory.join("database.i64");
        Ok(StagedOutput {
            plan: self,
            file,
            directory,
        })
    }
}

pub struct StagedOutput {
    plan: OutputPlan,
    file: PathBuf,
    directory: PathBuf,
}

impl StagedOutput {
    pub fn worker_path(&self) -> String {
        worker_path(&self.file)
    }

    pub fn publish(&self) -> Result<String, String> {
        std::fs::hard_link(&self.file, &self.plan.target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "Output already exists: {}. Refusing to overwrite it.",
                    self.plan.reported_path
                )
            } else {
                format!(
                    "Cannot publish {} without overwriting (filesystem must support hard links): {e}",
                    self.plan.reported_path
                )
            }
        })?;
        Ok(self.plan.reported_path.clone())
    }
}

impl Drop for StagedOutput {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_collisions_and_refuses_overwrite() {
        let base = std::env::temp_dir().join(format!("ida-hive-batch-test-{}", uuid_v4()));
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let out_dir = base.join("out");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let f1 = dir_a.join("dup.bin").to_string_lossy().into_owned();
        let f2 = dir_b.join("dup.bin").to_string_lossy().into_owned();
        let f3 = dir_a.join("ok.bin").to_string_lossy().into_owned();

        let plans = plan_outputs(&[f1, f2, f3], Some(&out_dir.to_string_lossy()));
        assert!(plans[0].as_ref().err().is_some_and(|e| e.contains("collision")));
        assert!(plans[1].as_ref().err().is_some_and(|e| e.contains("collision")));
        let staged = plans.into_iter().nth(2).unwrap().unwrap().stage().unwrap();
        std::fs::write(&staged.file, b"IDB").unwrap();
        let published = staged.publish().unwrap();
        assert!(Path::new(&published).is_file());
        let dup_err = staged.publish().unwrap_err();
        assert!(dup_err.contains("already exists"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn detects_case_insensitive_collisions_on_insensitive_fs() {
        let base = std::env::temp_dir().join(format!("ida-hive-case-test-{}", uuid_v4()));
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        let out_dir = base.join("out");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        #[cfg(target_os = "macos")]
        if !dir_is_case_insensitive(&out_dir) {
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let f1 = dir_a.join("Target.bin").to_string_lossy().into_owned();
        let f2 = dir_b.join("target.bin").to_string_lossy().into_owned();

        let plans = plan_outputs(&[f1, f2], Some(&out_dir.to_string_lossy()));
        assert!(plans[0].as_ref().err().is_some_and(|e| e.contains("collision")));
        assert!(plans[1].as_ref().err().is_some_and(|e| e.contains("collision")));
        let _ = std::fs::remove_dir_all(&base);
    }
}
