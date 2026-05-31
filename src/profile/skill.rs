use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_FILE_BYTES: usize = 200_000;

pub struct SkillFile {
    pub rel_path: PathBuf,
    pub body: String,
}

pub struct SkillProfile {
    pub skill_dir: PathBuf,
    pub skill_md: SkillFile,
    pub bundled: Vec<SkillFile>,
}

impl SkillProfile {
    pub fn notes(&self) -> String {
        format!(
            "Skill at {} — SKILL.md {} bytes; {} bundled files",
            self.skill_dir.display(),
            self.skill_md.body.len(),
            self.bundled.len()
        )
    }

    /// Iterate over all skill content (SKILL.md + bundled).
    pub fn all_files(&self) -> impl Iterator<Item = &SkillFile> {
        std::iter::once(&self.skill_md).chain(self.bundled.iter())
    }
}

pub fn profile(skill_dir: &Path) -> Result<SkillProfile> {
    let skill_md_path = skill_dir.join("SKILL.md");
    if !skill_md_path.exists() {
        return Err(anyhow!(
            "no SKILL.md found in {} — point at a skill folder",
            skill_dir.display()
        ));
    }

    let skill_md = read_file(skill_dir, &skill_md_path)?;

    let mut bundled = Vec::new();
    for entry in WalkDir::new(skill_dir)
        .max_depth(6)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path() == skill_md_path {
            continue;
        }
        if let Ok(f) = read_file(skill_dir, entry.path()) {
            bundled.push(f);
        }
    }
    bundled.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    Ok(SkillProfile {
        skill_dir: skill_dir.to_path_buf(),
        skill_md,
        bundled,
    })
}

fn read_file(root: &Path, path: &Path) -> Result<SkillFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    let body = if raw.len() > MAX_FILE_BYTES {
        raw[..MAX_FILE_BYTES].to_string()
    } else {
        raw
    };
    Ok(SkillFile {
        rel_path: path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_path_buf(),
        body,
    })
}
