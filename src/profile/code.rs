use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_FILE_BYTES: usize = 300_000;
const MAX_FILES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Language {
    Python,
    JavaScript,
    TypeScript,
    Rust,
}

impl Language {
    pub fn name(self) -> &'static str {
        match self {
            Language::Python => "Python",
            Language::JavaScript => "JavaScript",
            Language::TypeScript => "TypeScript",
            Language::Rust => "Rust",
        }
    }

    pub fn from_ext(ext: &str) -> Option<Language> {
        match ext {
            "py" => Some(Language::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
            "ts" | "tsx" => Some(Language::TypeScript),
            "rs" => Some(Language::Rust),
            _ => None,
        }
    }
}

pub struct SourceFile {
    pub rel_path: PathBuf,
    pub language: Language,
    pub body: String,
    pub line_count: usize,
}

pub struct CodeProfile {
    pub root: PathBuf,
    pub sources: Vec<SourceFile>,
    pub config_files: Vec<(PathBuf, String)>,
    /// Every file path under root (relative), used for presence-style DEV checks.
    pub all_paths: Vec<PathBuf>,
    /// File names present at the top level of the root.
    pub root_filenames: Vec<String>,
    pub language_counts: BTreeMap<Language, usize>,
    pub total_loc: usize,
}

impl CodeProfile {
    pub fn notes(&self) -> String {
        let langs: Vec<String> = self
            .language_counts
            .iter()
            .map(|(l, n)| format!("{} ({n})", l.name()))
            .collect();
        format!(
            "Code target {} — {} source files, {} config files, ~{} LOC; languages: {}",
            self.root.display(),
            self.sources.len(),
            self.config_files.len(),
            self.total_loc,
            langs.join(", ")
        )
    }

    pub fn languages(&self) -> Vec<Language> {
        self.language_counts.keys().copied().collect()
    }

    pub fn has_root_file(&self, name: &str) -> bool {
        self.root_filenames.iter().any(|n| n == name)
    }

    pub fn has_any_path(&self, suffix: &str) -> bool {
        self.all_paths.iter().any(|p| {
            p.to_string_lossy()
                .replace('\\', "/")
                .ends_with(suffix)
        })
    }
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".turbo",
    ".pytest_cache",
    ".idea",
    ".vscode",
    ".cargo",
];

const CONFIG_NAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "poetry.lock",
    "tsconfig.json",
    "eslint.config.js",
    ".eslintrc.json",
    ".eslintrc.js",
    "ruff.toml",
    "rustfmt.toml",
    "clippy.toml",
    ".pre-commit-config.yaml",
    "Dockerfile",
    "docker-compose.yml",
    "mypy.ini",
    "pyrightconfig.json",
    ".gitignore",
    "Makefile",
    ".github",
    ".gitlab-ci.yml",
];

pub fn profile(target: &Path) -> Result<CodeProfile> {
    if target.is_file() {
        let sf = read_source(target, target.parent().unwrap_or(target))?;
        let mut lc = BTreeMap::new();
        if let Some(s) = &sf {
            *lc.entry(s.language).or_insert(0) += 1;
        }
        let total_loc = sf.as_ref().map(|s| s.line_count).unwrap_or(0);
        return Ok(CodeProfile {
            root: target.to_path_buf(),
            sources: sf.into_iter().collect(),
            config_files: Vec::new(),
            all_paths: vec![target.to_path_buf()],
            root_filenames: vec![
                target
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            ],
            language_counts: lc,
            total_loc,
        });
    }

    let root = target.to_path_buf();
    let mut sources: Vec<SourceFile> = Vec::new();
    let mut config_files: Vec<(PathBuf, String)> = Vec::new();
    let mut all_paths: Vec<PathBuf> = Vec::new();
    let mut root_filenames: Vec<String> = Vec::new();
    let mut language_counts: BTreeMap<Language, usize> = BTreeMap::new();
    let mut total_loc = 0usize;

    let walker = WalkDir::new(&root).max_depth(12).into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        if e.file_type().is_dir() && SKIP_DIRS.contains(&name.as_str()) {
            return false;
        }
        true
    });

    for entry in walker.filter_map(|e| e.ok()) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        if entry.depth() == 1 && entry.file_type().is_file() {
            root_filenames.push(name.clone());
        }

        if !entry.file_type().is_file() {
            continue;
        }
        if sources.len() >= MAX_FILES {
            continue;
        }
        let rel = path.strip_prefix(&root).unwrap_or(path).to_path_buf();
        all_paths.push(rel.clone());

        if CONFIG_NAMES.contains(&name.as_str()) {
            if let Ok(body) = read_capped(path) {
                config_files.push((rel.clone(), body));
            }
        }

        if let Some(sf) = read_source(path, &root)? {
            *language_counts.entry(sf.language).or_insert(0) += 1;
            total_loc += sf.line_count;
            sources.push(sf);
        }
    }

    sources.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    config_files.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(CodeProfile {
        root,
        sources,
        config_files,
        all_paths,
        root_filenames,
        language_counts,
        total_loc,
    })
}

fn read_source(path: &Path, root: &Path) -> Result<Option<SourceFile>> {
    let ext = match path.extension().and_then(|s| s.to_str()) {
        Some(e) => e,
        None => return Ok(None),
    };
    let lang = match Language::from_ext(ext) {
        Some(l) => l,
        None => return Ok(None),
    };
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let line_count = raw.lines().count();
    let body = if raw.len() > MAX_FILE_BYTES {
        raw[..MAX_FILE_BYTES].to_string()
    } else {
        raw
    };
    Ok(Some(SourceFile {
        rel_path: path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_path_buf(),
        language: lang,
        body,
        line_count,
    }))
}

fn read_capped(path: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(if raw.len() > MAX_FILE_BYTES {
        raw[..MAX_FILE_BYTES].to_string()
    } else {
        raw
    })
}
