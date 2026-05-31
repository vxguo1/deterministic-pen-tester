pub mod html;
pub mod json;
pub mod markdown;

use crate::profile::TargetKind;
use std::path::PathBuf;

pub struct ReportContext {
    pub target_kind: TargetKind,
    pub target_name: String,
    pub framework: String,
    pub scope: String,
    pub out_dir: PathBuf,
}

impl ReportContext {
    pub fn safe_target_slug(&self) -> String {
        self.target_name
            .chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                _ => '_',
            })
            .collect::<String>()
            .trim_matches('_')
            .to_string()
    }

    pub fn timestamp(&self) -> String {
        chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
    }
}
