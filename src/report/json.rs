use anyhow::{Context, Result};
use std::path::PathBuf;

use super::ReportContext;
use crate::finding::Assessment;

pub fn write(ctx: &ReportContext, a: &Assessment) -> Result<PathBuf> {
    let name = format!(
        "{}-{}-findings.json",
        ctx.safe_target_slug(),
        ctx.timestamp()
    );
    let path = ctx.out_dir.join(name);
    let payload = serde_json::json!({
        "target_name": ctx.target_name,
        "target_kind": format!("{:?}", ctx.target_kind),
        "framework": ctx.framework,
        "scope": ctx.scope,
        "generated_at": chrono::Local::now().to_rfc3339(),
        "assessment": a,
    });
    let body = serde_json::to_string_pretty(&payload)?;
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}
