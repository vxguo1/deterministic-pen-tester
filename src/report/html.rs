use anyhow::{Context, Result};
use std::path::PathBuf;

use super::ReportContext;
use crate::finding::Assessment;
use crate::profile::TargetKind;

const WEBSITE_SKILL_TEMPLATE: &str = include_str!("../../assets/report-template.html");
const CODE_REVIEW_TEMPLATE: &str = include_str!("../../assets/code-review-report-template.html");

pub fn write(ctx: &ReportContext, a: &Assessment) -> Result<PathBuf> {
    let body = match ctx.target_kind {
        TargetKind::Website | TargetKind::Skill => fill_website_skill(ctx, a, WEBSITE_SKILL_TEMPLATE)?,
        TargetKind::Code => fill_code(ctx, a, CODE_REVIEW_TEMPLATE)?,
    };

    let out_name = format!("{}-{}.html", ctx.safe_target_slug(), ctx.timestamp());
    let out_path = ctx.out_dir.join(out_name);
    std::fs::write(&out_path, body).with_context(|| format!("writing {}", out_path.display()))?;
    Ok(out_path)
}

fn fill_website_skill(ctx: &ReportContext, a: &Assessment, template: &str) -> Result<String> {
    let report_data = serde_json::json!({
        "summary": a.summary,
        "findings": a.findings,
        "all_controls": a.all_controls,
        "executive_summary": a.executive_summary,
        "target_profile_notes": a.target_profile_notes,
    });
    let report_data_json = serde_json::to_string(&report_data)?;
    let date = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();

    let mut s = template.to_string();
    s = s.replace("{{REPORT_TITLE}}", ctx.target_kind.report_title());
    s = s.replace("{{TARGET_NAME}}", &html_escape(&ctx.target_name));
    s = s.replace("{{REPORT_DATE}}", &date);
    s = s.replace("{{FRAMEWORK}}", &html_escape(&ctx.framework));
    s = s.replace("{{SCOPE}}", &html_escape(&ctx.scope));
    s = s.replace("{{REPORT_DATA_JSON}}", &report_data_json);

    Ok(s)
}

fn fill_code(ctx: &ReportContext, a: &Assessment, template: &str) -> Result<String> {
    // The code-review template expects a CONTROLS array of finding objects with
    // fields: id, name, domain, family, severity, languages, cia, sources, cwe,
    //         finding, filePath, lineNum, codeExcerpt, worstCase,
    //         metricValue, metricThreshold, mitigations[]
    let controls_array: Vec<serde_json::Value> = a
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "id": f.id,
                "name": f.name,
                "domain": if f.domain.is_empty() { "SEC" } else { &f.domain },
                "family": f.family,
                "severity": f.severity,
                "languages": serde_json::Value::Array(vec![]),
                "cia": f.cia.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect::<Vec<_>>(),
                "sources": "",
                "cwe": "",
                "finding": f.finding,
                "filePath": f.file_path,
                "lineNum": f.line_num.unwrap_or(0),
                "codeExcerpt": f.code_excerpt,
                "worstCase": "",
                "metricValue": 0,
                "metricThreshold": 0,
                "mitigations": if f.has_mitigation {
                    serde_json::json!([{
                        "label": "Suggested mitigation",
                        "summary": f.mitigation_description,
                        "artifact": { "file": "", "lang": "", "body": f.remediation }
                    }])
                } else {
                    serde_json::json!([{
                        "label": "Recommended remediation",
                        "summary": f.remediation,
                        "artifact": { "file": "", "lang": "", "body": f.remediation }
                    }])
                }
            })
        })
        .collect();
    let controls_json = serde_json::to_string(&controls_array)?;
    let inner = controls_json
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&controls_json);

    let s_ = &a.summary;
    let mut s = template.to_string();
    s = s.replace("{{TARGET_NAME}}", &html_escape(&ctx.target_name));
    s = s.replace("{{LANGUAGE_LIST}}", "auto-detected");
    s = s.replace(
        "{{TOTAL_CONTROLS}}",
        &a.all_controls.len().to_string(),
    );
    s = s.replace(
        "{{NON_COMPLIANT_COUNT}}",
        &a.findings.len().to_string(),
    );
    s = s.replace("{{CRIT_COUNT}}", &s_.critical.to_string());
    s = s.replace("{{HIGH_COUNT}}", &s_.high.to_string());
    s = s.replace("{{MED_COUNT}}", &s_.medium.to_string());
    s = s.replace("{{LOW_COUNT}}", &s_.low.to_string());
    s = s.replace("{{INFO_COUNT}}", &s_.info.to_string());
    s = s.replace(
        "/* {{CONTROLS_DATA}} — replace with generated findings array */",
        inner,
    );

    Ok(s)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
