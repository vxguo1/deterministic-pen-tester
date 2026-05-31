use anyhow::{Context, Result};
use std::fmt::Write;
use std::path::PathBuf;

use super::ReportContext;
use crate::finding::{Assessment, Finding, Summary};

pub fn write(ctx: &ReportContext, a: &Assessment) -> Result<PathBuf> {
    let name = format!("{}-{}.md", ctx.safe_target_slug(), ctx.timestamp());
    let path = ctx.out_dir.join(name);
    let body = render(ctx, a)?;
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

fn render(ctx: &ReportContext, a: &Assessment) -> Result<String> {
    let mut out = String::new();
    write_header(&mut out, ctx, &a.executive_summary)?;
    write_summary(&mut out, &a.summary)?;
    write_findings(&mut out, &a.findings)?;
    write_compliant(&mut out, a)?;
    write_all_controls(&mut out, a)?;
    Ok(out)
}

fn write_header(out: &mut String, ctx: &ReportContext, exec: &str) -> Result<()> {
    writeln!(out, "# {}", ctx.target_kind.report_title())?;
    writeln!(out)?;
    writeln!(out, "**Target:** {}", ctx.target_name)?;
    writeln!(out, "**Date:** {}", chrono::Local::now().format("%Y-%m-%d %H:%M"))?;
    writeln!(out, "**Tester:** AI Pen Tester (Rust CLI)")?;
    writeln!(out, "**Scope:** {}", ctx.scope)?;
    writeln!(out, "**Frameworks:** {}", ctx.framework)?;
    writeln!(out)?;
    writeln!(out, "## Executive summary")?;
    writeln!(out)?;
    writeln!(out, "{}", exec.trim())?;
    writeln!(out)?;
    Ok(())
}

fn write_summary(out: &mut String, s: &Summary) -> Result<()> {
    writeln!(out, "## Summary")?;
    writeln!(out)?;
    writeln!(out, "| Compliant | Non-Compliant | Partial | N/A |")?;
    writeln!(out, "|---|---|---|---|")?;
    writeln!(out, "| {} | {} | {} | {} |", s.compliant, s.non_compliant, s.partial, s.na)?;
    writeln!(out)?;
    writeln!(out, "**Severity distribution**")?;
    writeln!(out)?;
    writeln!(out, "| 🔴 Critical | 🟠 High | 🟡 Medium | 🔵 Low | ⚪ Info |")?;
    writeln!(out, "|---|---|---|---|---|")?;
    writeln!(out, "| {} | {} | {} | {} | {} |", s.critical, s.high, s.medium, s.low, s.info)?;
    writeln!(out)?;
    writeln!(out, "```")?;
    for (label, n) in [("Critical", s.critical), ("High", s.high), ("Medium", s.medium), ("Low", s.low), ("Info", s.info)] {
        writeln!(out, "{label:<8} {n:>3} | {}", "█".repeat(n as usize))?;
    }
    writeln!(out, "```")?;
    writeln!(out)?;
    Ok(())
}

fn write_findings(out: &mut String, findings: &[Finding]) -> Result<()> {
    writeln!(out, "## Findings")?;
    writeln!(out)?;
    if findings.is_empty() {
        writeln!(out, "_No non-compliant findings._")?;
        writeln!(out)?;
        return Ok(());
    }
    for f in findings {
        write_finding(out, f)?;
    }
    Ok(())
}

fn write_finding(out: &mut String, f: &Finding) -> Result<()> {
    writeln!(out, "### {} — {}", f.id, f.name)?;
    writeln!(out)?;
    writeln!(out, "- **Family:** {}", f.family)?;
    if !f.domain.is_empty() { writeln!(out, "- **Domain:** {}", f.domain)?; }
    if !f.cia.is_empty() { writeln!(out, "- **CIA:** {}", f.cia)?; }
    writeln!(out, "- **Status:** {}", f.status)?;
    if !f.severity.is_empty() { writeln!(out, "- **Severity:** {}", f.severity)?; }
    if !f.file_path.is_empty() {
        let line = f.line_num.map(|n| format!(":{n}")).unwrap_or_default();
        writeln!(out, "- **Location:** `{}{line}`", f.file_path)?;
    }
    if !f.owasp.is_empty() || !f.nist.is_empty() || !f.iso.is_empty() {
        writeln!(out, "- **Framework refs:** OWASP={}, NIST={}, ISO={}",
            dash_if_empty(&f.owasp), dash_if_empty(&f.nist), dash_if_empty(&f.iso))?;
    }
    writeln!(out)?;
    writeln!(out, "**Finding**\n\n{}\n", f.finding.trim())?;
    if !f.control_statement.is_empty() {
        writeln!(out, "**Control statement:** {}\n", f.control_statement.trim())?;
    }
    if !f.code_excerpt.is_empty() {
        writeln!(out, "**Code excerpt**\n\n```\n{}\n```\n", f.code_excerpt.trim())?;
    }
    if f.has_mitigation && !f.mitigation_description.is_empty() {
        writeln!(out, "**🛡 Mitigation:** {}\n", f.mitigation_description.trim())?;
    }
    if !f.remediation.is_empty() {
        writeln!(out, "**Remediation:** {}\n", f.remediation.trim())?;
    }
    Ok(())
}

fn dash_if_empty(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

fn write_compliant(out: &mut String, a: &Assessment) -> Result<()> {
    writeln!(out, "## Compliant controls")?;
    writeln!(out)?;
    let compliant: Vec<_> = a.all_controls.iter().filter(|c| c.status == "COMPLIANT").collect();
    if compliant.is_empty() {
        writeln!(out, "_None._")?;
    } else {
        writeln!(out, "| ID | Name | Family | Evidence |")?;
        writeln!(out, "|---|---|---|---|")?;
        for c in &compliant {
            writeln!(out, "| `{}` | {} | {} | {} |",
                c.id, escape_md_cell(&c.name), c.family, escape_md_cell(&c.evidence))?;
        }
    }
    writeln!(out)?;
    Ok(())
}

fn write_all_controls(out: &mut String, a: &Assessment) -> Result<()> {
    writeln!(out, "## All controls considered")?;
    writeln!(out)?;
    writeln!(out, "| ID | Name | Family | CIA | Status | Severity | Mitigation |")?;
    writeln!(out, "|---|---|---|---|---|---|---|")?;
    for c in &a.all_controls {
        writeln!(out, "| `{}` | {} | {} | {} | {} | {} | {} |",
            c.id, escape_md_cell(&c.name), c.family, c.cia, c.status,
            dash_if_empty(&c.severity),
            if c.has_mitigation { "yes" } else { "no" })?;
    }
    Ok(())
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}
