//! Rules engine. Loads all applicable rules for a target and produces an Assessment.

use crate::finding::{Assessment, ControlRow, Finding, Severity, Summary, Verdict};
use crate::profile::{Target, TargetKind};
use crate::rules;

/// One control check. Implementations live under `crate::rules`.
pub trait Rule: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn family(&self) -> &'static str;
    fn domain(&self) -> &'static str {
        ""
    }
    fn cia(&self) -> &'static str {
        ""
    }
    /// Statement of what the control requires.
    fn statement(&self) -> &'static str {
        ""
    }
    /// Framework references.
    fn owasp(&self) -> &'static str {
        ""
    }
    fn nist(&self) -> &'static str {
        ""
    }
    fn iso(&self) -> &'static str {
        ""
    }
    /// Whether this rule applies to the given target.
    fn applies(&self, target: &Target) -> bool;
    /// Evaluate the control against the target.
    fn evaluate(&self, target: &Target) -> Verdict;
}

pub fn evaluate(target: &Target) -> Assessment {
    let rules: Vec<Box<dyn Rule>> = match target.kind() {
        TargetKind::Website => rules::web::all(),
        TargetKind::Skill => rules::skill::all(),
        TargetKind::Code => rules::code::all(),
    };

    let mut findings: Vec<Finding> = Vec::new();
    let mut all_controls: Vec<ControlRow> = Vec::new();
    let mut summary = Summary::default();

    for rule in &rules {
        let verdict = if rule.applies(target) {
            rule.evaluate(target)
        } else {
            Verdict::NotApplicable { reason: "Not applicable to this target.".into() }
        };
        let status = verdict.status_str().to_string();
        match verdict {
            Verdict::Compliant { evidence } => {
                summary.compliant += 1;
                all_controls.push(row(rule, status, "", false, evidence));
            }
            Verdict::NonCompliant { finding, severity, file_path, line_num, code_excerpt, remediation, mitigation } => {
                summary.non_compliant += 1;
                bump_severity(&mut summary, severity);
                all_controls.push(row(rule, status.clone(), severity.as_str(), mitigation.is_some(), finding.clone()));
                findings.push(Finding {
                    id: rule.id().into(),
                    name: rule.name().into(),
                    family: rule.family().into(),
                    domain: rule.domain().into(),
                    cia: rule.cia().into(),
                    status,
                    severity: severity.as_str().into(),
                    finding,
                    control_statement: rule.statement().into(),
                    has_mitigation: mitigation.is_some(),
                    mitigation_description: mitigation.unwrap_or_default(),
                    remediation,
                    owasp: rule.owasp().into(),
                    nist: rule.nist().into(),
                    iso: rule.iso().into(),
                    file_path: file_path.unwrap_or_default(),
                    line_num,
                    code_excerpt: code_excerpt.unwrap_or_default(),
                });
            }
            Verdict::Partial { finding, severity, remediation } => {
                summary.partial += 1;
                bump_severity(&mut summary, severity);
                all_controls.push(row(rule, status.clone(), severity.as_str(), false, finding.clone()));
                findings.push(Finding {
                    id: rule.id().into(),
                    name: rule.name().into(),
                    family: rule.family().into(),
                    domain: rule.domain().into(),
                    cia: rule.cia().into(),
                    status,
                    severity: severity.as_str().into(),
                    finding,
                    control_statement: rule.statement().into(),
                    has_mitigation: false,
                    mitigation_description: String::new(),
                    remediation,
                    owasp: rule.owasp().into(),
                    nist: rule.nist().into(),
                    iso: rule.iso().into(),
                    file_path: String::new(),
                    line_num: None,
                    code_excerpt: String::new(),
                });
            }
            Verdict::NotApplicable { reason } => {
                summary.na += 1;
                all_controls.push(row(rule, status, "", false, reason));
            }
        }
    }

    let executive_summary = make_executive_summary(&summary, &findings);
    Assessment {
        summary,
        findings,
        all_controls,
        executive_summary,
        target_profile_notes: target.profile_notes(),
    }
}

fn row(rule: &Box<dyn Rule>, status: String, severity: &str, has_mitigation: bool, evidence: String) -> ControlRow {
    ControlRow {
        id: rule.id().into(),
        name: rule.name().into(),
        family: rule.family().into(),
        cia: rule.cia().into(),
        status,
        severity: severity.into(),
        has_mitigation,
        evidence,
    }
}

fn bump_severity(summary: &mut Summary, severity: Severity) {
    match severity {
        Severity::Critical => summary.critical += 1,
        Severity::High => summary.high += 1,
        Severity::Medium => summary.medium += 1,
        Severity::Low => summary.low += 1,
        Severity::Informational => summary.info += 1,
    }
}

fn make_executive_summary(s: &Summary, findings: &[Finding]) -> String {
    let total = s.compliant + s.non_compliant + s.partial + s.na;
    let issues = s.non_compliant + s.partial;
    let mut headline = if s.critical > 0 {
        format!("{} CRITICAL finding(s) require immediate attention.", s.critical)
    } else if s.high > 0 {
        format!("{} HIGH-severity finding(s) require remediation.", s.high)
    } else if issues > 0 {
        format!("{issues} non-compliant or partial controls detected.")
    } else {
        "No non-compliant controls detected by the deterministic ruleset.".to_string()
    };
    headline.push(' ');
    headline.push_str(&format!(
        "{} controls evaluated ({} compliant, {} non-compliant, {} partial, {} not-applicable).",
        total, s.compliant, s.non_compliant, s.partial, s.na
    ));
    if let Some(top) = findings.iter().find(|f| f.severity == "CRITICAL") {
        headline.push_str(&format!(" Top issue: {} ({}).", top.id, top.name));
    } else if let Some(top) = findings.iter().find(|f| f.severity == "HIGH") {
        headline.push_str(&format!(" Top issue: {} ({}).", top.id, top.name));
    }
    headline
}
