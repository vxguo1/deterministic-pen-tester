//! Common types for assessments produced by the rules engine.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Informational,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Informational => "INFORMATIONAL",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Verdict {
    Compliant {
        evidence: String,
    },
    NonCompliant {
        finding: String,
        severity: Severity,
        file_path: Option<String>,
        line_num: Option<u32>,
        code_excerpt: Option<String>,
        remediation: String,
        mitigation: Option<String>,
    },
    Partial {
        finding: String,
        severity: Severity,
        remediation: String,
    },
    NotApplicable {
        reason: String,
    },
}

impl Verdict {
    pub fn status_str(&self) -> &'static str {
        match self {
            Verdict::Compliant { .. } => "COMPLIANT",
            Verdict::NonCompliant { mitigation: Some(_), .. } => "NON-COMPLIANT WITH MITIGATION",
            Verdict::NonCompliant { .. } => "NON-COMPLIANT",
            Verdict::Partial { .. } => "PARTIALLY COMPLIANT",
            Verdict::NotApplicable { .. } => "NOT APPLICABLE",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub compliant: u32,
    pub non_compliant: u32,
    pub partial: u32,
    pub na: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub name: String,
    pub family: String,
    pub domain: String,
    pub cia: String,
    pub status: String,
    pub severity: String,
    pub finding: String,
    pub control_statement: String,
    pub has_mitigation: bool,
    pub mitigation_description: String,
    pub remediation: String,
    pub owasp: String,
    pub nist: String,
    pub iso: String,
    pub file_path: String,
    pub line_num: Option<u32>,
    pub code_excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRow {
    pub id: String,
    pub name: String,
    pub family: String,
    pub cia: String,
    pub status: String,
    pub severity: String,
    pub has_mitigation: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub all_controls: Vec<ControlRow>,
    pub executive_summary: String,
    pub target_profile_notes: String,
}
