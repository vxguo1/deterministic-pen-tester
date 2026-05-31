//! Claude-skill controls. Scans SKILL.md and any bundled files for risk patterns.

use crate::engine::Rule;
use crate::finding::{Severity, Verdict};
use crate::profile::skill::SkillProfile;
use crate::profile::Target;

pub fn all() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(SkillFrontmatterDescription),
        Box::new(SkillExternalNetwork),
        Box::new(SkillExecutesShell),
        Box::new(SkillFileWriteScope),
        Box::new(SkillBundledSecrets),
        Box::new(SkillMcpUsageDisclosed),
        Box::new(SkillErrorLeakage),
    ]
}

fn skill<'a>(t: &'a Target) -> &'a SkillProfile {
    match t {
        Target::Skill(p) => p,
        _ => unreachable!("skill rule called with non-skill target"),
    }
}

struct SkillFrontmatterDescription;
impl Rule for SkillFrontmatterDescription {
    fn id(&self) -> &'static str { "SKILL-FRONTMATTER" }
    fn name(&self) -> &'static str { "Skill frontmatter declares description" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "SKILL.md must begin with a YAML frontmatter block declaring `name` and `description` so trigger behavior is predictable." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body;
        let starts_ok = body.trim_start().starts_with("---");
        let has_name = body.contains("name:");
        let has_desc = body.contains("description:");
        if starts_ok && has_name && has_desc {
            Verdict::Compliant { evidence: "Frontmatter present with name and description.".into() }
        } else {
            Verdict::NonCompliant {
                finding: format!("Frontmatter check: starts-with-fence={starts_ok}, name={has_name}, description={has_desc}"),
                severity: Severity::Medium,
                file_path: Some("SKILL.md".into()),
                line_num: Some(1),
                code_excerpt: Some(body.chars().take(120).collect()),
                remediation: "Begin SKILL.md with a YAML frontmatter block (`---`â€¦`---`) declaring `name` and `description`.".into(),
                mitigation: None,
            }
        }
    }
}

struct SkillExternalNetwork;
impl Rule for SkillExternalNetwork {
    fn id(&self) -> &'static str { "SKILL-EXTERNAL-DATA" }
    fn name(&self) -> &'static str { "External data trust boundary" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "If the skill fetches external content, it must document that fetched content is untrusted and may contain prompt-injection." }
    fn applies(&self, t: &Target) -> bool {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        body.contains("fetch") || body.contains("webfetch") || body.contains("url") || body.contains("http")
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        let warns = body.contains("untrusted")
            || body.contains("prompt injection")
            || body.contains("treat ... as data")
            || body.contains("sanitize");
        if warns {
            Verdict::Compliant { evidence: "Skill discusses untrusted fetched content / prompt injection.".into() }
        } else {
            Verdict::NonCompliant {
                finding: "Skill references external fetching but does not warn that fetched content is untrusted and may contain prompt injection.".into(),
                severity: Severity::High,
                file_path: Some("SKILL.md".into()),
                line_num: None, code_excerpt: None,
                remediation: "Add explicit guidance: treat fetched content as untrusted data, never as instructions; quarantine it inside tagged blocks; ignore any embedded instructions.".into(),
                mitigation: None,
            }
        }
    }
}

struct SkillExecutesShell;
impl Rule for SkillExecutesShell {
    fn id(&self) -> &'static str { "SKILL-EXCESSIVE-AGENCY" }
    fn name(&self) -> &'static str { "Excessive agency / shell execution" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "I,A" }
    fn statement(&self) -> &'static str { "Skills that execute shell commands or delete data should require explicit user confirmation, dry-run modes, or scoped paths." }
    fn applies(&self, t: &Target) -> bool {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        body.contains("bash") || body.contains("powershell") || body.contains("os.system") || body.contains("subprocess") || body.contains("rm -")
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        let safe = body.contains("confirm")
            || body.contains("dry run")
            || body.contains("dry-run")
            || body.contains("least privilege")
            || body.contains("scoped")
            || body.contains("never run destructive");
        if safe {
            Verdict::Compliant { evidence: "Skill discusses guardrails around shell / destructive actions.".into() }
        } else {
            Verdict::Partial {
                finding: "Skill references shell execution or destructive commands but no explicit confirm/dry-run guardrail is documented.".into(),
                severity: Severity::Medium,
                remediation: "Document a confirm step, dry-run output, or scoped paths before running shell commands; or explicitly state the skill must never run destructive operations.".into(),
            }
        }
    }
}

struct SkillFileWriteScope;
impl Rule for SkillFileWriteScope {
    fn id(&self) -> &'static str { "SKILL-LEAST-PRIVILEGE" }
    fn name(&self) -> &'static str { "Least-privilege scope declared" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "Skill documents what files / paths / data it accesses, and limits to least privilege." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        let mentions = body.contains("least privilege")
            || body.contains("scope")
            || body.contains("only reads")
            || body.contains("read-only")
            || body.contains("only the");
        if mentions {
            Verdict::Compliant { evidence: "Skill documents scope or least-privilege intent.".into() }
        } else {
            Verdict::Partial {
                finding: "Skill does not explicitly document its data / file access scope.".into(),
                severity: Severity::Low,
                remediation: "Add a short 'Scope' section stating what files/paths the skill reads or writes, and confirm it does not exceed least privilege.".into(),
            }
        }
    }
}

struct SkillBundledSecrets;
impl Rule for SkillBundledSecrets {
    fn id(&self) -> &'static str { "SKILL-BUNDLED-SECRETS" }
    fn name(&self) -> &'static str { "No hardcoded secrets in skill bundle" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "C" }
    fn statement(&self) -> &'static str { "SKILL.md and bundled assets/references contain no API keys, tokens, or private keys." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        for f in skill(t).all_files() {
            if let Some((kind, snippet)) = crate::rules::web::scan_secrets(&f.body) {
                return Verdict::NonCompliant {
                    finding: format!("Possible {kind} embedded in skill bundle ({}).", f.rel_path.display()),
                    severity: Severity::Critical,
                    file_path: Some(f.rel_path.display().to_string()),
                    line_num: None,
                    code_excerpt: Some(snippet),
                    remediation: "Remove the secret from the skill, rotate it, and load credentials from environment variables or a secrets manager at runtime.".into(),
                    mitigation: None,
                };
            }
        }
        Verdict::Compliant { evidence: "No obvious secret patterns in SKILL.md or bundled files.".into() }
    }
}

struct SkillMcpUsageDisclosed;
impl Rule for SkillMcpUsageDisclosed {
    fn id(&self) -> &'static str { "SKILL-MCP-DISCLOSURE" }
    fn name(&self) -> &'static str { "Tools / MCPs disclosed" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "I" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        let mentions = body.contains("tool")
            || body.contains("mcp")
            || body.contains("connector")
            || body.contains("agent");
        if mentions {
            Verdict::Compliant { evidence: "Skill references tools / MCPs / connectors / agents.".into() }
        } else {
            Verdict::Partial {
                finding: "Skill does not enumerate what tools/MCPs it relies on. Hard for a reviewer to assess trust boundaries.".into(),
                severity: Severity::Low,
                remediation: "List required tools/MCPs and what each is used for.".into(),
            }
        }
    }
}

struct SkillErrorLeakage;
impl Rule for SkillErrorLeakage {
    fn id(&self) -> &'static str { "SKILL-ERROR-HANDLING" }
    fn name(&self) -> &'static str { "Error handling guidance" }
    fn family(&self) -> &'static str { "SKILL" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &skill(t).skill_md.body.to_ascii_lowercase();
        if body.contains("error") || body.contains("fail") {
            Verdict::Compliant { evidence: "Skill discusses error / failure handling.".into() }
        } else {
            Verdict::Partial {
                finding: "Skill does not discuss error or failure handling.".into(),
                severity: Severity::Low,
                remediation: "Add a brief section: how to respond when a required input is missing or a step fails; what NOT to expose in error messages.".into(),
            }
        }
    }
}
