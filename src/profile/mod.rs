pub mod code;
pub mod skill;
pub mod website;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TargetKind {
    Website,
    Skill,
    Code,
}

impl TargetKind {
    pub fn report_title(self) -> &'static str {
        match self {
            TargetKind::Website => "Website Vulnerability Report",
            TargetKind::Skill => "Skill Vulnerability Report",
            TargetKind::Code => "Code Review Report",
        }
    }
}

/// A unified target that rules can pattern-match on.
pub enum Target {
    Website(website::WebsiteProfile),
    Skill(skill::SkillProfile),
    Code(code::CodeProfile),
}

impl Target {
    pub fn kind(&self) -> TargetKind {
        match self {
            Target::Website(_) => TargetKind::Website,
            Target::Skill(_) => TargetKind::Skill,
            Target::Code(_) => TargetKind::Code,
        }
    }

    pub fn profile_notes(&self) -> String {
        match self {
            Target::Website(p) => p.notes(),
            Target::Skill(p) => p.notes(),
            Target::Code(p) => p.notes(),
        }
    }
}
