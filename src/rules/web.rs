//! Website controls. Deterministic checks from a single unauthenticated GET +
//! probes for /.well-known/security.txt and /robots.txt.

use crate::engine::Rule;
use crate::finding::{Severity, Verdict};
use crate::profile::website::WebsiteProfile;
use crate::profile::Target;
use regex::Regex;

pub fn all() -> Vec<Box<dyn Rule>> {
    vec![
        // CRYPTO
        Box::new(TlsEnforcement),
        Box::new(HstsPresent),
        // HEADERS
        Box::new(CspPresent),
        Box::new(XContentTypeOptions),
        Box::new(ClickjackingProtection),
        Box::new(ReferrerPolicy),
        Box::new(PermissionsPolicy),
        Box::new(ServerInfoSuppression),
        // SESSION
        Box::new(CookieSecureFlag),
        Box::new(CookieHttpOnlyFlag),
        Box::new(CookieSameSite),
        // SECRETS
        Box::new(SecretsInBody),
        // INFRA
        Box::new(SecurityTxtPresent),
        Box::new(CorsWildcard),
        // ERROR
        Box::new(ErrorDisclosure),
        // COMP
        Box::new(SubresourceIntegrity),
        // DATA
        Box::new(CacheControlSensitive),
    ]
}

fn web<'a>(t: &'a Target) -> &'a WebsiteProfile {
    match t {
        Target::Website(p) => p,
        _ => unreachable!("web rule called with non-website target"),
    }
}

// ---- Rules ----

struct TlsEnforcement;
impl Rule for TlsEnforcement {
    fn id(&self) -> &'static str { "CRYPTO-001" }
    fn name(&self) -> &'static str { "TLS Enforcement" }
    fn family(&self) -> &'static str { "CRYPTO" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "All traffic must use TLS (HTTPS); plain HTTP must redirect to HTTPS." }
    fn owasp(&self) -> &'static str { "A02:2021" }
    fn nist(&self) -> &'static str { "SC-8" }
    fn iso(&self) -> &'static str { "A.10.1" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        if p.scheme == "https" {
            Verdict::Compliant { evidence: format!("Served over HTTPS: {}", p.final_url) }
        } else {
            Verdict::NonCompliant {
                finding: format!("Final response served over plaintext {} ({})", p.scheme.to_uppercase(), p.final_url),
                severity: Severity::High,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Serve the site over HTTPS only. Redirect HTTP to HTTPS with a 301 and enable HSTS.".into(),
                mitigation: None,
            }
        }
    }
}

struct HstsPresent;
impl Rule for HstsPresent {
    fn id(&self) -> &'static str { "HEADERS-002" }
    fn name(&self) -> &'static str { "HSTS Header Present" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "Strict-Transport-Security header sent with max-age >= 31536000 (1 year)." }
    fn owasp(&self) -> &'static str { "A05:2021" }
    fn nist(&self) -> &'static str { "SC-23" }
    fn iso(&self) -> &'static str { "A.13.2.3" }
    fn applies(&self, t: &Target) -> bool { web(t).scheme == "https" }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        match p.header("strict-transport-security") {
            Some(v) => {
                let max_age = extract_max_age(v);
                if max_age >= 31_536_000 {
                    Verdict::Compliant { evidence: format!("HSTS present: {v}") }
                } else {
                    Verdict::Partial {
                        finding: format!("HSTS present but max-age too short: {v}"),
                        severity: Severity::Low,
                        remediation: "Increase max-age to at least 31536000 (1 year) and add `includeSubDomains` and `preload` once verified.".into(),
                    }
                }
            }
            None => Verdict::NonCompliant {
                finding: "Strict-Transport-Security header missing.".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all HTTPS responses.".into(),
                mitigation: None,
            },
        }
    }
}

fn extract_max_age(v: &str) -> u64 {
    for part in v.split(';') {
        let part = part.trim();
        if let Some(num) = part.strip_prefix("max-age=") {
            if let Ok(n) = num.parse::<u64>() {
                return n;
            }
        }
    }
    0
}

struct CspPresent;
impl Rule for CspPresent {
    fn id(&self) -> &'static str { "HEADERS-001" }
    fn name(&self) -> &'static str { "Content-Security-Policy" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "A restrictive Content-Security-Policy header is sent on all HTML responses." }
    fn owasp(&self) -> &'static str { "A05:2021" }
    fn nist(&self) -> &'static str { "SI-10" }
    fn iso(&self) -> &'static str { "A.14.2.5" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        match p.header("content-security-policy") {
            Some(v) => {
                let weak = v.contains("unsafe-inline") || v.contains("unsafe-eval") || v.contains("*");
                if weak {
                    Verdict::Partial {
                        finding: format!("CSP present but permissive (contains unsafe-inline / unsafe-eval / wildcard): {v}"),
                        severity: Severity::Medium,
                        remediation: "Remove unsafe-inline and unsafe-eval; use nonces or hashes for inline scripts; avoid wildcard sources.".into(),
                    }
                } else {
                    Verdict::Compliant { evidence: format!("CSP present: {v}") }
                }
            }
            None => Verdict::NonCompliant {
                finding: "Content-Security-Policy header missing.".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a Content-Security-Policy header restricting script-src, style-src, frame-ancestors, etc. Start in report-only mode if needed.".into(),
                mitigation: None,
            },
        }
    }
}

struct XContentTypeOptions;
impl Rule for XContentTypeOptions {
    fn id(&self) -> &'static str { "HEADERS-003" }
    fn name(&self) -> &'static str { "X-Content-Type-Options: nosniff" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "X-Content-Type-Options: nosniff header is sent on all responses." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        match p.header("x-content-type-options") {
            Some(v) if v.eq_ignore_ascii_case("nosniff") => Verdict::Compliant { evidence: "nosniff present".into() },
            Some(v) => Verdict::Partial {
                finding: format!("Header present but not 'nosniff': {v}"),
                severity: Severity::Low,
                remediation: "Set `X-Content-Type-Options: nosniff`.".into(),
            },
            None => Verdict::NonCompliant {
                finding: "X-Content-Type-Options header missing.".into(),
                severity: Severity::Low,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add `X-Content-Type-Options: nosniff` to all responses.".into(),
                mitigation: None,
            },
        }
    }
}

struct ClickjackingProtection;
impl Rule for ClickjackingProtection {
    fn id(&self) -> &'static str { "HEADERS-004" }
    fn name(&self) -> &'static str { "Clickjacking Protection" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "X-Frame-Options or CSP frame-ancestors restricts framing." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let xfo = p.header("x-frame-options");
        let csp = p.header("content-security-policy");
        let csp_fa = csp.map(|c| c.contains("frame-ancestors")).unwrap_or(false);
        if xfo.is_some() || csp_fa {
            Verdict::Compliant {
                evidence: format!("X-Frame-Options={:?}, csp frame-ancestors present={csp_fa}", xfo),
            }
        } else {
            Verdict::NonCompliant {
                finding: "No X-Frame-Options and no CSP frame-ancestors directive.".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) or a CSP `frame-ancestors 'self'` directive.".into(),
                mitigation: None,
            }
        }
    }
}

struct ReferrerPolicy;
impl Rule for ReferrerPolicy {
    fn id(&self) -> &'static str { "HEADERS-005" }
    fn name(&self) -> &'static str { "Referrer-Policy Header" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        match web(t).header("referrer-policy") {
            Some(v) => Verdict::Compliant { evidence: format!("Referrer-Policy: {v}") },
            None => Verdict::NonCompliant {
                finding: "Referrer-Policy header missing.".into(),
                severity: Severity::Low,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).".into(),
                mitigation: None,
            },
        }
    }
}

struct PermissionsPolicy;
impl Rule for PermissionsPolicy {
    fn id(&self) -> &'static str { "HEADERS-006" }
    fn name(&self) -> &'static str { "Permissions-Policy Header" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "C,I" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        match web(t).header("permissions-policy") {
            Some(v) => Verdict::Compliant { evidence: format!("Permissions-Policy: {v}") },
            None => Verdict::NonCompliant {
                finding: "Permissions-Policy header missing.".into(),
                severity: Severity::Low,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a `Permissions-Policy` header restricting access to camera, microphone, geolocation, etc.".into(),
                mitigation: None,
            },
        }
    }
}

struct ServerInfoSuppression;
impl Rule for ServerInfoSuppression {
    fn id(&self) -> &'static str { "HEADERS-007" }
    fn name(&self) -> &'static str { "Server Information Suppression" }
    fn family(&self) -> &'static str { "HEADERS" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let server = p.header("server").unwrap_or("");
        let powered = p.header("x-powered-by").unwrap_or("");
        let exposed = (!server.is_empty() && contains_version(server))
            || !powered.is_empty();
        if exposed {
            Verdict::NonCompliant {
                finding: format!("Server fingerprint exposed: server={server:?}, x-powered-by={powered:?}"),
                severity: Severity::Informational,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Strip or genericize `Server` and remove `X-Powered-By` at the edge/CDN.".into(),
                mitigation: None,
            }
        } else {
            Verdict::Compliant {
                evidence: format!("No version disclosure: server={server:?}, x-powered-by={powered:?}"),
            }
        }
    }
}

fn contains_version(s: &str) -> bool {
    Regex::new(r"\d+\.\d+").unwrap().is_match(s)
}

struct CookieSecureFlag;
impl Rule for CookieSecureFlag {
    fn id(&self) -> &'static str { "SESSION-004-SECURE" }
    fn name(&self) -> &'static str { "Cookies marked Secure" }
    fn family(&self) -> &'static str { "SESSION" }
    fn cia(&self) -> &'static str { "C" }
    fn statement(&self) -> &'static str { "All Set-Cookie headers on HTTPS responses include the `Secure` attribute." }
    fn applies(&self, t: &Target) -> bool {
        let p = web(t);
        !p.set_cookies.is_empty() && p.scheme == "https"
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let bad: Vec<&String> = p.set_cookies.iter()
            .filter(|c| !c.to_ascii_lowercase().contains("secure"))
            .collect();
        if bad.is_empty() {
            Verdict::Compliant { evidence: format!("All {} cookies have Secure", p.set_cookies.len()) }
        } else {
            Verdict::NonCompliant {
                finding: format!("{} of {} cookies missing Secure attribute: {:?}", bad.len(), p.set_cookies.len(), bad),
                severity: Severity::High,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Set the `Secure` attribute on all session cookies so they are only sent over HTTPS.".into(),
                mitigation: None,
            }
        }
    }
}

struct CookieHttpOnlyFlag;
impl Rule for CookieHttpOnlyFlag {
    fn id(&self) -> &'static str { "SESSION-004-HTTPONLY" }
    fn name(&self) -> &'static str { "Cookies marked HttpOnly" }
    fn family(&self) -> &'static str { "SESSION" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "Session/auth cookies include the `HttpOnly` attribute so JS cannot read them." }
    fn applies(&self, t: &Target) -> bool { !web(t).set_cookies.is_empty() }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let bad: Vec<&String> = p.set_cookies.iter()
            .filter(|c| !c.to_ascii_lowercase().contains("httponly"))
            .collect();
        if bad.is_empty() {
            Verdict::Compliant { evidence: format!("All {} cookies have HttpOnly", p.set_cookies.len()) }
        } else {
            Verdict::NonCompliant {
                finding: format!("{} of {} cookies missing HttpOnly attribute: {:?}", bad.len(), p.set_cookies.len(), bad),
                severity: Severity::High,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Set `HttpOnly` on all session/auth cookies.".into(),
                mitigation: None,
            }
        }
    }
}

struct CookieSameSite;
impl Rule for CookieSameSite {
    fn id(&self) -> &'static str { "INPUT-003-SAMESITE" }
    fn name(&self) -> &'static str { "Cookies set SameSite" }
    fn family(&self) -> &'static str { "INPUT" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "Cookies declare a SameSite attribute (Lax or Strict) for CSRF defense." }
    fn applies(&self, t: &Target) -> bool { !web(t).set_cookies.is_empty() }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let bad: Vec<&String> = p.set_cookies.iter()
            .filter(|c| !c.to_ascii_lowercase().contains("samesite"))
            .collect();
        if bad.is_empty() {
            Verdict::Compliant { evidence: format!("All {} cookies set SameSite", p.set_cookies.len()) }
        } else {
            Verdict::NonCompliant {
                finding: format!("{} of {} cookies missing SameSite attribute: {:?}", bad.len(), p.set_cookies.len(), bad),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add `SameSite=Lax` (or `Strict` for high-value sessions) to all cookies.".into(),
                mitigation: None,
            }
        }
    }
}

struct SecretsInBody;
impl Rule for SecretsInBody {
    fn id(&self) -> &'static str { "SECRETS-001" }
    fn name(&self) -> &'static str { "No Hardcoded Secrets in Response" }
    fn family(&self) -> &'static str { "SECRETS" }
    fn cia(&self) -> &'static str { "C" }
    fn statement(&self) -> &'static str { "No API keys, tokens, or private keys are exposed in HTML/JS responses." }
    fn owasp(&self) -> &'static str { "A02:2021" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        if let Some((kind, snippet)) = scan_secrets(&p.body) {
            Verdict::NonCompliant {
                finding: format!("Possible {kind} found in response body. Excerpt: {snippet}"),
                severity: Severity::Critical,
                file_path: Some("(response body)".into()),
                line_num: None,
                code_excerpt: Some(snippet),
                remediation: "Remove the secret from client-side responses and rotate it. Serve secrets only from server-side and never embed in HTML/JS.".into(),
                mitigation: None,
            }
        } else {
            Verdict::Compliant { evidence: "No obvious secret patterns found in response body.".into() }
        }
    }
}

pub(crate) fn scan_secrets(body: &str) -> Option<(&'static str, String)> {
    let patterns: &[(&str, Regex)] = &[
        ("Anthropic API key", Regex::new(r"sk-ant-[A-Za-z0-9_-]{20,}").unwrap()),
        ("OpenAI API key", Regex::new(r"sk-[A-Za-z0-9]{20,}").unwrap()),
        ("AWS access key", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("GitHub token", Regex::new(r"gh[pousr]_[A-Za-z0-9]{30,}").unwrap()),
        ("Google API key", Regex::new(r"AIza[0-9A-Za-z\-_]{35}").unwrap()),
        ("Stripe secret", Regex::new(r"sk_(live|test)_[A-Za-z0-9]{20,}").unwrap()),
        ("Slack token", Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap()),
        ("PEM private key", Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap()),
    ];
    for (name, re) in patterns {
        if let Some(m) = re.find(body) {
            let s = m.as_str();
            let snippet = format!("{}â€¦", &s[..s.len().min(20)]);
            return Some((name, snippet));
        }
    }
    None
}

struct SecurityTxtPresent;
impl Rule for SecurityTxtPresent {
    fn id(&self) -> &'static str { "INFRA-002" }
    fn name(&self) -> &'static str { "security.txt published" }
    fn family(&self) -> &'static str { "INFRA" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        match &p.security_txt {
            Some(_) => Verdict::Compliant { evidence: "/.well-known/security.txt found".into() },
            None => Verdict::NonCompliant {
                finding: "/.well-known/security.txt not served.".into(),
                severity: Severity::Informational,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Publish /.well-known/security.txt with a Contact: field per RFC 9116.".into(),
                mitigation: None,
            },
        }
    }
}

struct CorsWildcard;
impl Rule for CorsWildcard {
    fn id(&self) -> &'static str { "INFRA-004" }
    fn name(&self) -> &'static str { "CORS configuration" }
    fn family(&self) -> &'static str { "INFRA" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "Access-Control-Allow-Origin should not be `*` when credentials may be involved." }
    fn applies(&self, t: &Target) -> bool { web(t).header("access-control-allow-origin").is_some() }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let origin = p.header("access-control-allow-origin").unwrap_or("");
        let creds = p.header("access-control-allow-credentials").unwrap_or("");
        if origin.trim() == "*" && creds.eq_ignore_ascii_case("true") {
            Verdict::NonCompliant {
                finding: "Access-Control-Allow-Origin: * combined with Allow-Credentials: true. Browsers reject this, but it indicates a misconfiguration.".into(),
                severity: Severity::High,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Echo a specific allowed origin (from an allow-list) when credentials are required; never combine `*` with credentials.".into(),
                mitigation: None,
            }
        } else if origin.trim() == "*" {
            Verdict::Partial {
                finding: "Access-Control-Allow-Origin: * is set. OK for public CDNs; risky on APIs.".into(),
                severity: Severity::Medium,
                remediation: "Restrict Access-Control-Allow-Origin to an allow-list of origins when API responses are not strictly public.".into(),
            }
        } else {
            Verdict::Compliant { evidence: format!("CORS origin: {origin}") }
        }
    }
}

struct ErrorDisclosure;
impl Rule for ErrorDisclosure {
    fn id(&self) -> &'static str { "ERROR-001" }
    fn name(&self) -> &'static str { "Generic Error Messages" }
    fn family(&self) -> &'static str { "ERROR" }
    fn cia(&self) -> &'static str { "C" }
    fn statement(&self) -> &'static str { "Error responses do not leak stack traces, SQL errors, or framework details." }
    fn applies(&self, t: &Target) -> bool { web(t).status >= 400 }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        let body_lower = p.body.to_ascii_lowercase();
        let leaks = [
            "traceback (most recent call last)",
            "stack trace:",
            "at java.",
            "exception in thread",
            "sqlstate[",
            "syntax error at or near",
            "ora-",
            "fatal error:",
        ];
        for leak in leaks {
            if body_lower.contains(leak) {
                return Verdict::NonCompliant {
                    finding: format!("Error response contains internal detail: '{}'", leak),
                    severity: Severity::Medium,
                    file_path: None, line_num: None, code_excerpt: None,
                    remediation: "Return generic error messages from a global error handler; log internal detail server-side only.".into(),
                    mitigation: None,
                };
            }
        }
        Verdict::Compliant { evidence: format!("Error status {} but no leak patterns found.", p.status) }
    }
}

struct SubresourceIntegrity;
impl Rule for SubresourceIntegrity {
    fn id(&self) -> &'static str { "COMP-002" }
    fn name(&self) -> &'static str { "Subresource Integrity" }
    fn family(&self) -> &'static str { "COMP" }
    fn cia(&self) -> &'static str { "I" }
    fn statement(&self) -> &'static str { "External script/link tags include an `integrity` attribute." }
    fn applies(&self, t: &Target) -> bool { web(t).body.contains("<script") || web(t).body.contains("<link") }
    fn evaluate(&self, t: &Target) -> Verdict {
        let body = &web(t).body;
        let re_ext = Regex::new(r#"<(?:script|link)[^>]+\bsrc\s*=\s*["']https?://[^"']+["'][^>]*>"#).unwrap();
        let re_with = Regex::new(r#"\bintegrity\s*=\s*["'][^"']+["']"#).unwrap();
        let externals: Vec<_> = re_ext.find_iter(body).map(|m| m.as_str().to_string()).collect();
        if externals.is_empty() {
            return Verdict::Compliant { evidence: "No external script/link tags found.".into() };
        }
        let without: Vec<_> = externals.iter().filter(|s| !re_with.is_match(s)).cloned().collect();
        if without.is_empty() {
            Verdict::Compliant { evidence: format!("{} external resources all carry integrity attribute.", externals.len()) }
        } else {
            let sample = without.iter().take(2).cloned().collect::<Vec<_>>().join(" | ");
            Verdict::NonCompliant {
                finding: format!("{} of {} external resources lack integrity attribute. e.g. {sample}", without.len(), externals.len()),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: Some(sample),
                remediation: "Add an `integrity=\"sha384-â€¦\"` attribute to all external <script src> and <link href> tags.".into(),
                mitigation: None,
            }
        }
    }
}

struct CacheControlSensitive;
impl Rule for CacheControlSensitive {
    fn id(&self) -> &'static str { "DATA-004" }
    fn name(&self) -> &'static str { "Cache-Control on responses" }
    fn family(&self) -> &'static str { "DATA" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = web(t);
        match p.header("cache-control") {
            Some(v) => Verdict::Compliant { evidence: format!("Cache-Control: {v}") },
            None => Verdict::Partial {
                finding: "No Cache-Control header. Sensitive endpoints should opt out of caching explicitly.".into(),
                severity: Severity::Low,
                remediation: "Send `Cache-Control: no-store` (or appropriate directives) on authenticated/sensitive endpoints.".into(),
            },
        }
    }
}
