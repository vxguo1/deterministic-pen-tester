//! Code-review controls (Python / JS / TS / Rust). Pattern-matching on file
//! bodies + lightweight metrics (line counts, branch counts, nesting depth).

use crate::engine::Rule;
use crate::finding::{Severity, Verdict};
use crate::profile::code::{CodeProfile, Language, SourceFile};
use crate::profile::Target;
use regex::Regex;

pub fn all() -> Vec<Box<dyn Rule>> {
    let mut v: Vec<Box<dyn Rule>> = Vec::new();
    // SEC family
    v.push(Box::new(SqlInjection));
    v.push(Box::new(CommandInjection));
    v.push(Box::new(XssDangerous));
    v.push(Box::new(PathTraversal));
    v.push(Box::new(UnsafeDeserialization));
    v.push(Box::new(WeakCrypto));
    v.push(Box::new(InsecureRandom));
    v.push(Box::new(HardcodedSecrets));
    v.push(Box::new(PasswordHashing));
    v.push(Box::new(LoggingSecrets));
    v.push(Box::new(UnsafeRust));
    v.push(Box::new(JwtNoneAlg));
    // CPX family
    v.push(Box::new(FunctionLength));
    v.push(Box::new(FunctionParameterCount));
    v.push(Box::new(NestingDepth));
    v.push(Box::new(FileLength));
    v.push(Box::new(CyclomaticComplexity));
    v.push(Box::new(CognitiveComplexity));
    v.push(Box::new(BareExcept));
    // DEV family
    v.push(Box::new(LockFilePresent));
    v.push(Box::new(LinterConfigPresent));
    v.push(Box::new(TypeCheckerConfig));
    v.push(Box::new(CiConfigPresent));
    v.push(Box::new(TestsPresent));
    v.push(Box::new(PreCommitConfig));
    v.push(Box::new(DockerfilePresent));
    v.push(Box::new(GitignorePresent));
    v.push(Box::new(SecretScannerInCi));
    // LEAN family
    v.push(Box::new(LeanSingleCaller));
    v.push(Box::new(LeanTinyFile));
    v.push(Box::new(LeanSingleImplTrait));
    v.push(Box::new(LeanEmptyErrorWrap));
    v.push(Box::new(LeanDuplicateBody));
    v
}

fn code<'a>(t: &'a Target) -> &'a CodeProfile {
    match t {
        Target::Code(p) => p,
        _ => unreachable!("code rule called with non-code target"),
    }
}

/// Helper: scan all source files line-by-line with a regex; return list of hits.
struct Hit {
    file: String,
    line: u32,
    excerpt: String,
}

fn scan(profile: &CodeProfile, langs: &[Language], re: &Regex) -> Vec<Hit> {
    let mut out = Vec::new();
    for sf in &profile.sources {
        if !langs.is_empty() && !langs.contains(&sf.language) {
            continue;
        }
        for (i, line) in sf.body.lines().enumerate() {
            if is_comment_line(line, sf.language) {
                continue;
            }
            for m in re.find_iter(line) {
                if in_string_literal(line, m.start()) {
                    continue;
                }
                out.push(Hit {
                    file: sf.rel_path.display().to_string(),
                    line: (i + 1) as u32,
                    excerpt: line.trim().chars().take(180).collect(),
                });
                if out.len() >= 200 {
                    return out;
                }
                break; // one hit per line is enough
            }
        }
    }
    out
}

fn is_comment_line(line: &str, lang: Language) -> bool {
    let trimmed = line.trim_start();
    match lang {
        Language::Python => trimmed.starts_with('#'),
        Language::Rust | Language::JavaScript | Language::TypeScript => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
        }
    }
}

/// Heuristic: is byte offset `pos` inside a quoted string literal on the line?
/// Walks the line counting unescaped quote toggles. Good enough for one-line patterns.
fn in_string_literal(line: &str, pos: usize) -> bool {
    let bytes = line.as_bytes();
    let pos = pos.min(bytes.len());
    let mut in_str = false;
    let mut quote = b'"';
    let mut i = 0;
    while i < pos {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == quote {
                in_str = false;
            }
        } else if b == b'"' || b == b'\'' || b == b'`' {
            in_str = true;
            quote = b;
        }
        i += 1;
    }
    in_str
}

fn first_hit_finding(
    rule_name: &str,
    hits: Vec<Hit>,
    severity: Severity,
    remediation: &str,
) -> Verdict {
    let count = hits.len();
    let first = hits.into_iter().next().unwrap();
    Verdict::NonCompliant {
        finding: format!(
            "{} instance(s) of {} pattern; first at {}:{}",
            count, rule_name, first.file, first.line
        ),
        severity,
        file_path: Some(first.file.clone()),
        line_num: Some(first.line),
        code_excerpt: Some(first.excerpt),
        remediation: remediation.to_string(),
        mitigation: None,
    }
}

// ---------- SEC family ----------

struct SqlInjection;
impl Rule for SqlInjection {
    fn id(&self) -> &'static str { "SEC-INJ-001" }
    fn name(&self) -> &'static str { "SQL Injection Prevention" }
    fn family(&self) -> &'static str { "SEC-INJ" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "All SQL queries are parameterized; no string concatenation/interpolation builds SQL." }
    fn owasp(&self) -> &'static str { "A03:2021" }
    fn nist(&self) -> &'static str { "SI-10" }
    fn iso(&self) -> &'static str { "A.14.2.1" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        // Match common patterns: f"SELECT ..." with {var}, "SELECT ... " + var, .format()
        let re = Regex::new(r#"(?i)(execute|query|exec)\s*\(\s*(?:f["']|["'][^"']*\bSELECT\b[^"']*["']\s*[+%]|["'][^"']*\bINSERT\b[^"']*["']\s*[+%]|["'][^"']*\bUPDATE\b[^"']*["']\s*[+%]|["'][^"']*\bDELETE\b[^"']*["']\s*[+%])"#).unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No string-concatenated SQL queries detected.".into() }
        } else {
            first_hit_finding("SQL-injection", hits, Severity::Critical,
                "Use parameterized queries: pass values as bind parameters (e.g. cursor.execute(sql, params)) or use an ORM query builder.")
        }
    }
}

struct CommandInjection;
impl Rule for CommandInjection {
    fn id(&self) -> &'static str { "SEC-INJ-002" }
    fn name(&self) -> &'static str { "Command Injection Prevention" }
    fn family(&self) -> &'static str { "SEC-INJ" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I,A" }
    fn statement(&self) -> &'static str { "No shell-by-default command execution with user-controlled arguments." }
    fn owasp(&self) -> &'static str { "A03:2021" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r#"(?i)(os\.system\s*\(|subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True|child_process\.exec\s*\(|child_process\.spawn\s*\(\s*[^,)]+\s*,?[^)]*shell\s*:\s*true|exec\s*\()"#).unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No os.system / shell=True / child_process.exec patterns detected.".into() }
        } else {
            first_hit_finding("command-injection", hits, Severity::Critical,
                "Use list-form arguments without a shell (e.g. subprocess.run([\"cmd\", arg], shell=False), child_process.execFile). Validate or allow-list inputs.")
        }
    }
}

struct XssDangerous;
impl Rule for XssDangerous {
    fn id(&self) -> &'static str { "SEC-INJ-003" }
    fn name(&self) -> &'static str { "XSS-prone DOM patterns" }
    fn family(&self) -> &'static str { "SEC-INJ" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "No raw HTML injection via innerHTML, dangerouslySetInnerHTML, document.write, or `|safe` on user data." }
    fn owasp(&self) -> &'static str { "A03:2021" }
    fn applies(&self, t: &Target) -> bool {
        let p = code(t);
        p.languages().iter().any(|l| matches!(l, Language::JavaScript | Language::TypeScript | Language::Python))
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r#"(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|\|\s*safe\b|mark_safe\s*\()"#).unwrap();
        let hits = scan(code(t), &[Language::JavaScript, Language::TypeScript, Language::Python], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No XSS-prone DOM patterns detected.".into() }
        } else {
            first_hit_finding("XSS-prone DOM/template", hits, Severity::High,
                "Use textContent / framework escaping / DOMPurify; never feed user-controlled strings to innerHTML or |safe.")
        }
    }
}

struct PathTraversal;
impl Rule for PathTraversal {
    fn id(&self) -> &'static str { "SEC-INJ-004" }
    fn name(&self) -> &'static str { "Path Traversal Prevention" }
    fn family(&self) -> &'static str { "SEC-INJ" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        // Heuristic: open(...) or fs.readFile(...) immediately on a request-derived value
        let re = Regex::new(r#"(?i)(open\s*\(\s*(?:request|req|input|argv|body|params|query)|fs\.readFile\s*\(\s*(?:req|request|input|body|params|query)|fs\.createReadStream\s*\(\s*(?:req|request|input|body|params|query))"#).unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No request-controlled file paths detected on the surface.".into() }
        } else {
            first_hit_finding("path-traversal", hits, Severity::High,
                "Canonicalize the path and verify it is inside the allowed root; reject any path containing '..' or symlinks pointing outside.")
        }
    }
}

struct UnsafeDeserialization;
impl Rule for UnsafeDeserialization {
    fn id(&self) -> &'static str { "SEC-INJ-005" }
    fn name(&self) -> &'static str { "Deserialization Safety" }
    fn family(&self) -> &'static str { "SEC-INJ" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I,A" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r#"(?i)(pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\)|cPickle\.loads?\s*\(|marshal\.loads?\s*\(|eval\s*\(\s*JSON|Function\s*\(\s*[^)]*\))"#).unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No unsafe pickle/yaml.load/eval patterns detected.".into() }
        } else {
            first_hit_finding("unsafe-deserialization", hits, Severity::Critical,
                "Use yaml.safe_load, JSON.parse, or schema-validated deserialization; never deserialize untrusted pickle/marshal data.")
        }
    }
}

struct WeakCrypto;
impl Rule for WeakCrypto {
    fn id(&self) -> &'static str { "SEC-CRYPTO-002" }
    fn name(&self) -> &'static str { "Strong Cryptographic Algorithms" }
    fn family(&self) -> &'static str { "SEC-CRYPTO" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn statement(&self) -> &'static str { "No use of MD5, SHA-1, DES, 3DES, RC4, or ECB mode." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r"(?i)\b(md5|sha1|sha-1|des|3des|tripledes|rc4|ecb)\b").unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No references to weak crypto algorithms detected.".into() }
        } else {
            first_hit_finding("weak crypto", hits, Severity::High,
                "Use SHA-256+, AES-GCM, Ed25519. If MD5/SHA-1 are used for non-security purposes (e.g. ETag/cache key), add an inline comment so reviewers know.")
        }
    }
}

struct InsecureRandom;
impl Rule for InsecureRandom {
    fn id(&self) -> &'static str { "SEC-CRYPTO-003" }
    fn name(&self) -> &'static str { "Secure Randomness for Security" }
    fn family(&self) -> &'static str { "SEC-CRYPTO" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn applies(&self, t: &Target) -> bool {
        let p = code(t);
        p.languages().iter().any(|l| matches!(l, Language::Python | Language::JavaScript | Language::TypeScript))
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        // Heuristic: random.random / Math.random near token/secret/session/csrf vars
        let re = Regex::new(r"(?i)(random\.random\s*\(|Math\.random\s*\()").unwrap();
        let hits: Vec<_> = scan(code(t), &[Language::Python, Language::JavaScript, Language::TypeScript], &re)
            .into_iter()
            .filter(|h| {
                let lower = h.excerpt.to_ascii_lowercase();
                lower.contains("token") || lower.contains("secret") || lower.contains("session")
                    || lower.contains("csrf") || lower.contains("nonce") || lower.contains("key")
                    || lower.contains("password")
            })
            .collect();
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No insecure RNG used in obvious security contexts.".into() }
        } else {
            first_hit_finding("insecure RNG in security context", hits, Severity::High,
                "Use secrets.token_hex/token_urlsafe (Python), crypto.randomBytes/randomUUID (Node), or OsRng (Rust) for tokens/keys.")
        }
    }
}

struct HardcodedSecrets;
impl Rule for HardcodedSecrets {
    fn id(&self) -> &'static str { "SEC-CRYPTO-001" }
    fn name(&self) -> &'static str { "No Hardcoded Secrets" }
    fn family(&self) -> &'static str { "SEC-CRYPTO" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        for sf in &code(t).sources {
            for (i, line) in sf.body.lines().enumerate() {
                if is_comment_line(line, sf.language) { continue; }
                if let Some((kind, snippet)) = crate::rules::web::scan_secrets(line) {
                    return Verdict::NonCompliant {
                        finding: format!("Possible {kind} hardcoded in source: {}", sf.rel_path.display()),
                        severity: Severity::Critical,
                        file_path: Some(sf.rel_path.display().to_string()),
                        line_num: Some((i + 1) as u32),
                        code_excerpt: Some(snippet),
                        remediation: "Move the secret to an environment variable or secrets manager; rotate the leaked value immediately.".into(),
                        mitigation: None,
                    };
                }
            }
        }
        Verdict::Compliant { evidence: "No obvious secret patterns detected in source files.".into() }
    }
}

struct PasswordHashing;
impl Rule for PasswordHashing {
    fn id(&self) -> &'static str { "SEC-CRYPTO-004" }
    fn name(&self) -> &'static str { "Password Storage Security" }
    fn family(&self) -> &'static str { "SEC-CRYPTO" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn applies(&self, t: &Target) -> bool {
        code(t).sources.iter().any(|s| s.body.to_ascii_lowercase().contains("password"))
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let mut sees_password = false;
        let mut uses_bcrypt = false;
        let mut uses_plain_equality = false;
        let re = Regex::new(r"(?i)password\s*==").unwrap();
        for sf in &code(t).sources {
            let b = &sf.body;
            let bl = b.to_ascii_lowercase();
            if bl.contains("password") {
                sees_password = true;
            }
            if bl.contains("bcrypt") || bl.contains("argon2") || bl.contains("scrypt") || bl.contains("password_hash") {
                uses_bcrypt = true;
            }
            // password == something â€” line-by-line so we can skip comments / string literals
            for (_, line) in b.lines().enumerate() {
                if is_comment_line(line, sf.language) { continue; }
                for m in re.find_iter(line) {
                    if in_string_literal(line, m.start()) { continue; }
                    uses_plain_equality = true;
                }
            }
        }
        if !sees_password {
            return Verdict::NotApplicable { reason: "No password handling detected.".into() };
        }
        if uses_plain_equality {
            Verdict::NonCompliant {
                finding: "Code compares passwords with `==`. This is timing-unsafe and likely indicates plaintext comparison.".into(),
                severity: Severity::Critical,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Use a timing-safe comparison (hmac.compare_digest, crypto.timingSafeEqual) and store password HASHES (argon2id / bcrypt) â€” never plaintext.".into(),
                mitigation: None,
            }
        } else if uses_bcrypt {
            Verdict::Compliant { evidence: "Password handling uses bcrypt / argon2 / scrypt.".into() }
        } else {
            Verdict::Partial {
                finding: "Code references passwords but no strong hashing library (bcrypt/argon2/scrypt) was detected.".into(),
                severity: Severity::High,
                remediation: "Hash passwords with argon2id (preferred) or bcrypt; never store or transmit plaintext.".into(),
            }
        }
    }
}

struct LoggingSecrets;
impl Rule for LoggingSecrets {
    fn id(&self) -> &'static str { "SEC-DATA-001" }
    fn name(&self) -> &'static str { "No Sensitive Data in Logs" }
    fn family(&self) -> &'static str { "SEC-DATA" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        // Heuristic: log/print/console.log of variables literally named password/token/secret/api_key
        let re = Regex::new(r#"(?i)(print|log|logger|console\.(?:log|info|warn|error|debug))\s*\([^)]*\b(password|secret|api[_ ]?key|token|authorization)\b"#).unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No log statements include obvious secret-named variables.".into() }
        } else {
            first_hit_finding("logging-secret", hits, Severity::High,
                "Redact or omit sensitive fields before logging. Use a structured logger with field-level allow-listing.")
        }
    }
}

struct UnsafeRust;
impl Rule for UnsafeRust {
    fn id(&self) -> &'static str { "SEC-MEM-004" }
    fn name(&self) -> &'static str { "Unsafe blocks minimised and justified" }
    fn family(&self) -> &'static str { "SEC-MEM" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I,A" }
    fn applies(&self, t: &Target) -> bool { code(t).languages().contains(&Language::Rust) }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r"\bunsafe\s*\{").unwrap();
        let hits = scan(code(t), &[Language::Rust], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No `unsafe` blocks in Rust sources.".into() }
        } else {
            // Check if any has SAFETY comment nearby â€” heuristic: scan two lines above each hit
            let unjustified: Vec<&Hit> = hits.iter().filter(|h| !h.excerpt.contains("SAFETY")).collect();
            if unjustified.is_empty() {
                Verdict::Compliant { evidence: format!("{} unsafe block(s) all with SAFETY comments.", hits.len()) }
            } else {
                Verdict::Partial {
                    finding: format!("{} unsafe block(s); {} lack a SAFETY comment on the same line.", hits.len(), unjustified.len()),
                    severity: Severity::Medium,
                    remediation: "Add a `// SAFETY: â€¦` comment above each unsafe block documenting the invariants the caller upholds.".into(),
                }
            }
        }
    }
}

struct JwtNoneAlg;
impl Rule for JwtNoneAlg {
    fn id(&self) -> &'static str { "SEC-AUTH-003" }
    fn name(&self) -> &'static str { "JWT algorithm allow-list" }
    fn family(&self) -> &'static str { "SEC-AUTH" }
    fn domain(&self) -> &'static str { "SEC" }
    fn cia(&self) -> &'static str { "C,I" }
    fn applies(&self, t: &Target) -> bool {
        code(t).sources.iter().any(|s| s.body.to_ascii_lowercase().contains("jwt"))
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re_none = Regex::new(r#"(?i)algorithm[s]?\s*[:=]\s*["']?\bnone\b"#).unwrap();
        let hits = scan(code(t), &[], &re_none);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "JWT 'none' algorithm not used.".into() }
        } else {
            first_hit_finding("jwt-none-algorithm", hits, Severity::Critical,
                "Pin a single allowed JWT algorithm (e.g. RS256, ES256); reject any token claiming alg=none.")
        }
    }
}

// ---------- CPX family ----------

/// Pull function-like bodies and their start lines per language.
/// Returns (file, start_line, body_text, header_text).
fn iter_functions<'a>(profile: &'a CodeProfile) -> Vec<(&'a SourceFile, u32, String, String)> {
    // Pre-compiled language patterns for brace-delimited languages.
    let js_re = Regex::new(r"(?m)^\s*(?:export\s+)?(?:async\s+)?(?:function\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>|\w+\s*\([^)]*\)\s*\{)").unwrap();
    let rs_re = Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+\w+").unwrap();

    let mut out = Vec::new();
    for sf in &profile.sources {
        match sf.language {
            Language::Python => extract_python(sf, &mut out),
            Language::JavaScript | Language::TypeScript => extract_brace_lang(sf, &js_re, &mut out),
            Language::Rust => extract_brace_lang(sf, &rs_re, &mut out),
        }
    }
    out
}

fn extract_python<'a>(sf: &'a SourceFile, out: &mut Vec<(&'a SourceFile, u32, String, String)>) {
    let lines: Vec<&str> = sf.body.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        if l.trim_start().starts_with("def ") || l.trim_start().starts_with("async def ") {
            let header_indent = l.len() - l.trim_start().len();
            let header_line = i + 1;
            // Header may span multiple lines if `(` is not closed
            let mut header = l.to_string();
            let mut j = i;
            let mut open = l.matches('(').count() as isize - l.matches(')').count() as isize;
            while open > 0 && j + 1 < lines.len() {
                j += 1;
                header.push('\n');
                header.push_str(lines[j]);
                open += lines[j].matches('(').count() as isize - lines[j].matches(')').count() as isize;
            }
            // Body = until next line at same-or-less indent
            let mut body = String::new();
            let mut k = j + 1;
            while k < lines.len() {
                let lk = lines[k];
                if lk.trim().is_empty() {
                    body.push('\n');
                    k += 1;
                    continue;
                }
                let ind = lk.len() - lk.trim_start().len();
                if ind <= header_indent {
                    break;
                }
                body.push_str(lk);
                body.push('\n');
                k += 1;
            }
            out.push((sf, header_line as u32, body, header));
            i = k;
        } else {
            i += 1;
        }
    }
}

/// Brace-language function extractor â€” finds each match of `re` and slices out
/// the body between its trailing `{` and the matching `}`.
fn extract_brace_lang<'a>(
    sf: &'a SourceFile,
    re: &Regex,
    out: &mut Vec<(&'a SourceFile, u32, String, String)>,
) {
    let bytes = sf.body.as_bytes();
    for m in re.find_iter(&sf.body) {
        let start = m.start();
        let line = byte_to_line(bytes, start);
        if let Some(brace_off) = sf.body[start..].find('{') {
            let brace = start + brace_off;
            // Skip trait method declarations (no body): the segment between match
            // and the next `{` contains a `;`.
            if sf.body[start..brace].contains(';') {
                continue;
            }
            if let Some(end) = find_matching_brace(bytes, brace) {
                let body = sf.body[brace + 1..end].to_string();
                let header = sf.body[start..brace].to_string();
                out.push((sf, line, body, header));
            }
        }
    }
}

fn byte_to_line(bytes: &[u8], offset: usize) -> u32 {
    1 + bytes[..offset.min(bytes.len())].iter().filter(|&&b| b == b'\n').count() as u32
}

fn find_matching_brace(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut quote = b'"';
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        if in_str {
            if esc { esc = false; continue; }
            if b == b'\\' { esc = true; continue; }
            if b == quote { in_str = false; }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => { in_str = true; quote = b; }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return Some(i); }
            }
            _ => {}
        }
    }
    None
}

struct FunctionLength;
impl Rule for FunctionLength {
    fn id(&self) -> &'static str { "CPX-STRUCT-001" }
    fn name(&self) -> &'static str { "Function Length <= 50 lines" }
    fn family(&self) -> &'static str { "CPX-STRUCT" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: usize = 50;
        let mut over: Vec<(String, u32, usize)> = Vec::new();
        for (sf, line, body, _) in iter_functions(code(t)) {
            let n = body.lines().filter(|l| !l.trim().is_empty()).count();
            if n > THRESH {
                over.push((sf.rel_path.display().to_string(), line, n));
            }
        }
        if over.is_empty() {
            Verdict::Compliant { evidence: format!("All functions <= {THRESH} non-blank lines.") }
        } else {
            over.sort_by(|a, b| b.2.cmp(&a.2));
            let (file, line, n) = &over[0];
            Verdict::NonCompliant {
                finding: format!("{} function(s) exceed {} lines; longest is {}:{} at {} lines.", over.len(), THRESH, file, line, n),
                severity: Severity::Low,
                file_path: Some(file.clone()),
                line_num: Some(*line),
                code_excerpt: None,
                remediation: "Extract logical sections into helper functions; aim for <50 non-blank lines per function.".into(),
                mitigation: None,
            }
        }
    }
}

struct FunctionParameterCount;
impl Rule for FunctionParameterCount {
    fn id(&self) -> &'static str { "CPX-STRUCT-002" }
    fn name(&self) -> &'static str { "Function parameter count <= 5" }
    fn family(&self) -> &'static str { "CPX-STRUCT" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: usize = 5;
        let mut over = Vec::new();
        for (sf, line, _body, header) in iter_functions(code(t)) {
            let n = count_params(&header);
            if n > THRESH {
                over.push((sf.rel_path.display().to_string(), line, n));
            }
        }
        if over.is_empty() {
            Verdict::Compliant { evidence: format!("All functions have <= {THRESH} parameters.") }
        } else {
            over.sort_by(|a, b| b.2.cmp(&a.2));
            let (file, line, n) = &over[0];
            Verdict::NonCompliant {
                finding: format!("{} function(s) take >{} parameters; highest is {}:{} with {} parameters.", over.len(), THRESH, file, line, n),
                severity: Severity::Low,
                file_path: Some(file.clone()),
                line_num: Some(*line),
                code_excerpt: None,
                remediation: "Group related parameters into a struct/object; long parameter lists usually hide low cohesion.".into(),
                mitigation: None,
            }
        }
    }
}

fn count_params(header: &str) -> usize {
    let bytes = header.as_bytes();
    let open = match header.find('(') { Some(i) => i, None => return 0 };
    // Walk from `open` tracking nesting of () [] <>; count top-level commas.
    let mut depth = 0i32;
    let mut commas = 0usize;
    let mut any_content = false;
    for &b in &bytes[open + 1..] {
        match b {
            b'(' | b'[' | b'<' => depth += 1,
            b')' | b']' | b'>' => {
                if depth == 0 { break; }
                depth -= 1;
            }
            b',' if depth == 0 => commas += 1,
            b' ' | b'\t' | b'\n' | b'\r' => {}
            _ => any_content = true,
        }
    }
    if !any_content { return 0; }
    let params = commas + 1;
    // Subtract one for an implicit self/cls/this if present at the head.
    let inside = &header[open + 1..];
    let leading = inside.split(|c: char| c == ',' || c == ')').next().unwrap_or("").trim();
    if matches!(leading, "self" | "cls" | "this" | "&self" | "&mut self") {
        params - 1
    } else {
        params
    }
}

struct NestingDepth;
impl Rule for NestingDepth {
    fn id(&self) -> &'static str { "CPX-STRUCT-003" }
    fn name(&self) -> &'static str { "Nesting depth <= 4" }
    fn family(&self) -> &'static str { "CPX-STRUCT" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: usize = 4;
        let mut over = Vec::new();
        for (sf, line, body, _) in iter_functions(code(t)) {
            let depth = max_indent_depth(&body, sf.language);
            if depth > THRESH {
                over.push((sf.rel_path.display().to_string(), line, depth));
            }
        }
        if over.is_empty() {
            Verdict::Compliant { evidence: format!("All functions nest <= {THRESH} levels deep.") }
        } else {
            over.sort_by(|a, b| b.2.cmp(&a.2));
            let (file, line, n) = &over[0];
            Verdict::NonCompliant {
                finding: format!("{} function(s) nest >{} levels; deepest is {}:{} at depth {}.", over.len(), THRESH, file, line, n),
                severity: Severity::Medium,
                file_path: Some(file.clone()),
                line_num: Some(*line),
                code_excerpt: None,
                remediation: "Flatten control flow with early returns or guard clauses; extract inner blocks into helper functions.".into(),
                mitigation: None,
            }
        }
    }
}

fn max_indent_depth(body: &str, lang: Language) -> usize {
    match lang {
        Language::Python => {
            // Approx: max indent / standard step (4 spaces)
            body.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let ws = l.chars().take_while(|c| *c == ' ').count();
                    ws / 4
                })
                .max()
                .unwrap_or(0)
        }
        _ => {
            // Brace-based: max running depth of {
            let mut depth: i32 = 0;
            let mut max_d: i32 = 0;
            for c in body.chars() {
                match c {
                    '{' => { depth += 1; if depth > max_d { max_d = depth; } }
                    '}' => { depth -= 1; }
                    _ => {}
                }
            }
            max_d.max(0) as usize
        }
    }
}

struct FileLength;
impl Rule for FileLength {
    fn id(&self) -> &'static str { "CPX-STRUCT-004" }
    fn name(&self) -> &'static str { "File length <= 500 LOC" }
    fn family(&self) -> &'static str { "CPX-STRUCT" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: usize = 500;
        let big: Vec<_> = code(t).sources.iter()
            .filter(|sf| sf.line_count > THRESH)
            .collect();
        if big.is_empty() {
            Verdict::Compliant { evidence: format!("All files <= {THRESH} LOC.") }
        } else {
            let biggest = big.iter().max_by_key(|s| s.line_count).unwrap();
            Verdict::NonCompliant {
                finding: format!("{} files exceed {THRESH} LOC; largest is {} at {} lines.", big.len(), biggest.rel_path.display(), biggest.line_count),
                severity: Severity::Informational,
                file_path: Some(biggest.rel_path.display().to_string()),
                line_num: None, code_excerpt: None,
                remediation: "Split large files by responsibility; modules > 500 lines usually do too many things.".into(),
                mitigation: None,
            }
        }
    }
}

struct CyclomaticComplexity;
impl Rule for CyclomaticComplexity {
    fn id(&self) -> &'static str { "CPX-METRIC-001" }
    fn name(&self) -> &'static str { "Cyclomatic complexity <= 10" }
    fn family(&self) -> &'static str { "CPX-METRIC" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const WARN: u32 = 10;
        const MUST_REFACTOR: u32 = 15;
        let re = Regex::new(r"\b(if|elif|else if|for|while|case|catch|except)\b|\?|&&|\|\|").unwrap();
        let mut over = Vec::new();
        let mut must = 0u32;
        for (sf, line, body, _) in iter_functions(code(t)) {
            let cc = 1 + re.find_iter(&body).count() as u32;
            if cc > WARN {
                if cc > MUST_REFACTOR { must += 1; }
                over.push((sf.rel_path.display().to_string(), line, cc));
            }
        }
        if over.is_empty() {
            Verdict::Compliant { evidence: format!("All functions <= cyclomatic complexity {WARN}.") }
        } else {
            over.sort_by(|a, b| b.2.cmp(&a.2));
            let (file, line, n) = &over[0];
            let sev = if must > 0 { Severity::High } else { Severity::Medium };
            Verdict::NonCompliant {
                finding: format!("{} function(s) exceed cyclomatic complexity {WARN} ({} above the must-refactor threshold {MUST_REFACTOR}). Worst: {file}:{line} CC={n}.", over.len(), must),
                severity: sev,
                file_path: Some(file.clone()),
                line_num: Some(*line),
                code_excerpt: None,
                remediation: "Refactor: split branchy functions, extract guard clauses, use lookup tables instead of long if-chains.".into(),
                mitigation: None,
            }
        }
    }
}

struct CognitiveComplexity;
impl Rule for CognitiveComplexity {
    fn id(&self) -> &'static str { "CPX-METRIC-002" }
    fn name(&self) -> &'static str { "Cognitive complexity <= 15" }
    fn family(&self) -> &'static str { "CPX-METRIC" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "Cognitive complexity per function should not exceed 15 (SonarSource threshold). Cognitive penalises nesting more heavily than cyclomatic." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: u32 = 15;
        let mut over: Vec<(String, u32, u32)> = Vec::new();
        for (sf, line, body, _) in iter_functions(code(t)) {
            let score = cognitive_score(&body, sf.language);
            if score > THRESH {
                over.push((sf.rel_path.display().to_string(), line, score));
            }
        }
        if over.is_empty() {
            Verdict::Compliant { evidence: format!("All functions have cognitive complexity <= {THRESH}.") }
        } else {
            over.sort_by(|a, b| b.2.cmp(&a.2));
            let (file, line, n) = &over[0];
            Verdict::NonCompliant {
                finding: format!("{} function(s) exceed cognitive complexity {THRESH}. Worst: {file}:{line} score={n}.", over.len()),
                severity: Severity::Medium,
                file_path: Some(file.clone()),
                line_num: Some(*line),
                code_excerpt: None,
                remediation: "Cognitive complexity penalises deep nesting. Flatten with early returns or guard clauses, extract nested blocks into helpers, and prefer flat lookup tables over chained conditionals.".into(),
                mitigation: None,
            }
        }
    }
}

/// Approximate SonarSource cognitive complexity. For each line in the function body:
///   - structural control flow (if/for/while/switch/case/catch/match/except): +1 + nesting
///   - non-nesting flow (else/elif): +1 (no nesting bonus)
///   - boolean operators (&&, ||, ` and `, ` or `): +1 each
/// Nesting is brace-depth for JS/TS/Rust, indent-depth for Python.
fn cognitive_score(body: &str, lang: Language) -> u32 {
    let base_indent = if matches!(lang, Language::Python) {
        body.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.len() - l.trim_start().len())
            .min()
            .unwrap_or(0)
    } else { 0 };
    let structural = Regex::new(r"\b(if|for|while|switch|case|catch|match|except)\b").unwrap();
    let non_nesting = Regex::new(r"\b(else|elif)\b").unwrap();

    let mut score: u32 = 0;
    let mut depth: u32 = 0;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if is_comment_line(line, lang) || trimmed.is_empty() {
            update_depth(&mut depth, line, lang);
            continue;
        }
        let nesting = if matches!(lang, Language::Python) {
            ((line.len() - trimmed.len()).saturating_sub(base_indent) / 4) as u32
        } else { depth };
        if non_nesting.is_match(trimmed) {
            score += 1;
        } else if structural.is_match(trimmed) {
            score += 1 + nesting;
        }
        score += trimmed.matches("&&").count() as u32;
        score += trimmed.matches("||").count() as u32;
        if matches!(lang, Language::Python) {
            score += trimmed.matches(" and ").count() as u32;
            score += trimmed.matches(" or ").count() as u32;
        }
        update_depth(&mut depth, line, lang);
    }
    score
}

fn update_depth(depth: &mut u32, line: &str, lang: Language) {
    if matches!(lang, Language::Python) { return; }
    let opens = line.matches('{').count() as u32;
    let closes = line.matches('}').count() as u32;
    *depth = depth.saturating_add(opens).saturating_sub(closes);
}

struct BareExcept;
impl Rule for BareExcept {
    fn id(&self) -> &'static str { "CPX-MAINTAIN-003" }
    fn name(&self) -> &'static str { "No bare except / swallowed errors" }
    fn family(&self) -> &'static str { "CPX-MAINTAIN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let re = Regex::new(r"(?m)^\s*(except\s*:|catch\s*\(\s*\)|catch\s*\{|\.catch\s*\(\s*\(\s*\)\s*=>\s*\{?\s*\}?)").unwrap();
        let hits = scan(code(t), &[], &re);
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No bare-except / empty-catch patterns detected.".into() }
        } else {
            first_hit_finding("bare-except / empty-catch", hits, Severity::Medium,
                "Catch specific exception types; never swallow errors silently. Log and re-raise or handle deliberately.")
        }
    }
}

// ---------- DEV family ----------

struct LockFilePresent;
impl Rule for LockFilePresent {
    fn id(&self) -> &'static str { "DEV-DEP-002" }
    fn name(&self) -> &'static str { "Dependency lock file present" }
    fn family(&self) -> &'static str { "DEV-DEP" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let mut found = Vec::new();
        for name in ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock", "Pipfile.lock", "uv.lock"] {
            if p.has_root_file(name) || p.has_any_path(&format!("/{}", name)) {
                found.push(name);
            }
        }
        if !found.is_empty() {
            Verdict::Compliant { evidence: format!("Lock file(s) present: {}", found.join(", ")) }
        } else {
            Verdict::NonCompliant {
                finding: "No dependency lock file detected (package-lock.json / Cargo.lock / poetry.lock / etc.).".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Commit a lock file so builds are reproducible and supply-chain pinning is enforced.".into(),
                mitigation: None,
            }
        }
    }
}

struct LinterConfigPresent;
impl Rule for LinterConfigPresent {
    fn id(&self) -> &'static str { "DEV-QUAL-001" }
    fn name(&self) -> &'static str { "Linter configuration present" }
    fn family(&self) -> &'static str { "DEV-QUAL" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let names = ["eslint.config.js", ".eslintrc.json", ".eslintrc.js", "ruff.toml", "clippy.toml", ".flake8", "pyproject.toml"];
        let found: Vec<&str> = names.iter().copied().filter(|n| p.has_root_file(n) || p.has_any_path(&format!("/{}", n))).collect();
        if !found.is_empty() {
            Verdict::Compliant { evidence: format!("Linter config(s) detected: {}", found.join(", ")) }
        } else {
            Verdict::NonCompliant {
                finding: "No linter configuration detected (eslint / ruff / clippy / flake8).".into(),
                severity: Severity::Low,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a linter and enforce it in CI: ruff (Python), eslint (JS/TS), clippy (Rust).".into(),
                mitigation: None,
            }
        }
    }
}

struct TypeCheckerConfig;
impl Rule for TypeCheckerConfig {
    fn id(&self) -> &'static str { "CPX-MAINTAIN-001" }
    fn name(&self) -> &'static str { "Type-checker configuration present" }
    fn family(&self) -> &'static str { "CPX-MAINTAIN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn applies(&self, t: &Target) -> bool {
        let p = code(t);
        p.languages().iter().any(|l| matches!(l, Language::Python | Language::JavaScript | Language::TypeScript))
    }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let mut found = Vec::new();
        for name in ["tsconfig.json", "mypy.ini", "pyrightconfig.json", "pyproject.toml"] {
            if p.has_root_file(name) || p.has_any_path(&format!("/{}", name)) {
                found.push(name);
            }
        }
        if !found.is_empty() {
            Verdict::Compliant { evidence: format!("Type-checker config(s) detected: {}", found.join(", ")) }
        } else {
            Verdict::Partial {
                finding: "No type-checker config (tsconfig.json / mypy.ini / pyrightconfig.json) detected.".into(),
                severity: Severity::Low,
                remediation: "Add a type-checker config and enforce it in CI: tsc --strict (TS), mypy or pyright (Python).".into(),
            }
        }
    }
}

struct CiConfigPresent;
impl Rule for CiConfigPresent {
    fn id(&self) -> &'static str { "DEV-BUILD-004" }
    fn name(&self) -> &'static str { "CI/CD configuration present" }
    fn family(&self) -> &'static str { "DEV-BUILD" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let found = p.all_paths.iter().any(|path| {
            let s = path.to_string_lossy().replace('\\', "/");
            s.contains(".github/workflows/")
                || s.ends_with("/.gitlab-ci.yml")
                || s == ".gitlab-ci.yml"
                || s.ends_with("/.circleci/config.yml")
        });
        if found {
            Verdict::Compliant { evidence: "CI/CD pipeline configuration detected.".into() }
        } else {
            Verdict::NonCompliant {
                finding: "No CI configuration (.github/workflows / .gitlab-ci.yml / .circleci/config.yml) detected.".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a CI pipeline that runs linter + type-checker + tests + dependency audit on every PR.".into(),
                mitigation: None,
            }
        }
    }
}

struct TestsPresent;
impl Rule for TestsPresent {
    fn id(&self) -> &'static str { "DEV-TEST-001" }
    fn name(&self) -> &'static str { "Test files present" }
    fn family(&self) -> &'static str { "DEV-TEST" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let mut test_files = 0;
        for sf in &p.sources {
            let s = sf.rel_path.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
            if s.starts_with("tests/") || s.contains("/tests/")
                || s.ends_with("_test.py") || s.ends_with("_test.rs")
                || s.ends_with(".test.ts") || s.ends_with(".test.tsx")
                || s.ends_with(".test.js") || s.ends_with(".spec.ts")
                || s.ends_with(".spec.js") || s.contains("test_")
            {
                test_files += 1;
            }
        }
        if test_files > 0 {
            Verdict::Compliant { evidence: format!("{} test files detected.", test_files) }
        } else {
            Verdict::NonCompliant {
                finding: "No test files detected (looked for tests/, *_test.*, *.test.*, *.spec.*).".into(),
                severity: Severity::Medium,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a test suite. Start with one happy path + one error path per public function.".into(),
                mitigation: None,
            }
        }
    }
}

struct PreCommitConfig;
impl Rule for PreCommitConfig {
    fn id(&self) -> &'static str { "DEV-QUAL-003" }
    fn name(&self) -> &'static str { "pre-commit configuration present" }
    fn family(&self) -> &'static str { "DEV-QUAL" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        if p.has_root_file(".pre-commit-config.yaml") || p.has_any_path("/.pre-commit-config.yaml") {
            Verdict::Compliant { evidence: ".pre-commit-config.yaml present".into() }
        } else {
            Verdict::Partial {
                finding: "No pre-commit hook configuration detected.".into(),
                severity: Severity::Informational,
                remediation: "Add `.pre-commit-config.yaml` running formatter + linter + secret-scan on every commit.".into(),
            }
        }
    }
}

struct DockerfilePresent;
impl Rule for DockerfilePresent {
    fn id(&self) -> &'static str { "DEV-BUILD-003" }
    fn name(&self) -> &'static str { "Reproducible build artefact (Dockerfile or equivalent)" }
    fn family(&self) -> &'static str { "DEV-BUILD" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        if p.has_root_file("Dockerfile") || p.has_any_path("/Dockerfile") {
            Verdict::Compliant { evidence: "Dockerfile present".into() }
        } else {
            Verdict::Partial {
                finding: "No Dockerfile detected.".into(),
                severity: Severity::Informational,
                remediation: "If the project is deployed, add a Dockerfile (or equivalent build manifest) to pin runtime and produce reproducible artefacts.".into(),
            }
        }
    }
}

struct GitignorePresent;
impl Rule for GitignorePresent {
    fn id(&self) -> &'static str { "DEV-BUILD-001-GITIGNORE" }
    fn name(&self) -> &'static str { ".gitignore present" }
    fn family(&self) -> &'static str { "DEV-BUILD" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        if p.has_root_file(".gitignore") {
            Verdict::Compliant { evidence: ".gitignore present at root.".into() }
        } else {
            Verdict::NonCompliant {
                finding: "No .gitignore at root.".into(),
                severity: Severity::Low,
                file_path: None, line_num: None, code_excerpt: None,
                remediation: "Add a .gitignore covering build artefacts, .env files, and lockfile noise.".into(),
                mitigation: None,
            }
        }
    }
}

struct SecretScannerInCi;
impl Rule for SecretScannerInCi {
    fn id(&self) -> &'static str { "DEV-BUILD-001-SCANNER" }
    fn name(&self) -> &'static str { "Secret scanner in CI" }
    fn family(&self) -> &'static str { "DEV-BUILD" }
    fn domain(&self) -> &'static str { "DEV" }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let needle = ["gitleaks", "trufflehog", "secretlint", "detect-secrets"];
        for (rel, body) in &p.config_files {
            let body_lower = body.to_ascii_lowercase();
            for n in &needle {
                if body_lower.contains(n) {
                    return Verdict::Compliant { evidence: format!("Secret scanner '{}' referenced in {}.", n, rel.display()) };
                }
            }
        }
        Verdict::Partial {
            finding: "No secret-scanning tool (gitleaks / trufflehog / detect-secrets / secretlint) detected in tooling config.".into(),
            severity: Severity::Medium,
            remediation: "Add a secret scanner to CI / pre-commit so committed secrets are caught early.".into(),
        }
    }
}

// ---------- LEAN family ----------

struct LeanSingleCaller;
impl Rule for LeanSingleCaller {
    fn id(&self) -> &'static str { "LEAN-DEAD-001" }
    fn name(&self) -> &'static str { "Function appears unused (no callers found)" }
    fn family(&self) -> &'static str { "LEAN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "Every defined function should have at least one caller or be exposed as a public API. Dead functions are pure weight." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let counts = build_call_count(p);
        let mut orphans: Vec<(String, u32, String)> = Vec::new();
        for (sf, line, _body, header) in iter_functions(p) {
            let name = match extract_fn_name(&header) { Some(n) => n, None => continue };
            if name == "main" { continue; }
            if counts.get(&name).copied().unwrap_or(0) <= 1 {
                orphans.push((sf.rel_path.display().to_string(), line, name));
            }
        }
        if orphans.is_empty() {
            Verdict::Compliant { evidence: "Every function has at least one caller in the codebase.".into() }
        } else {
            let (file, line, name) = orphans[0].clone();
            let extras: Vec<String> = orphans.iter().skip(1).take(4)
                .map(|(f, l, n)| format!("{n} ({f}:{l})")).collect();
            let extras_str = if extras.is_empty() { String::new() } else { format!(" Others: {}.", extras.join(", ")) };
            Verdict::NonCompliant {
                finding: format!("{} function(s) appear unused. First: `{}` at {}:{}.{}", orphans.len(), name, file, line, extras_str),
                severity: Severity::Low,
                file_path: Some(file),
                line_num: Some(line),
                code_excerpt: None,
                remediation: "Verify the function is genuinely unused (false positives: trait impls dispatched dynamically, exported APIs, language-specific lifecycle methods). If unused, delete it.".into(),
                mitigation: None,
            }
        }
    }
}

struct LeanTinyFile;
impl Rule for LeanTinyFile {
    fn id(&self) -> &'static str { "LEAN-SPRAWL-001" }
    fn name(&self) -> &'static str { "Tiny source files (< 30 LOC)" }
    fn family(&self) -> &'static str { "LEAN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "Avoid file sprawl. Source files under 30 non-blank non-comment lines could often be merged into siblings." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        const THRESH: usize = 30;
        let p = code(t);
        let mut tiny: Vec<(String, usize)> = Vec::new();
        for sf in &p.sources {
            let name = sf.rel_path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if matches!(name.as_str(), "mod.rs" | "__init__.py" | "index.ts" | "index.js" | "lib.rs") {
                continue;
            }
            let loc = sf.body.lines()
                .filter(|l| !l.trim().is_empty() && !is_comment_line(l, sf.language))
                .count();
            if loc > 0 && loc < THRESH {
                tiny.push((sf.rel_path.display().to_string(), loc));
            }
        }
        if tiny.is_empty() {
            Verdict::Compliant { evidence: format!("No files smaller than {THRESH} LOC.") }
        } else {
            tiny.sort_by_key(|(_, n)| *n);
            let (file, n) = tiny[0].clone();
            Verdict::Partial {
                finding: format!("{} tiny source file(s) with <{THRESH} effective LOC. Smallest: {} ({} LOC).", tiny.len(), file, n),
                severity: Severity::Informational,
                remediation: "Merge tiny files into a sibling when they don't represent a real boundary. File count is not a sign of quality.".into(),
            }
        }
    }
}

struct LeanSingleImplTrait;
impl Rule for LeanSingleImplTrait {
    fn id(&self) -> &'static str { "LEAN-ABSTRACTION-001" }
    fn name(&self) -> &'static str { "Rust trait with exactly one impl" }
    fn family(&self) -> &'static str { "LEAN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "A trait used by exactly one impl is likely premature abstraction. Consider inlining unless the trait is part of a public extension API." }
    fn applies(&self, t: &Target) -> bool { code(t).languages().contains(&Language::Rust) }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let re_trait = Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?trait\s+(\w+)").unwrap();
        let re_impl = Regex::new(r"\bimpl\s*(?:<[^>]*>\s*)?(\w+)\s+for\s+").unwrap();
        let mut decls: Vec<(String, String)> = Vec::new();
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for sf in &p.sources {
            if sf.language != Language::Rust { continue; }
            for cap in re_trait.captures_iter(&sf.body) {
                if let Some(n) = cap.get(1) { decls.push((n.as_str().into(), sf.rel_path.display().to_string())); }
            }
            for cap in re_impl.captures_iter(&sf.body) {
                if let Some(n) = cap.get(1) { *counts.entry(n.as_str().into()).or_insert(0) += 1; }
            }
        }
        let lonely: Vec<&(String, String)> = decls.iter()
            .filter(|(n, _)| counts.get(n).copied().unwrap_or(0) == 1).collect();
        if lonely.is_empty() {
            Verdict::Compliant { evidence: "Every declared trait has zero or multiple impls.".into() }
        } else {
            let (name, file) = lonely[0].clone();
            Verdict::Partial {
                finding: format!("{} trait(s) have exactly one impl. First: `{}` in {}.", lonely.len(), name, file),
                severity: Severity::Informational,
                remediation: "Inline the impl or make the type concrete. Reintroduce the trait when a second impl actually appears.".into(),
            }
        }
    }
}

struct LeanEmptyErrorWrap;
impl Rule for LeanEmptyErrorWrap {
    fn id(&self) -> &'static str { "LEAN-CEREMONY-001" }
    fn name(&self) -> &'static str { "Empty error wrapper / pass-through catch" }
    fn family(&self) -> &'static str { "LEAN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "A catch / map_err that does nothing but re-raise is pure ceremony — drop it and let the error propagate naturally." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let re_py = Regex::new(r"(?m)^\s*except[^:]*:\s*\n\s*raise\s*(?:\n|$)").unwrap();
        let re_js = Regex::new(r"(?s)catch\s*\(\s*(\w+)\s*\)\s*\{\s*throw\s+\w+\s*;?\s*\}").unwrap();
        // No backreference support in `regex` — match identifier-to-identifier and
        // post-filter for actual match.
        let re_rs = Regex::new(r"\.map_err\s*\(\s*\|\s*(\w+)\s*\|\s*(\w+)\s*\)").unwrap();
        let mut hits: Vec<(String, u32, String)> = Vec::new();
        for sf in &p.sources {
            let re = match sf.language {
                Language::Python => &re_py,
                Language::JavaScript | Language::TypeScript => &re_js,
                Language::Rust => &re_rs,
            };
            for cap in re.captures_iter(&sf.body) {
                // For Rust, only flag when both identifiers in `|x| y` match.
                if sf.language == Language::Rust {
                    let a = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let b = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    if a != b { continue; }
                }
                let m = cap.get(0).unwrap();
                let line = byte_to_line(sf.body.as_bytes(), m.start());
                hits.push((
                    sf.rel_path.display().to_string(),
                    line,
                    m.as_str().lines().next().unwrap_or("").trim().chars().take(120).collect(),
                ));
                if hits.len() >= 50 { break; }
            }
        }
        if hits.is_empty() {
            Verdict::Compliant { evidence: "No pure pass-through catch / wrap patterns detected.".into() }
        } else {
            let (file, line, excerpt) = hits[0].clone();
            Verdict::NonCompliant {
                finding: format!("{} pass-through error wrapper(s) detected. First at {}:{}.", hits.len(), file, line),
                severity: Severity::Low,
                file_path: Some(file),
                line_num: Some(line),
                code_excerpt: Some(excerpt),
                remediation: "Delete the catch / map_err that just re-raises. Either handle the error meaningfully or let it propagate.".into(),
                mitigation: None,
            }
        }
    }
}

struct LeanDuplicateBody;
impl Rule for LeanDuplicateBody {
    fn id(&self) -> &'static str { "LEAN-DUP-001" }
    fn name(&self) -> &'static str { "Duplicate function bodies" }
    fn family(&self) -> &'static str { "LEAN" }
    fn domain(&self) -> &'static str { "CPX" }
    fn statement(&self) -> &'static str { "Two or more functions with identical normalized bodies should be unified into one helper." }
    fn applies(&self, _t: &Target) -> bool { true }
    fn evaluate(&self, t: &Target) -> Verdict {
        let p = code(t);
        let mut groups: std::collections::HashMap<String, Vec<(String, u32, String)>> = std::collections::HashMap::new();
        for (sf, line, body, header) in iter_functions(p) {
            let loc = body.lines().filter(|l| !l.trim().is_empty()).count();
            if loc < 5 { continue; }
            let key = normalize_body(&body, sf.language);
            let name = extract_fn_name(&header).unwrap_or_else(|| "<anon>".into());
            groups.entry(key).or_default().push((sf.rel_path.display().to_string(), line, name));
        }
        let dups: Vec<&Vec<(String, u32, String)>> = groups.values().filter(|v| v.len() >= 2).collect();
        if dups.is_empty() {
            Verdict::Compliant { evidence: "No duplicate function bodies detected (>=5 LOC).".into() }
        } else {
            let first = dups[0];
            let names: Vec<String> = first.iter().map(|(f, l, n)| format!("`{n}` at {f}:{l}")).collect();
            Verdict::NonCompliant {
                finding: format!("{} group(s) of duplicate function bodies. First group: {}.", dups.len(), names.join(" | ")),
                severity: Severity::Low,
                file_path: Some(first[0].0.clone()),
                line_num: Some(first[0].1),
                code_excerpt: None,
                remediation: "Extract the duplicated body into a shared helper or generic. Two identical implementations drift apart over time and double the maintenance cost.".into(),
                mitigation: None,
            }
        }
    }
}

// ---------- shared LEAN helpers ----------

fn extract_fn_name(header: &str) -> Option<String> {
    let re = Regex::new(r"\b(?:fn|def|function)\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=").unwrap();
    re.captures(header).and_then(|c| {
        c.get(1).or_else(|| c.get(2)).map(|m| m.as_str().to_string())
    })
}

fn build_call_count(profile: &CodeProfile) -> std::collections::HashMap<String, usize> {
    // Allow optional generics / lifetimes between name and `(` so Rust defs like
    // `fn foo<'a>(` and `fn foo<T: Bar>(` are still counted.
    let re = Regex::new(r"\b(\w+)(?:<[^>]*>)?\s*\(").unwrap();
    let mut counts = std::collections::HashMap::new();
    for sf in &profile.sources {
        for cap in re.captures_iter(&sf.body) {
            if let Some(m) = cap.get(1) {
                *counts.entry(m.as_str().to_string()).or_insert(0) += 1;
            }
        }
    }
    counts
}

fn normalize_body(body: &str, lang: Language) -> String {
    let mut out = String::with_capacity(body.len());
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(line, lang) {
            continue;
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    out
}
