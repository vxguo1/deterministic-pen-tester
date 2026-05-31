# pen-tester

A deterministic, single-binary penetration tester / security control auditor / source code reviewer. No LLM, no API key, no network calls except the website target's own HTTP probe.

Originally a Claude skill (LLM-driven). This is the rules-based reimplementation in Rust.

## What it does

Three target types, 56 deterministic rules:

| Target | Rules | What it checks |
|---|---|---|
| **website** | 17 | TLS, HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, Server fingerprint, cookie Secure/HttpOnly/SameSite flags, secrets in body, security.txt, CORS, error disclosure, SRI, Cache-Control |
| **skill** (Claude skill folder) | 7 | Frontmatter declaration, external-data trust boundary, excessive-agency guardrails, least-privilege scope, bundled secrets, tool/MCP disclosure, error-handling guidance |
| **code** (Python/JS/TS/Rust source tree) | 32 | SEC (SQL/command/XSS/path/deserialization/crypto/secrets/passwords/JWT/logging), CPX (function length, parameter count, nesting depth, file length, cyclomatic, cognitive, bare-except), DEV (lock file, linter config, type checker, CI, tests, pre-commit, Dockerfile, gitignore, secret scanner), LEAN (dead functions, tiny files, single-impl traits, empty error wrappers, duplicate bodies) |

Outputs an interactive HTML dashboard, a Markdown report, and a JSON findings file.

## Usage

```bash
# Source-code review (default output: ./reports/)
pen-tester code C:\path\to\repo --out C:\reports

# Website
pen-tester website https://example.com --out C:\reports

# Claude skill folder (must contain SKILL.md)
pen-tester skill C:\path\to\skill --out C:\reports
```

Common flags:

| Flag | Default | Meaning |
|---|---|---|
| `--out <dir>` | `reports` | Where to write the report files. Absolute path recommended. |
| `--format <html\|md\|both\|json>` | `both` | Which formats to emit. `both` emits HTML + Markdown + JSON. |
| `--framework <list>` | `OWASP,NIST,ISO` | Frameworks shown on the report header. |

Per-subcommand:

| Flag | Meaning |
|---|---|
| `--scope <text>` | Free-text scope description for the report header |

## Build

Requires Rust ≥ 1.95 (stable). On Windows the GNU toolchain works without Visual Studio Build Tools provided MinGW-w64 is on PATH.

```bash
cargo build --release
# binary at target/release/pen-tester(.exe)
```

The binary is fully self-contained — HTML templates are embedded at compile time via `include_str!`. No runtime configuration or external files needed.

## How it works

1. **Profile.** Walk the source tree / fetch the URL / read SKILL.md. One pass, captured into a typed `Target` struct.
2. **Evaluate.** Run every `Rule` whose `applies()` returns true. Each rule returns a `Verdict` (Compliant / NonCompliant / Partial / NotApplicable).
3. **Report.** Fold the verdicts into an `Assessment`; render HTML (Chart.js dashboard from baked-in template), Markdown, and JSON.

See `src/engine.rs` for the loop and `src/rules/` for the rule definitions.

## License

MIT — see `LICENSE`.
