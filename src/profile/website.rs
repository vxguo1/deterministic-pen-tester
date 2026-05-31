use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::time::Duration;

const USER_AGENT: &str = concat!("pen-tester/", env!("CARGO_PKG_VERSION"), " (security scan)");
const BODY_MAX_BYTES: usize = 400_000;

pub struct WebsiteProfile {
    pub requested_url: String,
    pub final_url: String,
    pub scheme: String,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    /// Raw value(s) of all Set-Cookie headers (multi-cookie supported).
    pub set_cookies: Vec<String>,
    pub body: String,
    pub body_total_bytes: usize,
    pub security_txt: Option<String>,
}

impl WebsiteProfile {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }

    pub fn notes(&self) -> String {
        format!(
            "Website {} → final {} (status {}), {} bytes body, {} cookies set, scheme={}",
            self.requested_url,
            self.final_url,
            self.status,
            self.body_total_bytes,
            self.set_cookies.len(),
            self.scheme
        )
    }
}

pub async fn profile(url: &str) -> Result<WebsiteProfile> {
    let parsed = url::Url::parse(url).with_context(|| format!("invalid URL: {url}"))?;

    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()?;

    let resp = client
        .get(parsed.as_str())
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;

    let final_url = resp.url().clone();
    let status = resp.status().as_u16();

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut set_cookies: Vec<String> = Vec::new();
    for (k, v) in resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        let val = v.to_str().unwrap_or("<binary>").to_string();
        if name == "set-cookie" {
            set_cookies.push(val.clone());
        }
        // Preserve last value if same header repeats; cookies tracked separately above.
        headers.insert(name, val);
    }

    let body_bytes = resp.bytes().await.unwrap_or_default();
    let total = body_bytes.len();
    let cap = total.min(BODY_MAX_BYTES);
    let body = String::from_utf8_lossy(&body_bytes[..cap]).into_owned();

    let security_txt = probe_text(&client, &parsed, "/.well-known/security.txt").await;

    Ok(WebsiteProfile {
        requested_url: url.to_string(),
        final_url: final_url.to_string(),
        scheme: parsed.scheme().to_string(),
        status,
        headers,
        set_cookies,
        body,
        body_total_bytes: total,
        security_txt,
    })
}

async fn probe_text(client: &reqwest::Client, base: &url::Url, path: &str) -> Option<String> {
    let probe_url = base.join(path).ok()?;
    let resp = client.get(probe_url.as_str()).send().await.ok()?;
    if resp.status().is_success() {
        resp.text().await.ok()
    } else {
        None
    }
}
