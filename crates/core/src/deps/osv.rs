//! Клиент OSV.dev — открытой базы уязвимостей Google (npm, PyPI, Go, crates.io, NuGet, …).
//! Отправляем только имена пакетов и версии, код проекта никуда не уходит.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use super::cvss;
use super::parse::Package;
use crate::model::Severity;

pub const DEFAULT_BASE_URL: &str = "https://api.osv.dev";
const BATCH: usize = 1000; // лимит OSV на один querybatch
const DETAIL_THREADS: usize = 8;

/// Сведения об уязвимости, нужные для отчёта.
#[derive(Debug, Clone)]
pub struct VulnInfo {
    pub cwes: Vec<String>,
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub cvss: Option<f64>,
    /// Все версии с исправлением для каждого пакета: (ecosystem, name) → [fixed]
    pub fixed: HashMap<(String, String), Vec<String>>,
    /// RustSec «informational»: unmaintained, unsound, notice
    pub informational: bool,
}

pub struct OsvClient {
    agent: ureq::Agent,
    base_url: String,
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<BatchVuln>,
}

#[derive(Deserialize)]
struct BatchVuln {
    id: String,
}

impl OsvClient {
    pub fn new(base_url: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("RepoGuard/", env!("CARGO_PKG_VERSION")))
            .proxy(ureq::Proxy::try_from_env())
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Self { agent: config.into(), base_url: base_url.trim_end_matches('/').to_string() }
    }

    /// Для каждого пакета — список id уязвимостей.
    pub fn query(&self, packages: &[Package]) -> anyhow::Result<Vec<Vec<String>>> {
        let mut out = Vec::with_capacity(packages.len());
        for chunk in packages.chunks(BATCH) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|p| json!({ "package": { "name": p.name, "ecosystem": p.ecosystem }, "version": p.version }))
                .collect();
            let body = json!({ "queries": queries });
            let resp: BatchResponse = self
                .agent
                .post(format!("{}/v1/querybatch", self.base_url))
                .send_json(&body)?
                .body_mut()
                .read_json()?;
            let mut results = resp.results;
            results.resize_with(chunk.len(), BatchResult::default);
            out.extend(results.into_iter().map(|r| r.vulns.into_iter().map(|v| v.id).collect()));
        }
        Ok(out)
    }

    /// Подробности по каждой уязвимости (параллельно, по несколько запросов сразу).
    pub fn details(&self, ids: &[String]) -> HashMap<String, VulnInfo> {
        let results: Mutex<HashMap<String, VulnInfo>> = Mutex::new(HashMap::new());
        let queue: Mutex<Vec<&String>> = Mutex::new(ids.iter().collect());
        std::thread::scope(|s| {
            for _ in 0..DETAIL_THREADS.min(ids.len().max(1)) {
                s.spawn(|| loop {
                    let Some(id) = queue.lock().unwrap().pop() else { break };
                    if let Some(info) = self.fetch_one(id) {
                        results.lock().unwrap().insert(id.clone(), info);
                    }
                });
            }
        });
        results.into_inner().unwrap()
    }

    fn fetch_one(&self, id: &str) -> Option<VulnInfo> {
        // id из ответа OSV: буквы, цифры, «-», «:», «.» — других символов в URL не допускаем
        if !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_:.".contains(c)) {
            return None;
        }
        for attempt in 0..3 {
            let resp = self.agent.get(format!("{}/v1/vulns/{id}", self.base_url)).call();
            match resp {
                Ok(mut r) => {
                    let v: Value = r.body_mut().read_json().ok()?;
                    return parse_vuln(&v);
                }
                Err(ureq::Error::StatusCode(404)) => return None,
                Err(_) if attempt < 2 => std::thread::sleep(Duration::from_millis(400 * (attempt + 1) as u64)),
                Err(_) => return None,
            }
        }
        None
    }
}

/// Разбор записи OSV (формат: https://ossf.github.io/osv-schema/).
pub fn parse_vuln(v: &Value) -> Option<VulnInfo> {
    let id = v.get("id")?.as_str()?.to_string();
    if v.get("withdrawn").is_some() {
        return None; // отозванная запись
    }
    let aliases = v
        .get("aliases")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let summary = v
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| v.get("details").and_then(Value::as_str).and_then(|d| d.lines().find(|l| !l.trim().is_empty())))
        .unwrap_or("")
        .trim()
        .chars()
        .take(300)
        .collect::<String>();

    // CVSS: берём максимальный балл из v3 (v4 посчитать сложно — используем как запасной вариант ниже)
    let mut score: Option<f64> = None;
    let mut has_v4 = false;
    let mut collect_scores = |list: Option<&Value>| {
        for s in list.and_then(Value::as_array).into_iter().flatten() {
            let kind = s.get("type").and_then(Value::as_str).unwrap_or("");
            let vector = s.get("score").and_then(Value::as_str).unwrap_or("");
            if kind == "CVSS_V3" {
                if let Some(sc) = cvss::base_score_v3(vector) {
                    score = Some(score.map_or(sc, |old: f64| old.max(sc)));
                }
            } else if kind == "CVSS_V4" {
                has_v4 = true;
            }
        }
    };
    collect_scores(v.get("severity"));
    for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        collect_scores(a.get("severity"));
    }

    // Текстовый уровень от GitHub Advisory (database_specific.severity)
    let text_level = v
        .pointer("/database_specific/severity")
        .and_then(Value::as_str)
        .and_then(level_from_text);
    // RustSec: «informational = unmaintained» — не уязвимость, а предупреждение
    let informational = v
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|a| a.pointer("/database_specific/informational").is_some_and(|i| !i.is_null()));

    let severity = if let Some(level) = text_level {
        level
    } else if let Some(sc) = score {
        cvss::severity_from_score(sc)
    } else if informational {
        Severity::Low
    } else if has_v4 {
        Severity::High
    } else {
        Severity::Medium // уровень неизвестен: не занижаем, но и не пугаем
    };

    let mut fixed: HashMap<(String, String), Vec<String>> = HashMap::new();
    for a in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let eco = a.pointer("/package/ecosystem").and_then(Value::as_str).unwrap_or("");
        let name = a.pointer("/package/name").and_then(Value::as_str).unwrap_or("");
        let entry = fixed.entry((eco.to_string(), name.to_string())).or_default();
        for range in a.get("ranges").and_then(Value::as_array).into_iter().flatten() {
            for event in range.get("events").and_then(Value::as_array).into_iter().flatten() {
                if let Some(f) = event.get("fixed").and_then(Value::as_str) {
                    entry.push(f.to_string());
                }
            }
        }
    }

    let cwes = v.pointer("/database_specific/cwe_ids").and_then(Value::as_array).into_iter().flatten()
        .filter_map(Value::as_str).map(str::to_owned).collect();
    Some(VulnInfo { cwes, id, aliases, summary, severity, cvss: score, fixed, informational })
}

fn level_from_text(s: &str) -> Option<Severity> {
    match s.to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

/// Сравнение версий «по-человечески»: 1.10.0 > 1.9.2, 2.0.0-rc1 < 2.0.0.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn split(v: &str) -> (Vec<&str>, &str) {
        let v = v.trim().trim_start_matches(['v', 'V']);
        let v = v.split('+').next().unwrap_or(v); // build metadata has no precedence
        let (main, pre) = v.split_once('-').unwrap_or((v, ""));
        (main.split('.').collect(), pre)
    }
    fn numeric(a: &str, b: &str) -> Ordering {
        let a = a.trim_start_matches('0');
        let b = b.trim_start_matches('0');
        a.len().cmp(&b.len()).then(a.cmp(b))
    }
    let (na, pa) = split(a);
    let (nb, pb) = split(b);
    for i in 0..na.len().max(nb.len()) {
        let x = na.get(i).copied().unwrap_or("0");
        let y = nb.get(i).copied().unwrap_or("0");
        let order = numeric(x, y);
        if order != Ordering::Equal {
            return order;
        }
    }
    match (pa.is_empty(), pb.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater, // релиз новее пре-релиза
        (false, true) => Ordering::Less,
        (false, false) => {
            let a: Vec<_> = pa.split('.').collect();
            let b: Vec<_> = pb.split('.').collect();
            for (x, y) in a.iter().zip(&b) {
                let nx = x.bytes().all(|c| c.is_ascii_digit());
                let ny = y.bytes().all(|c| c.is_ascii_digit());
                let order = match (nx, ny) {
                    (true, true) => numeric(x, y),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    _ => x.cmp(y),
                };
                if order != Ordering::Equal { return order; }
            }
            a.len().cmp(&b.len())
        },
    }
}

/// Ближайшая версия с исправлением, которая новее текущей.
pub fn pick_fixed(current: &str, fixed: &[String]) -> Option<String> {
    let mut candidates: Vec<&String> =
        fixed.iter().filter(|f| compare_versions(f, current) == std::cmp::Ordering::Greater).collect();
    candidates.sort_by(|a, b| compare_versions(a, b));
    candidates.first().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn version_compare() {
        assert_eq!(compare_versions("1.0.0+build.9", "1.0.0+build.10"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-rc.10", "1.0.0-rc.2"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-alpha.1", "1.0.0-alpha"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.0-rc.9999999999999999999999999", "1.0.0-rc.10"), Ordering::Greater);
        assert_eq!(compare_versions("1.10.0", "1.9.2"), Ordering::Greater);
        assert_eq!(compare_versions("v2.0.0", "2.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("2.0.0-rc1", "2.0.0"), Ordering::Less);
        assert_eq!(compare_versions("4.17.21", "4.17.20"), Ordering::Greater);
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
    }

    #[test]
    fn picks_nearest_fix() {
        let fixed = vec!["3.0.0".to_string(), "2.5.1".to_string(), "1.0.0".to_string()];
        assert_eq!(pick_fixed("2.4.0", &fixed).as_deref(), Some("2.5.1"));
        assert_eq!(pick_fixed("3.1.0", &fixed), None);
    }

    #[test]
    fn parses_ghsa_record() {
        let v = json!({
            "id": "GHSA-35jh-r3h4-6jhm",
            "summary": "Command Injection in lodash",
            "aliases": ["CVE-2021-23337"],
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
            "database_specific": {"severity": "HIGH"}
        });
        let info = parse_vuln(&v).unwrap();
        assert_eq!(info.severity, Severity::High);
        assert_eq!(info.cvss, Some(7.2));
        assert_eq!(info.aliases, ["CVE-2021-23337"]);
        assert_eq!(info.fixed[&("npm".into(), "lodash".into())], ["4.17.21"]);
    }

    #[test]
    fn severity_fallbacks() {
        let only_cvss = json!({"id": "PYSEC-1", "details": "\nLong text\nmore", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]});
        let i = parse_vuln(&only_cvss).unwrap();
        assert_eq!((i.severity, i.summary.as_str()), (Severity::Critical, "Long text"));
        let unmaintained = json!({"id": "RUSTSEC-1", "affected": [{"package": {"ecosystem": "crates.io", "name": "x"}, "database_specific": {"informational": "unmaintained"}}]});
        assert_eq!(parse_vuln(&unmaintained).unwrap().severity, Severity::Low);
        assert!(parse_vuln(&json!({"id": "X", "withdrawn": "2023-01-01T00:00:00Z"})).is_none());
    }
}
