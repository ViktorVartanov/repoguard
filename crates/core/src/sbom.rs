//! Список компонентов проекта (SBOM) в формате CycloneDX и лицензии зависимостей.
//!
//! Лицензии берутся из lock-файлов, где они записаны (package-lock.json, composer.lock), без
//! запросов в интернет. Для остальных экосистем лицензия в SBOM не указывается.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::files::Manifest;
use crate::model::{DependencyScope, ScanReport};
use crate::msg::Note;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub scope: DependencyScope,
    pub purl: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Файлы, где компонент объявлен
    #[serde(default)]
    pub files: Vec<String>,
}

/// Package URL (purl) — общий идентификатор пакета для SBOM и баз уязвимостей.
pub fn purl(ecosystem: &str, name: &str, version: &str) -> String {
    let enc = |s: &str| s.replace('@', "%40");
    match ecosystem {
        "npm" => format!("pkg:npm/{}@{version}", enc(name)),
        "PyPI" => format!("pkg:pypi/{}@{version}", name.to_ascii_lowercase().replace('_', "-")),
        "Go" => format!("pkg:golang/{name}@{version}"),
        "crates.io" => format!("pkg:cargo/{name}@{version}"),
        "NuGet" => format!("pkg:nuget/{name}@{version}"),
        "Packagist" => format!("pkg:composer/{name}@{version}"),
        "RubyGems" => format!("pkg:gem/{name}@{version}"),
        "Maven" => format!("pkg:maven/{}@{version}", name.replacen(':', "/", 1)),
        other => format!("pkg:generic/{}/{name}@{version}", other.to_ascii_lowercase()),
    }
}

/// Лицензии из lock-файлов: (экосистема, имя, версия) → SPDX.
fn lockfile_licenses(manifests: &[Manifest]) -> HashMap<(String, String, String), String> {
    let mut out = HashMap::new();
    for m in manifests {
        let name = m.path.rsplit('/').next().unwrap_or(&m.path);
        if name == "package-lock.json" || name == "npm-shrinkwrap.json" {
            let Ok(v) = serde_json::from_str::<Value>(&m.content) else { continue };
            if let Some(pkgs) = v.get("packages").and_then(Value::as_object) {
                for (path, p) in pkgs {
                    let Some(pkg) = path.rsplit("node_modules/").next().filter(|s| !s.is_empty() && path.contains("node_modules/")) else { continue };
                    if let (Some(ver), Some(lic)) = (p.get("version").and_then(Value::as_str), license_of(p)) {
                        out.insert(("npm".into(), pkg.to_string(), ver.to_string()), lic);
                    }
                }
            }
        } else if name == "composer.lock" {
            let Ok(v) = serde_json::from_str::<Value>(&m.content) else { continue };
            for key in ["packages", "packages-dev"] {
                for p in v.get(key).and_then(Value::as_array).into_iter().flatten() {
                    let (Some(n), Some(ver)) = (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str)) else { continue };
                    if let Some(lic) = license_of(p) {
                        out.insert(("Packagist".into(), n.to_string(), ver.trim_start_matches('v').to_string()), lic);
                    }
                }
            }
        }
    }
    out
}

/// `"license": "MIT"`, `"license": ["MIT", "GPL-2.0"]` или `{"type": "MIT"}`.
fn license_of(p: &Value) -> Option<String> {
    match p.get("license")? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Array(a) => {
            let ids: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            if ids.is_empty() { None } else { Some(ids.join(" OR ")) }
        }
        Value::Object(o) => o.get("type").and_then(Value::as_str).map(str::to_string),
        _ => None,
    }
}

/// Все пакеты проекта (без тестовых данных и примеров).
pub fn components(manifests: &[Manifest]) -> Vec<Component> {
    let licenses = lockfile_licenses(manifests);
    let mut out: BTreeMap<(String, String, String), Component> = BTreeMap::new();
    for (p, files) in crate::deps::collect_packages(manifests) {
        if p.scope == DependencyScope::Fixture || p.version.is_empty() {
            continue;
        }
        let key = (p.ecosystem.to_string(), p.name.clone(), p.version.clone());
        let license = licenses.get(&key).cloned();
        let c = out.entry(key).or_insert_with(|| Component {
            ecosystem: p.ecosystem.to_string(),
            purl: purl(p.ecosystem, &p.name, &p.version),
            name: p.name.clone(),
            version: p.version.clone(),
            scope: p.scope,
            license,
            files: Vec::new(),
        });
        c.scope = c.scope.merge(p.scope);
        for f in files {
            if !c.files.contains(&f) {
                c.files.push(f);
            }
        }
    }
    out.into_values().collect()
}

/// Лицензия с сильным копилефтом: при распространении программы (а у AGPL/SSPL — даже при работе
/// как сервис) нужно открыть свой код.
pub fn copyleft(license: &str) -> Option<&'static str> {
    let l = license.to_ascii_uppercase();
    // «MIT OR GPL-2.0» — можно выбрать MIT
    if l.contains(" OR ") && ["MIT", "APACHE", "BSD", "ISC", "MPL", "LGPL"].iter().any(|p| l.contains(p)) {
        return None;
    }
    if l.contains("AGPL") || l.contains("SSPL") {
        Some("network")
    } else if (l.contains("GPL") && !l.contains("LGPL")) || l.contains("EUPL") || l.contains("OSL-") {
        Some("strong")
    } else {
        None
    }
}

/// Замечания о лицензиях для отчёта (не уязвимость и на оценку не влияет).
pub fn license_notes(components: &[Component]) -> Vec<Note> {
    let runtime: Vec<&Component> = components.iter().filter(|c| c.scope != DependencyScope::Dev).collect();
    let network: Vec<String> = runtime.iter().filter(|c| c.license.as_deref().and_then(copyleft) == Some("network"))
        .map(|c| format!("{}@{} ({})", c.name, c.version, c.license.as_deref().unwrap_or(""))).collect();
    let strong: Vec<String> = runtime.iter().filter(|c| c.license.as_deref().and_then(copyleft) == Some("strong"))
        .map(|c| format!("{}@{} ({})", c.name, c.version, c.license.as_deref().unwrap_or(""))).collect();
    let mut out = Vec::new();
    let list = |v: &[String]| {
        let mut s = v.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
        if v.len() > 5 {
            s.push_str(&format!(" и ещё {}", v.len() - 5));
        }
        s
    };
    if !network.is_empty() {
        out.push(Note::new("licenses",
            format!("Пакеты под AGPL/SSPL: {}. Если сайт или сервис на них доступен пользователям, лицензия требует открыть исходный код всего сервиса. Проверь, подходит ли это, или замени пакеты.", list(&network)),
            format!("AGPL/SSPL packages: {}. If users reach a site or service built on them, the license requires publishing the whole service's source. Check that this is acceptable or replace them.", list(&network).replace(" и ещё ", " and "))));
    }
    if !strong.is_empty() {
        out.push(Note::new("licenses",
            format!("Пакеты под GPL: {}. Если распространяешь программу (приложение, библиотеку), её код тоже нужно открыть под GPL.", list(&strong)),
            format!("GPL packages: {}. If you distribute the program (an app or library), its code must be released under the GPL too.", list(&strong).replace(" и ещё ", " and "))));
    }
    out
}

/// SBOM в формате CycloneDX 1.5 (JSON).
pub fn cyclonedx(report: &ScanReport) -> String {
    let components: Vec<Value> = report.components.iter().map(|c| {
        let mut v = json!({
            "type": "library",
            "bom-ref": c.purl,
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
            "scope": if c.scope == DependencyScope::Dev { "optional" } else { "required" },
        });
        if let Some(l) = &c.license {
            v["licenses"] = if l.contains(" OR ") || l.contains(" AND ") || l.contains('(') {
                json!([{ "expression": l }])
            } else {
                json!([{ "license": { "id": l } }])
            };
        }
        if !c.files.is_empty() {
            v["properties"] = json!(c.files.iter().map(|f| json!({ "name": "repoguard:file", "value": f })).collect::<Vec<_>>());
        }
        v
    }).collect();
    let vulns: Vec<Value> = report.vulnerabilities.iter().map(|v| json!({
        "id": v.id,
        "source": { "name": "OSV", "url": v.url },
        "ratings": [{ "severity": v.severity.as_str(), "score": v.cvss }],
        "description": v.summary,
        "affects": [{ "ref": purl(&v.ecosystem, &v.package, &v.version) }],
    })).collect();
    // «2026-12-01 03:04 UTC» → «2026-12-01T03:04:00Z»
    let timestamp = crate::report::format_time(report.started_at).replace(" UTC", ":00Z").replace(' ', "T");
    let bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{}", uuid_from(&report.id)),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{ "type": "application", "name": "RepoGuard", "version": report.tool_version }] },
            "component": { "type": "application", "name": report.source.display_name, "bom-ref": "root" },
        },
        "components": components,
        "vulnerabilities": vulns,
    });
    serde_json::to_string_pretty(&bom).unwrap_or_default()
}

/// Детерминированный UUID из id скана (один и тот же отчёт — один и тот же serialNumber).
fn uuid_from(id: &str) -> String {
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for b in id.bytes() {
        h ^= b as u128;
        h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    let s = format!("{h:032x}");
    format!("{}-{}-4{}-a{}-{}", &s[..8], &s[8..12], &s[13..16], &s[17..20], &s[20..32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purls() {
        assert_eq!(purl("npm", "@types/node", "20.1.0"), "pkg:npm/%40types/node@20.1.0");
        assert_eq!(purl("PyPI", "Django_Rest", "1.0"), "pkg:pypi/django-rest@1.0");
        assert_eq!(purl("Maven", "org.springframework:spring-core", "6.1.0"), "pkg:maven/org.springframework/spring-core@6.1.0");
        assert_eq!(purl("Packagist", "laravel/framework", "11.0.0"), "pkg:composer/laravel/framework@11.0.0");
    }

    #[test]
    fn copyleft_detection() {
        assert_eq!(copyleft("AGPL-3.0-only"), Some("network"));
        assert_eq!(copyleft("GPL-3.0-or-later"), Some("strong"));
        assert_eq!(copyleft("LGPL-2.1"), None);
        assert_eq!(copyleft("MIT"), None);
        assert_eq!(copyleft("(MIT OR GPL-3.0)"), None);
        assert_eq!(copyleft("MPL-2.0"), None);
    }

    #[test]
    fn uuid_shape() {
        let u = uuid_from("1733000000-deadbeef");
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert_eq!(u, uuid_from("1733000000-deadbeef"));
    }
}
