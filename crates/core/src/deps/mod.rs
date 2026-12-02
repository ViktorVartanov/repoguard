//! Проверка зависимостей на известные уязвимости.

pub mod cvss;
pub mod osv;
pub mod parse;

use std::collections::{BTreeMap, HashSet};

pub use parse::{is_manifest, Package};

use crate::files::Manifest;
use crate::model::{Advisory, DependencyScope, VulnFinding};
use osv::OsvClient;

pub struct DepsResult {
    pub vulns: Vec<VulnFinding>,
    pub packages: usize,
}

/// Собрать пакеты из всех манифестов: пакет → файлы, где он встречается.
pub fn collect_packages(manifests: &[Manifest]) -> BTreeMap<Package, Vec<String>> {
    let mut map: BTreeMap<Package, Vec<String>> = BTreeMap::new();
    for m in manifests {
        if !parse::is_manifest(&m.path) { continue; }
        if m.path.ends_with("package.json") && has_node_lock(manifests, &m.path) { continue; }
        // Рядом есть gradle.lockfile — в нём все версии точно, build.gradle не нужен
        if (m.path.ends_with("build.gradle") || m.path.ends_with("build.gradle.kts"))
            && manifests.iter().any(|o| o.path == sibling(&m.path, "gradle.lockfile")) { continue; }
        let manifest_path = std::path::Path::new(&m.path).with_file_name("package.json").to_string_lossy().replace('\\', "/");
        let manifest = manifests.iter().find(|m| m.path == manifest_path)
            .and_then(|m| serde_json::from_str::<serde_json::Value>(&m.content).ok());
        // Боевые пакеты по графу зависимостей: остальное в uv.lock / Cargo.lock — инструменты разработки
        let lower = m.path.to_ascii_lowercase();
        let runtime_names = if lower.ends_with("uv.lock") {
            parse::uv_runtime_names(&m.content)
        } else if lower.ends_with("cargo.lock") {
            let tomls: Vec<&str> = manifests.iter().filter(|o| o.path.to_ascii_lowercase().ends_with("cargo.toml")).map(|o| o.content.as_str()).collect();
            parse::cargo_runtime_names(&m.content, &tomls)
        } else {
            None
        };
        for mut p in parse::parse(&m.path, &m.content) {
            if m.path.ends_with("poetry.lock") && p.scope == DependencyScope::Unknown {
                let adjacent = sibling(&m.path, "pyproject.toml");
                if let Some(project) = manifests.iter().find(|m| m.path == adjacent)
                    .and_then(|m| toml::from_str::<toml::Value>(&m.content).ok()) {
                    let poetry = project.get("tool").and_then(|v| v.get("poetry"));
                    if let Some(poetry) = poetry {
                        let contains = |table: Option<&toml::Value>| table.and_then(|v| v.as_table()).is_some_and(|t| t.keys().any(|n| n.replace('_', "-").eq_ignore_ascii_case(&p.name.replace('_', "-"))));
                        if contains(poetry.get("dependencies")) { p.scope = DependencyScope::Runtime; }
                        else if contains(poetry.get("dev-dependencies")) || contains(poetry.get("group").and_then(|v| v.get("dev")).and_then(|v| v.get("dependencies"))) { p.scope = DependencyScope::Dev; }
                    }
                }
            }
            if m.path.ends_with("yarn.lock") {
                if let Some(json) = &manifest {
                    if json.get("dependencies").and_then(|v| v.get(&p.name)).is_some()
                        || json.get("optionalDependencies").and_then(|v| v.get(&p.name)).is_some() {
                        p.scope = DependencyScope::Runtime;
                    } else if json.get("devDependencies").and_then(|v| v.get(&p.name)).is_some() {
                        p.scope = DependencyScope::Dev;
                    }
                }
            }
            // Манифест в папке тестов (e2e/, spec/…) — зависимости для тестов, как devDependencies
            if crate::detect::is_test_path(&m.path) {
                p.scope = DependencyScope::Dev;
            }
            if let Some(runtime) = &runtime_names {
                p.scope = if runtime.contains(&parse::normalize_name(&p.name)) { DependencyScope::Runtime } else { DependencyScope::Dev };
            }
            // Фикстура в тестах или примерах (bat: tests/syntax-tests/…/requirements.txt) — не зависимость проекта
            if is_fixture_manifest(&m.path) {
                p.scope = DependencyScope::Fixture;
            }
            let files = map.entry(p).or_default();
            if !files.contains(&m.path) {
                files.push(m.path.clone());
            }
        }
    }
    map
}

pub fn check(manifests: &[Manifest], client: &OsvClient) -> anyhow::Result<DepsResult> {
    let map = collect_packages(manifests);
    let packages: Vec<Package> = map.keys().cloned().collect();
    if packages.is_empty() {
        return Ok(DepsResult { vulns: Vec::new(), packages: 0 });
    }

    let ids_per_package = client.query(&packages)?;
    let mut all_ids: Vec<String> = ids_per_package.iter().flatten().cloned().collect();
    all_ids.sort();
    all_ids.dedup();
    let details = client.details(&all_ids);

    let mut vulns = Vec::new();
    for (package, ids) in packages.iter().zip(&ids_per_package) {
        let mut infos: Vec<&osv::VulnInfo> = ids.iter().filter_map(|id| details.get(id)).collect();
        // GHSA первым: у GitHub самые понятные описания и уровни
        infos.sort_by_key(|i| (!i.id.starts_with("GHSA"), i.id.clone()));

        let mut covered: HashSet<&str> = HashSet::new();
        for info in infos {
            if covered.contains(info.id.as_str()) || info.aliases.iter().any(|a| covered.contains(a.as_str())) {
                continue; // та же уязвимость под другим id (GHSA и PYSEC, например)
            }
            covered.insert(&info.id);
            covered.extend(info.aliases.iter().map(String::as_str));

            let fixed_list = info
                .fixed
                .get(&(package.ecosystem.to_string(), package.name.clone()))
                .cloned()
                .unwrap_or_default();
            for file in &map[package] {
                vulns.push(VulnFinding {
                    issue_types: Vec::new(), cwes: info.cwes.clone(), fixes: fixed_list.clone(),
                    confidence: if package.approximate { "approximate".into() } else { "exact".into() },
                    scope: package.scope,
                    advisories: Vec::new(),
                    advice: String::new(),
                    advice_en: String::new(),
                    package: package.name.clone(),
                    version: package.version.clone(),
                    ecosystem: package.ecosystem.to_string(),
                    file: file.clone(),
                    id: info.id.clone(),
                    aliases: info.aliases.clone(),
                    summary: info.summary.clone(),
                    severity: info.severity,
                    cvss: info.cvss,
                    fixed_in: osv::pick_fixed(&package.version, &fixed_list),
                    url: format!("https://osv.dev/vulnerability/{}", info.id),
                    fingerprint: format!("vuln:{}:{}@{}:{}", package.ecosystem, package.name, package.version, info.id),
                    informational: info.informational,
                });
            }
        }
    }

    vulns.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.cvss.unwrap_or(0.0).total_cmp(&a.cvss.unwrap_or(0.0)))
            .then_with(|| a.package.cmp(&b.package))
    });
    Ok(DepsResult { vulns: group_vulnerabilities(vulns), packages: packages.len() })
}

/// One row per package/version/manifest; retain legacy scalar advisory fields.
pub fn group_vulnerabilities(vulns: Vec<VulnFinding>) -> Vec<VulnFinding> {
    let mut groups: BTreeMap<(String, String, String, String), VulnFinding> = BTreeMap::new();
    for mut v in vulns {
        if v.advisories.is_empty() {
            v.advisories.push(Advisory { cwes: v.cwes.clone(), fixes: v.fixes.clone(), id: v.id.clone(), aliases: v.aliases.clone(),
                summary: v.summary.clone(), severity: v.severity, cvss: v.cvss,
                fixed_in: v.fixed_in.clone(), url: v.url.clone(), fingerprint: v.fingerprint.clone(), informational: v.informational });
        }
        let key = (v.ecosystem.clone(), v.package.clone(), v.version.clone(), v.file.clone());
        if let Some(group) = groups.get_mut(&key) {
            group.scope = group.scope.merge(v.scope);
            for a in v.advisories {
                if !group.advisories.iter().any(|old| old.id == a.id) { group.advisories.push(a); }
            }
        } else { groups.insert(key, v); }
    }
    let mut out: Vec<_> = groups.into_values().collect();
    for v in &mut out {
        v.advisories.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        let first = &v.advisories[0];
        v.id = first.id.clone();
        v.summary = first.summary.clone();
        v.url = first.url.clone();
        v.severity = first.severity;
        v.cvss = v.advisories.iter().filter_map(|a| a.cvss).max_by(f64::total_cmp);
        v.aliases = v.advisories.iter().flat_map(|a| a.aliases.clone()).collect();
        v.aliases.sort(); v.aliases.dedup();
        // Prefer a same-major fix covering every high/critical advisory; otherwise cover all.
        let urgent: Vec<_> = v.advisories.iter().filter(|a| a.severity >= crate::model::Severity::High).collect();
        let major = v.version.trim_start_matches('v').split('.').next().unwrap_or("");
        let same_major: Option<Vec<String>> = if urgent.is_empty() { None } else { urgent.iter().map(|a| {
            let fixes = if a.fixes.is_empty() { a.fixed_in.iter().cloned().collect() } else { a.fixes.clone() };
            osv::pick_fixed(&v.version, &fixes.into_iter().filter(|f| f.trim_start_matches('v').split('.').next() == Some(major)).collect::<Vec<_>>())
        }).collect() };
        v.fixed_in = if let Some(fixes) = same_major {
            fixes.into_iter().max_by(|a, b| osv::compare_versions(a, b))
        } else if v.advisories.iter().all(|a| a.fixed_in.is_some()) {
            v.advisories.iter().filter_map(|a| a.fixed_in.as_ref()).max_by(|a, b| osv::compare_versions(a, b)).cloned()
        } else { None };
        v.informational = v.advisories.iter().all(|a| a.informational);
        v.fingerprint = format!("package:{}:{}@{}:{}", v.ecosystem, v.package, v.version, v.file);
        (v.advice, v.advice_en) = crate::advice::dependency_advice(v);
        v.issue_types = crate::summary::issue_types(v);
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.package.cmp(&b.package)).then(a.file.cmp(&b.file)));
    out
}

/// Accept both legacy advisory fingerprints and schema-2 package fingerprints.
pub fn filter_ignored(vulns: Vec<VulnFinding>, ignored: &HashSet<String>) -> Vec<VulnFinding> {
    let mut kept = Vec::new();
    for mut v in vulns {
        if ignored.contains(&v.fingerprint) { continue; }
        if !v.advisories.is_empty() {
            v.advisories.retain(|a| !ignored.contains(&a.fingerprint));
            if v.advisories.is_empty() { continue; }
        }
        kept.push(v);
    }
    group_vulnerabilities(kept).into_iter().filter(|v| !ignored.contains(&v.fingerprint)).collect()
}

/// Манифест-фикстура: тестовые данные и примеры, а не зависимости самого проекта.
pub fn is_fixture_manifest(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.split('/').rev().skip(1).any(|s| [
        "test", "tests", "fixtures", "__fixtures__", "fixture", "testdata", "test-data", "test_data",
        "syntax-tests", "examples", "example", "samples", "sample", "demo", "demos",
    ].contains(&s))
}

fn sibling(path: &str, name: &str) -> String {
    path.rsplit_once('/').map(|(dir, _)| format!("{dir}/{name}")).unwrap_or_else(|| name.into())
}
/// A lockfile next to package.json or in any parent folder (npm/yarn/pnpm workspaces keep one at the root).
fn has_node_lock(manifests: &[Manifest], path: &str) -> bool {
    const LOCKS: [&str; 4] = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"];
    let mut dir = path.rsplit_once('/').map(|(d, _)| d.to_string());
    loop {
        let found = LOCKS.iter().any(|name| {
            let candidate = match &dir { Some(d) => format!("{d}/{name}"), None => (*name).to_string() };
            manifests.iter().any(|m| m.path == candidate)
        });
        if found { return true; }
        match dir {
            None => return false,
            Some(d) => dir = d.rsplit_once('/').map(|(p, _)| p.to_string()),
        }
    }
}
/// Какие экосистемы зависимостей найдены и проверены, а какие RepoGuard разобрать не умеет.
pub fn ecosystems_note(manifests: &[Manifest]) -> Option<crate::msg::Note> {
    let mut checked: BTreeMap<&str, usize> = BTreeMap::new();
    let mut unsupported: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for m in manifests {
        match parse::manifest_ecosystem(&m.path) {
            Some((eco, true)) => *checked.entry(eco).or_default() += 1,
            Some((eco, false)) => unsupported.entry(eco).or_default().push(&m.path),
            None => {}
        }
    }
    if checked.is_empty() && unsupported.is_empty() {
        return None;
    }
    use crate::summary::plural;
    let list_ru = checked.iter().map(|(e, n)| format!("{e} ({n} {})", plural(*n, "файл", "файла", "файлов"))).collect::<Vec<_>>().join(", ");
    let list_en = checked.iter().map(|(e, n)| format!("{e} ({n} file{})", if *n == 1 { "" } else { "s" })).collect::<Vec<_>>().join(", ");
    let mut ru = if checked.is_empty() { "Поддерживаемых файлов зависимостей не найдено.".to_string() } else { format!("Проверены зависимости: {list_ru}.") };
    let mut en = if checked.is_empty() { "No supported dependency files found.".to_string() } else { format!("Dependencies checked: {list_en}.") };
    if !unsupported.is_empty() {
        let items = unsupported.iter().map(|(e, files)| format!("{e} — {}", files.join(", "))).collect::<Vec<_>>().join("; ");
        ru.push_str(&format!(" Не поддерживаются и не проверены: {items}."));
        en.push_str(&format!(" Not supported and not checked: {items}."));
    }
    Some(crate::msg::Note::new("dependencyEcosystems", ru, en))
}

pub fn coverage_warnings(manifests: &[Manifest]) -> Vec<crate::msg::Note> {
    let mut out = Vec::new();
    for m in manifests {
        let name = m.path.rsplit('/').next().unwrap_or(&m.path).to_ascii_lowercase();
        let java = match name.as_str() {
            "pom.xml" => Some(parse::maven_pom(&m.content)),
            "build.gradle" | "build.gradle.kts" if !manifests.iter().any(|o| o.path == sibling(&m.path, "gradle.lockfile")) => Some(parse::gradle_build(&m.content)),
            _ => None,
        };
        if let Some((found, unresolved)) = java {
            if found.is_empty() && unresolved == 0 { continue; }
            use crate::summary::plural;
            let (skip_ru, skip_en) = if unresolved > 0 {
                (format!(" {unresolved} {} без явной версии (её задаёт родительский POM, BOM или плагин) не {}.",
                    plural(unresolved, "зависимость", "зависимости", "зависимостей"), if unresolved == 1 { "проверена" } else { "проверены" }),
                 format!(" {unresolved} without an explicit version (set by a parent POM, BOM or plugin) were not checked."))
            } else { (String::new(), String::new()) };
            out.push(crate::msg::Note::new("dependencyCoverage",
                format!("{}: проверены только прямые зависимости ({}): без lock-файла вложенные не видны.{skip_ru}", m.path, found.len()),
                format!("{}: only direct dependencies were checked ({}): without a lockfile transitive ones are not visible.{skip_en}", m.path, found.len())));
            continue;
        }
        if m.path.ends_with("package.json") && !has_node_lock(manifests, &m.path) && npm_dependency_count(&m.content) > 0 {
            let parsed = parse::parse(&m.path, &m.content);
            let json = serde_json::from_str::<serde_json::Value>(&m.content).ok();
            let total = json.as_ref().map(|j| ["dependencies", "optionalDependencies", "devDependencies"].iter()
                .flat_map(|s| j.get(s).and_then(|v| v.as_object()).into_iter().flat_map(|m| m.keys())).collect::<HashSet<_>>().len()).unwrap_or(0);
            let skipped = total.saturating_sub(parsed.iter().map(|p| &p.name).collect::<HashSet<_>>().len());
            let approximate = parsed.iter().filter(|p| p.approximate).count();
            let (where_ru, where_en) = match m.path.rsplit_once('/') {
                Some((d, _)) => (format!("В папке {d}/"), format!("In {d}/")),
                None => ("В корне проекта".to_string(), "In the project root".to_string()),
            };
            use crate::summary::plural;
            let (skip_ru, skip_en) = if skipped > 0 {
                (format!(" {skipped} {} с нестандартной версией (git, file:, сложные диапазоны) пропущено.", plural(skipped, "пакет", "пакета", "пакетов")),
                 format!(" {skipped} with non-standard versions (git, file:, complex ranges) skipped."))
            } else { (String::new(), String::new()) };
            out.push(crate::msg::Note::new("dependencyCoverage",
                format!("{where_ru} нет lock-файла: версии взяты из package.json, для диапазонов — минимальные ({approximate} {}).{skip_ru} Вложенные зависимости не проверены.",
                    plural(approximate, "пакет", "пакета", "пакетов")),
                format!("{where_en} there is no lockfile: versions come from package.json, range minimums for {approximate}.{skip_en} Transitive dependencies were not checked.")));
        } else if parse::is_manifest(&m.path) && m.path.ends_with(".txt") {
            let skipped = m.content.lines().filter(|l| {
                let l = l.split('#').next().unwrap_or("").trim();
                // -r base.txt, --index-url, -e . — это не пакеты
                !l.is_empty() && !l.starts_with('-') && parse::parse(&m.path, l).is_empty()
            }).count();
            if skipped > 0 { out.push(crate::msg::Note::new("dependencyCoverage",
                format!("{}: {skipped} {} без точной версии (==) не {}.", m.path,
                    crate::summary::plural(skipped, "зависимость", "зависимости", "зависимостей"),
                    if skipped == 1 { "проверена" } else { "проверены" }),
                format!("{}: {skipped} dependencies without an exact version (==) were not checked.", m.path))); }
        }
    }
    out
}

fn npm_dependency_count(content: &str) -> usize {
    serde_json::from_str::<serde_json::Value>(content).ok().map(|j| {
        ["dependencies", "optionalDependencies", "devDependencies"].iter()
            .filter_map(|s| j.get(s).and_then(|v| v.as_object()).map(|o| o.len())).sum()
    }).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{grade, Severity};

    fn vuln(id: &str, fix: Option<&str>) -> VulnFinding {
        VulnFinding {
            issue_types: Vec::new(), cwes: Vec::new(), fixes: Vec::new(),
            confidence: "exact".into(), scope: DependencyScope::Dev, advisories: Vec::new(), advice: String::new(), advice_en: String::new(),
            package: "build-tool".into(), version: "1.0.0".into(), ecosystem: "npm".into(), file: "package-lock.json".into(),
            id: id.into(), aliases: Vec::new(), summary: id.into(), severity: Severity::Critical,
            cvss: Some(9.8), fixed_in: fix.map(str::to_string), url: format!("https://osv.dev/{id}"), fingerprint: id.into(),
            informational: false,
        }
    }

    #[test]
    fn groups_advisories_and_uses_maximum_fix() {
        let mut a = vuln("GHSA-a", Some("1.9.0"));
        a.severity = Severity::High;
        let groups = group_vulnerabilities(vec![a, vuln("GHSA-b", Some("1.10.0"))]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].advisories.len(), 2);
        assert_eq!(groups[0].severity, Severity::Critical);
        assert_eq!(groups[0].fixed_in.as_deref(), Some("1.10.0"));
        assert!(groups[0].advice.contains("npm i build-tool@1.10.0"));
        assert_eq!(grade(&[], &groups), 'B');
        let again = group_vulnerabilities(groups.clone());
        assert_eq!(serde_json::to_value(&groups).unwrap(), serde_json::to_value(again).unwrap());
        let mut runtime = groups;
        runtime[0].scope = DependencyScope::Runtime;
        assert_eq!(grade(&[], &runtime), 'C', "one critical package, not two advisory penalties");
    }

    #[test]
    fn unknown_fix_is_not_reported_as_fully_fixed() {
        let groups = group_vulnerabilities(vec![vuln("GHSA-a", None), vuln("GHSA-b", Some("2.0.0"))]);
        assert_eq!(groups[0].fixed_in, None);
    }

    #[test]
    fn legacy_ignore_recalculates_group_and_package_ignore_hides_it() {
        let groups = group_vulnerabilities(vec![vuln("GHSA-a", Some("1.9.0")), vuln("GHSA-b", Some("1.10.0"))]);
        let ignored = HashSet::from(["GHSA-b".to_string()]);
        let filtered = filter_ignored(groups, &ignored);
        assert_eq!(filtered[0].advisories.len(), 1);
        assert_eq!(filtered[0].fixed_in.as_deref(), Some("1.9.0"));
        let ignored = HashSet::from([filtered[0].fingerprint.clone()]);
        assert!(filter_ignored(filtered, &ignored).is_empty());
    }

    #[test]
    fn legacy_vulnerability_defaults_are_conservative() {
        let mut json = serde_json::to_value(vuln("GHSA-a", Some("2.0.0"))).unwrap();
        for key in ["scope", "advisories", "advice", "adviceEn"] {
            json.as_object_mut().unwrap().remove(key);
        }
        let v: VulnFinding = serde_json::from_value(json).unwrap();
        assert_eq!(v.scope, DependencyScope::Unknown);
        assert!(v.advisories.is_empty());
        assert_eq!(group_vulnerabilities(vec![v])[0].advisories.len(), 1);
    }

    #[test]
    fn scope_merging_and_file_boundaries() {
        let a = vuln("GHSA-a", Some("2.0.0"));
        let mut b = a.clone();
        b.scope = DependencyScope::Runtime;
        let merged = group_vulnerabilities(vec![a.clone(), b.clone()]);
        assert_eq!(merged[0].scope, DependencyScope::Runtime);
        assert_eq!(merged[0].advisories.len(), 1);
        assert_eq!(grade(&[], &merged), 'C');
        b.file = "other/package-lock.json".into();
        assert_eq!(group_vulnerabilities(vec![a, b]).len(), 2);
    }

    #[test]
    fn many_dev_packages_cannot_score_below_b() {
        let groups = group_vulnerabilities((0..30).map(|i| {
            let mut v = vuln("GHSA-a", Some("2.0.0"));
            v.package = format!("pkg-{i}"); v
        }).collect());
        assert_eq!(groups.len(), 30);
        assert_eq!(grade(&[], &groups), 'B');
        let runtime: Vec<_> = groups.into_iter().map(|mut v| { v.scope = DependencyScope::Unknown; v }).collect();
        assert_eq!(grade(&[], &runtime), 'F');
    }

    #[test]
    fn yarn_uses_adjacent_manifest_and_runtime_wins() {
        let manifests = vec![
            Manifest { path: "app/yarn.lock".into(), content: "a@^1:\n  version \"1.0.0\"\nb@^1:\n  version \"1.0.0\"\nc@^1:\n  version \"1.0.0\"\n".into() },
            Manifest { path: "app/package.json".into(), content: r#"{"dependencies":{"b":"^1"},"devDependencies":{"a":"^1","b":"^1"}}"#.into() },
        ];
        let packages = collect_packages(&manifests);
        let scopes: Vec<_> = packages.keys().map(|p| p.scope).collect();
        assert_eq!(scopes, [DependencyScope::Dev, DependencyScope::Runtime, DependencyScope::Unknown]);
    }
}
