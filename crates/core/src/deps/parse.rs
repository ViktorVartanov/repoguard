//! Разбор файлов зависимостей: какие пакеты и каких версий использует проект.
//! Берём точные версии из lock-файлов; диапазоны (`^1.2`) не угадываем.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;
use crate::model::DependencyScope;

/// Пакет с точной версией.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Package {
    /// Экосистема в терминах OSV: npm, PyPI, Go, crates.io, NuGet, Packagist, RubyGems
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub scope: DependencyScope,
    pub approximate: bool,
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Этот файл мы умеем разбирать?
pub fn is_manifest(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    matches!(
        name.as_str(),
        "package.json" | "pyproject.toml" | "dev-requirements.txt" | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pipfile.lock"
            | "poetry.lock"
            | "uv.lock"
            | "go.mod"
            | "cargo.lock"
            | "packages.lock.json"
            | "directory.packages.props"
            | "composer.lock"
            | "gemfile.lock"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "gradle.lockfile"
            | "libs.versions.toml"
            | "cargo.toml"
    ) || name.ends_with(".csproj")
        || name.ends_with(".fsproj")
        || name.ends_with(".vbproj")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || (path.to_ascii_lowercase().contains("requirements/") && name.ends_with(".txt"))
}

/// Экосистема манифеста для замечания «какие зависимости проверены»:
/// (название, поддерживается ли разбор).
pub fn manifest_ecosystem(path: &str) -> Option<(&'static str, bool)> {
    let name = file_name(path).to_ascii_lowercase();
    let supported = match name.as_str() {
        "package.json" | "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml" => "npm",
        "pyproject.toml" | "pipfile.lock" | "poetry.lock" | "uv.lock" | "dev-requirements.txt" => "PyPI",
        "go.mod" => "Go",
        "cargo.lock" => "Rust (crates.io)",
        "packages.lock.json" | "directory.packages.props" => "NuGet",
        "composer.lock" => "PHP (Packagist)",
        "gemfile.lock" => "Ruby (RubyGems)",
        "pom.xml" | "build.gradle" | "build.gradle.kts" | "gradle.lockfile" | "libs.versions.toml" => "Java (Maven)",
        n if n.ends_with(".csproj") || n.ends_with(".fsproj") || n.ends_with(".vbproj") => "NuGet",
        n if n.starts_with("requirements") && n.ends_with(".txt") => "PyPI",
        _ => "",
    };
    if !supported.is_empty() {
        return Some((supported, true));
    }
    let unsupported = match name.as_str() {
        "build.sbt" => "Scala (sbt)",
        "pubspec.yaml" | "pubspec.lock" => "Dart (pub)",
        "mix.exs" | "mix.lock" => "Elixir (Hex)",
        "package.swift" | "package.resolved" => "Swift",
        "podfile" | "podfile.lock" => "CocoaPods",
        "conanfile.txt" | "conanfile.py" | "vcpkg.json" => "C/C++",
        "renv.lock" => "R",
        "stack.yaml" | "cabal.project" => "Haskell",
        "project.clj" | "deps.edn" => "Clojure",
        "rebar.config" => "Erlang",
        _ => return None,
    };
    Some((unsupported, false))
}

/// Разобрать файл. Ошибка формата → пустой список (один битый файл не должен ломать скан).
pub fn parse(path: &str, content: &str) -> Vec<Package> {
    let name = file_name(path).to_ascii_lowercase();
    let result = match name.as_str() {
        "package.json" => npm_manifest(content),
        "pyproject.toml" | "cargo.toml" => Some(Vec::new()),
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(content),
        "yarn.lock" => Some(yarn_lock(content)),
        "pnpm-lock.yaml" => Some(pnpm_lock(content)),
        "pipfile.lock" => pipfile_lock(content),
        "poetry.lock" | "uv.lock" => toml_packages(content, "PyPI"),
        "go.mod" => Some(go_mod(content)),
        "cargo.lock" => cargo_lock(content),
        "packages.lock.json" => nuget_lock(content),
        "composer.lock" => composer_lock(content),
        "gemfile.lock" => Some(gemfile_lock(content)),
        "pom.xml" => Some(maven_pom(content).0),
        "build.gradle" | "build.gradle.kts" => Some(gradle_build(content).0),
        "gradle.lockfile" => Some(gradle_lockfile(content)),
        "libs.versions.toml" => gradle_catalog(content),
        n if n.ends_with("proj") || n == "directory.packages.props" => Some(msbuild(content)),
        _ => Some(requirements_txt(content)),
    };
    let mut packages = result.unwrap_or_default();
    if name == "requirements-dev.txt" || name == "dev-requirements.txt" || (path.to_ascii_lowercase().contains("requirements/") && name.starts_with("dev") && name.ends_with(".txt")) {
        for p in &mut packages { p.scope = DependencyScope::Dev; }
    }
    packages.retain(|p| !p.name.is_empty() && !p.version.is_empty());
    packages.sort();
    packages.dedup();
    packages
}

fn pkg(ecosystem: &'static str, name: &str, version: &str) -> Package {
    Package { approximate: false, scope: DependencyScope::Unknown, ecosystem, name: name.trim().to_string(), version: version.trim().to_string() }
}

fn scoped(mut p: Package, scope: DependencyScope) -> Package { p.scope = scope; p }

fn npm_scope(info: &Value) -> DependencyScope {
    if info.get("dev").and_then(Value::as_bool) == Some(true)
        || info.get("devOptional").and_then(Value::as_bool) == Some(true) {
        DependencyScope::Dev
    } else { DependencyScope::Runtime }
}

// ---------- npm ----------

fn npm_lock(content: &str) -> Option<Vec<Package>> {
    let json: Value = serde_json::from_str(content).ok()?;
    let mut out = Vec::new();
    // lockfileVersion 2/3: "packages": { "node_modules/a/node_modules/@s/b": { "version": … } }
    if let Some(packages) = json.get("packages").and_then(Value::as_object) {
        for (key, info) in packages {
            let Some(idx) = key.rfind("node_modules/") else { continue }; // "" — сам проект
            if info.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&key[idx + "node_modules/".len()..]);
            if let Some(v) = info.get("version").and_then(Value::as_str) {
                out.push(scoped(pkg("npm", name, v), npm_scope(info)));
            }
        }
        return Some(out);
    }
    // lockfileVersion 1: вложенные "dependencies"
    fn walk(deps: &serde_json::Map<String, Value>, out: &mut Vec<Package>) {
        for (name, info) in deps {
            if let Some(v) = info.get("version").and_then(Value::as_str) {
                // "file:…", "git+…" — не версия из реестра
                if !v.contains(':') {
                    out.push(scoped(pkg("npm", name, v), npm_scope(info)));
                }
            }
            if let Some(nested) = info.get("dependencies").and_then(Value::as_object) {
                walk(nested, out);
            }
        }
    }
    if let Some(deps) = json.get("dependencies").and_then(Value::as_object) {
        walk(deps, &mut out);
    }
    Some(out)
}

/// `"@scope/name@^1.0.0"` → `@scope/name`; `name@npm:^1` → `name`
fn npm_spec_name(spec: &str) -> Option<&str> {
    let spec = spec.trim().trim_matches('"');
    let at = spec[1.min(spec.len())..].find('@')? + 1.min(spec.len());
    Some(&spec[..at])
}

fn yarn_lock(content: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            // заголовок блока: `"a@^1", a@~1.2:` или `"a@npm:^1":`
            current = None;
            let header = line.trim_end_matches(':');
            let first = header.split(", ").next().unwrap_or("");
            if first.contains("__metadata") || first.contains("@workspace:") || first.contains("@patch:") {
                continue;
            }
            current = npm_spec_name(first).map(str::to_string);
            continue;
        }
        let t = line.trim();
        if let Some(name) = &current {
            let version = t
                .strip_prefix("version ")
                .or_else(|| t.strip_prefix("version: "))
                .map(|v| v.trim().trim_matches('"'));
            if let Some(v) = version {
                if !v.starts_with("0.0.0-use.local") {
                    out.push(pkg("npm", name, v));
                }
                current = None;
            }
        }
    }
    out
}

fn pnpm_lock(content: &str) -> Vec<Package> {
    let mut out: Vec<Package> = Vec::new();
    let mut in_packages = false;
    let mut current = None;
    for line in content.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if line.starts_with("    ") && matches!(line.trim(), "dev: true" | "dev: false") {
            if let Some(p) = current.and_then(|i: usize| out.get_mut(i)) {
                p.scope = if line.trim() == "dev: true" { DependencyScope::Dev } else { DependencyScope::Runtime };
            }
        }
        // ровно 2 пробела отступа — ключ пакета
        let Some(key) = line.strip_prefix("  ") else { continue };
        if key.starts_with(' ') || !key.trim_end().ends_with(':') {
            continue;
        }
        current = None;
        let key = key.trim_end().trim_end_matches(':').trim_matches(['\'', '"']);
        let key = key.split('(').next().unwrap_or(key); // убираем "(react@18.2.0)"
        let key = key.strip_prefix('/').unwrap_or(key);
        // v6/v9: name@1.2.3 (имя может начинаться с @scope)
        if let Some(at) = key[1.min(key.len())..].rfind('@') {
            let at = at + 1;
            let (name, version) = (&key[..at], &key[at + 1..]);
            if !version.contains('/') && !version.is_empty() {
                out.push(pkg("npm", name, version));
                current = Some(out.len() - 1);
                continue;
            }
        }
        // v5: name/1.2.3 или @scope/name/1.2.3
        if let Some(slash) = key.rfind('/') {
            let (name, version) = (&key[..slash], &key[slash + 1..]);
            if version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                out.push(pkg("npm", name, version));
                current = Some(out.len() - 1);
            }
        }
    }
    out
}

// ---------- Python ----------

static REQ_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)").unwrap()
});

fn requirements_txt(content: &str) -> Vec<Package> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let line = line.split(';').next().unwrap_or("").trim();
            let caps = REQ_LINE.captures(line)?;
            Some(pkg("PyPI", &caps[1], &caps[2]))
        })
        .collect()
}

fn pipfile_lock(content: &str) -> Option<Vec<Package>> {
    let json: Value = serde_json::from_str(content).ok()?;
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        if let Some(deps) = json.get(section).and_then(Value::as_object) {
            for (name, info) in deps {
                if let Some(v) = info.get("version").and_then(Value::as_str) {
                    out.push(scoped(pkg("PyPI", name, v.trim_start_matches("==")),
                        if section == "develop" { DependencyScope::Dev } else { DependencyScope::Runtime }));
                }
            }
        }
    }
    Some(out)
}

/// poetry.lock / uv.lock / Cargo.lock: [[package]] name = …, version = …
fn toml_packages(content: &str, ecosystem: &'static str) -> Option<Vec<Package>> {
    let value: toml::Value = toml::from_str(content).ok()?;
    let packages = value.get("package")?.as_array()?;
    Some(
        packages
            .iter()
            .filter_map(|p| {
                let name = p.get("name")?.as_str()?;
                let version = p.get("version")?.as_str()?;
                // uv.lock: сам проект помечен source = { editable/virtual = "." }
                if let Some(src) = p.get("source").and_then(|s| s.as_table()) {
                    if src.contains_key("editable") || src.contains_key("virtual") {
                        return None;
                    }
                }
                let mut package = pkg(ecosystem, name, version);
                if p.get("category").and_then(toml::Value::as_str) == Some("dev") {
                    package.scope = DependencyScope::Dev;
                }
                if let Some(groups) = p.get("groups").and_then(toml::Value::as_array) {
                    if groups.iter().any(|g| g.as_str() == Some("main")) { package.scope = DependencyScope::Runtime; }
                    else if groups.iter().any(|g| g.as_str() == Some("dev")) { package.scope = DependencyScope::Dev; }
                }
                Some(package)
            })
            .collect(),
    )
}

/// Имя пакета для сравнения: PyPI не различает регистр, `_`, `.` и `-`.
pub fn normalize_name(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// uv.lock: пакеты, нужные проекту в работе — от зависимостей корневого пакета (source editable/virtual)
/// и его extras по графу. Всё остальное (группы dev, test, docs) — инструменты разработки.
pub fn uv_runtime_names(content: &str) -> Option<std::collections::HashSet<String>> {
    use std::collections::{HashMap, HashSet};
    let value: toml::Value = toml::from_str(content).ok()?;
    let packages = value.get("package")?.as_array()?;
    let by_name: HashMap<String, &toml::Value> = packages.iter()
        .filter_map(|p| Some((normalize_name(p.get("name")?.as_str()?), p))).collect();
    let deps_of = |p: &toml::Value, extras: &[String]| -> Vec<(String, Vec<String>)> {
        let entry = |d: &toml::Value| -> Option<(String, Vec<String>)> {
            let name = normalize_name(d.get("name")?.as_str()?);
            let extra = d.get("extra").and_then(toml::Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default();
            Some((name, extra))
        };
        let mut out: Vec<(String, Vec<String>)> = p.get("dependencies").and_then(toml::Value::as_array).into_iter().flatten().filter_map(entry).collect();
        if let Some(optional) = p.get("optional-dependencies").and_then(toml::Value::as_table) {
            for (extra, list) in optional {
                if extras.iter().any(|e| e == extra) {
                    out.extend(list.as_array().into_iter().flatten().filter_map(entry));
                }
            }
        }
        out
    };
    let roots: Vec<&toml::Value> = packages.iter().filter(|p| {
        p.get("source").and_then(toml::Value::as_table).is_some_and(|s| s.contains_key("editable") || s.contains_key("virtual"))
    }).collect();
    if roots.is_empty() {
        return None;
    }
    let mut queue: Vec<(String, Vec<String>)> = Vec::new();
    for root in roots {
        // Все extras корня — часть того, что ставят пользователи (`pip install flask[async]`)
        let all: Vec<String> = root.get("optional-dependencies").and_then(toml::Value::as_table).map(|t| t.keys().cloned().collect()).unwrap_or_default();
        queue.extend(deps_of(root, &all));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut done: HashSet<(String, Vec<String>)> = HashSet::new();
    while let Some((name, extras)) = queue.pop() {
        if !done.insert((name.clone(), extras.clone())) {
            continue;
        }
        seen.insert(name.clone());
        if let Some(p) = by_name.get(&name) {
            queue.extend(deps_of(p, &extras));
        }
    }
    Some(seen)
}

/// Cargo.lock + Cargo.toml проекта: крейты, нужные программе (dependencies, build-dependencies).
/// Попавшие только через dev-dependencies — для тестов и сборки. Без Cargo.toml — None.
pub fn cargo_runtime_names(lock: &str, cargo_tomls: &[&str]) -> Option<std::collections::HashSet<String>> {
    use std::collections::{HashMap, HashSet};
    if cargo_tomls.is_empty() {
        return None;
    }
    let mut runtime_direct: HashSet<String> = HashSet::new();
    let mut dev_direct: HashSet<String> = HashSet::new();
    for text in cargo_tomls {
        let Ok(value) = toml::from_str::<toml::Value>(text) else { continue };
        let mut tables: Vec<(&toml::Value, bool)> = Vec::new();
        for (key, dev) in [("dependencies", false), ("build-dependencies", false), ("dev-dependencies", true)] {
            if let Some(t) = value.get(key) { tables.push((t, dev)); }
            for target in value.get("target").and_then(toml::Value::as_table).into_iter().flat_map(|t| t.values()) {
                if let Some(t) = target.get(key) { tables.push((t, dev)); }
            }
        }
        for (table, dev) in tables {
            for (name, spec) in table.as_table().into_iter().flatten() {
                // `foo = { package = "bar" }` — в Cargo.lock крейт называется bar
                let real = spec.get("package").and_then(toml::Value::as_str).unwrap_or(name);
                if dev { dev_direct.insert(real.to_string()); } else { runtime_direct.insert(real.to_string()); }
            }
        }
    }
    let value: toml::Value = toml::from_str(lock).ok()?;
    let packages = value.get("package")?.as_array()?;
    let name_of = |d: &str| d.split_whitespace().next().unwrap_or(d).to_string();
    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    let mut roots: Vec<String> = Vec::new();
    for p in packages {
        let Some(name) = p.get("name").and_then(toml::Value::as_str) else { continue };
        let deps: Vec<String> = p.get("dependencies").and_then(toml::Value::as_array).into_iter().flatten()
            .filter_map(|d| d.as_str().map(name_of)).collect();
        if p.get("source").is_none() {
            // Крейт самого проекта: его dev-зависимости не идут в программу
            roots.extend(deps.iter().filter(|d| runtime_direct.contains(*d) || !dev_direct.contains(*d)).cloned());
        }
        graph.entry(name.to_string()).or_default().extend(deps);
    }
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(name) = roots.pop() {
        if seen.insert(normalize_name(&name)) {
            roots.extend(graph.get(&name).cloned().unwrap_or_default());
        }
    }
    Some(seen)
}

// ---------- Go ----------

fn go_mod(content: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in content.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_block = true;
            continue;
        }
        if in_block && line == ")" {
            in_block = false;
            continue;
        }
        let spec = if in_block {
            line
        } else if let Some(rest) = line.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let mut parts = spec.split_whitespace();
        if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
            // OSV хранит версии Go без «v»; +incompatible — служебный суффикс
            let v = version.trim_start_matches('v').trim_end_matches("+incompatible");
            out.push(pkg("Go", module, v));
        }
    }
    out
}

// ---------- Rust ----------

fn cargo_lock(content: &str) -> Option<Vec<Package>> {
    let value: toml::Value = toml::from_str(content).ok()?;
    let packages = value.get("package")?.as_array()?;
    Some(
        packages
            .iter()
            .filter_map(|p| {
                // без source — локальный крейт самого проекта, его в реестре нет
                let source = p.get("source")?.as_str()?;
                if !source.starts_with("registry+") && !source.starts_with("sparse+") {
                    return None;
                }
                Some(pkg("crates.io", p.get("name")?.as_str()?, p.get("version")?.as_str()?))
            })
            .collect(),
    )
}

// ---------- .NET ----------

fn nuget_lock(content: &str) -> Option<Vec<Package>> {
    let json: Value = serde_json::from_str(content).ok()?;
    let mut out = Vec::new();
    for (_framework, deps) in json.get("dependencies")?.as_object()? {
        for (name, info) in deps.as_object().into_iter().flatten() {
            if info.get("type").and_then(Value::as_str) == Some("Project") {
                continue;
            }
            if let Some(v) = info.get("resolved").and_then(Value::as_str) {
                out.push(pkg("NuGet", name, v));
            }
        }
    }
    Some(out)
}

static PKG_REF_INLINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<Package(?:Reference|Version)\b[^>]*?\bInclude\s*=\s*"([^"]+)"[^>]*?\bVersion\s*=\s*"([^"]+)""#)
        .unwrap()
});
static PKG_REF_CHILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<PackageReference\b[^>]*?\bInclude\s*=\s*"([^"]+)"[^>]*>\s*<Version>\s*([^<\s]+)\s*</Version>"#)
        .unwrap()
});

fn msbuild(content: &str) -> Vec<Package> {
    PKG_REF_INLINE
        .captures_iter(content)
        .chain(PKG_REF_CHILD.captures_iter(content))
        .filter_map(|c| {
            let version = &c[2];
            // диапазоны "[1.0,2.0)" и переменные "$(Ver)" — не точные версии
            if version.contains(['[', '(', '$', '*', ',']) {
                return None;
            }
            Some(pkg("NuGet", &c[1], version))
        })
        .collect()
}

// ---------- Java: Maven и Gradle ----------

static XML_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<!--.*?-->").unwrap());
static MAVEN_DEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap());
static XML_PROP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([A-Za-z0-9_.\-]+)>\s*([^<]*?)\s*</([A-Za-z0-9_.\-]+)>").unwrap());
static MAVEN_VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{([^}]+)\}").unwrap());

/// Содержимое первого <tag>…</tag>.
fn xml_tag<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim())
}

/// Текст без всех блоков <tag>…</tag>.
fn without_tag(text: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(&open) {
        out.push_str(&rest[..start]);
        match rest[start..].find(&close) {
            Some(end) => rest = &rest[start + end + close.len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Подставить ${свойство}; None, если что-то осталось неизвестным.
fn maven_resolve(value: &str, props: &std::collections::HashMap<String, String>) -> Option<String> {
    let mut v = value.trim().to_string();
    for _ in 0..5 {
        if !v.contains("${") {
            break;
        }
        v = MAVEN_VAR
            .replace_all(&v, |c: &regex::Captures| props.get(&c[1]).cloned().unwrap_or_else(|| c[0].to_string()))
            .into_owned();
    }
    // Переменные и диапазоны "[1.0,2.0)" — не точная версия
    (!v.is_empty() && !v.contains(['$', '[', '(', ',', ' '])).then_some(v)
}

/// pom.xml: прямые зависимости с версией (из самого тега, <properties> или <dependencyManagement>)
/// и число зависимостей, версию которых узнать нельзя (её задаёт родительский POM или BOM).
pub fn maven_pom(content: &str) -> (Vec<Package>, usize) {
    let text = XML_COMMENT.replace_all(content, "").into_owned();
    let mut props = std::collections::HashMap::new();
    if let Some(block) = xml_tag(&text, "properties") {
        for c in XML_PROP.captures_iter(block) {
            if c[1] == c[3] {
                props.insert(c[1].to_string(), c[2].to_string());
            }
        }
    }
    if let Some(v) = xml_tag(&text, "parent").and_then(|p| xml_tag(p, "version")) {
        props.insert("project.parent.version".into(), v.to_string());
        props.insert("parent.version".into(), v.to_string());
    }
    let top = ["parent", "dependencies", "dependencyManagement", "build", "profiles", "reporting", "properties"]
        .iter()
        .fold(text.clone(), |t, tag| without_tag(&t, tag));
    if let Some(v) = xml_tag(&top, "version") {
        props.insert("project.version".into(), v.to_string());
        props.insert("version".into(), v.to_string());
    }

    let mut managed = std::collections::HashMap::new();
    for c in MAVEN_DEP.captures_iter(xml_tag(&text, "dependencyManagement").unwrap_or("")) {
        let d = &c[1];
        if let (Some(g), Some(a), Some(v)) = (xml_tag(d, "groupId"), xml_tag(d, "artifactId"), xml_tag(d, "version")) {
            managed.insert(format!("{g}:{a}"), v.to_string());
        }
    }

    // Плагины сборки и управление версиями — не зависимости проекта
    let body = ["dependencyManagement", "build", "reporting"].iter().fold(text.clone(), |t, tag| without_tag(&t, tag));
    let mut out = Vec::new();
    let mut unresolved = 0;
    for c in MAVEN_DEP.captures_iter(&body) {
        let d = &c[1];
        let (Some(g), Some(a)) = (xml_tag(d, "groupId"), xml_tag(d, "artifactId")) else { continue };
        let (Some(g), Some(a)) = (maven_resolve(g, &props), maven_resolve(a, &props)) else { continue };
        let name = format!("{g}:{a}");
        let raw = xml_tag(d, "version").map(str::to_string).or_else(|| managed.get(&name).cloned());
        let Some(version) = raw.and_then(|v| maven_resolve(&v, &props)) else {
            unresolved += 1;
            continue;
        };
        let scope = match xml_tag(d, "scope").unwrap_or("compile") {
            "test" | "provided" => DependencyScope::Dev,
            _ => DependencyScope::Runtime,
        };
        out.push(scoped(pkg("Maven", &name, &version), scope));
    }
    (out, unresolved)
}

static GRADLE_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*([A-Za-z]+)\s*\(?\s*(?:platform\s*\(\s*)?["']([^"':\s]+):([^"':\s]+):([^"'@\s]+)(?:@\w+)?["']"#).unwrap()
});
static GRADLE_MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*([A-Za-z]+)\s*\(?\s*group\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["']\s*,\s*version\s*[:=]\s*["']([^"']+)["']"#).unwrap()
});
static GRADLE_VAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(?:def\s+|val\s+|var\s+|ext\.)?([A-Za-z_][\w.]*)\s*=\s*["']([^"'$\s]+)["']"#).unwrap()
});
static GRADLE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{?([A-Za-z_][\w.]*)\}?").unwrap());

/// Конфигурация Gradle → область: тестовые и только-для-компиляции — для сборки и тестов.
fn gradle_scope(config: &str) -> Option<DependencyScope> {
    let c = config.to_ascii_lowercase();
    let known = ["implementation", "api", "compile", "compileonly", "runtimeonly", "runtime", "annotationprocessor", "kapt", "ksp"];
    if !known.iter().any(|k| c.ends_with(k)) {
        return None;
    }
    Some(if c.contains("test") || c == "compileonly" || c == "annotationprocessor" || c == "kapt" || c == "ksp" {
        DependencyScope::Dev
    } else {
        DependencyScope::Runtime
    })
}

/// build.gradle / build.gradle.kts: прямые зависимости с явной версией.
pub fn gradle_build(content: &str) -> (Vec<Package>, usize) {
    let vars: std::collections::HashMap<String, String> =
        GRADLE_VAR.captures_iter(content).map(|c| (c[1].to_string(), c[2].to_string())).collect();
    let mut out = Vec::new();
    let mut unresolved = 0;
    for c in GRADLE_STRING.captures_iter(content).chain(GRADLE_MAP.captures_iter(content)) {
        let Some(scope) = gradle_scope(&c[1]) else { continue };
        let version = GRADLE_REF
            .replace_all(&c[4], |r: &regex::Captures| vars.get(&r[1]).cloned().unwrap_or_else(|| r[0].to_string()))
            .into_owned();
        if version.is_empty() || version.contains(['$', '[', '(', ',', '+']) {
            unresolved += 1;
            continue;
        }
        out.push(scoped(pkg("Maven", &format!("{}:{}", &c[2], &c[3]), &version), scope));
    }
    (out, unresolved)
}

/// gradle.lockfile: все зависимости, включая вложенные, с точными версиями.
fn gradle_lockfile(content: &str) -> Vec<Package> {
    content
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with("empty=") {
                return None;
            }
            let (coords, configs) = line.split_once('=')?;
            let mut parts = coords.split(':');
            let (g, a, v) = (parts.next()?, parts.next()?, parts.next()?);
            let test_only = configs.split(',').all(|c| c.to_ascii_lowercase().contains("test"));
            Some(scoped(pkg("Maven", &format!("{g}:{a}"), v), if test_only { DependencyScope::Dev } else { DependencyScope::Runtime }))
        })
        .collect()
}

/// gradle/libs.versions.toml (каталог версий Gradle).
fn gradle_catalog(content: &str) -> Option<Vec<Package>> {
    let doc: toml::Value = toml::from_str(content).ok()?;
    let versions = doc.get("versions").and_then(|v| v.as_table());
    let mut out = Vec::new();
    for lib in doc.get("libraries").and_then(|v| v.as_table()).into_iter().flat_map(|t| t.values()) {
        let (name, version) = match lib {
            toml::Value::String(s) => {
                let mut p = s.split(':');
                match (p.next(), p.next(), p.next()) {
                    (Some(g), Some(a), Some(v)) => (format!("{g}:{a}"), Some(v.to_string())),
                    _ => continue,
                }
            }
            toml::Value::Table(t) => {
                let module = t.get("module").and_then(|v| v.as_str());
                let group = t.get("group").and_then(|v| v.as_str());
                let artifact = t.get("name").and_then(|v| v.as_str());
                let name = match (module, group, artifact) {
                    (Some(m), _, _) => m.to_string(),
                    (None, Some(g), Some(n)) => format!("{g}:{n}"),
                    _ => continue,
                };
                let version = match t.get("version") {
                    Some(toml::Value::String(v)) => Some(v.clone()),
                    Some(toml::Value::Table(v)) => v
                        .get("ref")
                        .and_then(|r| r.as_str())
                        .and_then(|r| versions.and_then(|vs| vs.get(r)).and_then(|v| v.as_str()))
                        .map(str::to_string),
                    _ => None,
                };
                (name, version)
            }
            _ => continue,
        };
        if let Some(v) = version.filter(|v| !v.contains(['[', '(', ',', '+'])) {
            out.push(pkg("Maven", &name, &v));
        }
    }
    Some(out)
}

// ---------- PHP ----------

fn composer_lock(content: &str) -> Option<Vec<Package>> {
    let json: Value = serde_json::from_str(content).ok()?;
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        for p in json.get(section).and_then(Value::as_array).into_iter().flatten() {
            let (Some(name), Some(version)) =
                (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str))
            else {
                continue;
            };
            if version.starts_with("dev-") {
                continue;
            }
            out.push(scoped(pkg("Packagist", name, version.trim_start_matches('v')),
                if section == "packages-dev" { DependencyScope::Dev } else { DependencyScope::Runtime }));
        }
    }
    Some(out)
}

// ---------- Ruby ----------

fn gemfile_lock(content: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut section = "";
    let mut in_specs = false;
    for line in content.lines() {
        if !line.starts_with(' ') {
            section = line.trim();
            in_specs = false;
            continue;
        }
        if section != "GEM" {
            continue;
        }
        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }
        // ровно 4 пробела — гем; 6 — его зависимость (без точной версии)
        if !in_specs || !line.starts_with("    ") || line.starts_with("      ") {
            continue;
        }
        let t = line.trim();
        let Some((name, rest)) = t.split_once(" (") else { continue };
        let mut version = rest.trim_end_matches(')');
        // nokogiri (1.15.4-x86_64-linux) → 1.15.4
        if let Some((v, platform)) = version.split_once('-') {
            if platform.chars().any(|c| c.is_ascii_alphabetic()) && v.chars().all(|c| c.is_ascii_digit() || c == '.') {
                version = v;
            }
        }
        out.push(pkg("RubyGems", name, version));
    }
    out
}

/// Supported npm lower bounds; unsupported unions/URLs/complex constraints are warned and skipped.
pub fn npm_minimum(spec: &str) -> Option<(String, bool)> {
    static EXACT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").unwrap());
    let s = spec.trim();
    let exact = s.strip_prefix('=').unwrap_or(s).trim();
    if EXACT.is_match(exact) { return Some((exact.into(), false)); }
    if s == "*" || s.eq_ignore_ascii_case("x") { return Some(("0.0.0".into(), true)); }
    let bound = s.strip_prefix('^').or_else(|| s.strip_prefix('~')).or_else(|| s.strip_prefix(">="));
    if let Some(bound) = bound {
        let bound = bound.trim();
        if EXACT.is_match(bound) { return Some((bound.into(), true)); }
    }
    // Partial versions and wildcard suffixes are inclusive lower bounds.
    let partial = bound.unwrap_or(s).trim();
    let parts: Vec<_> = partial.split('.').collect();
    if parts.len() <= 3 && parts.iter().all(|p| *p == "*" || p.eq_ignore_ascii_case("x") || (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))) {
        let mut numbers = Vec::new(); let mut wildcard = false;
        for p in parts {
            if p == "*" || p.eq_ignore_ascii_case("x") { wildcard = true; numbers.push("0"); }
            else if wildcard { return None; } else { numbers.push(p); }
        }
        while numbers.len() < 3 { numbers.push("0"); }
        return Some((numbers.join("."), true));
    }
    None
}

fn npm_manifest(content: &str) -> Option<Vec<Package>> {
    let json: Value = serde_json::from_str(content).ok()?;
    let mut out = Vec::new();
    for section in ["dependencies", "optionalDependencies", "devDependencies"] {
        for (name, spec) in json.get(section).and_then(Value::as_object).into_iter().flatten() {
            if section == "devDependencies" && ["dependencies", "optionalDependencies"].iter().any(|s| json.get(s).and_then(|v| v.get(name)).is_some()) { continue; }
            if let Some((version, approximate)) = spec.as_str().and_then(npm_minimum) {
                let mut p = scoped(pkg("npm", name, &version), if section == "devDependencies" { DependencyScope::Dev } else { DependencyScope::Runtime });
                p.approximate = approximate; out.push(p);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_scopes() {
        let npm = parse("package-lock.json", r#"{"lockfileVersion":3,"packages":{
            "node_modules/a":{"version":"1.0.0","dev":true},
            "node_modules/b":{"version":"1.0.0","devOptional":true},
            "node_modules/c":{"version":"1.0.0"}}}"#);
        assert_eq!(npm.iter().map(|p| p.scope).collect::<Vec<_>>(),
            [DependencyScope::Dev, DependencyScope::Dev, DependencyScope::Runtime]);
        let pnpm = parse("pnpm-lock.yaml", "packages:\n  /a@1.0.0:\n    dev: true\n  /b@1.0.0:\n    dev: false\n  /c@1.0.0:\n    resolution: {}\n");
        assert_eq!(pnpm.iter().map(|p| p.scope).collect::<Vec<_>>(),
            [DependencyScope::Dev, DependencyScope::Runtime, DependencyScope::Unknown]);
        let pip = parse("Pipfile.lock", r#"{"default":{"a":{"version":"==1"}},"develop":{"b":{"version":"==1"}}}"#);
        assert_eq!(pip[0].scope, DependencyScope::Runtime);
        assert_eq!(pip[1].scope, DependencyScope::Dev);
        let php = parse("composer.lock", r#"{"packages":[{"name":"a","version":"1"}],"packages-dev":[{"name":"b","version":"1"}]}"#);
        assert_eq!(php[0].scope, DependencyScope::Runtime);
        assert_eq!(php[1].scope, DependencyScope::Dev);
        assert_eq!(parse("requirements-dev.txt", "pytest==6.0.0")[0].scope, DependencyScope::Dev);
        assert_eq!(parse("Cargo.lock", "[[package]]\nname='a'\nversion='1.0.0'\nsource='registry+https://example.com'\n")[0].scope, DependencyScope::Unknown);
        assert_eq!(parse("yarn.lock", "a@^1:\n  version \"1.0.0\"\n")[0].scope, DependencyScope::Unknown);
    }

    fn names(p: &[Package]) -> Vec<String> {
        p.iter().map(|p| format!("{}:{}@{}", p.ecosystem, p.name, p.version)).collect()
    }

    #[test]
    fn manifest_detection() {
        for yes in ["package-lock.json", "a/yarn.lock", "go.mod", "x/Cargo.lock", "App.csproj", "requirements-dev.txt", "requirements/base.txt", "Gemfile.lock"] {
            assert!(is_manifest(yes), "{yes}");
        }
        // Cargo.toml читается ради [dev-dependencies], но пакетов из него не берём
        assert!(is_manifest("Cargo.toml") && parse("Cargo.toml", "[dependencies]
serde = \"1\"
").is_empty());
        for no in [ "README.md", "go.sum", "notes.txt"] {
            assert!(!is_manifest(no), "{no}");
        }
    }

    #[test]
    fn npm_lock_v3() {
        let c = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},
            "node_modules/lodash":{"version":"4.17.20"},
            "node_modules/@babel/core":{"version":"7.0.0"},
            "node_modules/a/node_modules/minimist":{"version":"0.0.8"},
            "node_modules/local":{"link":true}}}"#;
        assert_eq!(
            names(&parse("package-lock.json", c)),
            ["npm:@babel/core@7.0.0", "npm:lodash@4.17.20", "npm:minimist@0.0.8"]
        );
    }

    #[test]
    fn npm_lock_v1() {
        let c = r#"{"lockfileVersion":1,"dependencies":{"express":{"version":"4.16.0","dependencies":{"qs":{"version":"6.5.1"}}},"mine":{"version":"file:../mine"}}}"#;
        assert_eq!(names(&parse("package-lock.json", c)), ["npm:express@4.16.0", "npm:qs@6.5.1"]);
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn lockfile v1\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.13\"\n  resolved \"https://…\"\n\nlodash@^4.17.15:\n  version \"4.17.21\"\n";
        assert_eq!(names(&parse("yarn.lock", v1)), ["npm:@babel/code-frame@7.12.13", "npm:lodash@4.17.21"]);
        let berry = "__metadata:\n  version: 6\n\n\"axios@npm:^0.21.0\":\n  version: 0.21.1\n  resolution: \"axios@npm:0.21.1\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
        assert_eq!(names(&parse("yarn.lock", berry)), ["npm:axios@0.21.1"]);
    }

    #[test]
    fn pnpm_versions() {
        let v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /lodash@4.17.20:\n    resolution: {integrity: x}\n\n  /@types/node@20.1.0:\n    dev: true\n\n  /react-dom@18.2.0(react@18.2.0):\n    dev: false\n";
        assert_eq!(names(&parse("pnpm-lock.yaml", v6)), ["npm:@types/node@20.1.0", "npm:lodash@4.17.20", "npm:react-dom@18.2.0"]);
        let v5 = "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.20:\n    dev: false\n  /@scope/pkg/1.0.0:\n    dev: true\n";
        assert_eq!(names(&parse("pnpm-lock.yaml", v5)), ["npm:@scope/pkg@1.0.0", "npm:lodash@4.17.20"]);
        let v9 = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\nsnapshots:\n  lodash@4.17.21: {}\n";
        assert_eq!(names(&parse("pnpm-lock.yaml", v9)), ["npm:lodash@4.17.21"]);
    }

    #[test]
    fn python_files() {
        let req = "# comment\nDjango==2.2.0\nrequests[security] == 2.19.1 ; python_version > '3'\nflask>=1.0\n-r other.txt\nurllib3===1.24.1  # pinned\n";
        assert_eq!(names(&parse("requirements.txt", req)), ["PyPI:Django@2.2.0", "PyPI:requests@2.19.1", "PyPI:urllib3@1.24.1"]);
        let pip = r#"{"default":{"jinja2":{"version":"==2.10"}},"develop":{"pytest":{"version":"==6.0.0"}}}"#;
        assert_eq!(names(&parse("Pipfile.lock", pip)), ["PyPI:jinja2@2.10", "PyPI:pytest@6.0.0"]);
        let poetry = "[[package]]\nname = \"pyyaml\"\nversion = \"5.3\"\n\n[[package]]\nname = \"idna\"\nversion = \"2.8\"\n";
        assert_eq!(names(&parse("poetry.lock", poetry)), ["PyPI:idna@2.8", "PyPI:pyyaml@5.3"]);
        let uv = "version = 1\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n[[package]]\nname = \"rich\"\nversion = \"13.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
        assert_eq!(names(&parse("uv.lock", uv)), ["PyPI:rich@13.0.0"]);
    }

    #[test]
    fn go_and_cargo() {
        let gomod = "module example.com/app\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.6.0\n\nrequire (\n\tgolang.org/x/net v0.0.0-20200822124328-c89045814202 // indirect\n\tgithub.com/old/lib v2.0.0+incompatible\n)\n";
        assert_eq!(
            names(&parse("go.mod", gomod)),
            ["Go:github.com/gin-gonic/gin@1.6.0", "Go:github.com/old/lib@2.0.0", "Go:golang.org/x/net@0.0.0-20200822124328-c89045814202"]
        );
        let lock = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(names(&parse("Cargo.lock", lock)), ["crates.io:time@0.1.43"]);
    }

    #[test]
    fn dotnet_files() {
        let csproj = r#"<Project><ItemGroup>
            <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
            <PackageReference Include="Serilog"><Version>2.10.0</Version></PackageReference>
            <PackageReference Include="Ranged" Version="[1.0,2.0)" />
            <PackageReference Include="Var" Version="$(V)" />
        </ItemGroup></Project>"#;
        assert_eq!(names(&parse("App.csproj", csproj)), ["NuGet:Newtonsoft.Json@12.0.1", "NuGet:Serilog@2.10.0"]);
        let lock = r#"{"version":1,"dependencies":{"net8.0":{"System.Text.Json":{"type":"Direct","resolved":"8.0.0"},"MyLib":{"type":"Project"}}}}"#;
        assert_eq!(names(&parse("packages.lock.json", lock)), ["NuGet:System.Text.Json@8.0.0"]);
    }

    #[test]
    fn php_and_ruby() {
        let composer = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"v9.0.0"},{"name":"x/y","version":"dev-main"}]}"#;
        assert_eq!(names(&parse("composer.lock", composer)), ["Packagist:guzzlehttp/guzzle@6.5.0", "Packagist:phpunit/phpunit@9.0.0"]);
        let gem = "GEM\n  remote: https://rubygems.org/\n  specs:\n    actionpack (5.2.0)\n      rack (~> 2.0)\n    nokogiri (1.10.4-x86_64-linux)\n    rack (2.0.5)\n\nPLATFORMS\n  ruby\n";
        assert_eq!(names(&parse("Gemfile.lock", gem)), ["RubyGems:actionpack@5.2.0", "RubyGems:nokogiri@1.10.4", "RubyGems:rack@2.0.5"]);
    }

    #[test]
    fn broken_files_do_not_panic() {
        for f in ["package-lock.json", "Cargo.lock", "poetry.lock", "composer.lock", "packages.lock.json", "Pipfile.lock", "yarn.lock", "pnpm-lock.yaml", "go.mod", "Gemfile.lock", "a.csproj"] {
            let _ = parse(f, "{{{ not valid \u{0}");
            let _ = parse(f, "");
            let _ = parse(f, "\"@\":\n  version");
        }
    }
}
