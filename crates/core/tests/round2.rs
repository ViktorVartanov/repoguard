//! Раунд 2: баги, найденные на размеченном наборе репозиториев, и блок «Итог».
//! Все секреты — сгенерированные фейки правильного формата.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::advice::{is_major_upgrade, upgrade_command};
use repoguard_core::deps::parse::{npm_minimum, parse};
use repoguard_core::detect::is_placeholder;
use repoguard_core::files::Manifest;
use repoguard_core::model::{DependencyScope, Location};
use repoguard_core::report::{self, Lang};
use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanRequest, Severity, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

fn rnd(seed: u64, len: usize, alphabet: &str) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chars[(x % chars.len() as u64) as usize]
        })
        .collect()
}

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn gh(seed: u64) -> String {
    format!("ghp_{}", rnd(seed, 36, ALNUM))
}

fn commit(repo: &git2::Repository, files: &[(&str, Option<&str>)], message: &str) -> git2::Oid {
    let root = repo.workdir().unwrap().to_path_buf();
    let mut index = repo.index().unwrap();
    for (path, content) in files {
        let full = root.join(path);
        match content {
            Some(c) => {
                std::fs::create_dir_all(full.parent().unwrap()).unwrap();
                std::fs::write(&full, c).unwrap();
                index.add_path(Path::new(path)).unwrap();
            }
            None => {
                std::fs::remove_file(&full).unwrap();
                index.remove_path(Path::new(path)).unwrap();
            }
        }
    }
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let sig = git2::Signature::new("Test Author", "test@example.com", &git2::Time::new(1_700_000_000, 0)).unwrap();
    let parent = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
    let parents: Vec<&git2::Commit> = parent.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parents).unwrap()
}

fn scan(dir: &Path, options: ScanOptions, osv: &str) -> repoguard_core::ScanReport {
    let ignored = HashSet::new();
    let req = ScanRequest { target: Target::Folder(dir.into()), options, token: None, ignored: &ignored, osv_base_url: osv };
    run_scan(&req, &DETECTOR, &Silent).unwrap()
}

fn no_deps() -> ScanOptions {
    ScanOptions { dependencies: false, ..Default::default() }
}

// ---------------------------------------------------------------- A1: все ветки и теги

#[test]
fn a1_secret_only_on_other_branch_or_tag_is_found() {
    let dir = TempDir::new("rg-branches").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    commit(&repo, &[("README.md", Some("# app\n"))], "init");
    let main = repo.head().unwrap().name().unwrap().to_string();

    // ветка feature с секретом, потом назад на main
    let head = repo.head().unwrap().peel_to_commit().unwrap();
    repo.branch("feature", &head, false).unwrap();
    repo.set_head("refs/heads/feature").unwrap();
    commit(&repo, &[("feat.py", Some(&format!("TOKEN='{}'\n", gh(11))))], "feature");
    repo.set_head(&main).unwrap();
    repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force().remove_untracked(true))).unwrap();
    let _ = std::fs::remove_file(dir.path().join("feat.py"));

    // секрет удалён из main, но остался под тегом v1
    let tagged = commit(&repo, &[("tagged.txt", Some(&format!("token={}\n", gh(12))))], "tag me");
    repo.tag_lightweight("v1", &repo.find_object(tagged, None).unwrap(), false).unwrap();
    commit(&repo, &[("tagged.txt", None)], "untag");

    let r = scan(dir.path(), no_deps(), "");
    let feat = r.findings.iter().find(|f| f.file == "feat.py").expect("секрет из другой ветки");
    assert_eq!(feat.location, Location::HistoryOnly);
    assert_eq!(feat.reachable_from, vec!["refs/heads/feature".to_string()]);
    let tag = r.findings.iter().find(|f| f.file == "tagged.txt").expect("секрет под тегом");
    assert!(tag.reachable_from.contains(&"refs/tags/v1".to_string()), "{:?}", tag.reachable_from);
    assert!(tag.reachable_from.contains(&main), "{:?}", tag.reachable_from);
    // HTML показывает, где искать
    assert!(report::to_html(&r, Lang::Ru).contains("есть в: feature"));
}

// ---------------------------------------------------------------- A2: переименование

#[test]
fn a2_renamed_file_is_one_finding_with_previous_path() {
    let dir = TempDir::new("rg-rename").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let text = format!("token: {}\n", gh(21));
    commit(&repo, &[("cfg/a.yml", Some(&text))], "cfg");
    commit(&repo, &[("cfg/a.yml", None), ("cfg/b.yml", Some(&text))], "rename");
    let r = scan(dir.path(), no_deps(), "");
    let gh: Vec<_> = r.findings.iter().filter(|f| f.rule_id == "github-pat").collect();
    assert_eq!(gh.len(), 1, "{:#?}", r.findings);
    assert_eq!(gh[0].file, "cfg/b.yml");
    assert_eq!(gh[0].location, Location::Current);
    assert_eq!(gh[0].previous_paths, vec!["cfg/a.yml".to_string()]);
    assert_eq!(gh[0].commit.as_ref().unwrap().summary, "cfg", "коммит, где секрет появился");
}

#[test]
fn a2_same_secret_in_two_current_files_is_one_finding_with_both_places() {
    let dir = TempDir::new("rg-copies").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let text = format!("token={}\n", gh(22));
    commit(&repo, &[("a.txt", Some(&text)), ("b.txt", Some(&text))], "two copies");
    let r = scan(dir.path(), no_deps(), "");
    let gh: Vec<_> = r.findings.iter().filter(|f| f.rule_id == "github-pat").collect();
    assert_eq!(gh.len(), 1, "одно значение — одна находка");
    let mut places = vec![format!("{}:{}", gh[0].file, gh[0].line)];
    places.extend(gh[0].other_locations.iter().cloned());
    places.sort();
    assert_eq!(places, ["a.txt:1", "b.txt:1"]);
    // но действие «отозвать» одно
    assert_eq!(r.summary.actions.iter().filter(|a| a.text.contains("Отозвать")).count(), 1);
}

// ---------------------------------------------------------------- A3: плейсхолдеры

#[test]
fn a3_documentation_placeholders_are_not_secrets() {
    let dir = TempDir::new("rg-docs").unwrap();
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    std::fs::write(
        dir.path().join("docs/api.md"),
        "Authorization: Bearer <token>\n\n`curl -H 'Authorization: Bearer YOUR_TOKEN' https://api.example.com`\n\
         curl -H \"X-Api-Key: xxxxxxxxxxxxxxxx\" https://api.example.com\n\
         curl -H 'Authorization: Bearer {{access_token}}' https://api.example.com\n",
    )
    .unwrap();
    let r = scan(dir.path(), no_deps(), "");
    assert!(r.findings.is_empty(), "{:#?}", r.findings);
}

#[test]
fn a3_placeholder_filter() {
    for p in ["<token>", "YOUR_TOKEN", "your_api_key", "xxxxxxxx", "********", "my-example-key", "changeme",
        "$API_KEY", "${API_KEY}", "{{token}}", "%TOKEN%", "process.env.TOKEN"] {
        assert!(is_placeholder(p), "{p}");
    }
    for real in [&gh(31)[..], concat!("sk_", "live_4eC39HqLyjWDarjtT1zdp7dc"), "a8f5f167f44f4964e6c998dee827110c"] {
        assert!(!is_placeholder(real), "{real}");
    }
}

// ---------------------------------------------------------------- A4: тестовые данные

#[test]
fn a4_test_fixtures_are_low_and_grouped_but_cloud_keys_stay_medium() {
    let dir = TempDir::new("rg-tests").unwrap();
    std::fs::create_dir_all(dir.path().join("test/fixtures")).unwrap();
    std::fs::create_dir_all(dir.path().join("tests")).unwrap();
    std::fs::write(dir.path().join("test/fixtures/auth.test.ts"), format!("const fake = '{}';\n", gh(41))).unwrap();
    std::fs::write(dir.path().join("tests/conftest.py"), concat!("AWS_KEY = 'AK", "IAZ7Q2M4N6P3R5T7V2'\n")).unwrap();
    let r = scan(dir.path(), no_deps(), "");
    let fake = r.findings.iter().find(|f| f.file.ends_with("auth.test.ts")).expect("тестовый токен виден");
    assert_eq!((fake.context.as_str(), fake.severity), ("test", Severity::Low));
    let aws = r.findings.iter().find(|f| f.file.ends_with("conftest.py")).expect("ключ AWS в тестах");
    assert_eq!(aws.severity, Severity::Medium);
    // только тестовые данные — не хуже B, и в итоге они не считаются утечками
    assert_eq!(r.grade, 'B');
    assert!(r.summary.verdict.starts_with("Утечек, ошибок настройки и известных уязвимостей не найдено"), "{}", r.summary.verdict);
    assert!(r.summary.verdict.contains("В тестах, примерах и документации ещё 2"), "{}", r.summary.verdict);
    let html = report::to_html(&r, Lang::Ru);
    assert!(html.contains("В тестах, примерах и документации, скорее всего фейковые (2)"));
}

// ---------------------------------------------------------------- A5: нет lock-файла

/// OSV-заглушка: lodash 4.17.20 уязвим, всё остальное чисто.
fn fake_osv() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    return;
                }
                let mut content_length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).unwrap();
                let body = String::from_utf8_lossy(&body);
                let response = if request_line.starts_with("POST /v1/querybatch") {
                    let q: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let results: Vec<serde_json::Value> = q["queries"].as_array().unwrap().iter().map(|q| {
                        if q["package"]["name"] == "lodash" && q["version"] == "4.17.20" {
                            serde_json::json!({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}]})
                        } else {
                            serde_json::json!({})
                        }
                    }).collect();
                    serde_json::json!({ "results": results }).to_string()
                } else if request_line.contains("/v1/vulns/GHSA-35jh-r3h4-6jhm") {
                    serde_json::json!({
                        "id": "GHSA-35jh-r3h4-6jhm", "summary": "Command Injection in lodash",
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
                        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-77"]}
                    }).to_string()
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                };
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(), response);
            });
        }
    });
    format!("http://{addr}")
}

#[test]
fn a5_package_json_without_lockfile_is_checked_and_warned() {
    let dir = TempDir::new("rg-nolock").unwrap();
    std::fs::create_dir_all(dir.path().join("node-nolock")).unwrap();
    std::fs::write(dir.path().join("node-nolock/package.json"),
        r#"{"name":"a","dependencies":{"express":"4.16.0","lodash":"^4.17.20","local":"file:../x"},"devDependencies":{"mocha":"5.0.0"}}"#).unwrap();
    // пустой package.json без зависимостей не должен давать предупреждение
    std::fs::create_dir_all(dir.path().join("tools")).unwrap();
    std::fs::write(dir.path().join("tools/package.json"), r#"{"name":"tools","private":true}"#).unwrap();
    let r = scan(dir.path(), ScanOptions { history: false, ..Default::default() }, &fake_osv());
    assert_eq!(r.stats.packages_checked, 3, "express, lodash, mocha");
    let lodash = r.vulnerabilities.iter().find(|v| v.package == "lodash").expect("lodash по минимальной версии диапазона");
    assert_eq!(lodash.confidence, "approximate");
    assert_eq!(lodash.scope, DependencyScope::Runtime);
    let warnings: Vec<_> = r.warnings.iter().filter(|w| w.kind == "dependencyCoverage").collect();
    assert_eq!(warnings.len(), 1, "{:?}", r.warnings);
    assert!(warnings[0].ru.starts_with("В папке node-nolock/ нет lock-файла") && warnings[0].ru.contains("1 пакет с нестандартной версией"), "{}", warnings[0].ru);
    assert_ne!(r.grade, 'A');
}

#[test]
fn a5_clean_project_without_lockfile_is_at_most_b() {
    let dir = TempDir::new("rg-nolock-clean").unwrap();
    std::fs::write(dir.path().join("package.json"), r#"{"dependencies":{"left-pad":"1.3.0"}}"#).unwrap();
    let r = scan(dir.path(), ScanOptions { history: false, ..Default::default() }, &fake_osv());
    assert!(r.vulnerabilities.is_empty());
    assert_eq!(r.grade, 'B');
    assert!(r.summary.verdict.contains("нет lock-файла"), "{}", r.summary.verdict);
}

#[test]
fn a5_lockfile_in_workspace_root_covers_nested_package_json() {
    let dir = TempDir::new("rg-workspace").unwrap();
    std::fs::create_dir_all(dir.path().join("packages/web")).unwrap();
    std::fs::write(dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0"}}}"#).unwrap();
    std::fs::write(dir.path().join("packages/web/package.json"), r#"{"dependencies":{"left-pad":"^1.3.0"}}"#).unwrap();
    let r = scan(dir.path(), ScanOptions { history: false, ..Default::default() }, &fake_osv());
    assert!(r.warnings.iter().all(|w| w.kind != "dependencyCoverage"), "{:?}", r.warnings);
    assert_eq!(r.grade, 'A');
}

#[test]
fn a5_npm_range_minimums() {
    assert_eq!(npm_minimum("4.16.0"), Some(("4.16.0".into(), false)));
    assert_eq!(npm_minimum("=4.16.0"), Some(("4.16.0".into(), false)));
    assert_eq!(npm_minimum("^4.17.4"), Some(("4.17.4".into(), true)));
    assert_eq!(npm_minimum("~1.2"), Some(("1.2.0".into(), true)));
    assert_eq!(npm_minimum("1.x"), Some(("1.0.0".into(), true)));
    assert_eq!(npm_minimum(">=2.0.0"), Some(("2.0.0".into(), true)));
    for unsupported in [">=1.0.0 <2.0.0", "^1.0.0 || ^2.0.0", "git+https://github.com/a/b.git", "file:../x", "latest"] {
        assert_eq!(npm_minimum(unsupported), None, "{unsupported}");
    }
}

#[test]
fn a5_requirements_without_pins_are_reported_as_unchecked() {
    let dir = TempDir::new("rg-req").unwrap();
    std::fs::write(dir.path().join("requirements.txt"), "-r base.txt\n--index-url https://pypi.org/simple\nflask==0.12.2\nrequests>=2.0\nrich\n").unwrap();
    let r = scan(dir.path(), ScanOptions { history: false, ..Default::default() }, &fake_osv());
    let w = r.warnings.iter().find(|w| w.kind == "dependencyCoverage").expect("предупреждение о непроверенных");
    assert!(w.ru.contains("2 зависимости без точной версии"), "{}", w.ru);
}

// ---------------------------------------------------------------- A6: dev в Python

#[test]
fn a6_poetry_and_requirements_dev_scopes() {
    let lock = "[[package]]\nname = \"jinja2\"\nversion = \"2.10\"\ncategory = \"main\"\noptional = false\n\n\
                [[package]]\nname = \"pytest\"\nversion = \"3.0.0\"\ncategory = \"dev\"\noptional = false\n\n\
                [[package]]\nname = \"black\"\nversion = \"22.1.0\"\ngroups = [\"dev\"]\n";
    let scopes: Vec<_> = parse("poetry.lock", lock).into_iter().map(|p| (p.name, p.scope)).collect();
    assert!(scopes.contains(&("pytest".into(), DependencyScope::Dev)), "{scopes:?}");
    assert!(scopes.contains(&("black".into(), DependencyScope::Dev)), "{scopes:?}");
    assert!(!scopes.contains(&("jinja2".into(), DependencyScope::Dev)), "{scopes:?}");

    // Poetry 1.2+: в lock-файле групп нет, они в pyproject.toml рядом
    let lock = "[[package]]\nname = \"flask\"\nversion = \"0.12.2\"\n\n[[package]]\nname = \"mypy\"\nversion = \"0.900\"\n";
    let project = "[tool.poetry.dependencies]\npython = \"^3.10\"\nflask = \"0.12.2\"\n\n[tool.poetry.group.dev.dependencies]\nmypy = \"0.900\"\n";
    let manifests = vec![
        Manifest { path: "app/poetry.lock".into(), content: lock.into() },
        Manifest { path: "app/pyproject.toml".into(), content: project.into() },
    ];
    let packages = repoguard_core::deps::collect_packages(&manifests);
    let scope = |name: &str| packages.keys().find(|p| p.name == name).unwrap().scope;
    assert_eq!(scope("flask"), DependencyScope::Runtime);
    assert_eq!(scope("mypy"), DependencyScope::Dev);

    for file in ["requirements-dev.txt", "dev-requirements.txt", "requirements/dev.txt"] {
        let p = parse(file, "pytest==3.0.0\n");
        assert_eq!(p[0].scope, DependencyScope::Dev, "{file}");
    }
}

// ---------------------------------------------------------------- A7: новые форматы ключей

#[test]
fn a7_new_key_formats_get_precise_rules() {
    let openai = format!("sk-proj-{}T3BlbkFJ{}", rnd(71, 74, ALNUM), rnd(72, 74, ALNUM));
    let heroku = format!("HRKU-AA{}", rnd(73, 58, ALNUM));
    let discord = format!("M{}.{}.{}", rnd(74, 25, ALNUM), rnd(75, 6, ALNUM), rnd(76, 38, ALNUM));
    let cases = [
        ("openai.py", format!("OPENAI_API_KEY = '{openai}'\n"), "openai-api-key", Severity::Critical),
        ("heroku.sh", format!("export HEROKU_API_KEY={heroku}\n"), "heroku-api-key-v2", Severity::Critical),
        ("bot.py", format!("client.run('{discord}')\n"), "discord-bot-token", Severity::High),
    ];
    for (file, text, rule, severity) in cases {
        let found = DETECTOR.scan_text(file, &text);
        let f = found.iter().find(|f| f.rule_id == rule).unwrap_or_else(|| panic!("{rule}: {found:#?}"));
        assert_eq!(f.severity, severity, "{rule}");
        assert!(found.iter().all(|x| !x.rule_id.starts_with("generic")), "{rule}: generic-дубль {found:#?}");
    }
    // версия приложения с тремя точками — не токен Discord
    assert!(DETECTOR.scan_text("a.txt", "build MTAxMjM0NTY3ODkwMTIzNDU2.Gh3k9x.v2.1.0\n").iter().all(|f| f.rule_id != "discord-bot-token"));
}

// ---------------------------------------------------------------- A8: токен внутри curl-заголовка

#[test]
fn a8_known_token_inside_curl_header_uses_provider_rule() {
    let text = format!("curl -H \"Authorization: Bearer {}\" https://api.github.com/user\n", gh(81));
    let found = DETECTOR.scan_text("deploy.sh", &text);
    assert_eq!(found.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>(), ["github-pat"], "{found:#?}");
}

// ---------------------------------------------------------------- Итог

#[test]
fn summary_orders_current_then_history_then_dependencies() {
    let dir = TempDir::new("rg-summary").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    commit(&repo, &[("old.js", Some(&format!("const t = '{}';\n", gh(91))))], "old token");
    commit(&repo, &[("old.js", None)], "remove");
    commit(&repo, &[
        ("cfg.js", Some(&format!("const t = '{}';\n", gh(92)))),
        ("package-lock.json", Some(r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20"}}}"#)),
    ], "current");
    let r = scan(dir.path(), ScanOptions::default(), &fake_osv());
    let a = &r.summary.actions;
    assert_eq!(a.len(), 3, "{a:#?}");
    // Одинаковый уровень: секрет в текущем коде важнее того, что остался только в истории
    assert!(a[0].text.contains("cfg.js"), "{}", a[0].text);
    assert!(a[1].text.contains("old.js") && a[1].text.contains("истории"), "{}", a[1].text);
    assert_eq!(a[2].command, "npm i lodash@4.17.21");
    assert!(a[2].text.starts_with("Обновить lodash 4.17.20 → 4.17.21"), "{}", a[2].text);
    assert!(!a[2].text.contains("мажорное"));
    assert_eq!(r.summary.verdict, "Найдено: 2 секрета в git (из них 1 только в истории), 1 пакет с критичными или высокими уязвимостями.");
    assert!(r.summary.verdict_en.starts_with("Found: 2 secrets in git"));
    // тип проблемы по CWE из OSV
    assert_eq!(r.vulnerabilities[0].issue_types[0].label, "выполнение кода");

    // HTML: Итог идёт первым, «Похоже на секрет» больше нет
    let html = report::to_html(&r, Lang::Ru);
    let pos = |s: &str| html.find(s).unwrap_or_else(|| panic!("нет «{s}»"));
    assert!(pos("Итог") < pos("Утечки в git") && pos("Утечки в git") < pos("Уязвимые зависимости"));
    assert!(!html.contains("Похоже на секрет"));
    assert!(html.contains("npm i lodash@4.17.21"));
}

#[test]
fn summary_is_limited_to_five_actions() {
    let dir = TempDir::new("rg-summary-limit").unwrap();
    for i in 0..7u64 {
        std::fs::write(dir.path().join(format!("f{i}.txt")), format!("token={}\n", gh(100 + i))).unwrap();
    }
    let r = scan(dir.path(), no_deps(), "");
    assert_eq!(r.summary.actions.len(), 5);
}

#[test]
fn clean_repository_says_so_in_one_line() {
    let dir = TempDir::new("rg-clean").unwrap();
    std::fs::write(dir.path().join("main.rs"), "fn main() {}\n").unwrap();
    let r = scan(dir.path(), no_deps(), "");
    assert_eq!(r.summary.verdict, "Утечек, ошибок настройки и известных уязвимостей не найдено.");
    assert!(r.summary.actions.is_empty());
}

#[test]
fn upgrade_commands_and_major_warnings() {
    assert!(is_major_upgrade("2.2.0", "4.2.17"));
    assert!(is_major_upgrade("0.12.2", "3.0.0"));
    assert!(!is_major_upgrade("4.17.20", "4.17.21"));
    assert!(!is_major_upgrade("v1.2.0", "1.3.0"));
    assert_eq!(upgrade_command("PyPI", "django", "4.2.17").unwrap(), "pip install \"django>=4.2.17\"");
    assert_eq!(upgrade_command("Go", "golang.org/x/text", "0.3.8").unwrap(), "go get golang.org/x/text@v0.3.8");
    assert_eq!(upgrade_command("Packagist", "guzzlehttp/guzzle", "7.4.5").unwrap(), "composer require guzzlehttp/guzzle:^7.4.5");
    assert_eq!(upgrade_command("crates.io", "smallvec", "1.6.1").unwrap(), "cargo update -p smallvec --precise 1.6.1");
    assert_eq!(upgrade_command("npm", "--prefix=/", "1.0.0"), None, "опасный аргумент");
    assert_eq!(upgrade_command("npm", "x", "1.0.0; rm -rf ~"), None);
}
