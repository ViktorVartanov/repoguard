//! Сквозные тесты: настоящий git-репозиторий (создаём в тесте), история коммитов,
//! зависимости через поддельный сервер OSV, игнор-лист, отмена, отчёты.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::LazyLock;

use repoguard_core::model::Location;
use repoguard_core::report::{self, Lang};
use repoguard_core::source::TempDir;
use repoguard_core::{
    run_scan, Cancelled, Detector, Progress, ProgressEvent, RuleSet, ScanOptions, ScanRequest, Severity, Silent, Target,
};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

fn fake_github_token(seed: u64) -> String {
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".chars().collect();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let body: String = (0..36)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            alphabet[(x % alphabet.len() as u64) as usize]
        })
        .collect();
    format!("ghp_{body}")
}

/// Записать файлы и закоммитить.
fn commit(repo: &git2::Repository, files: &[(&str, Option<&str>)], message: &str) {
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
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parents).unwrap();
}

fn request<'a>(target: Target, options: ScanOptions, ignored: &'a HashSet<String>, osv: &'a str) -> ScanRequest<'a> {
    ScanRequest { target, options, token: None, ignored, osv_base_url: osv }
}

fn no_deps() -> ScanOptions {
    ScanOptions { dependencies: false, ..Default::default() }
}

#[test]
fn ignored_local_secrets_do_not_affect_grade_or_sarif() {
    let dir = TempDir::new("rg-local").unwrap();
    let _repo = git2::Repository::init(dir.path()).unwrap();
    std::fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
    let token = fake_github_token(41);
    std::fs::write(dir.path().join(".env"), format!("TOKEN={token}\n")).unwrap();
    for history in [false, true] {
        let ignored = HashSet::new();
        let opts = ScanOptions { history, ..no_deps() };
        let r = run_scan(&request(Target::Folder(dir.path().into()), opts, &ignored, ""), &DETECTOR, &Silent).unwrap();
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(r.grade, 'A');
        assert!(!r.local_secrets.is_empty());
        assert!(r.local_secrets.iter().all(|f| f.git_status == repoguard_core::model::GitStatus::Ignored));
        assert!(r.local_secrets.iter().all(|f| f.rule_id != "repoguard-env-file"));
        let sarif: serde_json::Value = serde_json::from_str(&report::to_sarif(&r)).unwrap();
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 0);
        assert!(report::to_html(&r, Lang::Ru).contains("Локальные секреты вне git"));
        for text in [report::to_json(&r), report::to_html(&r, Lang::Ru), report::to_sarif(&r)] {
            assert!(!text.contains(&token));
        }
    }
}

#[test]
fn untracked_is_downgraded_but_index_head_and_history_are_not() {
    use repoguard_core::model::GitStatus;
    let dir = TempDir::new("rg-status").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let text = format!("TOKEN={}\n", fake_github_token(42));
    std::fs::write(dir.path().join(".env"), &text).unwrap();
    let ignored = HashSet::new();
    let scan = || run_scan(&request(Target::Folder(dir.path().into()),
        ScanOptions { history: false, ..no_deps() }, &ignored, ""), &DETECTOR, &Silent).unwrap();
    let r = scan();
    let token = r.findings.iter().find(|f| f.rule_id == "github-pat").unwrap();
    assert_eq!(token.git_status, GitStatus::Untracked);
    assert_eq!(token.severity, Severity::High);
    assert!(token.advice.contains(".gitignore"));
    assert!(r.local_secrets.is_empty());
    let mut index = repo.index().unwrap();
    index.add_path(Path::new(".env")).unwrap();
    index.write().unwrap();
    let r = scan();
    assert!(r.findings.iter().all(|f| f.git_status == GitStatus::Tracked));
    assert_eq!(r.findings.iter().find(|f| f.rule_id == "github-pat").unwrap().severity, Severity::Critical);
    commit(&repo, &[(".env", Some(&text)), (".gitignore", Some(".env\n"))], "tracked ignored env");
    assert!(scan().findings.iter().all(|f| f.git_status == GitStatus::Tracked));
    commit(&repo, &[(".env", None)], "remove env");
    std::fs::write(dir.path().join(".env"), &text).unwrap();
    let r = scan();
    assert!(r.local_secrets.is_empty());
    assert!(r.findings.iter().all(|f| f.git_status == GitStatus::Tracked));
    assert_eq!(r.grade, 'F');
}

#[test]
fn subfolder_uses_parent_ignore_and_limits_history_to_its_scope() {
    let dir = TempDir::new("rg-subfolder").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let text = format!("TOKEN={}\n", fake_github_token(43));
    commit(&repo, &[("outside.txt", Some(&text)), ("apps/api/config.txt", Some(&text)),
        (".gitignore", Some(".env\n"))], "init");
    let root = dir.path().join("apps/api");
    std::fs::write(root.join(".env"), &text).unwrap();
    let ignored = HashSet::new();
    let r = run_scan(&request(Target::Folder(root), no_deps(), &ignored, ""), &DETECTOR, &Silent).unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].file, "config.txt");
    assert!(r.findings[0].commit.is_some());
    assert_eq!(r.local_secrets[0].file, ".env");
}

#[test]
fn history_finds_removed_secret_and_attributes_commit() {
    let dir = TempDir::new("rg-test").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let removed = fake_github_token(1);
    let kept = fake_github_token(2);

    commit(&repo, &[("README.md", Some("# app\n"))], "init");
    commit(&repo, &[("src/config.js", Some(&format!("const a = 1;\nconst t = \"{removed}\";\n")))], "add token");
    commit(&repo, &[("src/config.js", Some("const a = 1;\nconst t = process.env.TOKEN;\n"))], "move token to env");
    commit(&repo, &[("deploy.sh", Some(&format!("#!/bin/sh\n\n\nexport GH={kept}\n")))], "deploy script");
    commit(&repo, &[(".env", Some("DEBUG=1\n"))], "env file");
    commit(&repo, &[(".env", None)], "remove env");

    let ignored = HashSet::new();
    let report = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &ignored, ""), &DETECTOR, &Silent).unwrap();

    assert_eq!(report.stats.commits_scanned, 6);
    let gh: Vec<_> = report.findings.iter().filter(|f| f.rule_id == "github-pat").collect();
    assert_eq!(gh.len(), 2, "{:#?}", report.findings);

    let current = gh.iter().find(|f| f.location == Location::Current).expect("текущий токен");
    assert_eq!((current.file.as_str(), current.line), ("deploy.sh", 4));
    assert_eq!(current.commit.as_ref().unwrap().summary, "deploy script");

    let old = gh.iter().find(|f| f.location == Location::HistoryOnly).expect("удалённый токен");
    assert_eq!((old.file.as_str(), old.line), ("src/config.js", 2));
    assert_eq!(old.commit.as_ref().unwrap().summary, "add token");
    assert_eq!(old.commit.as_ref().unwrap().author, "Test Author");

    // .env был закоммичен и удалён — всё равно утечка в истории
    let env = report.findings.iter().find(|f| f.rule_id == "repoguard-env-file").expect(".env в истории");
    assert_eq!(env.location, Location::HistoryOnly);

    // Полного секрета нет нигде в отчёте
    let json = report::to_json(&report);
    assert!(!json.contains(&removed[4..]) && !json.contains(&kept[4..]), "секрет утёк в отчёт");
    for (fmt, text) in [("sarif", report::to_sarif(&report)), ("html", report::to_html(&report, Lang::Ru))] {
        assert!(!text.contains(&removed[4..]) && !text.contains(&kept[4..]), "секрет утёк в {fmt}");
    }
    assert_eq!(report.grade, 'F');
}

#[test]
fn history_disabled_and_non_git_folder() {
    let dir = TempDir::new("rg-test").unwrap();
    std::fs::write(dir.path().join("a.txt"), format!("token={}", fake_github_token(3))).unwrap();
    let ignored = HashSet::new();
    let report = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &ignored, ""), &DETECTOR, &Silent).unwrap();
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.stats.commits_scanned, 0);
    assert!(report.warnings.iter().any(|w| w.kind == "notGit"));

    let opts = ScanOptions { history: false, dependencies: false, ..Default::default() };
    let report = run_scan(&request(Target::Folder(dir.path().into()), opts, &ignored, ""), &DETECTOR, &Silent).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn ignore_list_hides_findings() {
    let dir = TempDir::new("rg-test").unwrap();
    std::fs::write(dir.path().join("a.txt"), format!("token={}", fake_github_token(4))).unwrap();
    let empty = HashSet::new();
    let first = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &empty, ""), &DETECTOR, &Silent).unwrap();
    let ignored: HashSet<String> = first.findings.iter().map(|f| f.fingerprint.clone()).collect();
    let second = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &ignored, ""), &DETECTOR, &Silent).unwrap();
    assert!(second.findings.is_empty());
    assert_eq!(second.stats.ignored_findings, 1);
    assert_eq!(second.grade, 'A');
}

#[test]
fn missing_folder_is_a_clear_error() {
    let ignored = HashSet::new();
    let err = run_scan(&request(Target::Folder("/no/such/dir".into()), no_deps(), &ignored, ""), &DETECTOR, &Silent)
        .unwrap_err();
    assert!(err.to_string().contains("Папка не найдена"), "{err}");
}

struct CancelAfterFirstChunk {
    events: AtomicUsize,
    cancelled: AtomicBool,
}

impl Progress for CancelAfterFirstChunk {
    fn event(&self, e: ProgressEvent) {
        if let ProgressEvent::Files { done, .. } = e {
            if done > 0 {
                self.cancelled.store(true, Ordering::Relaxed);
            }
        }
        self.events.fetch_add(1, Ordering::Relaxed);
    }
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

#[test]
fn cancel_stops_scan() {
    let dir = TempDir::new("rg-test").unwrap();
    for i in 0..1200 {
        std::fs::write(dir.path().join(format!("f{i}.txt")), "hello").unwrap();
    }
    let progress = CancelAfterFirstChunk { events: AtomicUsize::new(0), cancelled: AtomicBool::new(false) };
    let ignored = HashSet::new();
    let err = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &ignored, ""), &DETECTOR, &progress)
        .unwrap_err();
    assert!(err.downcast_ref::<Cancelled>().is_some(), "{err}");
}

/// Мини-сервер вместо api.osv.dev: отвечает на querybatch и /v1/vulns/{id}.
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
                    let results: Vec<serde_json::Value> = q["queries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|q| {
                            let name = q["package"]["name"].as_str().unwrap();
                            let version = q["version"].as_str().unwrap();
                            if name == "lodash" && version == "4.17.20" {
                                serde_json::json!({"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}, {"id": "CVE-2021-23337"}]})
                            } else {
                                serde_json::json!({})
                            }
                        })
                        .collect();
                    serde_json::json!({ "results": results }).to_string()
                } else if request_line.contains("/v1/vulns/GHSA-35jh-r3h4-6jhm") {
                    serde_json::json!({
                        "id": "GHSA-35jh-r3h4-6jhm", "summary": "Command Injection in lodash",
                        "aliases": ["CVE-2021-23337"],
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
                        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                        "database_specific": {"severity": "HIGH"}
                    })
                    .to_string()
                } else if request_line.contains("/v1/vulns/CVE-2021-23337") {
                    serde_json::json!({"id": "CVE-2021-23337", "aliases": ["GHSA-35jh-r3h4-6jhm"], "summary": "dup"}).to_string()
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                );
            });
        }
    });
    format!("http://{addr}")
}

#[test]
fn dependencies_are_checked_and_deduplicated() {
    let dir = TempDir::new("rg-test").unwrap();
    std::fs::write(
        dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/lodash":{"version":"4.17.20"},"node_modules/left-pad":{"version":"1.3.0"}}}"#,
    )
    .unwrap();
    let osv = fake_osv();
    let ignored = HashSet::new();
    let opts = ScanOptions { history: false, ..Default::default() };
    let report = run_scan(&request(Target::Folder(dir.path().into()), opts, &ignored, &osv), &DETECTOR, &Silent).unwrap();

    assert_eq!(report.stats.packages_checked, 2);
    assert_eq!(report.vulnerabilities.len(), 1, "GHSA и CVE — одна уязвимость: {:#?}", report.vulnerabilities);
    let v = &report.vulnerabilities[0];
    assert_eq!((v.package.as_str(), v.version.as_str(), v.id.as_str()), ("lodash", "4.17.20", "GHSA-35jh-r3h4-6jhm"));
    assert_eq!(v.severity, Severity::High);
    assert_eq!(v.fixed_in.as_deref(), Some("4.17.21"));
    assert_eq!(v.cvss, Some(7.2));
    assert_eq!(v.file, "package-lock.json");
    // lock-файл не должен давать ложных «секретов»
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.grade, 'C');
}

#[test]
fn dev_scope_survives_osv_and_all_report_formats() {
    let dir = TempDir::new("rg-dev").unwrap();
    std::fs::write(dir.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20","dev":true}}}"#).unwrap();
    let ignored = HashSet::new();
    let opts = ScanOptions { history: false, ..Default::default() };
    let r = run_scan(&request(Target::Folder(dir.path().into()), opts, &ignored, &fake_osv()), &DETECTOR, &Silent).unwrap();
    assert_eq!(r.grade, 'B');
    assert_eq!(r.vulnerabilities[0].scope, repoguard_core::model::DependencyScope::Dev);
    assert_eq!(r.vulnerabilities[0].advisories.len(), 1);
    let json: serde_json::Value = serde_json::from_str(&report::to_json(&r)).unwrap();
    assert_eq!(json["schemaVersion"], 2);
    assert_eq!(json["vulnerabilities"][0]["scope"], "dev");
    let sarif: serde_json::Value = serde_json::from_str(&report::to_sarif(&r)).unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["properties"]["scope"], "dev");
    // Раунд 2: dev-пакеты — отдельный раздел, одна строка на пакет
    assert!(report::to_html(&r, Lang::Ru).contains("Зависимости для сборки и тестов"));
    assert!(report::to_html(&r, Lang::En).contains("Build and test dependencies"));
    assert!(report::to_html(&r, Lang::Ru).contains("Предупреждений: 1"));
}

#[test]
fn unreachable_osv_is_a_warning_not_a_failure() {
    let dir = TempDir::new("rg-test").unwrap();
    std::fs::write(dir.path().join("requirements.txt"), "django==2.2.0\n").unwrap();
    let ignored = HashSet::new();
    let opts = ScanOptions { history: false, ..Default::default() };
    // порт 9 (discard) — соединение будет отклонено
    let report =
        run_scan(&request(Target::Folder(dir.path().into()), opts, &ignored, "http://127.0.0.1:9"), &DETECTOR, &Silent)
            .unwrap();
    assert!(report.warnings.iter().any(|w| w.kind == "deps"), "{:?}", report.warnings);
}

#[test]
fn reports_render_without_findings() {
    let dir = TempDir::new("rg-test").unwrap();
    std::fs::write(dir.path().join("main.rs"), "fn main() {}\n").unwrap();
    let ignored = HashSet::new();
    let report = run_scan(&request(Target::Folder(dir.path().into()), no_deps(), &ignored, ""), &DETECTOR, &Silent).unwrap();
    assert_eq!(report.grade, 'A');
    let html = report::to_html(&report, Lang::En);
    assert!(html.contains("No secrets found"));
    let sarif: serde_json::Value = serde_json::from_str(&report::to_sarif(&report)).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let back: repoguard_core::ScanReport = serde_json::from_str(&report::to_json(&report)).unwrap();
    assert_eq!(back.id, report.id);
    let mut legacy = serde_json::to_value(&report).unwrap();
    legacy.as_object_mut().unwrap().remove("schemaVersion");
    legacy.as_object_mut().unwrap().remove("localSecrets");
    let back: repoguard_core::ScanReport = serde_json::from_value(legacy).unwrap();
    assert_eq!(back.schema_version, 1);
    assert!(back.local_secrets.is_empty());
}

struct CancelNow;
impl Progress for CancelNow {
    fn event(&self, _e: ProgressEvent) {}
    fn is_cancelled(&self) -> bool {
        true
    }
}

fn local_remote(path: &Path) -> repoguard_core::source::RemoteRepo {
    repoguard_core::source::RemoteRepo {
        clone_url: path.to_string_lossy().to_string(),
        display_name: "local/test".into(),
        web_url: Some("https://github.com/local/test".into()),
        branch: None,
    }
}

#[test]
fn remote_scan_clones_and_cleans_up() {
    let dir = TempDir::new("rg-origin").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let token = fake_github_token(9);
    commit(&repo, &[("app.py", Some(&format!("TOKEN = '{token}'\n")))], "add");
    commit(&repo, &[("app.py", Some("TOKEN = os.environ['TOKEN']\n"))], "fix");

    let ignored = HashSet::new();
    let report = run_scan(
        &request(Target::Remote(local_remote(dir.path())), no_deps(), &ignored, ""),
        &DETECTOR,
        &Silent,
    )
    .unwrap();
    assert_eq!(report.stats.commits_scanned, 2);
    let f = report.findings.iter().find(|f| f.rule_id == "github-pat").expect("токен из истории");
    assert_eq!(f.location, Location::HistoryOnly);
    let link = f.web_link.as_deref().unwrap();
    assert!(link.starts_with("https://github.com/local/test/blob/") && link.ends_with("/app.py#L1"), "{link}");

    // временные папки клона удалены
    let leftovers = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.starts_with(&format!("repoguard-{}-", std::process::id()))
        })
        .count();
    assert_eq!(leftovers, 0, "временная папка клона не удалена");
}

#[test]
fn cancel_during_clone_returns_immediately() {
    let dir = TempDir::new("rg-origin").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    commit(&repo, &[("a.txt", Some("x"))], "init");
    let started = std::time::Instant::now();
    let Err(err) = repoguard_core::source::clone_to_temp(
        &local_remote(dir.path()),
        &repoguard_core::source::CloneOptions::default(),
        &CancelNow,
    ) else {
        panic!("ожидали отмену");
    };
    assert!(err.downcast_ref::<Cancelled>().is_some(), "{err}");
    assert!(started.elapsed().as_millis() < 1000);
}
