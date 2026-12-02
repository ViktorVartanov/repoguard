//! Бенчмарки обнаружения на открытых репозиториях с зафиксированными коммитами.
//! Учебные репозитории с фейковыми секретами (что должно находиться) и обычные проекты
//! без секретов (сколько ложных срабатываний). Печатает сводную таблицу.
//!
//! cargo test -p repoguard-core --test benchmarks -- --ignored --nocapture
//! Один репозиторий: RG_BENCH=flask cargo test ... (имя из таблицы ниже)

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use repoguard_core::model::Finding;
use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanReport, ScanRequest, Silent, Target};

struct Repo {
    name: &'static str,
    url: &'static str,
    commit: &'static str,
    /// Проверять историю git и зависимости (обычные проекты — как пользователь)
    full: bool,
}

const REPOS: &[Repo] = &[
    Repo { name: "leaky-repo", url: "https://github.com/Plazmaz/leaky-repo.git", commit: "2e951359cac53addbee56437da3ffb546e3dfe24", full: false },
    Repo { name: "fake-leaks", url: "https://github.com/gitleaks/fake-leaks.git", commit: "49094f8a254b9ad51d88362af7c9d1d82af3ae54", full: false },
    Repo { name: "test_keys", url: "https://github.com/trufflesecurity/test_keys.git", commit: "0416560b1330d8ac42045813251d85c688717eaf", full: false },
    Repo { name: "bat", url: "https://github.com/sharkdp/bat.git", commit: "7b5debf2b91a54ffd950873abfd32b115ca03f10", full: true },
    Repo { name: "ripgrep", url: "https://github.com/BurntSushi/ripgrep.git", commit: "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f", full: true },
    Repo { name: "flask", url: "https://github.com/pallets/flask.git", commit: "49943b5a94413a530761350f04e896f76e8d620e", full: true },
    Repo { name: "express", url: "https://github.com/expressjs/express.git", commit: "43fca52d28a422c8be48fd489cbd4f2d6152bab6", full: true },
    // Учебные уязвимые приложения: оценка должна быть F
    Repo { name: "NodeGoat", url: "https://github.com/OWASP/NodeGoat.git", commit: "c5cb68a7084e4ae7dcc60e6a98768720a81841e8", full: true },
    Repo { name: "goof", url: "https://github.com/snyk/goof.git", commit: "add14ba59e98240d9e00a235dd7d42cd61ae9912", full: true },
    // Уязвимости в коде и инфраструктуре: только файлы, без истории и зависимостей
    Repo { name: "DVWA", url: "https://github.com/digininja/DVWA.git", commit: "502ac150ce37c20ca6e04cab7c5ca959f315f2d0", full: false },
    Repo { name: "dvna", url: "https://github.com/appsecco/dvna.git", commit: "9ba473add536f66ac9007966acb2a775dd31277a", full: false },
    Repo { name: "railsgoat", url: "https://github.com/OWASP/railsgoat.git", commit: "f5951f13089d85c979de09e7da3c8c0fb982f94a", full: false },
    Repo { name: "govwa", url: "https://github.com/0c34/govwa.git", commit: "4058f79f31eeb4a36d8f1e64bba1f0c899646e6f", full: false },
    Repo { name: "Vulnerable-Flask-App", url: "https://github.com/we45/Vulnerable-Flask-App.git", commit: "b6a4f97afd466e83e1f60781494252dec1c37039", full: false },
    Repo { name: "juice-shop", url: "https://github.com/juice-shop/juice-shop.git", commit: "bbcf269708853b5b0456566e66f812e9104117cc", full: false },
    Repo { name: "terragoat", url: "https://github.com/bridgecrewio/terragoat.git", commit: "729f8da62c6a85ce4af5ad3d123de97776d954c4", full: false },
    Repo { name: "github-actions-goat", url: "https://github.com/step-security/github-actions-goat.git", commit: "4da23c8602b4589bacdf7de77240113e02cdb884", full: false },
    // Чистые проекты: без уязвимостей уровня Medium и выше
    Repo { name: "fastapi", url: "https://github.com/tiangolo/fastapi.git", commit: "05e6df7e906c3decba377c37548019973f40bf15", full: false },
];

/// Учебные приложения, где проверяются только находки в коде и инфраструктуре (правило, файл, строка).
const KEEP_EXACT: &[(&str, &str, &str, usize)] = &[
    ("DVWA", "repoguard-sast-command-injection", "vulnerabilities/exec/source/low.php", 10),
    ("DVWA", "repoguard-sast-sql-injection", "vulnerabilities/sqli/source/low.php", 10),
    ("DVWA", "repoguard-sast-sql-injection", "vulnerabilities/sqli_blind/source/low.php", 11),
    ("DVWA", "repoguard-sast-code-injection", "vulnerabilities/view_help.php", 20),
    ("dvna", "repoguard-sast-command-injection", "core/appHandler.js", 39),
    ("dvna", "repoguard-sast-sql-injection", "core/appHandler.js", 10),
    ("dvna", "repoguard-sast-code-injection", "core/appHandler.js", 197),
    ("dvna", "repoguard-sast-deserialization", "core/appHandler.js", 218),
    ("dvna", "repoguard-sast-open-redirect", "core/appHandler.js", 188),
    ("dvna", "repoguard-sast-xxe", "core/appHandler.js", 235),
    ("railsgoat", "repoguard-sast-deserialization", "app/controllers/password_resets_controller.rb", 6),
    ("railsgoat", "repoguard-sast-sql-injection", "app/controllers/users_controller.rb", 29),
    ("railsgoat", "repoguard-sast-unsafe-reflection", "app/controllers/api/v1/mobile_controller.rb", 10),
    ("govwa", "repoguard-sast-sql-injection", "vulnerability/sqli/function.go", 41),
    ("govwa", "repoguard-sast-xss", "vulnerability/xss/xss.go", 58),
    ("Vulnerable-Flask-App", "repoguard-sast-sql-injection", "app/app.py", 261),
    ("Vulnerable-Flask-App", "repoguard-sast-jwt-no-verify", "app/app.py", 97),
    ("Vulnerable-Flask-App", "repoguard-sast-unsafe-yaml", "app/app.py", 329),
    ("juice-shop", "repoguard-sast-sql-injection", "routes/login.ts", 34),
    ("juice-shop", "repoguard-sast-sql-injection", "routes/search.ts", 23),
    ("juice-shop", "repoguard-sast-code-injection", "routes/userProfile.ts", 65),
    ("juice-shop", "repoguard-sast-nosql-injection", "routes/trackOrder.ts", 18),
    ("juice-shop", "repoguard-sast-ssrf", "routes/profileImageUrlUpload.ts", 24),
    ("juice-shop", "repoguard-sast-open-redirect", "routes/redirect.ts", 18),
    ("terragoat", "repoguard-tf-open-ingress", "terraform/aws/ec2.tf", 90),
    ("terragoat", "repoguard-tf-open-ingress", "terraform/gcp/networks.tf", 19),
    ("terragoat", "repoguard-tf-public-storage", "terraform/aws/db-app.tf", 22),
    ("terragoat", "repoguard-tf-unencrypted", "terraform/aws/neptune.tf", 9),
    ("terragoat", "aws-access-token", "terraform/aws/ec2.tf", 15),
    ("github-actions-goat", "repoguard-gha-pr-target-checkout", ".github/workflows/toc-tou.yml", 53),
];

/// Ложные срабатывания, найденные на этих проектах (правило, файл, строка): не должны вернуться.
const NEVER: &[(&str, &str, &str, usize)] = &[
    ("DVWA", "repoguard-sast-path-traversal", "vulnerabilities/api/src/HealthController.php", 46),
    ("dvna", "repoguard-sast-open-redirect", "core/appHandler.js", 227),
    ("juice-shop", "repoguard-sast-nosql-injection", "routes/address.ts", 18),
];

/// Учебное приложение без проверки зависимостей: обязательные находки на своих местах.
fn exact(r: &ScanReport, row: &mut Row) {
    for (repo, rule, file, line) in KEEP_EXACT.iter().filter(|k| k.0 == row.name) {
        if !r.findings.iter().any(|f| f.rule_id == *rule && f.file == *file && f.line == *line) {
            row.failures.push(format!("{repo}: не найдено {rule} {file}:{line}"));
        }
    }
    for (repo, rule, file, line) in NEVER.iter().filter(|k| k.0 == row.name) {
        if r.findings.iter().any(|f| f.rule_id == *rule && f.file == *file && f.line == *line) {
            row.failures.push(format!("{repo}: вернулось ложное {rule} {file}:{line}"));
        }
    }
    let code = r.findings.iter().filter(|f| is_code_issue(f)).count();
    let infra = r.findings.iter().filter(|f| f.kind == "config" && f.context.is_empty() && f.severity >= repoguard_core::Severity::Medium).count();
    let leaks = r.findings.iter().filter(|f| is_leak(f)).count();
    row.found = format!("{leaks} секретов, {code} в коде, {infra} настройки");
    for f in r.findings.iter().filter(|f| f.is_code() || f.kind == "config") {
        println!("  {}: {} {} {}:{} {:?} {}", row.name, f.kind, f.rule_id, f.file, f.line, f.severity, f.masked_secret);
    }
    if r.grade != 'F' {
        row.failures.push(format!("{}: оценка {}, нужно F", row.name, r.grade));
    }
}

/// Строка итоговой таблицы
struct Row {
    name: String,
    found: String,
    false_positives: usize,
    grade: char,
    seconds: f64,
    failures: Vec<String>,
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git").args(args).current_dir(dir).status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "git {args:?} не выполнился");
}

fn checkout(tmp: &Path, repo: &Repo) -> PathBuf {
    let dir = tmp.join(repo.name);
    git(tmp, &["-c", "core.longpaths=true", "clone", "--quiet", repo.url, repo.name]);
    git(&dir, &["-c", "advice.detachedHead=false", "checkout", "--quiet", repo.commit]);
    dir
}

fn scan(dir: &Path, full: bool) -> (ScanReport, f64) {
    let detector = Detector::new(RuleSet::builtin().unwrap());
    let ignored = HashSet::new();
    let options = ScanOptions { dependencies: full, history: full, ..Default::default() };
    let osv = if full { repoguard_core::deps::osv::DEFAULT_BASE_URL } else { "" };
    let req = ScanRequest { target: Target::Folder(dir.to_path_buf()), options, token: None, ignored: &ignored, osv_base_url: osv };
    let start = Instant::now();
    let report = run_scan(&req, &detector, &Silent).unwrap();
    let seconds = start.elapsed().as_secs_f64();
    // Значения секретов в отчёте только замаскированные
    assert!(!repoguard_core::report::to_json(&report).contains("\"secret\""), "в отчёте открытый секрет");
    (report, seconds)
}

fn all_findings(r: &ScanReport) -> impl Iterator<Item = &Finding> {
    r.findings.iter().chain(&r.local_secrets)
}

/// Файл → правила (учитываем и места, склеенные в одну находку)
fn by_file(r: &ScanReport) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in all_findings(r) {
        map.entry(f.file.clone()).or_default().push(f.rule_id.clone());
        for place in &f.other_locations {
            let file = place.rsplit_once(':').map(|(file, _)| file).unwrap_or(place);
            map.entry(file.to_string()).or_default().push(f.rule_id.clone());
        }
    }
    map
}

/// Утечка, которую пользователь видит как проблему: не тест, не пример, не документация.
pub fn is_leak(f: &Finding) -> bool {
    f.is_secret() && f.context.is_empty()
}

/// Уязвимость в коде, которую стоит исправлять (не «проверь глазами» уровня Low).
fn is_code_issue(f: &Finding) -> bool {
    repoguard_core::summary::is_code_issue(f) && f.severity >= repoguard_core::Severity::Medium
}

/// Уязвимости в коде учебных приложений (правило, файл): должны находиться.
const KEEP_CODE: &[(&str, &str, &str)] = &[
    ("NodeGoat", "repoguard-sast-code-injection", "app/routes/contributions.js"),
    ("NodeGoat", "repoguard-sast-nosql-injection", "app/data/allocations-dao.js"),
    ("NodeGoat", "repoguard-sast-open-redirect", "app/routes/index.js"),
    ("NodeGoat", "repoguard-sast-ssrf", "app/routes/research.js"),
    ("goof", "repoguard-sast-nosql-injection", "routes/index.js"),
    ("goof", "repoguard-sast-command-injection", "routes/index.js"),
    ("goof", "repoguard-sast-prototype-pollution", "routes/index.js"),
];

fn files_under(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if entry.file_name() == ".git" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push(path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

// ---------------------------------------------------------------- leaky-repo

/// README называет несколько файлов не теми путями, что лежат в репозитории
fn alias(name: &str) -> &str {
    match name {
        ".dockercfg" => ".docker/.dockercfg",
        "ruby/config/master.key" => "web/ruby/config/master.key",
        other => other,
    }
}

/// Имена файлов из таблицы в разделе «Secrets» README.
fn expected_files(readme: &str) -> Vec<String> {
    let section = readme.split("# Secrets").nth(1).unwrap_or("").split("# Results").next().unwrap_or("");
    section
        .lines()
        .filter_map(|line| {
            let first = line.split('|').next()?.trim();
            (line.contains('|') && !first.is_empty() && !first.starts_with("Filename") && !first.starts_with("---"))
                .then(|| first.trim_start_matches('/').to_string())
        })
        .collect()
}

fn leaky_repo(dir: &Path, r: &ScanReport, row: &mut Row) {
    let readme = std::fs::read_to_string(dir.join("README.md")).unwrap();
    // Публичный ключ — не секрет
    let expected: Vec<String> = expected_files(&readme).into_iter().filter(|f| f != ".ssh/id_rsa.pub").collect();
    let map = by_file(r);
    let missed: Vec<&String> = expected.iter().filter(|f| !map.contains_key(alias(f))).collect();
    let found = expected.len() - missed.len();
    row.found = format!("{found}/{} файлов", expected.len());
    println!("  leaky-repo: не найдено {missed:?}");
    if found + 1 < expected.len() {
        row.failures.push(format!("leaky-repo: найдено {found} из {}, нужно ≥ {}", expected.len(), expected.len() - 1));
    }
}

// ---------------------------------------------------------------- fake-leaks

fn fake_leaks(dir: &Path, r: &ScanReport, row: &mut Row) {
    let files = files_under(dir);
    let map = by_file(r);
    let valid: Vec<&String> = files.iter().filter(|f| f.contains("/valid/")).collect();
    let invalid: Vec<&String> = files.iter().filter(|f| f.contains("/invalid/")).collect();
    let missed: Vec<&&String> = valid.iter().filter(|f| !map.contains_key(f.as_str())).collect();
    let noisy: Vec<(&&String, &Vec<String>)> = invalid.iter().filter_map(|f| map.get(f.as_str()).map(|rules| (f, rules))).collect();
    let found = valid.len() - missed.len();
    row.found = format!("{found}/{} valid", valid.len());
    row.false_positives = noisy.len();
    println!("  fake-leaks: не найдено {missed:?}");
    for (file, rules) in &noisy {
        println!("  fake-leaks: ложное {file} {rules:?}");
    }
    if found * 100 < valid.len() * 95 {
        row.failures.push(format!("fake-leaks/valid: {found} из {}, нужно ≥ 95%", valid.len()));
    }
    if !noisy.is_empty() {
        row.failures.push(format!("fake-leaks/invalid: {} файлов с находками, нужно 0", noisy.len()));
    }
}

// ---------------------------------------------------------------- test_keys

fn test_keys(r: &ScanReport, row: &mut Row) {
    let rules: BTreeSet<&str> = all_findings(r).map(|f| f.rule_id.as_str()).collect();
    let want = [
        ("AWS key id", "aws-access-token"),
        ("AWS secret", "aws-secret-access-key"),
        ("private key", "private-key"),
        ("password in URL", "repoguard-url-credentials"),
    ];
    let missed: Vec<&str> = want.iter().filter(|(_, id)| !rules.contains(id)).map(|(what, _)| *what).collect();
    row.found = format!("{}/{}", want.len() - missed.len(), want.len());
    if !missed.is_empty() {
        row.failures.push(format!("test_keys: не найдено {missed:?}"));
    }
}

// ---------------------------------------------------------------- обычные проекты

fn clean(r: &ScanReport, row: &mut Row) {
    let leaks: Vec<&Finding> = r.findings.iter().filter(|f| is_leak(f)).collect();
    row.found = "—".into();
    row.false_positives = leaks.len();
    for f in &leaks {
        println!("  {}: ложное {} {}:{} {:?} {:?}", row.name, f.rule_id, f.file, f.line, f.severity, f.location);
    }
    for v in &r.vulnerabilities {
        println!("  {}: пакет {}@{} {:?} {:?} {}", row.name, v.package, v.version, v.severity, v.scope, v.file);
    }
    if !leaks.is_empty() {
        row.failures.push(format!("{}: {} секретов, нужно 0", row.name, leaks.len()));
    }
    for f in r.findings.iter().filter(|f| f.is_code()) {
        println!("  {}: код {} {}:{} {:?} {}", row.name, f.rule_id, f.file, f.line, f.severity, f.masked_secret);
    }
    let code = r.findings.iter().filter(|f| is_code_issue(f)).count();
    row.false_positives += code;
    if code > 0 {
        row.failures.push(format!("{}: {code} уязвимостей в коде уровня Medium и выше, нужно 0", row.name));
    }
    if r.grade > 'B' {
        row.failures.push(format!("{}: оценка {}, нужно A или B", row.name, r.grade));
    }
}

/// Чистый проект без проверки истории: в коде и настройках нет ничего уровня Medium и выше.
/// Секреты в fastapi — примеры в docs_src, они должны уйти в блок «документация».
fn clean_code(r: &ScanReport, row: &mut Row) {
    let issues: Vec<&Finding> = r.findings.iter()
        .filter(|f| f.context.is_empty() && f.severity >= repoguard_core::Severity::Medium)
        .collect();
    row.found = "—".into();
    row.false_positives = issues.len();
    for f in &issues {
        println!("  {}: ложное {} {}:{} {:?} {}", row.name, f.rule_id, f.file, f.line, f.severity, f.masked_secret);
    }
    if !issues.is_empty() {
        row.failures.push(format!("{}: {} находок уровня Medium и выше, нужно 0", row.name, issues.len()));
    }
}

/// Что нашла версия 0.4.0 (правило, файл, строка): ничего из этого не должно пропасть.
const KEEP: &[(&str, &str, &str, usize)] = &[
    ("NodeGoat", "private-key", "artifacts/cert/server.key", 1),
    ("NodeGoat", "private-key", "app/cert/key.pem", 1),
    ("NodeGoat", "repoguard-hardcoded-password", "artifacts/db-reset.js", 18),
    ("NodeGoat", "repoguard-password-hash", "artifacts/db-reset.js", 19),
    ("NodeGoat", "repoguard-hardcoded-password", "artifacts/db-reset.js", 27),
    ("NodeGoat", "repoguard-password-hash", "artifacts/db-reset.js", 28),
    ("NodeGoat", "repoguard-hardcoded-password", "artifacts/db-reset.js", 35),
    ("NodeGoat", "repoguard-password-hash", "artifacts/db-reset.js", 36),
    ("NodeGoat", "repoguard-hardcoded-secret", "config/env/development.js", 6),
    ("NodeGoat", "repoguard-db-connection-string", "config/env/all.js", 4),
    ("goof", "repoguard-hardcoded-secret", "app.js", 83),
    ("goof", "repoguard-hardcoded-password", "exploits/nosql-exploits.sh", 10),
    ("goof", "repoguard-hardcoded-password", "exploits/nosql-exploits.sh", 13),
];

/// Учебное уязвимое приложение: уязвимые зависимости в рабочем коде, оценка F.
fn vulnerable(r: &ScanReport, row: &mut Row) {
    let leaks: Vec<&Finding> = r.findings.iter().filter(|f| is_leak(f)).collect();
    for (repo, rule, file, line) in KEEP.iter().filter(|k| k.0 == row.name) {
        // Секрет только в истории показывается под последним путём (файл переносили): сверяем по концу пути
        let kept = r.findings.iter().any(|f| f.rule_id == *rule && ((f.file == *file && f.line == *line)
            || f.file.ends_with(&format!("/{file}")) || f.previous_paths.iter().any(|p| p == file)));
        if !kept {
            row.failures.push(format!("{repo}: пропала находка {rule} {file}:{line}"));
        }
    }
    for (repo, rule, file) in KEEP_CODE.iter().filter(|k| k.0 == row.name) {
        if !r.findings.iter().any(|f| f.rule_id == *rule && f.file == *file) {
            row.failures.push(format!("{repo}: не найдено {rule} в {file}"));
        }
    }
    for f in r.findings.iter().filter(|f| f.is_code()) {
        println!("  {}: код {} {}:{} {:?} {}", row.name, f.rule_id, f.file, f.line, f.severity, f.masked_secret);
    }
    let code = r.findings.iter().filter(|f| is_code_issue(f)).count();
    let runtime = r.vulnerabilities.iter().filter(|v| v.scope != repoguard_core::model::DependencyScope::Dev && v.scope != repoguard_core::model::DependencyScope::Fixture).count();
    row.found = format!("{} секретов, {code} в коде, {runtime} пакетов", leaks.len());
    for f in &leaks {
        println!("  {}: секрет {} {}:{} {:?} {:?}", row.name, f.rule_id, f.file, f.line, f.severity, f.location);
    }
    if r.grade != 'F' {
        row.failures.push(format!("{}: оценка {}, нужно F", row.name, r.grade));
    }
}

#[test]
#[ignore = "нужна сеть: клонирует репозитории с GitHub"]
fn detection_benchmarks() {
    let only = std::env::var("RG_BENCH").ok();
    let tmp = TempDir::new("rg-bench").unwrap();
    let mut rows = Vec::new();
    for repo in REPOS.iter().filter(|r| only.as_deref().is_none_or(|o| o == r.name)) {
        let dir = checkout(tmp.path(), repo);
        let (report, seconds) = scan(&dir, repo.full);
        let mut row = Row { name: repo.name.into(), found: String::new(), false_positives: 0, grade: report.grade, seconds, failures: Vec::new() };
        match repo.name {
            "leaky-repo" => leaky_repo(&dir, &report, &mut row),
            "fake-leaks" => fake_leaks(&dir, &report, &mut row),
            "test_keys" => test_keys(&report, &mut row),
            "NodeGoat" | "goof" => vulnerable(&report, &mut row),
            name if KEEP_EXACT.iter().any(|k| k.0 == name) => exact(&report, &mut row),
            "fastapi" => clean_code(&report, &mut row),
            _ => clean(&report, &mut row),
        }
        rows.push(row);
    }

    println!("\n| Репозиторий | Найдено | Ложные | Оценка | Время |\n|---|---|---|---|---|");
    for r in &rows {
        println!("| {} | {} | {} | {} | {:.1} с |", r.name, r.found, r.false_positives, r.grade, r.seconds);
    }
    let failures: Vec<&String> = rows.iter().flat_map(|r| &r.failures).collect();
    if !failures.is_empty() {
        println!("\nНе выполнены пороги:");
        for f in &failures {
            println!("  - {f}");
        }
    }
    assert!(failures.is_empty(), "не выполнены пороги: {failures:?}");
}

#[test]
fn readme_table_is_parsed() {
    let readme = "intro\n# Secrets\nFilename | Secrets | Type\n--- | --- | ---\n/.bash_profile | 6 | x\n.ssh/id_rsa | 1 | key\n# Results\nTool | x\n";
    assert_eq!(expected_files(readme), [".bash_profile", ".ssh/id_rsa"]);
}
