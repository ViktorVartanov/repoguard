//! «Заминированный» проект: в `tests/planted/` на каждом языке лежат уязвимые места и рядом их
//! безопасные варианты. Проверка должна найти ровно ожидаемое: всё из списка и ничего лишнего
//! уровня «Средний» и выше.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use repoguard_core::model::Severity;
use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanRequest, Silent, Target};

/// (правило без префикса `repoguard-`, файл, строка)
const EXPECTED: &[(&str, &str, usize)] = &[
    ("gha-script-injection", ".github/workflows/triage.yml", 13),
    ("docker-root", "Dockerfile", 1),
    ("compose-db-exposed", "docker-compose.yml", 9),
    ("tf-open-ingress", "infra/main.tf", 11),
    ("tf-unencrypted", "infra/main.tf", 21),
    ("tf-public-storage", "infra/main.tf", 22),
    ("sast-sql-injection", "api/views.py", 13),
    ("sast-ssti", "api/views.py", 23),
    ("sast-deserialization", "api/views.py", 33),
    ("sast-unsafe-yaml", "api/views.py", 38),
    ("sast-command-injection", "api/views.py", 48),
    ("sast-sql-injection", "app/controllers/users_controller.rb", 3),
    ("sast-unsafe-reflection", "app/controllers/users_controller.rb", 11),
    ("sast-deserialization", "app/controllers/users_controller.rb", 16),
    ("sast-xss", "handlers/search.go", 14),
    ("sast-command-injection", "handlers/search.go", 20),
    ("sast-sql-injection", "server/app.js", 7),
    ("sast-command-injection", "server/app.js", 15),
    ("sast-xss", "server/app.js", 23),
    ("sast-open-redirect", "server/app.js", 27),
    ("sast-path-traversal", "server/app.js", 36),
    ("sast-code-injection", "server/app.js", 44),
    ("sast-sql-injection", "src/main/java/shop/UserController.java", 12),
    ("sast-sql-injection", "web/index.php", 3),
    ("sast-file-inclusion", "web/index.php", 8),
    ("sast-xss", "web/index.php", 10),
    ("sast-xss", "frontend/search.js", 3),
];

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

#[test]
fn planted_project_finds_exactly_what_is_planted() {
    let dir = std::env::temp_dir().join(format!("rg-planted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/planted"), &dir);
    // Фейковый ключ AWS собирается во время теста и в репозитории не хранится
    let key = format!("AKIA{}", "ZQ7M4N6P3R5T7V2W");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::write(dir.join("config/settings.py"), format!("DEBUG = False\nAWS_ACCESS_KEY_ID = \"{key}\"\n")).unwrap();

    let detector = Detector::new(RuleSet::builtin().unwrap());
    let ignored = HashSet::new();
    let options = ScanOptions { history: false, dependencies: false, ..Default::default() };
    let req = ScanRequest { target: Target::Folder(dir.clone()), options, token: None, ignored: &ignored, osv_base_url: "" };
    let report = run_scan(&req, &detector, &Silent).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let found: BTreeSet<(String, String, usize)> = report.findings.iter()
        .filter(|f| f.context.is_empty())
        .map(|f| (f.rule_id.trim_start_matches("repoguard-").to_string(), f.file.clone(), f.line))
        .collect();
    let mut expected: BTreeSet<(String, String, usize)> = EXPECTED.iter().map(|(r, f, l)| (r.to_string(), f.to_string(), *l)).collect();
    expected.insert(("aws-access-token".into(), "config/settings.py".into(), 2));

    let missed: Vec<_> = expected.difference(&found).collect();
    let extra: Vec<_> = report.findings.iter()
        .filter(|f| f.context.is_empty() && f.severity >= Severity::Medium)
        .map(|f| (f.rule_id.trim_start_matches("repoguard-").to_string(), f.file.clone(), f.line))
        .filter(|k| !expected.contains(k))
        .collect();
    assert!(missed.is_empty() && extra.is_empty(), "пропущено: {missed:#?}\nлишнее: {extra:#?}");
    assert_eq!(report.grade, 'F');
    // Значение ключа не попадает в отчёт
    assert!(!repoguard_core::report::to_json(&report).contains(&key));
}
