//! Мастер исправлений: план показывает изменения, применение пишет только их,
//! с бэкапом и проверкой, что файл не изменился. Секреты — сгенерированные фейки.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::fix::{self, FixKind};
use repoguard_core::misconfig;
use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanReport, ScanRequest, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

fn rnd(seed: u64, len: usize) -> String {
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".chars().collect();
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

fn gh(seed: u64) -> String {
    format!("ghp_{}", rnd(seed, 36))
}

fn scan(dir: &Path) -> ScanReport {
    let ignored = HashSet::new();
    let options = ScanOptions { dependencies: false, ..Default::default() };
    let req = ScanRequest { target: Target::Folder(dir.into()), options, token: None, ignored: &ignored, osv_base_url: "" };
    run_scan(&req, &DETECTOR, &Silent).unwrap()
}

fn write(dir: &Path, path: &str, content: &str) {
    let full = dir.join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, content).unwrap();
}

fn read(dir: &Path, path: &str) -> String {
    std::fs::read_to_string(dir.join(path)).unwrap().replace('\r', "")
}

fn fingerprint(r: &ScanReport, rule: &str) -> String {
    r.findings.iter().find(|f| f.rule_id == rule).unwrap_or_else(|| {
        panic!("нет находки {rule}: {:?}", r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>())
    }).fingerprint.clone()
}

fn commit_all(repo: &git2::Repository, message: &str) {
    let mut index = repo.index().unwrap();
    index.add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None).unwrap();
    index.update_all(["*"].iter(), None).unwrap();
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let sig = git2::Signature::new("Test", "test@example.com", &git2::Time::new(1_700_000_000, 0)).unwrap();
    let parent = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
    let parents: Vec<&git2::Commit> = parent.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parents).unwrap();
}

#[test]
fn enable_rls_creates_new_migration_and_keeps_old_one() {
    let dir = TempDir::new("rg-fix-rls").unwrap();
    let backups = TempDir::new("rg-fix-rls-bak").unwrap();
    let d = dir.path();
    let old = "create table public.orders (id bigint, user_id uuid);\ncreate table notes (id int);\n";
    write(d, "supabase/migrations/001_init.sql", old);
    let r = scan(d);
    let plan = fix::plan(d, &r, &fingerprint(&r, misconfig::SUPABASE_NO_RLS), &DETECTOR).unwrap();
    assert!(plan.kind == FixKind::EnableRls);
    assert_eq!(plan.changes.len(), 1);
    let change = &plan.changes[0];
    assert!(change.path.starts_with("supabase/migrations/") && change.path.ends_with("_repoguard_enable_rls.sql"), "{}", change.path);
    assert!(change.display_before.is_none());
    assert!(change.after.contains("alter table public.\"orders\" enable row level security;"), "{}", change.after);
    assert!(change.after.contains("alter table public.\"notes\" enable row level security;"), "{}", change.after);

    let applied = fix::apply(d, &plan, backups.path()).unwrap();
    assert_eq!(applied.changed_files, vec![change.path.clone()]);
    assert_eq!(read(d, "supabase/migrations/001_init.sql"), old);
    // После исправления таблицы защищены
    let again = scan(d);
    assert!(again.findings.iter().all(|f| f.rule_id != misconfig::SUPABASE_NO_RLS), "{:?}", again.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>());
}

#[test]
fn restrict_policy_uses_owner_column() {
    let dir = TempDir::new("rg-fix-policy").unwrap();
    let d = dir.path();
    write(d, "supabase/migrations/001.sql",
        "create table public.messages (\n  id bigint primary key,\n  user_id uuid not null,\n  body text\n);\nalter table public.messages enable row level security;\ncreate policy \"anyone can write\" on public.messages for insert with check (true);\n");
    let r = scan(d);
    let plan = fix::plan(d, &r, &fingerprint(&r, misconfig::SUPABASE_OPEN_POLICY), &DETECTOR).unwrap();
    assert!(plan.kind == FixKind::RestrictPolicy);
    let sql = &plan.changes[0].after;
    assert!(sql.contains("drop policy \"anyone can write\" on public.\"messages\";"), "{sql}");
    assert!(sql.contains("for insert") && sql.contains("with check (auth.uid() = \"user_id\")"), "{sql}");
    assert!(!plan.warnings.iter().any(|w| w.contains("колонку владельца")), "{:?}", plan.warnings);
}

#[test]
fn restrict_policy_warns_when_owner_column_is_unknown() {
    let dir = TempDir::new("rg-fix-policy-owner").unwrap();
    let d = dir.path();
    write(d, "supabase/migrations/001.sql",
        "create table public.posts (id bigint primary key, body text);\nalter table public.posts enable row level security;\ncreate policy p on public.posts for update using (true);\n");
    let r = scan(d);
    let plan = fix::plan(d, &r, &fingerprint(&r, misconfig::SUPABASE_OPEN_POLICY), &DETECTOR).unwrap();
    assert!(plan.warnings.iter().any(|w| w.contains("колонку владельца")), "{:?}", plan.warnings);
}

#[test]
fn move_secret_to_env_in_typescript() {
    let dir = TempDir::new("rg-fix-move-ts").unwrap();
    let backups = TempDir::new("rg-fix-move-ts-bak").unwrap();
    let d = dir.path();
    let token = gh(7);
    write(d, "src/api.ts", &format!("export const client = new Client({{ auth: \"{token}\" }});\n"));
    let r = scan(d);
    let f = r.findings.iter().find(|f| f.file == "src/api.ts").expect("секрет найден");
    let plan = fix::plan(d, &r, &f.fingerprint, &DETECTOR).unwrap();
    assert!(plan.kind == FixKind::MoveSecretToEnv);
    // В предпросмотре секрет не виден целиком
    for c in &plan.changes {
        assert!(!c.display_after.contains(&token), "{}: {}", c.path, c.display_after);
    }
    fix::apply(d, &plan, backups.path()).unwrap();
    assert_eq!(read(d, "src/api.ts"), "export const client = new Client({ auth: process.env.GITHUB_TOKEN });\n");
    assert!(read(d, ".env").contains(&format!("GITHUB_TOKEN='{token}'")));
    assert!(read(d, ".gitignore").lines().any(|l| l == "/.env"));
}

#[test]
fn move_secret_to_env_in_python_adds_import() {
    let dir = TempDir::new("rg-fix-move-py").unwrap();
    let backups = TempDir::new("rg-fix-move-py-bak").unwrap();
    let d = dir.path();
    let token = gh(8);
    write(d, "app.py", &format!("import json\n\nTOKEN = \"{token}\"\n"));
    let r = scan(d);
    let f = r.findings.iter().find(|f| f.file == "app.py").expect("секрет найден");
    let plan = fix::plan(d, &r, &f.fingerprint, &DETECTOR).unwrap();
    fix::apply(d, &plan, backups.path()).unwrap();
    let code = read(d, "app.py");
    assert!(code.contains("TOKEN = os.environ[\"GITHUB_TOKEN\"]"), "{code}");
    assert!(code.contains("import os\n"), "{code}");
    assert!(!code.contains(&token));
}

#[test]
fn apply_refuses_when_file_changed_after_preview() {
    let dir = TempDir::new("rg-fix-changed").unwrap();
    let backups = TempDir::new("rg-fix-changed-bak").unwrap();
    let d = dir.path();
    let token = gh(9);
    write(d, "src/api.ts", &format!("const t = \"{token}\";\n"));
    let r = scan(d);
    let f = r.findings.iter().find(|f| f.file == "src/api.ts").unwrap();
    let plan = fix::plan(d, &r, &f.fingerprint, &DETECTOR).unwrap();
    write(d, "src/api.ts", &format!("// edited\nconst t = \"{token}\";\n"));
    assert!(fix::apply(d, &plan, backups.path()).is_err());
    assert!(read(d, "src/api.ts").starts_with("// edited"));
    assert!(!d.join(".env").exists());
}

#[test]
fn untracked_secret_file_goes_to_gitignore() {
    let dir = TempDir::new("rg-fix-ignore").unwrap();
    let backups = TempDir::new("rg-fix-ignore-bak").unwrap();
    let d = dir.path();
    let repo = git2::Repository::init(d).unwrap();
    write(d, "README.md", "# app\n");
    commit_all(&repo, "init");
    write(d, "config/local.txt", &format!("token={}\n", gh(10)));
    let r = scan(d);
    let f = r.findings.iter().find(|f| f.file == "config/local.txt").expect("секрет найден");
    let plan = fix::plan(d, &r, &f.fingerprint, &DETECTOR).unwrap();
    assert!(plan.kind == FixKind::GitIgnore);
    fix::apply(d, &plan, backups.path()).unwrap();
    assert!(read(d, ".gitignore").lines().any(|l| l == "/config/local.txt"));
    assert!(repo.status_should_ignore(Path::new("config/local.txt")).unwrap());
}

#[test]
fn history_only_secret_gets_a_guide_without_changes() {
    let dir = TempDir::new("rg-fix-history").unwrap();
    let backups = TempDir::new("rg-fix-history-bak").unwrap();
    let d = dir.path();
    let repo = git2::Repository::init(d).unwrap();
    write(d, "deploy.sh", &format!("export TOKEN={}\n", gh(11)));
    commit_all(&repo, "add deploy");
    write(d, "deploy.sh", "export TOKEN=$TOKEN\n");
    commit_all(&repo, "remove token");
    let r = scan(d);
    let f = r.findings.iter().find(|f| f.location == repoguard_core::model::Location::HistoryOnly).expect("секрет в истории");
    let plan = fix::plan(d, &r, &f.fingerprint, &DETECTOR).unwrap();
    assert!(plan.kind == FixKind::HistoryGuide);
    assert!(plan.changes.is_empty());
    assert!(plan.commands.iter().any(|c| c.contains("filter-repo")));
    assert!(fix::apply(d, &plan, backups.path()).is_err());
}

#[test]
fn unsafe_paths_are_rejected() {
    let dir = TempDir::new("rg-fix-paths").unwrap();
    let d = dir.path();
    for bad in ["../x", "a/../b", "/etc/passwd", "C:/Windows/x", ".git/config", "a//b", ""] {
        assert!(fix::safe_path(d, bad).is_err(), "{bad}");
    }
    assert!(fix::safe_path(d, "src/new/file.ts").is_ok());
}
