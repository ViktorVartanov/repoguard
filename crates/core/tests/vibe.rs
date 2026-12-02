//! Ошибки, типичные для проектов, собранных с ИИ-помощниками: ключ во фронтенде,
//! service_role-ключ Supabase, таблицы без RLS, открытые правила Firebase.
//! Токены собираются в самом тесте, готовых ключей в репозитории нет.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::misconfig;
use repoguard_core::report::{self, Lang};
use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanRequest, Severity, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

fn scan(dir: &Path) -> repoguard_core::ScanReport {
    let ignored = HashSet::new();
    let options = ScanOptions { dependencies: false, ..Default::default() };
    let req = ScanRequest { target: Target::Folder(dir.into()), options, token: None, ignored: &ignored, osv_base_url: "" };
    run_scan(&req, &DETECTOR, &Silent).unwrap()
}

fn b64url(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Фейковый JWT в формате Supabase с нужной ролью (подпись — случайные символы).
fn supabase_jwt(role: &str) -> String {
    let header = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64url(format!(r#"{{"iss":"supabase","ref":"qwertyuiopasdfghjklz","role":"{role}","iat":1700000000,"exp":2000000000}}"#).as_bytes());
    format!("{header}.{payload}.Xk9vQ2mZr7Lp4Tn8Wd1Hs6Jf3Bg5Yc0Ae2Uq")
}

fn write(dir: &Path, path: &str, content: &str) {
    let full = dir.join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, content).unwrap();
}

#[test]
fn jwt_roles_are_read() {
    assert_eq!(misconfig::jwt_role(&supabase_jwt("service_role")).as_deref(), Some("service_role"));
    assert_eq!(misconfig::jwt_role(&supabase_jwt("anon")).as_deref(), Some("anon"));
}

#[test]
fn vibe_coded_project_problems_are_found() {
    let dir = TempDir::new("rg-vibe").unwrap();
    let d = dir.path();
    write(d, "src/lib/supabase.ts", &format!(
        "export const supabase = createClient(url, '{}');\nexport const admin = createClient(url, '{}');\n",
        supabase_jwt("anon"), supabase_jwt("service_role")));
    write(d, "src/ai.ts", "const key = import.meta.env.VITE_OPENAI_API_KEY;\nconst site = import.meta.env.VITE_SITE_URL;\n");
    write(d, "supabase/migrations/20250101_init.sql",
        "create table public.profiles (id uuid primary key);\nalter table public.profiles enable row level security;\ncreate table messages (id bigint, body text);\n");
    write(d, "firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n");

    let r = scan(d);
    let ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();

    // anon-ключ публичный по задумке — не находка; service_role — критичная утечка
    let jwt: Vec<_> = r.findings.iter().filter(|f| f.rule_id == "jwt" || f.rule_id == "supabase-service-role-key").collect();
    assert_eq!(jwt.len(), 1, "{ids:?}");
    assert_eq!(jwt[0].rule_id, "supabase-service-role-key");
    assert_eq!(jwt[0].severity, Severity::Critical);
    assert_eq!(jwt[0].line, 2);
    assert!(jwt[0].kind.is_empty(), "это утечка секрета, а не ошибка настройки");

    let public: Vec<_> = r.findings.iter().filter(|f| f.rule_id == misconfig::PUBLIC_ENV).collect();
    assert_eq!(public.len(), 1, "{ids:?}");
    assert_eq!(public[0].masked_secret, "VITE_OPENAI_API_KEY");

    let no_rls: Vec<_> = r.findings.iter().filter(|f| f.rule_id == misconfig::SUPABASE_NO_RLS).collect();
    assert_eq!(no_rls.len(), 1, "{ids:?}");
    assert_eq!(no_rls[0].masked_secret, "messages");
    assert_eq!(no_rls[0].file, "supabase/migrations/20250101_init.sql");
    assert_eq!(no_rls[0].line, 3);

    assert!(ids.contains(&misconfig::FIREBASE_OPEN), "{ids:?}");
    assert_eq!(r.grade, 'F');

    // Итог разделяет секреты и ошибки настройки
    assert!(r.summary.verdict.contains("в git"), "{}", r.summary.verdict);
    assert!(r.summary.verdict.contains("3 ошибки настройки"), "{}", r.summary.verdict);
    assert!(r.summary.actions.iter().any(|a| a.text.contains("Включить RLS для таблицы messages")), "{:?}", r.summary.actions);

    let html = report::to_html(&r, Lang::Ru);
    assert!(html.contains("Ошибки настройки"));
    assert!(html.contains("VITE_OPENAI_API_KEY"));
}

#[test]
fn local_supabase_demo_key_is_not_a_leak() {
    let dir = TempDir::new("rg-vibe-demo-key").unwrap();
    let header = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = b64url(br#"{"iss":"supabase-demo","role":"service_role","exp":1983812996}"#);
    write(dir.path(), "supabase/seed.sql", &format!("select '{header}.{payload}.Xk9vQ2mZr7Lp4Tn8Wd1Hs6Jf3Bg5Yc0Ae2Uq';
"));
    let r = scan(dir.path());
    assert!(r.findings.is_empty(), "{:?}", r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>());
}

#[test]
fn placeholder_password_in_docs_is_not_a_leak() {
    let dir = TempDir::new("rg-vibe-placeholder").unwrap();
    write(dir.path(), "README.md", "DATABASE_URL=postgresql://postgres:[YOUR-PASSWORD]@db.abcdefghijklmnop.supabase.co:5432/postgres
");
    let r = scan(dir.path());
    assert!(r.findings.is_empty(), "{:?}", r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>());
}

#[test]
fn rls_enabled_in_later_migration_is_fine() {
    let dir = TempDir::new("rg-vibe-rls").unwrap();
    let d = dir.path();
    write(d, "supabase/migrations/001.sql", "create table if not exists \"public\".\"todos\" (id int);\n");
    write(d, "supabase/migrations/002.sql", "ALTER TABLE ONLY public.todos ENABLE ROW LEVEL SECURITY;\n");
    let r = scan(d);
    assert!(r.findings.iter().all(|f| f.kind.is_empty()), "{:?}", r.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>());
}
