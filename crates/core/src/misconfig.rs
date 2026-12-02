//! Ошибки настройки, типичные для проектов, собранных с ИИ-помощниками:
//! секретный ключ в переменной, которая попадает в браузер; открытые правила Firebase;
//! таблицы Supabase без RLS и политики «разрешить всем». Проверяются только текущие файлы:
//! исправленная настройка в старом коммите уже не опасна, в отличие от утёкшего ключа.

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;

use crate::model::{Finding, GitStatus, Location, Severity};
use crate::util::fingerprint;

/// Значение `Finding::kind` для ошибок настройки (у секретов — пустая строка).
pub const KIND: &str = "config";

pub const PUBLIC_ENV: &str = "repoguard-public-env-secret";
pub const FIREBASE_OPEN: &str = "repoguard-firebase-open-rules";
pub const FIREBASE_TEST_MODE: &str = "repoguard-firebase-test-mode";
pub const SUPABASE_NO_RLS: &str = "repoguard-supabase-no-rls";
pub const SUPABASE_RLS_OFF: &str = "repoguard-supabase-rls-disabled";
pub const SUPABASE_OPEN_POLICY: &str = "repoguard-supabase-open-policy";

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("встроенная регулярка"))
}

fn public_env_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP|PUBLIC)_[A-Z0-9_]+)\b")
}

/// Похоже ли имя переменной на секрет. Названия сервиса мало (OPENAI_ORGANIZATION_ID — не ключ):
/// у ИИ-сервисов нужен ещё KEY/TOKEN/SECRET.
pub fn is_secret_var(name: &str) -> bool {
    const ALWAYS: &[&str] = &["SECRET", "SERVICE_ROLE", "SERVICE_KEY", "PRIVATE_KEY", "PASSWORD", "PASSWD",
        "STRIPE_SK", "DATABASE_URL", "DB_URL", "DB_PASS"];
    const PROVIDERS: &[&str] = &["OPENAI", "ANTHROPIC", "CLAUDE", "GROQ", "GEMINI", "DEEPSEEK", "MISTRAL",
        "OPENROUTER", "REPLICATE", "ELEVENLABS"];
    let n = name.to_ascii_uppercase();
    if n.contains("PUBLISHABLE") || n.contains("ANON") {
        return false;
    }
    ALWAYS.iter().any(|w| n.contains(w))
        || (PROVIDERS.iter().any(|w| n.contains(w)) && ["KEY", "TOKEN"].iter().any(|w| n.contains(w)))
}

/// Номер строки (с 1) для смещения в байтах.
fn line_of(content: &str, offset: usize) -> usize {
    content.as_bytes()[..offset.min(content.len())].iter().filter(|&&b| b == b'\n').count() + 1
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn ext(path: &str) -> &str {
    let name = file_name(path);
    name.rsplit_once('.').map(|(_, e)| e).unwrap_or("")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make(rule: &str, title: &str, severity: Severity, path: &str, line: usize, shown: &str, ru: &str, en: &str) -> Finding {
    Finding {
        kind: KIND.into(),
        context: if crate::detect::is_test_path(path) { "test".into() } else if crate::detect::is_example_path(path) { "example".into() } else { String::new() },
        reachable_from: Vec::new(),
        previous_paths: Vec::new(),
        other_locations: Vec::new(),
        git_status: GitStatus::None,
        rule_id: rule.into(),
        title: title.into(),
        description: en.into(),
        advice: ru.into(),
        advice_en: en.into(),
        severity: if crate::detect::is_test_path(path) { Severity::Low } else { severity },
        file: path.into(),
        line,
        column: 1,
        masked_secret: shown.into(),
        entropy: 0.0,
        fingerprint: fingerprint(rule, path, &format!("{line}:{shown}")),
        location: Location::Current,
        commit: None,
        web_link: None,
        from_binary: false,
        in_docs: false,
    }
}

/// Проверки, которым достаточно одного файла.
pub fn scan_file(path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = file_name(path);
    let e = ext(path);
    if path.contains("node_modules/") {
        return out;
    }

    // 1. Секрет в переменной, которую сборщик вшивает в код для браузера
    let env_like = name.starts_with(".env");
    let code_like = matches!(e, "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte" | "astro");
    if env_like || code_like {
        let mut seen = HashSet::new();
        for m in public_env_re().captures_iter(content) {
            let var = m.get(1).expect("группа 1");
            if !is_secret_var(var.as_str()) || !seen.insert(var.as_str().to_string()) {
                continue;
            }
            out.push(make(
                PUBLIC_ENV,
                "Secret key exposed to the browser",
                Severity::Critical,
                path,
                line_of(content, var.start()),
                var.as_str(),
                "Переменные с публичным префиксом (NEXT_PUBLIC_, VITE_, REACT_APP_ и т.п.) попадают в код, который скачивает браузер: любой посетитель увидит ключ в DevTools. Убери префикс, вызывай сервис только с сервера (API-роут или серверная функция) и смени ключ.",
                "Variables with this prefix are bundled into browser code: any visitor can read the key in DevTools. Drop the prefix, call the service only from the server (an API route or server function) and rotate the key.",
            ));
        }
    }

    // 2. Правила Firestore / Cloud Storage
    if name == "firestore.rules" || name == "storage.rules" || e == "rules" {
        static OPEN: OnceLock<Regex> = OnceLock::new();
        static TEST: OnceLock<Regex> = OnceLock::new();
        let open = re(&OPEN, r"(?m)allow\s+([a-z][a-z,\s]*?)\s*(?::\s*if\s+true\s*)?;");
        for c in open.captures_iter(content) {
            let ops = c.get(1).expect("группа 1").as_str();
            let writes = ["write", "create", "update", "delete"].iter().any(|w| ops.contains(w));
            let whole = c.get(0).expect("группа 0");
            let (severity, ru) = if writes {
                (Severity::Critical, "Правило разрешает любому человеку в интернете менять или удалять данные. Замени `if true` на проверку пользователя, например `if request.auth != null && request.auth.uid == userId`.")
            } else {
                (Severity::Medium, "Правило разрешает читать данные без входа. Это нормально только для публичных данных; для личных добавь `if request.auth != null`.")
            };
            out.push(make(FIREBASE_OPEN, "Firebase rules open to everyone", severity, path, line_of(content, whole.start()),
                whole.as_str().split_whitespace().collect::<Vec<_>>().join(" ").as_str(), ru,
                if writes { "This rule lets anyone on the internet change or delete data. Replace `if true` with a user check such as `if request.auth != null && request.auth.uid == userId`." }
                else { "This rule allows reading without signing in. Fine for public data only; add `if request.auth != null` for private data." }));
        }
        let test = re(&TEST, r"request\.time\s*<\s*timestamp\.date\s*\(");
        if let Some(m) = test.find(content) {
            out.push(make(FIREBASE_TEST_MODE, "Firebase test-mode rules", Severity::Critical, path, line_of(content, m.start()), "request.time < timestamp.date(…)",
                "Это правила «тестового режима»: до указанной даты база открыта всем на чтение и запись. Напиши настоящие правила с проверкой request.auth.",
                "These are test-mode rules: until the date passes, the database is open to everyone for reading and writing. Write real rules that check request.auth."));
        }
    }

    // 3. Realtime Database
    if name == "database.rules.json" {
        static RTDB: OnceLock<Regex> = OnceLock::new();
        let r = re(&RTDB, r#""\.(read|write)"\s*:\s*(?:true|"true")"#);
        for c in r.captures_iter(content) {
            let write = &c[1] == "write";
            let whole = c.get(0).expect("группа 0");
            out.push(make(FIREBASE_OPEN, "Firebase rules open to everyone", if write { Severity::Critical } else { Severity::Medium },
                path, line_of(content, whole.start()), whole.as_str(),
                if write { "Любой человек может записывать и удалять данные в базе. Замени true на условие вида \"auth != null\"." }
                else { "Любой человек может читать эту часть базы. Оставь так только для публичных данных." },
                if write { "Anyone can write and delete data in the database. Replace true with a condition such as \"auth != null\"." }
                else { "Anyone can read this part of the database. Keep it only for public data." }));
        }
    }
    out
}

/// SQL-файл, который стоит проверить на RLS: миграции и схема Supabase.
pub fn is_supabase_sql(path: &str) -> bool {
    ext(path) == "sql" && path.contains("supabase/") && !path.contains("node_modules/")
}

/// Таблицы Supabase без RLS. Проверяем все SQL-файлы вместе: таблицу часто создают
/// в одной миграции, а RLS включают в другой.
pub fn scan_supabase_sql(files: &[(String, String)]) -> Vec<Finding> {
    static CREATE: OnceLock<Regex> = OnceLock::new();
    static ENABLE: OnceLock<Regex> = OnceLock::new();
    static DISABLE: OnceLock<Regex> = OnceLock::new();
    static DROP: OnceLock<Regex> = OnceLock::new();
    static POLICY: OnceLock<Regex> = OnceLock::new();
    let name = r#"(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?"#;
    let create = re(&CREATE, &format!(r"(?im)^\s*create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?{name}\s*\("));
    let enable = re(&ENABLE, &format!(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{name}\s+enable\s+row\s+level\s+security"));
    let disable = re(&DISABLE, &format!(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{name}\s+disable\s+row\s+level\s+security"));
    let drop = re(&DROP, &format!(r"(?i)drop\s+table\s+(?:if\s+exists\s+)?{name}"));
    let policy = re(&POLICY, &format!(r#"(?is)create\s+policy\s+(?:"[^"]*"|\S+)\s+on\s+{name}([^;]*);"#));

    // Миграции идут по порядку имён файлов (они начинаются с даты)
    let mut files: Vec<&(String, String)> = files.iter().collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut created: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut protected: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (path, sql) in files {
        // События файла по порядку: создание, включение, выключение, удаление таблицы
        let mut events: Vec<(usize, u8, String)> = Vec::new();
        for c in create.captures_iter(sql) { events.push((c.get(0).unwrap().start(), 0, c[1].to_lowercase())); }
        for c in enable.captures_iter(sql) { events.push((c.get(0).unwrap().start(), 1, c[1].to_lowercase())); }
        for c in disable.captures_iter(sql) { events.push((c.get(0).unwrap().start(), 2, c[1].to_lowercase())); }
        for c in drop.captures_iter(sql) { events.push((c.get(0).unwrap().start(), 3, c[1].to_lowercase())); }
        events.sort();
        for (pos, ev, table) in events {
            match ev {
                0 => { created.entry(table).or_insert((path.clone(), line_of(sql, pos))); }
                1 => { protected.insert(table); }
                2 => {
                    protected.remove(&table);
                    out.push(make(SUPABASE_RLS_OFF, "Row Level Security turned off", Severity::Critical, path, line_of(sql, pos), &table,
                        &format!("Для таблицы {table} RLS выключен: с публичным anon-ключом из браузера её может прочитать и изменить кто угодно. Включи RLS и добавь политики доступа."),
                        &format!("RLS is disabled for table {table}: anyone with the public anon key can read and change it from the browser. Enable RLS and add access policies.")));
                }
                _ => { created.remove(&table); protected.remove(&table); }
            }
        }
        static OPEN: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new(r"(?:using|with\s+check)\s*\(\s*true\s*\)").expect("open policy"));
        static COMMAND: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| Regex::new(r"\bfor\s+(select|insert|update|delete|all)\b").expect("policy command"));
        for c in policy.captures_iter(sql) {
            let body = c[2].to_lowercase();
            let open = OPEN.is_match(&body);
            let command = COMMAND.captures(&body).map(|m| m[1].to_string())
                .unwrap_or_else(|| "all".into());
            if open && command != "select" && !body.contains("service_role") {
                let table = c[1].to_lowercase();
                out.push(make(SUPABASE_OPEN_POLICY, "Policy lets anyone change data", Severity::High, path,
                    line_of(sql, c.get(0).unwrap().start()), &format!("{table}: {}", command.to_uppercase()),
                    &format!("Политика для {table} разрешает {} всем подряд (`true`). Ограничь её владельцем строки, например `{}`.", command.to_uppercase(), owner_check(&command)),
                    &format!("The policy on {table} allows {} for everyone (`true`). Restrict it to the row owner, e.g. `{}`.", command.to_uppercase(), owner_check(&command))));
            }
        }
    }
    for (table, (path, line)) in created {
        if !protected.contains(&table) {
            out.push(make(SUPABASE_NO_RLS, "Supabase table without RLS", Severity::Critical, &path, line, &table,
                &format!("В таблице {table} не включён Row Level Security: с публичным anon-ключом её может прочитать и изменить кто угодно. Добавь `alter table {table} enable row level security;` и политики доступа."),
                &format!("Row Level Security is not enabled on table {table}: anyone with the public anon key can read and change it. Add `alter table {table} enable row level security;` and access policies.")));
        }
    }
    out
}

/// Русское название находки (в `Finding::title` — английское, как у остальных правил).
pub fn title_ru(rule_id: &str) -> Option<&'static str> {
    Some(match rule_id {
        PUBLIC_ENV => "Секретный ключ виден в браузере",
        FIREBASE_OPEN => "Правила Firebase открыты всем",
        FIREBASE_TEST_MODE => "Firebase в тестовом режиме",
        SUPABASE_NO_RLS => "Таблица Supabase без RLS",
        SUPABASE_RLS_OFF => "RLS выключен",
        SUPABASE_OPEN_POLICY => "Политика разрешает всем менять данные",
        crate::detect::SEALED_RULE => "Sealed secret (зашифровано)",
        "repoguard-keepass-database" => "База паролей KeePass",
        _ => return crate::infra::title_ru(rule_id),
    })
}

/// Пример условия «только владелец строки» для нужной команды.
fn owner_check(command: &str) -> &'static str {
    match command {
        "insert" => "with check (auth.uid() = user_id)",
        "update" | "all" => "using (auth.uid() = user_id) with check (auth.uid() = user_id)",
        _ => "using (auth.uid() = user_id)",
    }
}

/// Короткое действие для блока «Итог».
pub fn action_text(f: &Finding) -> (String, String) {
    let at = if f.line > 0 { format!("{}:{}", f.file, f.line) } else { f.file.clone() };
    let v = &f.masked_secret;
    if let Some(a) = crate::infra::action_text(f) {
        return a;
    }
    match f.rule_id.as_str() {
        PUBLIC_ENV => (format!("Убрать {v} из кода для браузера и сменить ключ ({at})"),
                       format!("Move {v} out of browser code and rotate the key ({at})")),
        SUPABASE_NO_RLS => (format!("Включить RLS для таблицы {v} ({at})"), format!("Enable RLS on table {v} ({at})")),
        SUPABASE_RLS_OFF => (format!("Не выключать RLS для таблицы {v} ({at})"), format!("Keep RLS enabled on table {v} ({at})")),
        SUPABASE_OPEN_POLICY => (format!("Ограничить политику «{v}» владельцем строки ({at})"), format!("Restrict the {v} policy to the row owner ({at})")),
        FIREBASE_TEST_MODE => (format!("Заменить тестовые правила Firebase на настоящие ({at})"), format!("Replace Firebase test-mode rules with real ones ({at})")),
        _ => (format!("Закрыть доступ в правилах Firebase ({at})"), format!("Lock down the Firebase rules ({at})")),
    }
}

/// Один и тот же ключ в .env и в коде — одна находка.
/// Показываем место в коде, где ключ реально читается, а не строку в .env.
pub fn dedup(findings: &mut Vec<Finding>) {
    let is_env = |f: &Finding| file_name(&f.file).starts_with(".env");
    let in_code: HashSet<String> = findings.iter()
        .filter(|f| f.rule_id == PUBLIC_ENV && !is_env(f))
        .map(|f| f.masked_secret.clone()).collect();
    let mut seen = HashSet::new();
    findings.retain(|f| {
        f.rule_id != PUBLIC_ENV
            || (!(is_env(f) && in_code.contains(&f.masked_secret)) && seen.insert(f.masked_secret.clone()))
    });
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn jwt_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&b64url_decode(payload)?).ok()
}

/// Кто выпустил JWT (поле `iss`).
pub fn jwt_issuer(token: &str) -> Option<String> {
    jwt_claims(token)?.get("iss")?.as_str().map(str::to_owned)
}

/// Роль из JWT (поле `role`), если токен читается: у Supabase это `anon` или `service_role`.
pub fn jwt_role(token: &str) -> Option<String> {
    jwt_claims(token)?.get("role")?.as_str().map(str::to_owned)
}

/// Стандартный ключ локального Supabase (`supabase start`): одинаковый у всех и публичный.
pub fn is_supabase_demo_jwt(token: &str) -> bool {
    jwt_claims(token).is_some_and(|c| c.get("iss").and_then(|v| v.as_str()) == Some("supabase-demo"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_env_secret() {
        let f = scan_file(".env.local", "NEXT_PUBLIC_SUPABASE_ANON_KEY=x\nNEXT_PUBLIC_OPENAI_API_KEY=sk-1\nVITE_FIREBASE_API_KEY=y\n");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].masked_secret, "NEXT_PUBLIC_OPENAI_API_KEY");
        assert_eq!(f[0].line, 2);
        assert_eq!(f[0].severity, Severity::Critical);
        let f = scan_file("src/api.ts", "const k = import.meta.env.VITE_STRIPE_SECRET_KEY;\nconst u = process.env.NEXT_PUBLIC_SITE_URL;");
        assert_eq!(f.len(), 1);
        assert!(scan_file("README.md", "NEXT_PUBLIC_OPENAI_API_KEY").is_empty());
        assert!(scan_file("app.tsx", "process.env.NEXT_PUBLIC_OPENAI_ORGANIZATION_ID").is_empty());
        assert!(scan_file("app.tsx", "process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY").is_empty());
        assert_eq!(scan_file("app.tsx", "process.env.VITE_GEMINI_TOKEN").len(), 1);
    }

    #[test]
    fn code_location_wins_over_env_file() {
        let mut f = scan_file(".env.example", "NEXT_PUBLIC_OPENAI_API_KEY=
");
        f.extend(scan_file("app/chat/page.tsx", "new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY })"));
        dedup(&mut f);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].file, "app/chat/page.tsx");
    }

    #[test]
    fn firestore_rules() {
        let rules = "service cloud.firestore {\n match /databases/{d}/documents {\n  match /{doc=**} {\n   allow read, write: if true;\n  }\n  match /posts/{id} { allow read; allow write: if request.auth != null; }\n }\n}";
        let f = scan_file("firestore.rules", rules);
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].line, 4);
        assert_eq!(f[1].severity, Severity::Medium);
        let test = scan_file("firestore.rules", "allow read, write: if request.time < timestamp.date(2026, 1, 1);");
        assert!(test.iter().any(|f| f.rule_id == FIREBASE_TEST_MODE));
    }

    #[test]
    fn realtime_db() {
        let f = scan_file("database.rules.json", r#"{"rules": {".read": true, ".write": "auth != null"}}"#);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn supabase_rls() {
        let files = vec![
            ("supabase/migrations/001_init.sql".to_string(),
             "create table public.profiles (id uuid primary key);\ncreate table if not exists notes (id int);\ncreate table orders (id int);\ncreate table auth_log.x (id int);\n".to_string()),
            ("supabase/migrations/002_rls.sql".to_string(),
             "alter table public.profiles enable row level security;\ndrop table orders;\ncreate policy \"anyone\" on notes for insert with check (true);\ncreate policy \"read\" on profiles for select using (true);\n".to_string()),
        ];
        let f = scan_supabase_sql(&files);
        let no_rls: Vec<_> = f.iter().filter(|x| x.rule_id == SUPABASE_NO_RLS).collect();
        assert_eq!(no_rls.len(), 1, "{f:?}");
        assert_eq!(no_rls[0].masked_secret, "notes");
        assert_eq!(no_rls[0].line, 2);
        let open: Vec<_> = f.iter().filter(|x| x.rule_id == SUPABASE_OPEN_POLICY).collect();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].masked_secret, "notes: INSERT");
    }

    #[test]
    fn jwt_roles() {
        // {"alg":"HS256"} . {"role":"service_role"} . sig
        let t = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2ln";
        assert_eq!(jwt_role(t).as_deref(), Some("service_role"));
        assert_eq!(jwt_role("abc"), None);
    }
}
