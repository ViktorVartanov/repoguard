//! Reviewed, local-only fixes. Raw file contents never cross the IPC boundary.
use std::{collections::{BTreeSet, hash_map::RandomState}, hash::{BuildHasher, Hasher}, fs, io::{Read, Write}, path::{Component, Path, PathBuf}, process::{Command, Stdio}, time::{SystemTime, UNIX_EPOCH}};
use anyhow::Result;
use serde::Serialize;
use crate::{Detector, ScanReport, Msg, model::{GitStatus, Location, SourceKind}, misconfig};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FixKind { GitIgnore, EnableRls, RestrictPolicy, UpgradeDependency, MoveSecretToEnv, HistoryGuide }

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileChange {
    pub path: String,
    #[serde(skip)]
    pub before: Option<String>,
    #[serde(skip)]
    pub after: String,
    pub expected_hash: Option<String>,
    pub display_before: Option<String>,
    pub display_after: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixPlan {
    pub id: String, pub kind: FixKind,
    pub title: String, pub title_en: String,
    pub explanation: String, pub explanation_en: String,
    pub changes: Vec<FileChange>, pub commands: Vec<String>,
    pub warnings: Vec<String>, pub warnings_en: Vec<String>,
    #[serde(skip)]
    command: Option<(String, String)>, // manifest + trusted command from upgrade_command
    #[serde(skip)]
    guards: Vec<(String, Option<String>)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyResult { pub changed_files: Vec<String>, pub backup_path: String }
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult { pub output: String, pub exit_code: Option<i32> }

fn fail(ru: &str, en: &str) -> anyhow::Error { Msg::new(ru, en).into() }
fn changed() -> anyhow::Error { fail("Файл изменился, проверь заново.", "File changed. Scan again.") }
fn unsupported() -> anyhow::Error { fail("Для этой находки нет безопасного автоматического исправления.", "No safe automatic fix is available for this finding.") }
fn id() -> String {
    let mut h = RandomState::new().build_hasher();
    h.write_u128(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos());
    format!("{:016x}", h.finish())
}
fn hash(text: &str) -> Result<String> { Ok(git2::Oid::hash_object(git2::ObjectType::Blob, text.as_bytes())?.to_string()) }

/// Reject links (including internal ones), traversal, Windows ADS and git internals.
pub fn safe_path(root: &Path, relative: &str) -> Result<PathBuf> {
    let root = root.canonicalize()?;
    if relative.is_empty() || relative.contains(['\\', ':', '\0', '\n', '\r']) || relative.split('/').any(|s| s.is_empty() || s == "." || s == ".." || s.eq_ignore_ascii_case(".git") || s.ends_with(['.', ' '])) {
        return Err(fail("Небезопасный путь файла.", "Unsafe file path."));
    }
    let mut target = root.clone();
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else { return Err(unsupported()); };
        target.push(name);
        match fs::symlink_metadata(&target) {
            Ok(m) => {
                if m.file_type().is_symlink() || !target.canonicalize()?.starts_with(&root) { return Err(unsupported()); }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(e.into()),
        }
    }
    Ok(target)
}
fn read(root: &Path, path: &str) -> Result<Option<String>> {
    let p = safe_path(root, path)?;
    match fs::read_to_string(p) { Ok(s) => Ok(Some(s)), Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None), Err(e) => Err(e.into()) }
}
fn display(path: &str, text: &str, detector: &Detector) -> String {
    let lines: BTreeSet<_> = detector.scan_text(path, text).iter().map(|f| f.line).collect();
    text.split_inclusive('\n').enumerate().map(|(i, line)| {
        if path == ".env" {
            if let Some((name, value)) = line.split_once('=') { return format!("{name}={}{}", crate::util::mask(value.trim()), if line.ends_with('\n') { "\n" } else { "" }); }
        }
        if lines.contains(&(i + 1)) { format!("•••• [redacted]{}", if line.ends_with('\n') { "\n" } else { "" }) } else { line.to_string() }
    }).collect()
}
fn change(root: &Path, path: &str, after: String, detector: &Detector) -> Result<FileChange> {
    let before = read(root, path)?;
    Ok(FileChange { path: path.into(), expected_hash: before.as_deref().map(hash).transpose()?, display_before: before.as_deref().map(|s| display(path, s, detector)), display_after: display(path, &after, detector), before, after })
}
fn base(kind: FixKind, ru: &str, en: &str, why: &str, why_en: &str) -> FixPlan {
    FixPlan { id: id(), kind, title: ru.into(), title_en: en.into(), explanation: why.into(), explanation_en: why_en.into(), changes: vec![], commands: vec![], warnings: vec![], warnings_en: vec![], command: None, guards: vec![] }
}
fn warn(p: &mut FixPlan, ru: &str, en: &str) { p.warnings.push(ru.into()); p.warnings_en.push(en.into()); }
fn ignored(root: &Path, path: &str, d: &Detector) -> Result<FileChange> {
    safe_path(root, path)?;
    let escaped: String = path.chars().flat_map(|c| if "!*?[]# ".contains(c) { vec!['\\', c] } else { vec![c] }).collect();
    let entry = format!("/{escaped}");
    let mut text = read(root, ".gitignore")?.unwrap_or_default();
    // Append last so an earlier negation cannot override the new entry.
    if text.lines().last() != Some(entry.as_str()) {
        if !text.is_empty() && !text.ends_with('\n') { text.push('\n'); }
        if !text.lines().any(|l| l == entry || l == escaped) { text.push_str(&entry); text.push('\n'); }
    }
    change(root, ".gitignore", text, d)
}

pub fn plan(root: &Path, report: &ScanReport, fingerprint: &str, detector: &Detector) -> Result<FixPlan> {
    if report.source.kind != SourceKind::LocalFolder { return Err(fail("Исправления доступны для папки на компьютере.", "Fixes are available for local folders only.")); }
    if root.canonicalize()? != Path::new(&report.source.location).canonicalize()? { return Err(unsupported()); }
    if let Some(v) = report.vulnerabilities.iter().find(|v| v.fingerprint == fingerprint) {
        let cmd = v.fixed_in.as_deref().and_then(|f| crate::advice::upgrade_command(&v.ecosystem, &v.package, f)).ok_or_else(unsupported)?;
        let manifest = read(root, &v.file)?.ok_or_else(changed)?;
        let mut p = base(FixKind::UpgradeDependency, "Обновить зависимость", "Upgrade dependency", "Команда обновит пакет в папке его манифеста. После обновления проверь работу проекта.", "The command updates the package in its manifest directory. Test the project afterwards.");
        p.guards.push((v.file.clone(), Some(hash(&manifest)?)));
        p.commands.push(cmd.clone()); p.command = Some((v.file.clone(), cmd));
        warn(&mut p, "Менеджер пакетов может выполнять скрипты проекта и пакетов и менять lock-файлы. Запускай только для доверенного проекта. Автоматического отката команды нет.", "Package managers may run project and package scripts and change lockfiles. Run only in a trusted project. Command changes are not automatically rolled back.");
        return Ok(p);
    }
    let f = report.findings.iter().chain(&report.local_secrets).find(|f| f.fingerprint == fingerprint).ok_or_else(unsupported)?;
    if f.location == Location::HistoryOnly {
        let mut p = base(FixKind::HistoryGuide, "Удаление секрета из истории: инструкция", "Remove secret from history: guide", "Сначала отзови ключ. Сохрани бэкап и создай replacements.txt вне репозитория: одна строка literal:СТАРЫЙ_СЕКРЕТ==>***REMOVED***. Укажи путь к нему в команде. RepoGuard ничего не запускает.", "Revoke the key first. Save a backup and create replacements.txt outside the repository with one line literal:OLD_SECRET==>***REMOVED***. Set its path in the command. RepoGuard does not execute anything.");
        p.commands = vec!["git bundle create backup.bundle --all".into(), "git filter-repo --replace-text ../replacements.txt".into()];
        warn(&mut p, "Бэкап и replacements.txt содержат секрет: храни их безопасно. git push --force переписывает общую историю: согласуй это с командой; участникам понадобится новый клон. Ключ всё равно надо отозвать и перевыпустить.", "The backup and replacements.txt contain the secret: protect them. git push --force rewrites shared history: coordinate with your team; collaborators need a fresh clone. Revoke and rotate the key anyway.");
        return Ok(p);
    }
    if f.kind.is_empty() && f.git_status == GitStatus::Untracked {
        let mut p = base(FixKind::GitIgnore, "Не добавлять файл с секретом в git", "Keep secret file out of git", "Добавим точный путь в .gitignore. Сам файл останется на компьютере.", "Add the exact path to .gitignore. The file stays on your computer.");
        p.changes.push(ignored(root, &f.file, detector)?); return Ok(p);
    }
    if [misconfig::SUPABASE_NO_RLS, misconfig::SUPABASE_RLS_OFF].contains(&f.rule_id.as_str()) {
        let mut p = base(FixKind::EnableRls, "Включить RLS для таблиц", "Enable table RLS", "Создадим новую миграцию для всех найденных таблиц без RLS. Старые миграции останутся прежними.", "Create a new migration for all detected tables without RLS. Existing migrations stay unchanged.");
        let mut sql = String::from("begin;\n-- Без политик доступ закрыт всем, кроме service_role (и ролей с BYPASSRLS).\n-- Пример политики владельца; проверь колонку user_id перед использованием:\n-- create policy owner_access on public.TABLE_NAME to authenticated\n-- using (auth.uid() = user_id) with check (auth.uid() = user_id);\n");
        let tables: BTreeSet<_> = report.findings.iter().filter(|f| [misconfig::SUPABASE_NO_RLS, misconfig::SUPABASE_RLS_OFF].contains(&f.rule_id.as_str())).map(|f| f.masked_secret.as_str()).collect();
        for table in tables { sql.push_str(&format!("alter table public.{} enable row level security;\n", ident(table)?)); }
        sql.push_str("commit;\n");
        warn(&mut p, "Без политик приложение потеряет доступ к данным. Проверь политики перед запуском миграции. Создание файла ещё не применяет его к базе.", "Without policies the app loses data access. Review policies before running the migration. Creating the file does not apply it to the database.");
        guard_sql(root, &mut p)?;
        p.changes.push(migration(root, "enable_rls", sql, detector)?); return Ok(p);
    }
    if f.rule_id == misconfig::SUPABASE_OPEN_POLICY { return restrict(root, f, detector); }
    if !f.kind.is_empty() || f.line == 0 { return Err(unsupported()); }
    move_secret(root, f, detector)
}

fn ident(s: &str) -> Result<String> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || s.as_bytes()[0].is_ascii_digit() { return Err(unsupported()); }
    Ok(format!("\"{s}\""))
}
// UTC calendar conversion, no extra date dependency.
fn timestamp() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let z = seconds / 86400 + 719468; let era = z / 146097; let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1; let month = mp + if mp < 10 { 3 } else { -9 };
    format!("{:04}{month:02}{day:02}{:02}{:02}{:02}", y + i64::from(month <= 2), seconds / 3600 % 24, seconds / 60 % 60, seconds % 60)
}
fn migration(root: &Path, suffix: &str, sql: String, d: &Detector) -> Result<FileChange> {
    let path = format!("supabase/migrations/{}_repoguard_{suffix}.sql", timestamp());
    if read(root, &path)?.is_some() { return Err(fail("Миграция с таким именем уже есть. Повтори предпросмотр через секунду.", "Migration name already exists. Retry preview in a second.")); }
    change(root, &path, sql, d)
}
fn sql_files(root: &Path) -> Result<Vec<(String, String)>> {
    fn walk(root: &Path, rel: &str, out: &mut Vec<(String, String)>) -> Result<()> {
        let path = safe_path(root, rel)?;
        if !path.exists() { return Ok(()); }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let child = format!("{rel}/{name}");
            let p = safe_path(root, &child)?;
            if p.is_dir() { walk(root, &child, out)?; }
            else if name.ends_with(".sql") { out.push((child.clone(), read(root, &child)?.ok_or_else(changed)?)); }
        }
        Ok(())
    }
    let mut out = vec![]; walk(root, "supabase", &mut out)?; out.sort_by(|a,b| a.0.cmp(&b.0)); Ok(out)
}
fn guard_sql(root: &Path, p: &mut FixPlan) -> Result<Vec<(String, String)>> {
    let files = sql_files(root)?;
    for (path, text) in &files { p.guards.push((path.clone(), Some(hash(text)?))); }
    Ok(files)
}
fn restrict(root: &Path, f: &crate::Finding, d: &Detector) -> Result<FixPlan> {
    let mut p = base(FixKind::RestrictPolicy, "Ограничить доступ владельцем строки", "Restrict access to the row owner", "Создадим новую миграцию: заменим открытую политику проверкой владельца строки. Проверь тип и смысл колонки владельца.", "Create a new migration replacing the open policy with a row-owner check. Review the owner column type and meaning.");
    let files = guard_sql(root, &mut p)?;
    let sql = files.iter().find(|(path, _)| path == &f.file).map(|(_,s)| s).ok_or_else(changed)?;
    let re = regex::Regex::new(r#"(?is)create\s+policy\s+("(?:[^"]|"")*"|[A-Za-z_][A-Za-z0-9_]*)\s+on\s+(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?([^;]*);"#)?;
    let cap = re.captures_iter(sql).find(|c| sql[..c.get(0).unwrap().start()].bytes().filter(|b| *b == b'\n').count() + 1 == f.line).ok_or_else(changed)?;
    let table = &cap[2]; let body = &cap[3];
    let command = regex::Regex::new(r"(?i)\bfor\s+(insert|update|delete|select|all)\b")?.captures(body).map(|c| c[1].to_ascii_lowercase()).unwrap_or("all".into());
    if format!("{}: {}", table.to_ascii_lowercase(), command.to_ascii_uppercase()) != f.masked_secret { return Err(changed()); }
    let policy = if cap[1].starts_with('"') { cap[1].to_string() } else { ident(&cap[1].to_ascii_lowercase())? };
    let create = regex::Regex::new(&format!(r#"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?{}"?\s*\((.*?)\);"#, regex::escape(table)))?;
    let mut owner = None;
    for (_, text) in &files {
        for c in create.captures_iter(text) {
            for candidate in ["user_id", "owner_id", "profile_id", "author_id", "created_by"] {
                if regex::Regex::new(&format!(r#"(?im)(?:^|,)\s*"?{candidate}"?\s+"#))?.is_match(&c[1]) { owner = Some(candidate); break; }
            }
        }
    }
    if owner.is_none() { warn(&mut p, "Проверь колонку владельца: не удалось найти её в CREATE TABLE, использован user_id.", "Check the owner column: none found in CREATE TABLE; user_id was used."); }
    let check = format!("auth.uid() = {}", ident(owner.unwrap_or("user_id"))?);
    let clauses = match command.as_str() { "insert" => format!("with check ({check})"), "all" | "update" => format!("using ({check}) with check ({check})"), _ => format!("using ({check})") };
    // Preserve roles and permissive/restrictive mode; changing them could widen access.
    let prefix = body.split_once('(').map(|(s,_)| s).unwrap_or(body);
    let role_re = regex::Regex::new(r"(?i)\bto\s+(.+?)(?:\s+using|\s+with\s+check|$)")?;
    let roles = role_re.captures(prefix).map(|c| c[1].trim().to_string()).unwrap_or("public".into());
    if !roles.chars().all(|c| c.is_ascii_alphanumeric() || "_\", ".contains(c)) { return Err(unsupported()); }
    let mode = if body.to_ascii_lowercase().contains("as restrictive") { "restrictive" } else { "permissive" };
    let sql = format!("begin;\n-- Проверь колонку владельца и остальные политики таблицы перед применением.\ndrop policy {policy} on public.{};\ncreate policy {policy} on public.{} as {mode} for {command} to {roles} {clauses};\ncommit;\n", ident(table)?, ident(table)?);
    warn(&mut p, "Проверь остальные политики: они могут разрешать доступ независимо от этой. Миграцию нужно отдельно применить к базе.", "Review other policies: they may independently grant access. Apply the migration to the database separately.");
    p.changes.push(migration(root, "restrict_policy", sql, d)?); Ok(p)
}

/// Имя переменной окружения из имени поля перед значением: `dbPassword: "…"` → DB_PASSWORD.
fn env_name_from(prefix: &str) -> Option<String> {
    let re = regex::Regex::new(r#"([A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:=>|:=|=|:)\s*$"#).ok()?;
    let raw = re.captures(prefix)?.get(1)?.as_str();
    let words = crate::keyvalue::words(raw);
    (!words.is_empty()).then(|| words.join("_").to_uppercase())
}

fn move_secret(root: &Path, f: &crate::Finding, d: &Detector) -> Result<FixPlan> {
    let ext = Path::new(&f.file).extension().and_then(|s| s.to_str()).unwrap_or("");
    if !["js", "jsx", "ts", "tsx", "mjs", "cjs", "py"].contains(&ext) { return Err(unsupported()); }
    let text = read(root, &f.file)?.ok_or_else(changed)?;
    if !d.scan_text(&f.file, &text).iter().any(|n| n.rule_id == f.rule_id && n.line == f.line && n.column == f.column && n.fingerprint == f.fingerprint) { return Err(changed()); }
    let start = text.split_inclusive('\n').take(f.line - 1).map(str::len).sum::<usize>();
    let line = text[start..].split('\n').next().ok_or_else(changed)?;
    let column = line.char_indices().nth(f.column.saturating_sub(1)).map(|(i,_)| i).ok_or_else(changed)?;
    let pos = start + column;
    let quote = *text.as_bytes().get(pos.wrapping_sub(1)).ok_or_else(unsupported)?;
    if !b"'\"".contains(&quote) { return Err(unsupported()); }
    let end = text[pos..].find(quote as char).map(|i| pos + i).ok_or_else(unsupported)?;
    let secret = &text[pos..end];
    if secret.contains(['\\', '\n', '\r', '$', '`']) || crate::util::fingerprint(&f.rule_id, &f.file, secret) != f.fingerprint { return Err(unsupported()); }
    // Reject prefixed/triple Python strings and JS object keys / property names.
    if pos >= 2 && (text.as_bytes()[pos-2].is_ascii_alphanumeric() || b"'\"".contains(&text.as_bytes()[pos-2])) { return Err(unsupported()); }
    if text[end+1..].trim_start().starts_with(':') || text.as_bytes().get(end+1) == Some(&quote) { return Err(unsupported()); }
    let env = read(root, ".env")?.unwrap_or_default();
    let name = if f.rule_id.contains("openai") { "OPENAI_API_KEY".to_string() } else if f.rule_id.contains("stripe") { "STRIPE_SECRET_KEY".to_string() } else if f.rule_id.contains("github") { "GITHUB_TOKEN".to_string() }
        else if f.rule_id.starts_with("repoguard-hardcoded") { env_name_from(&line[..column.saturating_sub(1)]).unwrap_or_else(|| "SECRET_1".into()) }
        else { "SECRET_1".to_string() };
    let mut name = name;
    let mut index = 1;
    let existing = loop {
        let values: Vec<_> = env.lines().filter_map(|l| l.trim().strip_prefix("export ").unwrap_or(l.trim()).split_once('=')).filter(|(k,_)| k.trim() == name).map(|(_,v)| v.trim()).collect();
        if values.is_empty() { break false; }
        if values.iter().all(|v| v.trim_matches(['\'', '"']) == secret) { break true; }
        index += 1; name = format!("SECRET_{index}");
    };
    let mut after_env = env;
    if !existing {
        if !after_env.is_empty() && !after_env.ends_with('\n') { after_env.push('\n'); }
        after_env.push_str(&format!("{name}='{secret}'\n"));
    }
    let replacement = if ext == "py" { format!("os.environ[\"{name}\"]") } else { format!("process.env.{name}") };
    let mut code = format!("{}{}{}", &text[..pos-1], replacement, &text[end+1..]);
    if ext == "py" && !regex::Regex::new(r"(?m)^import os\s*(?:#.*)?$")?.is_match(&text) {
        // Insert immediately before the containing top-level statement, after docstrings/future imports.
        if line.starts_with(char::is_whitespace) { return Err(fail("Добавь import os на верхнем уровне и повтори предпросмотр.", "Add import os at module level and retry preview.")); }
        code.insert_str(start, "import os\n");
    }
    let mut p = base(FixKind::MoveSecretToEnv, "Перенести секрет в .env", "Move secret to .env", "Заменим строковый литерал чтением переменной окружения, сохраним значение в .env и добавим .env в .gitignore.", "Replace the string literal with an environment variable, save its value to .env and add .env to .gitignore.");
    warn(&mut p, "Настрой загрузку .env в серверном окружении. Браузер не должен получать этот ключ; process.env не делает клиентский код безопасным. Бэкапы содержат секреты — храни их безопасно.", "Configure .env loading on the server. Never expose this key to the browser; process.env does not secure client code. Backups contain secrets: protect them.");
    if f.git_status == GitStatus::Tracked { warn(&mut p, "Ключ уже был в git — после переноса его всё равно нужно отозвать и перевыпустить", "The key was already in git — revoke and rotate it even after moving it"); }
    p.changes.push(change(root, &f.file, code, d)?);
    p.changes.push(change(root, ".env", after_env, d)?);
    p.changes.push(ignored(root, ".env", d)?);
    Ok(p)
}

fn verify(root: &Path, p: &FixPlan) -> Result<()> {
    for (path, expected) in &p.guards {
        if read(root, path)?.as_deref().map(hash).transpose()? != *expected { return Err(changed()); }
    }
    for c in &p.changes {
        if read(root, &c.path)?.as_deref().map(hash).transpose()? != c.expected_hash { return Err(changed()); }
    }
    Ok(())
}
fn atomic_write(path: &Path, text: &str) -> Result<()> {
    let parent = path.parent().ok_or_else(unsupported)?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".repoguard-{}.tmp", id()));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new(); options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        let mut file = options.open(&temp)?;
        file.write_all(text.as_bytes())?; file.sync_all()?; drop(file);
        if let Ok(meta) = fs::metadata(path) { fs::set_permissions(&temp, meta.permissions())?; }
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(temp); }
    result
}

/// backup_root is supplied by the host application, never by the webview.
pub fn apply(root: &Path, plan: &FixPlan, backup_root: &Path) -> Result<ApplyResult> {
    if [FixKind::HistoryGuide, FixKind::UpgradeDependency].contains(&plan.kind) { return Err(unsupported()); }
    verify(root, plan)?;
    let backup = backup_root.join(format!("{}-{}", timestamp(), id()));
    fs::create_dir_all(&backup)?;
    let backup = backup.canonicalize()?;
    for c in &plan.changes {
        if let Some(before) = &c.before { atomic_write(&safe_path(&backup, &c.path)?, before)?; }
    }
    let mut written: Vec<&FileChange> = vec![];
    for c in &plan.changes {
        if c.before.as_deref() == Some(c.after.as_str()) { continue; }
        let result = (|| -> Result<()> {
            // Recheck immediately before each write as well as the batch preflight.
            if read(root, &c.path)?.as_deref().map(hash).transpose()? != c.expected_hash { return Err(changed()); }
            atomic_write(&safe_path(root, &c.path)?, &c.after)
        })();
        if result.is_err() {
            let mut rollback_ok = true;
            for old in written.iter().rev() {
                let restored = safe_path(root, &old.path).and_then(|path| match &old.before {
                    Some(before) => atomic_write(&path, before), None => fs::remove_file(path).map_err(Into::into),
                });
                rollback_ok &= restored.is_ok();
            }
            return Err(fail(&format!("Не удалось применить исправление. Откат: {}. Копии: {}", rollback_ok, backup.display()), &format!("Could not apply fix. Rollback: {}. Backups: {}", rollback_ok, backup.display())));
        }
        written.push(c);
    }
    Ok(ApplyResult { changed_files: written.iter().map(|c| c.path.clone()).collect(), backup_path: backup.display().to_string() })
}

/// No shell or user-supplied command. Only a private command created by plan().
pub fn run_command(root: &Path, plan: &FixPlan, detector: &Detector) -> Result<CommandResult> {
    if plan.kind != FixKind::UpgradeDependency { return Err(unsupported()); }
    verify(root, plan)?;
    let (manifest, command) = plan.command.as_ref().ok_or_else(unsupported)?;
    let path = safe_path(root, manifest)?;
    let cwd = path.parent().ok_or_else(unsupported)?;
    let mut words = command.split_whitespace();
    let program = words.next().ok_or_else(unsupported)?;
    let args: Vec<_> = words.map(|s| s.trim_matches('"')).collect();
    // На Windows npm, composer, bundle — это npm.cmd / .bat: Command::new их сам не находит.
    let candidates: Vec<String> = if cfg!(windows) {
        vec![program.to_string(), format!("{program}.cmd"), format!("{program}.bat")]
    } else {
        vec![program.to_string()]
    };
    let mut spawned = None;
    for candidate in &candidates {
        let mut cmd = Command::new(candidate);
        cmd.args(&args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)] { use std::os::windows::process::CommandExt; cmd.creation_flags(0x08000000); }
        match cmd.spawn() {
            Ok(child) => { spawned = Some(child); break; }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => break,
        }
    }
    let mut child = spawned.ok_or_else(|| fail("Не удалось запустить менеджер пакетов. Проверь, что он установлен и доступен в PATH.", "Could not start the package manager. Check installation and PATH."))?;
    fn drain(mut stream: impl Read) -> Vec<u8> {
        let mut kept = vec![]; let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf) { if n == 0 { break; } let take = n.min(10240usize.saturating_sub(kept.len())); kept.extend_from_slice(&buf[..take]); }
        kept
    }
    let stdout = child.stdout.take().ok_or_else(unsupported)?;
    let stderr = child.stderr.take().ok_or_else(unsupported)?;
    let out = std::thread::spawn(move || drain(stdout)); let err = std::thread::spawn(move || drain(stderr));
    let status = child.wait()?;
    let output = format!("{}\n{}", String::from_utf8_lossy(&out.join().unwrap_or_default()), String::from_utf8_lossy(&err.join().unwrap_or_default()));
    Ok(CommandResult { output: display("command.log", &output, detector), exit_code: status.code() })
}
