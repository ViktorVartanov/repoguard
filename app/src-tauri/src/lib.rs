//! Бэкенд приложения: команды, которые вызывает интерфейс, и запуск скана в фоне.

mod storage;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use repoguard_core::fix::{self, ApplyResult, CommandResult, FixPlan};
use repoguard_core::report::{self, Lang};
use repoguard_core::source::{parse_remote, token_allowed_for};
use repoguard_core::{
    run_scan, Cancelled, Detector, Progress, ProgressEvent, RuleSet, ScanOptions, ScanReport, ScanRequest, Target,
};
use serde::Serialize;
use storage::{HistoryEntry, IgnoredEntry, Settings, Storage};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_opener::OpenerExt;

const KEYRING_SERVICE: &str = "RepoGuard";
const KEYRING_USER: &str = "github-token";

struct AppState {
    storage: Storage,
    detector: OnceLock<Arc<Detector>>,
    running: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Планы исправлений, которые пользователь видел в предпросмотре: id плана → (id отчёта, план)
    fixes: Mutex<HashMap<String, (String, FixPlan)>>,
}

impl AppState {
    fn detector(&self) -> Result<Arc<Detector>, String> {
        if let Some(d) = self.detector.get() {
            return Ok(d.clone());
        }
        let rules = RuleSet::builtin().map_err(|e| format!("Не удалось загрузить правила: {e}"))?;
        Ok(self.detector.get_or_init(|| Arc::new(Detector::new(rules))).clone())
    }
}

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// ---------------------------------------------------------------- общее

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: String,
    rules_count: usize,
    /// Правила для Terraform, Kubernetes, Docker и т.д. (KICS)
    iac_rules_count: usize,
    data_dir: String,
}

#[tauri::command]
fn app_info(state: State<AppState>) -> CmdResult<AppInfo> {
    Ok(AppInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        rules_count: state.detector()?.rules.rules.len(),
        iac_rules_count: repoguard_core::iac::rule_count(),
        data_dir: state.storage.dir().display().to_string(),
    })
}

#[tauri::command]
fn get_settings(state: State<AppState>) -> Settings {
    state.storage.settings()
}

#[tauri::command]
fn save_settings(state: State<AppState>, settings: Settings) -> CmdResult<()> {
    let mut s = settings;
    s.scan.max_commits = s.scan.max_commits.clamp(1, 1_000_000);
    s.scan.max_file_kb = s.scan.max_file_kb.clamp(16, 64 * 1024);
    state.storage.save_settings(&s).map_err(err)
}

// ---------------------------------------------------------------- токен GitHub

fn keyring_entry() -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| format!("Хранилище паролей недоступно: {e}"))
}

fn read_token() -> Option<String> {
    keyring_entry().ok()?.get_password().ok().filter(|t| !t.trim().is_empty())
}

#[tauri::command]
fn token_status() -> bool {
    read_token().is_some()
}

#[tauri::command]
fn save_token(token: String) -> CmdResult<()> {
    let token = token.trim();
    if token.is_empty() {
        return Err("Токен пустой.".into());
    }
    if token.len() > 512 || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Это не похоже на токен GitHub.".into());
    }
    keyring_entry()?
        .set_password(token)
        .map_err(|e| format!("Не удалось сохранить токен в диспетчере учётных данных: {e}"))
}

#[tauri::command]
fn delete_token() -> CmdResult<()> {
    match keyring_entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(format!("Не удалось удалить токен: {e}")),
    }
}

// ---------------------------------------------------------------- цель скана

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TargetInfo {
    /// "folder" | "remote" | "invalid"
    kind: &'static str,
    display: String,
    message: String,
}

fn resolve_target(input: &str, lang: &str) -> Result<Target, String> {
    let trimmed = input.trim();
    let path = PathBuf::from(trimmed);
    if !trimmed.is_empty() && (path.is_absolute() || looks_like_path(trimmed)) {
        if path.is_dir() {
            return Ok(Target::Folder(path));
        }
        return Err(repoguard_core::Msg::new("Папка не найдена.", "Folder not found.").get(lang).to_string());
    }
    parse_remote(trimmed).map(Target::Remote).map_err(|m| m.get(lang).to_string())
}

fn looks_like_path(s: &str) -> bool {
    s.starts_with('/') || s.starts_with("\\\\") || s.starts_with('.') || s.contains('\\') || s.chars().nth(1) == Some(':')
}

#[tauri::command]
fn validate_target(state: State<AppState>, input: String) -> TargetInfo {
    let lang = state.storage.settings().language;
    match resolve_target(&input, &lang) {
        Ok(Target::Folder(p)) => TargetInfo { kind: "folder", display: p.display().to_string(), message: String::new() },
        Ok(Target::Remote(r)) => TargetInfo { kind: "remote", display: r.display_name, message: r.clone_url },
        Err(e) => TargetInfo { kind: "invalid", display: String::new(), message: e },
    }
}

// ---------------------------------------------------------------- скан

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressPayload {
    scan_id: String,
    event: ProgressEvent,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FinishedPayload {
    scan_id: String,
    report_id: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct FailedPayload {
    scan_id: String,
    message: String,
    cancelled: bool,
}

struct EmitProgress {
    app: AppHandle,
    scan_id: String,
    cancel: Arc<AtomicBool>,
}

impl Progress for EmitProgress {
    fn event(&self, event: ProgressEvent) {
        let _ = self.app.emit("scan://progress", ProgressPayload { scan_id: self.scan_id.clone(), event });
    }
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    state: State<AppState>,
    scan_id: String,
    input: String,
    options: ScanOptions,
) -> CmdResult<String> {
    // id создаёт интерфейс ДО вызова: иначе первые события прогресса могли прийти раньше ответа и потеряться
    if scan_id.is_empty() || scan_id.len() > 64 || state.running.lock().unwrap().contains_key(&scan_id) {
        return Err("Некорректный id скана".into());
    }
    let lang = state.storage.settings().language;
    let target = resolve_target(&input, &lang)?;
    let detector = state.detector()?;
    let cancel = Arc::new(AtomicBool::new(false));
    state.running.lock().unwrap().insert(scan_id.clone(), cancel.clone());

    let ignored: HashSet<String> = state.storage.ignored().into_iter().map(|e| e.fingerprint).collect();
    let token = match &target {
        Target::Remote(repo) if token_allowed_for(&repo.clone_url) => read_token(),
        Target::Remote(_) | Target::Folder(_) => None,
    };
    let id = scan_id.clone();

    std::thread::Builder::new()
        .name("repoguard-scan".into())
        .spawn(move || {
            let progress = EmitProgress { app: app.clone(), scan_id: id.clone(), cancel };
            let request = ScanRequest {
                target,
                options,
                token: token.as_deref(),
                ignored: &ignored,
                osv_base_url: repoguard_core::deps::osv::DEFAULT_BASE_URL,
            };
            // Паника внутри скана не должна оставить интерфейс в вечной «загрузке»
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_scan(&request, &detector, &progress)));

            let state = app.state::<AppState>();
            state.running.lock().unwrap().remove(&id);

            match result {
                Ok(Ok(report)) => match state.storage.save_report(&report) {
                    Ok(()) => {
                        let _ = app.emit("scan://finished", FinishedPayload { scan_id: id, report_id: report.id });
                    }
                    Err(e) => {
                        let _ = app.emit(
                            "scan://failed",
                            FailedPayload { scan_id: id, message: format!("Не удалось сохранить отчёт: {e}"), cancelled: false },
                        );
                    }
                },
                Ok(Err(e)) => {
                    let cancelled = e.downcast_ref::<Cancelled>().is_some();
                    let message = repoguard_core::msg::error_text(&e, &lang);
                    let _ = app.emit("scan://failed", FailedPayload { scan_id: id, message, cancelled });
                }
                Err(_) => {
                    let _ = app.emit(
                        "scan://failed",
                        FailedPayload {
                            scan_id: id,
                            message: "Внутренняя ошибка при сканировании. Попробуй ещё раз.".into(),
                            cancelled: false,
                        },
                    );
                }
            }
        })
        .map_err(err)?;

    Ok(scan_id)
}

#[tauri::command]
fn cancel_scan(state: State<AppState>, scan_id: String) {
    if let Some(flag) = state.running.lock().unwrap().get(&scan_id) {
        flag.store(true, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------- история и отчёты

#[tauri::command]
fn list_history(state: State<AppState>) -> Vec<HistoryEntry> {
    state.storage.history()
}

#[tauri::command]
fn get_report(state: State<AppState>, id: String) -> CmdResult<ScanReport> {
    Ok(report_without_ignored(&state, state.storage.report(&id).map_err(err)?))
}

#[tauri::command]
fn delete_report(state: State<AppState>, id: String) -> CmdResult<()> {
    state.storage.delete_report(&id).map_err(err)
}

#[tauri::command]
fn clear_history(state: State<AppState>) -> CmdResult<()> {
    state.storage.clear_history().map_err(err)
}

/// Отчёт без находок из игнор-листа, с пересчитанной оценкой.
fn report_without_ignored(state: &AppState, mut r: ScanReport) -> ScanReport {
    let ignored: HashSet<String> = state.storage.ignored().into_iter().map(|e| e.fingerprint).collect();
    r.vulnerabilities = repoguard_core::deps::group_vulnerabilities(r.vulnerabilities);
    let before = r.findings.len() + r.vulnerabilities.len();
    r.findings.retain(|f| !ignored.contains(&f.fingerprint));
    r.vulnerabilities = repoguard_core::deps::filter_ignored(r.vulnerabilities, &ignored);
    r.schema_version = 2;
    r.stats.ignored_findings += before - r.findings.len() - r.vulnerabilities.len();
    r.grade = repoguard_core::model::final_grade(&r.findings, &r.vulnerabilities, &r.warnings);
    r.summary = repoguard_core::summary::build(&r.findings, &r.vulnerabilities, &r.warnings);
    r
}

#[tauri::command]
fn export_report(state: State<AppState>, id: String, format: String, path: String, lang: String) -> CmdResult<()> {
    let r = report_without_ignored(&state, state.storage.report(&id).map_err(err)?);
    let text = match format.as_str() {
        "html" => report::to_html(&r, Lang::parse(&lang)),
        "json" => report::to_json(&r),
        "sarif" => report::to_sarif(&r),
        "sbom" => repoguard_core::sbom::cyclonedx(&r),
        _ => return Err("Неизвестный формат".into()),
    };
    std::fs::write(&path, text).map_err(|e| format!("Не удалось сохранить файл: {e}"))
}

/// Проверка своего сайта: сетевые запросы — в отдельном потоке, окно не подвисает.
#[tauri::command]
async fn check_site(url: String) -> CmdResult<repoguard_core::website::SiteReport> {
    tauri::async_runtime::spawn_blocking(move || repoguard_core::website::check_site(&url))
        .await
        .map_err(err)?
        .map_err(err)
}

// ---------------------------------------------------------------- игнор-лист

#[tauri::command]
fn list_ignored(state: State<AppState>) -> Vec<IgnoredEntry> {
    state.storage.ignored()
}

#[tauri::command]
fn ignore_finding(state: State<AppState>, fingerprint: String, title: String, file: String, source: String) -> CmdResult<()> {
    if fingerprint.is_empty() {
        return Err("Пустой отпечаток".into());
    }
    let added_at =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    state.storage.add_ignored(IgnoredEntry { fingerprint, title, file, source, added_at }).map_err(err)
}

#[tauri::command]
fn unignore_finding(state: State<AppState>, fingerprint: String) -> CmdResult<()> {
    state.storage.remove_ignored(&fingerprint).map_err(err)
}

// ---------------------------------------------------------------- открыть во внешней программе

#[tauri::command]
fn open_url(app: AppHandle, url: String) -> CmdResult<()> {
    if !url.starts_with("https://") {
        return Err("Открываем только https-ссылки".into());
    }
    app.opener().open_url(url, None::<&str>).map_err(err)
}

/// Показать файл из отчёта по локальной папке в Проводнике. Путь проверяем: только внутри папки скана.
#[tauri::command]
fn reveal_file(app: AppHandle, state: State<AppState>, report_id: String, file: String) -> CmdResult<()> {
    let r = state.storage.report(&report_id).map_err(err)?;
    if r.source.kind != repoguard_core::model::SourceKind::LocalFolder {
        return Err("Файл находится в удалённом репозитории — открой его на GitHub.".into());
    }
    let root = Path::new(&r.source.location).canonicalize().map_err(|_| "Папка больше не существует.".to_string())?;
    let target = root.join(&file);
    let target = target.canonicalize().map_err(|_| "Файл больше не существует (возможно, удалён).".to_string())?;
    if !target.starts_with(&root) {
        return Err("Некорректный путь.".into());
    }
    app.opener().reveal_item_in_dir(target).map_err(err)
}

#[tauri::command]
fn open_data_dir(app: AppHandle, state: State<AppState>) -> CmdResult<()> {
    app.opener()
        .open_path(state.storage.dir().display().to_string(), None::<&str>)
        .map_err(err)
}

// ---------------------------------------------------------------- исправления

/// Корень папки отчёта: исправлять можно только локальную папку.
fn fix_root(state: &AppState, report_id: &str) -> CmdResult<(ScanReport, PathBuf, String)> {
    let lang = state.storage.settings().language;
    let r = state.storage.report(report_id).map_err(err)?;
    if r.source.kind != repoguard_core::model::SourceKind::LocalFolder {
        return Err(if lang == "en" { "Fixes are available for local folders only." } else { "Исправления доступны для папки на компьютере." }.into());
    }
    let root = Path::new(&r.source.location).canonicalize()
        .map_err(|_| if lang == "en" { "The folder no longer exists." } else { "Папка больше не существует." }.to_string())?;
    Ok((r, root, lang))
}

/// Предпросмотр: что изменится. Ничего не пишет на диск.
#[tauri::command(async)]
fn plan_fix(state: State<AppState>, report_id: String, fingerprint: String) -> CmdResult<FixPlan> {
    let (r, root, lang) = fix_root(&state, &report_id)?;
    let detector = state.detector()?;
    let plan = fix::plan(&root, &r, &fingerprint, &detector).map_err(|e| repoguard_core::msg::error_text(&e, &lang))?;
    let mut plans = state.fixes.lock().unwrap();
    if plans.len() > 50 { plans.clear(); }
    plans.insert(plan.id.clone(), (report_id, plan.clone()));
    Ok(plan)
}

/// Применить план, который пользователь только что видел (по id, а не по данным из интерфейса).
#[tauri::command(async)]
fn apply_fix(state: State<AppState>, report_id: String, plan_id: String) -> CmdResult<ApplyResult> {
    let (_, root, lang) = fix_root(&state, &report_id)?;
    let (owner, plan) = state.fixes.lock().unwrap().remove(&plan_id)
        .ok_or_else(|| if lang == "en" { "Preview expired. Open the fix again." } else { "Предпросмотр устарел. Открой исправление заново." }.to_string())?;
    if owner != report_id { return Err("Некорректный план.".into()); }
    let backups = state.storage.dir().join("backups");
    fix::apply(&root, &plan, &backups).map_err(|e| repoguard_core::msg::error_text(&e, &lang))
}

/// Выполнить команду обновления пакета из плана (без оболочки, только команда, построенная RepoGuard).
#[tauri::command(async)]
fn run_fix_command(state: State<AppState>, report_id: String, plan_id: String) -> CmdResult<CommandResult> {
    let (_, root, lang) = fix_root(&state, &report_id)?;
    let (owner, plan) = state.fixes.lock().unwrap().get(&plan_id).cloned()
        .ok_or_else(|| if lang == "en" { "Preview expired. Open the fix again." } else { "Предпросмотр устарел. Открой исправление заново." }.to_string())?;
    if owner != report_id { return Err("Некорректный план.".into()); }
    let detector = state.detector()?;
    let result = fix::run_command(&root, &plan, &detector).map_err(|e| repoguard_core::msg::error_text(&e, &lang));
    state.fixes.lock().unwrap().remove(&plan_id);
    result
}

// ---------------------------------------------------------------- запуск

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let dir = app.path().app_data_dir().unwrap_or_else(|_| std::env::temp_dir().join("RepoGuard"));
            app.manage(AppState { storage: Storage::new(dir), detector: OnceLock::new(), running: Mutex::new(HashMap::new()), fixes: Mutex::new(HashMap::new()) });
            // Правила компилируем заранее, чтобы первый скан начался мгновенно
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let _ = handle.state::<AppState>().detector();
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            check_site,
            get_settings,
            save_settings,
            token_status,
            save_token,
            delete_token,
            validate_target,
            start_scan,
            cancel_scan,
            list_history,
            get_report,
            delete_report,
            clear_history,
            export_report,
            list_ignored,
            ignore_finding,
            unignore_finding,
            open_url,
            reveal_file,
            open_data_dir,
            plan_fix,
            apply_fix,
            run_fix_command,
        ])
        .run(tauri::generate_context!())
        .expect("не удалось запустить RepoGuard");
}
