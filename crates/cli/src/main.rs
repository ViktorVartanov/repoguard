//! repoguard scan <папка | ссылка на репозиторий> [опции]
//! repoguard hook install — проверка секретов перед каждым коммитом
//! Код выхода: 0 — чисто, 1 — есть находки уровня High и выше (или выше порога --fail-on), 2 — ошибка.

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use clap::{Parser, Subcommand, ValueEnum};
use repoguard_core::model::Location;
use repoguard_core::report::{self, Lang};
use repoguard_core::source::parse_remote;
use repoguard_core::{
    run_scan, Detector, Progress, ProgressEvent, RuleSet, ScanOptions, ScanReport, ScanRequest, Severity, Stage, Target,
};

#[derive(Parser)]
#[command(name = "repoguard", version, about = "Поиск утёкших ключей, токенов и паролей и уязвимых зависимостей")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
    Html,
    /// SBOM: список компонентов в формате CycloneDX 1.5
    Cyclonedx,
}

#[derive(Subcommand)]
enum Command {
    /// Сканировать папку или репозиторий (https://github.com/owner/repo, owner/repo)
    Scan {
        target: String,
        /// Не сканировать историю git
        #[arg(long)]
        no_history: bool,
        /// Не проверять зависимости (без интернета)
        #[arg(long)]
        no_deps: bool,
        /// Сколько последних коммитов проверять (по умолчанию вся история)
        #[arg(long, default_value_t = repoguard_core::engine::FULL_HISTORY)]
        max_commits: usize,
        /// Формат вывода
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Записать отчёт в файл вместо вывода на экран
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Язык отчёта: ru или en
        #[arg(long, default_value = "ru")]
        lang: String,
        /// Свой файл правил в формате gitleaks.toml (вместо встроенных)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Не показывать прогресс
        #[arg(long, short)]
        quiet: bool,
        /// С какого уровня возвращать код 1: low, medium, high, critical
        #[arg(long, value_enum, default_value_t = Level::High)]
        fail_on: Level,
    },
    /// Проверка секретов перед коммитом (git pre-commit hook)
    Hook {
        #[command(subcommand)]
        action: HookAction,
    },
    /// MCP-сервер (stdio) для ИИ-ассистентов: Claude, Cursor, Copilot и др. запускают проверку и читают отчёт.
    Mcp,
    /// Проверить свой сайт после деплоя: HTTPS, заголовки, cookie, открытые .env/.git и карты исходников.
    /// Только безопасные GET-запросы; проверяй только сайты, которыми владеешь.
    Site {
        /// Адрес сайта: example.com или https://example.com
        url: String,
        /// Формат вывода: text или json
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Язык: ru или en
        #[arg(long, default_value = "ru")]
        lang: String,
        /// С какого уровня возвращать код 1
        #[arg(long, value_enum, default_value_t = Level::High)]
        fail_on: Level,
    },
}

#[derive(Subcommand)]
enum HookAction {
    /// Поставить хук в репозиторий: коммит с секретом будет остановлен
    Install {
        /// Папка репозитория (по умолчанию текущая)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Заменить чужой pre-commit хук
        #[arg(long)]
        force: bool,
    },
    /// Убрать хук RepoGuard
    Uninstall {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Проверить изменения, подготовленные к коммиту (так хук и вызывается)
    Run {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Язык сообщений: ru или en (по умолчанию — по LANG)
        #[arg(long)]
        lang: Option<String>,
        /// С какого уровня останавливать коммит
        #[arg(long, value_enum, default_value_t = Level::High)]
        fail_on: Level,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    fn severity(self) -> Severity {
        match self {
            Level::Low => Severity::Low,
            Level::Medium => Severity::Medium,
            Level::High => Severity::High,
            Level::Critical => Severity::Critical,
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("\x1b[31mОшибка:\x1b[0m {e:#}");
            ExitCode::from(2)
        }
    }
}

struct Spinner {
    quiet: bool,
    cancelled: AtomicBool,
    last: Mutex<String>,
}

impl Progress for Spinner {
    fn event(&self, event: ProgressEvent) {
        if self.quiet {
            return;
        }
        let line = match event {
            ProgressEvent::Stage { stage } => match stage {
                Stage::Preparing => "Подготовка…".to_string(),
                Stage::Cloning => "Скачиваю репозиторий…".to_string(),
                Stage::ScanningFiles => "Проверяю файлы…".to_string(),
                Stage::ScanningHistory => "Проверяю историю коммитов…".to_string(),
                Stage::CheckingDependencies => "Проверяю зависимости (OSV.dev)…".to_string(),
                Stage::Finishing => "Готовлю отчёт…".to_string(),
            },
            ProgressEvent::Clone { received_objects, total_objects, received_bytes } => format!(
                "Скачиваю репозиторий… {received_objects}/{total_objects} объектов, {:.1} МБ",
                received_bytes as f64 / 1_048_576.0
            ),
            ProgressEvent::Files { done, total } => format!("Проверяю файлы… {done}/{total}"),
            ProgressEvent::Commits { done, total } => format!("Проверяю историю… {done}/{total} коммитов"),
            ProgressEvent::Packages { total } => format!("Проверяю зависимости… {total} пакетов"),
            ProgressEvent::Found { .. } => return,
        };
        let mut last = self.last.lock().unwrap();
        if *last != line {
            eprint!("\r\x1b[2K{line}");
            let _ = std::io::stderr().flush();
            *last = line;
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let (target, no_history, no_deps, max_commits, format, output, lang, rules, quiet, fail_on) = match Cli::parse().command {
        Command::Scan { target, no_history, no_deps, max_commits, format, output, lang, rules, quiet, fail_on } =>
            (target, no_history, no_deps, max_commits, format, output, lang, rules, quiet, fail_on),
        Command::Hook { action } => return hook(action),
        Command::Site { url, format, lang, fail_on } => return site(&url, format, &lang, fail_on),
        Command::Mcp => {
            repoguard_core::mcp::serve(std::io::stdin().lock(), std::io::stdout().lock())?;
            return Ok(ExitCode::SUCCESS);
        }
    };

    let custom = rules.is_some();
    let rules = match rules {
        Some(file) => RuleSet::from_toml(&std::fs::read_to_string(&file)?)?,
        None => RuleSet::builtin()?,
    };
    let detector = if custom { Detector::rules_only(rules) } else { Detector::new(rules) };

    let path = PathBuf::from(&target);
    let target = if path.exists() {
        Target::Folder(path)
    } else {
        Target::Remote(parse_remote(&target)?)
    };

    let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.trim().is_empty());
    let ignored = HashSet::new();
    let request = ScanRequest {
        target,
        options: ScanOptions { history: !no_history, dependencies: !no_deps, max_commits, ..Default::default() },
        token: token.as_deref(),
        ignored: &ignored,
        osv_base_url: repoguard_core::deps::osv::DEFAULT_BASE_URL,
    };

    let spinner = Spinner { quiet, cancelled: AtomicBool::new(false), last: Mutex::new(String::new()) };
    let report = run_scan(&request, &detector, &spinner);
    if !quiet {
        eprint!("\r\x1b[2K");
    }
    let report = report?;

    let lang = Lang::parse(&lang);
    let text = match format {
        Format::Text => human(&report),
        Format::Json => report::to_json(&report),
        Format::Sarif => report::to_sarif(&report),
        Format::Html => report::to_html(&report, lang),
        Format::Cyclonedx => repoguard_core::sbom::cyclonedx(&report),
    };
    match output {
        Some(file) => {
            std::fs::write(&file, plain(&text))?;
            eprintln!("Отчёт сохранён: {}", file.display());
        }
        None => println!("{}", for_stdout(text)),
    }

    let dangerous = report.worst().is_some_and(|w| w >= fail_on.severity());
    Ok(if dangerous { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// Текст без цветовых кодов терминала (`[1m` и т.п.) — для файлов и перенаправленного вывода.
fn plain(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '' && chars.peek() == Some(&'[') {
            chars.next();
            // параметры до буквы-команды
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Цвета — только в терминале и если не задан NO_COLOR.
fn for_stdout(s: String) -> String {
    use std::io::IsTerminal;
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() { s } else { plain(&s) }
}

fn site(url: &str, format: Format, lang: &str, fail_on: Level) -> anyhow::Result<ExitCode> {
    let en = lang == "en";
    let report = repoguard_core::website::check_site(url)?;
    if matches!(format, Format::Json) {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        use std::fmt::Write as _;
        let mut s = String::new();
        let _ = writeln!(s, "\x1b[1m{} {}\x1b[0m ({} {}, {} {})", if en { "Site check:" } else { "Проверка сайта:" }, report.final_url,
            if en { "status" } else { "ответ" }, report.status, report.requests, if en { "requests" } else { "запросов" });
        if report.issues.is_empty() {
            let _ = writeln!(s, "{}", if en { "No problems found." } else { "Проблем не найдено." });
        }
        for i in &report.issues {
            let _ = writeln!(s, "{}[{}]\x1b[0m {} · {}", color(i.severity), if en { i.severity.as_str().to_uppercase() } else { i.severity.label_ru().to_string() },
                if en { &i.title } else { &i.title_ru }, i.evidence);
            let _ = writeln!(s, "    → {}", if en { &i.advice_en } else { &i.advice });
        }
        if !report.passed.is_empty() {
            let _ = writeln!(s, "\n{} {}", if en { "Passed:" } else { "В порядке:" }, report.passed.join(", "));
        }
        print!("{}", for_stdout(s));
    }
    Ok(if report.worst().is_some_and(|w| w >= fail_on.severity()) { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn hook(action: HookAction) -> anyhow::Result<ExitCode> {
    use repoguard_core::staged;
    match action {
        HookAction::Install { path, force } => {
            let dir = staged::hooks_dir(&path)?;
            std::fs::create_dir_all(&dir)?;
            let file = dir.join("pre-commit");
            if let Ok(old) = std::fs::read_to_string(&file) {
                if !old.contains(staged::HOOK_MARK) && !force {
                    anyhow::bail!("в {} уже есть другой pre-commit хук. Добавь в него строку `repoguard hook run` или запусти с --force, чтобы заменить", file.display());
                }
            }
            let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "repoguard".into());
            std::fs::write(&file, staged::hook_script(&exe))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))?;
            }
            println!("Хук установлен: {}\nТеперь коммит с ключом, токеном или паролем будет остановлен. Проверяются только добавленные строки.", file.display());
            Ok(ExitCode::SUCCESS)
        }
        HookAction::Uninstall { path } => {
            let file = staged::hooks_dir(&path)?.join("pre-commit");
            match std::fs::read_to_string(&file) {
                Ok(text) if text.contains(staged::HOOK_MARK) => {
                    std::fs::remove_file(&file)?;
                    println!("Хук RepoGuard удалён.");
                }
                Ok(_) => println!("pre-commit хук не от RepoGuard — не трогаю его."),
                Err(_) => println!("Хук RepoGuard не установлен."),
            }
            Ok(ExitCode::SUCCESS)
        }
        HookAction::Run { path, lang, fail_on } => {
            let en = lang.or_else(|| std::env::var("REPOGUARD_LANG").ok())
                .or_else(|| std::env::var("LANG").ok())
                .is_some_and(|l| l.to_ascii_lowercase().starts_with("en"));
            let detector = Detector::new(RuleSet::builtin()?);
            let findings = staged::scan_staged(&path, &detector)?;
            let block = staged::blocking(&findings, fail_on.severity());
            if block.is_empty() {
                return Ok(ExitCode::SUCCESS);
            }
            // VS Code и другие git-клиенты показывают вывод хука без терминала
            let msg = hook_message(&block, en);
            eprintln!("{}", if std::io::IsTerminal::is_terminal(&std::io::stderr()) && std::env::var_os("NO_COLOR").is_none() { msg } else { plain(&msg) });
            Ok(ExitCode::from(1))
        }
    }
}

/// Сообщение об остановленном коммите: где секрет, что с ним делать и как пропустить ложное срабатывание.
fn hook_message(block: &[&repoguard_core::Finding], en: bool) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if en {
        let _ = writeln!(s, "\x1b[1;31mRepoGuard stopped the commit:\x1b[0m staged changes contain {} secret(s).\n", block.len());
    } else {
        let _ = writeln!(s, "\x1b[1;31mRepoGuard остановил коммит:\x1b[0m в подготовленных изменениях найдено секретов: {}.\n", block.len());
    }
    for f in block {
        let at = repoguard_core::summary::place(f);
        let value = if f.masked_secret.is_empty() { String::new() } else { format!("  {}", f.masked_secret) };
        let _ = writeln!(s, "  {}[{}]\x1b[0m {at}  {}{value}", color(f.severity), if en { f.severity.as_str().to_uppercase() } else { f.severity.label_ru().to_string() }, f.title);
    }
    if en {
        let _ = write!(s, "\nMove the value to an environment variable or a gitignored file, then `git add` again.\n\
            Not a secret (test value, example)? Add the comment `repoguard:allow` at the end of that line.\n\
            Skip the check once: git commit --no-verify");
    } else {
        let _ = write!(s, "\nВынеси значение в переменную окружения или файл из .gitignore и снова сделай `git add`.\n\
            Это не секрет (тестовое значение, пример)? Допиши в конце строки комментарий `repoguard:allow`.\n\
            Пропустить проверку один раз: git commit --no-verify");
    }
    s
}

fn color(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "\x1b[1;31m",
        Severity::High => "\x1b[33m",
        Severity::Medium => "\x1b[93m",
        Severity::Low => "\x1b[37m",
    }
}

fn human(r: &ScanReport) -> String {
    use repoguard_core::model::{DependencyScope, GitStatus};
    use std::fmt::Write as _;
    let mut s = String::new();
    let st = &r.stats;
    let _ = writeln!(s, "RepoGuard · {} · оценка {}\n", r.source.display_name, r.grade);

    // Итог
    let _ = writeln!(s, "\x1b[1mИтог.\x1b[0m {}", r.summary.verdict);
    if !r.summary.actions.is_empty() {
        let _ = writeln!(s, "\nЧто сделать сначала:");
        for (i, a) in r.summary.actions.iter().enumerate() {
            let _ = writeln!(s, "  {}. {}[{}]\x1b[0m {}", i + 1, color(a.severity), a.severity.label_ru(), a.text);
            if !a.command.is_empty() {
                let _ = writeln!(s, "     {}", a.command);
            }
        }
    }

    // Утечки в git
    let leaks: Vec<_> = r.findings.iter().filter(|f| f.is_secret() && f.context.is_empty() && f.git_status != GitStatus::Ignored).collect();
    if !leaks.is_empty() {
        let _ = writeln!(s, "\n\x1b[1mУтечки в git ({})\x1b[0m", leaks.len());
        for f in leaks {
            let mut tags = String::new();
            if f.location == Location::HistoryOnly { tags.push_str("  \x1b[2m[только в истории]\x1b[0m"); }
            if f.git_status == GitStatus::Untracked { tags.push_str("  \x1b[2m[ещё не в git]\x1b[0m"); }
            if f.in_docs { tags.push_str("  \x1b[2m[в документации]\x1b[0m"); }
            if f.from_binary { tags.push_str("  \x1b[2m[из бинарного файла]\x1b[0m"); }
            let at = if f.line == 0 { format!("{} (файл целиком)", f.file) } else { format!("{}:{}  {}", f.file, f.line, f.masked_secret) };
            let _ = writeln!(s, "{}[{}]\x1b[0m {} · {at}{tags}", color(f.severity), f.severity.label_ru(), f.title);
            if !f.other_locations.is_empty() {
                let _ = writeln!(s, "    то же значение ещё в: {}", f.other_locations.join(", "));
            }
            if !f.previous_paths.is_empty() {
                let _ = writeln!(s, "    раньше: {}", f.previous_paths.join(", "));
            }
            if let Some(c) = &f.commit {
                let refs: Vec<&str> = f.reachable_from.iter()
                    .map(|x| x.trim_start_matches("refs/heads/").trim_start_matches("refs/tags/").trim_start_matches("refs/remotes/"))
                    .collect();
                let refs = if refs.is_empty() || f.location != Location::HistoryOnly { String::new() } else { format!(" · есть в: {}", refs.join(", ")) };
                let _ = writeln!(s, "    коммит {} · {} · {}{refs}", c.short_id, c.author, &report::format_time(c.time)[..10]);
            }
            let _ = writeln!(s, "    → {}", f.advice);
        }
    }

    // Ошибки настройки
    let config: Vec<_> = r.findings.iter().filter(|f| repoguard_core::summary::is_config_issue(f)).collect();
    if !config.is_empty() {
        let _ = writeln!(s, "\n\x1b[1mОшибки настройки ({})\x1b[0m", config.len());
        for f in config {
            let _ = writeln!(s, "{}[{}]\x1b[0m {} · {}  {}", color(f.severity), f.severity.label_ru(), repoguard_core::misconfig::title_ru(&f.rule_id).unwrap_or(&f.title), repoguard_core::summary::place(f), f.masked_secret);
            let _ = writeln!(s, "    → {}", f.advice);
        }
    }

    // Уязвимости в коде
    let code: Vec<_> = r.findings.iter().filter(|f| repoguard_core::summary::is_code_issue(f)).collect();
    if !code.is_empty() {
        let _ = writeln!(s, "\n\x1b[1mУязвимости в коде ({})\x1b[0m", code.len());
        for f in code {
            let _ = writeln!(s, "{}[{}]\x1b[0m {} ({}) · {}", color(f.severity), f.severity.label_ru(),
                repoguard_core::sast::title_ru(&f.rule_id).unwrap_or(&f.title), repoguard_core::sast::cwe(&f.rule_id).unwrap_or(""), repoguard_core::summary::place(f));
            let _ = writeln!(s, "    {}", f.masked_secret);
            let _ = writeln!(s, "    → {}", f.advice);
        }
    }

    // Зависимости: одна строка на пакет
    for (title, dev) in [("Уязвимые зависимости", false), ("Зависимости для сборки и тестов", true)] {
        let list: Vec<_> = r.vulnerabilities.iter().filter(|v| v.scope != DependencyScope::Fixture && (v.scope == DependencyScope::Dev) == dev).collect();
        if list.is_empty() { continue; }
        let _ = writeln!(s, "\n\x1b[1m{title} ({})\x1b[0m", list.len());
        for v in list {
            let approx = if v.confidence == "approximate" { " (версия примерная)" } else { "" };
            let n = v.advisories.len().max(1);
            let _ = writeln!(s, "{}[{}]\x1b[0m {}@{}{approx} · {} · {n} {}",
                color(v.severity), v.severity.label_ru(), v.package, v.version, v.file,
                repoguard_core::summary::plural(n, "предупреждение", "предупреждения", "предупреждений"));
            let types = repoguard_core::summary::issue_line(&v.issue_types, false);
            if !types.is_empty() {
                let _ = writeln!(s, "    {types}");
            }
            let _ = writeln!(s, "    → {}", v.advice);
        }
    }

    if !r.warnings.is_empty() {
        let _ = writeln!(s);
        for w in &r.warnings {
            let _ = writeln!(s, "\x1b[33m!\x1b[0m {}", w.ru);
        }
    }
    let tests = r.findings.iter().filter(|f| !f.context.is_empty()).count();
    if tests > 0 {
        let _ = writeln!(s, "\nВ тестах, примерах и документации: {tests} (скорее всего фейковые, на оценку почти не влияют)");
    }
    let fixtures = r.vulnerabilities.iter().filter(|v| v.scope == DependencyScope::Fixture).count();
    if fixtures > 0 {
        let _ = writeln!(s, "Пакеты в тестах и примерах: {fixtures} (фикстуры, на оценку не влияют)");
    }
    if !r.local_secrets.is_empty() {
        let files: std::collections::BTreeSet<&str> = r.local_secrets.iter().map(|f| f.file.as_str()).collect();
        let _ = writeln!(s, "Локальные секреты вне git (не утечка): {}", files.into_iter().collect::<Vec<_>>().join(", "));
    }

    let _ = writeln!(s, "{}", "─".repeat(60));
    let _ = writeln!(
        s,
        "Файлов: {} (пропущено {}) · коммитов: {} · пакетов: {} · {} мс",
        st.files_scanned, st.files_skipped, st.commits_scanned, st.packages_checked, st.duration_ms
    );
    s
}
