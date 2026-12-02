//! Весь скан целиком: источник → файлы → история → зависимости → отчёт.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::deps;
use crate::detect::Detector;
use crate::files::{self, FilesResult};
use crate::history;
use crate::model::{Finding, Location, ScanReport, ScanStats, SourceInfo, SourceKind};
use crate::msg::{Msg, Note};
use crate::progress::{check_cancel, Progress, ProgressEvent, Stage};
use crate::source::{self, CloneOptions, RemoteRepo, TempDir};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ScanOptions {
    /// Сканировать историю git
    pub history: bool,
    /// Сколько последних коммитов смотреть (FULL_HISTORY — всю историю)
    pub max_commits: usize,
    /// Проверять зависимости через OSV.dev (нужен интернет)
    pub dependencies: bool,
    /// Файлы больше — пропускаем (обычно это сборки и данные, а не код)
    pub max_file_kb: u64,
}

/// «Вся история»: столько коммитов не бывает даже у больших проектов.
pub const FULL_HISTORY: usize = 1_000_000;

impl Default for ScanOptions {
    fn default() -> Self {
        Self { history: true, max_commits: FULL_HISTORY, dependencies: true, max_file_kb: 2048 }
    }
}

#[derive(Debug, Clone)]
pub enum Target {
    Folder(PathBuf),
    Remote(RemoteRepo),
}

pub struct ScanRequest<'a> {
    pub target: Target,
    pub options: ScanOptions,
    /// GitHub-токен для приватных репозиториев
    pub token: Option<&'a str>,
    /// Отпечатки находок, помеченных как ложные
    pub ignored: &'a HashSet<String>,
    /// Адрес OSV (меняется только в тестах)
    pub osv_base_url: &'a str,
}

pub fn run_scan(req: &ScanRequest, detector: &Detector, progress: &dyn Progress) -> anyhow::Result<ScanReport> {
    let started = Instant::now();
    let started_at = unix_now();
    let opts = &req.options;
    let max_bytes = opts.max_file_kb.max(1) * 1024;
    let mut warnings: Vec<Note> = Vec::new();
    let mut stats = ScanStats { rules_loaded: detector.rules.rules.len(), ..Default::default() };
    if !detector.rules.skipped.is_empty() {
        let n = detector.rules.skipped.len();
        warnings.push(Note::new("rules", format!("Не загружено правил: {n}"), format!("Rules not loaded: {n}")));
    }

    progress.event(ProgressEvent::Stage { stage: Stage::Preparing });

    // Держим временную папку живой до конца скана — она удалится сама
    let mut _temp: Option<TempDir> = None;
    let mut repo: Option<git2::Repository> = None;

    let (source_info, files_result) = match &req.target {
        Target::Folder(path) => {
            let root = path
                .canonicalize()
                .map_err(|_| {
                    Msg::new(format!("Папка не найдена: {}", path.display()), format!("Folder not found: {}", path.display()))
                })?;
            if !root.is_dir() {
                return Err(Msg::new(format!("Это не папка: {}", root.display()), format!("Not a folder: {}", root.display())).into());
            }
            // Для чтения файлов оставляем канонический путь (на Windows с префиксом \\?\ —
            // так работают пути длиннее 260 символов), а показываем и открываем git по обычному
            let display_root = strip_verbatim(root.clone());
            {
                match git2::Repository::discover(&display_root) {
                    Ok(r) => repo = Some(long_paths(r)),
                    Err(e) if e.code() == git2::ErrorCode::NotFound => {},
                    Err(e) => warnings.push(Note::new(
                        "gitOpen",
                        format!("Не удалось открыть git-репозиторий: {}", e.message()),
                        format!("Could not open the git repository: {}", e.message()),
                    )),
                }
            }
            let (branch, head) = repo.as_ref().map(head_info).unwrap_or((None, None));
            let display = display_root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| display_root.display().to_string());
            let info = SourceInfo {
                kind: SourceKind::LocalFolder,
                display_name: display,
                location: display_root.display().to_string(),
                web_url: repo.as_ref().and_then(web_url_from_origin),
                branch,
                head_commit: head,
            };
            progress.event(ProgressEvent::Stage { stage: Stage::ScanningFiles });
            let files = files::scan_folder(&root, detector, max_bytes, true, progress)?;
            (info, files)
        }
        Target::Remote(remote) => {
            progress.event(ProgressEvent::Stage { stage: Stage::Cloning });
            let depth = if !opts.history {
                Some(1)
            } else if opts.max_commits >= FULL_HISTORY {
                None // вся история: обычный клон, без shallow
            } else {
                Some(opts.max_commits.clamp(1, u32::MAX as usize) as u32)
            };
            let clone_opts = CloneOptions {
                depth,
                token: req.token.map(str::to_owned),
                branch: remote.branch.clone(),
            };
            let (cloned, temp) = source::clone_to_temp(remote, &clone_opts, progress)?;
            check_cancel(progress)?;
            let (branch, head) = head_info(&cloned);
            let info = SourceInfo {
                kind: SourceKind::RemoteRepo,
                display_name: remote.display_name.clone(),
                location: remote.clone_url.clone(),
                web_url: remote.web_url.clone(),
                branch,
                head_commit: head,
            };
            progress.event(ProgressEvent::Stage { stage: Stage::ScanningFiles });
            let files = match cloned.head().ok().and_then(|h| h.peel_to_tree().ok()) {
                Some(tree) => files::scan_tree(&cloned, &tree, detector, max_bytes, true, progress)?,
                None => {
                    warnings.push(Note::new("empty", "Репозиторий пустой — в нём нет коммитов.", "The repository is empty — it has no commits."));
                    FilesResult::default()
                }
            };
            repo = Some(long_paths(cloned));
            _temp = Some(temp);
            (info, files)
        }
    };

    stats.files_scanned = files_result.scanned;
    stats.files_skipped = files_result.skipped;
    // Пометки «не секрет» из .gitleaksignore и .secrets.baseline в корне проекта
    let repo_ignores = match &req.target {
        Target::Folder(path) => crate::repoignore::RepoIgnores::load(|name| std::fs::read_to_string(path.join(name)).ok()),
        Target::Remote(_) => crate::repoignore::RepoIgnores::load(|name| {
            let r = repo.as_ref()?;
            let tree = r.head().ok()?.peel_to_tree().ok()?;
            let entry = tree.get_path(std::path::Path::new(name)).ok()?;
            let blob = r.find_blob(entry.id()).ok()?;
            Some(String::from_utf8_lossy(blob.content()).into_owned())
        }),
    };
    if !files_result.large_binaries.is_empty() {
        let n = files_result.large_binaries.len();
        let list = files_result.large_binaries.iter().take(10)
            .map(|(p, size)| format!("{p} ({} МБ)", size.div_ceil(1024 * 1024))).collect::<Vec<_>>().join(", ");
        let list_en = list.replace(" МБ)", " MB)");
        let more = if n > 10 { format!(" и ещё {}", n - 10) } else { String::new() };
        let more_en = if n > 10 { format!(" and {} more", n - 10) } else { String::new() };
        let limit = crate::binary::MAX_BINARY_BYTES / 1024 / 1024;
        warnings.push(Note::new(
            "largeBinaries",
            format!("Бинарные файлы больше {limit} МБ не проверялись на зашитые секреты ({n}): {list}{more}."),
            format!("Binary files larger than {limit} MB were not checked for embedded secrets ({n}): {list_en}{more_en}."),
        ));
    }
    let mut findings = files_result.findings;
    // History uses repository paths; the folder report uses scan-root paths.
    let prefix = if let (Target::Folder(path), Some(repo)) = (&req.target, &repo) {
        repo.workdir().and_then(|w| w.canonicalize().ok()).and_then(|w| {
            path.canonicalize().ok()?.strip_prefix(w).ok().map(|p| p.to_string_lossy().replace('\\', "/"))
        }).unwrap_or_default()
    } else { String::new() };

    // История: секреты, которых уже нет в файлах, + коммит, где появились текущие
    if opts.history {
        if let Some(repo) = &repo {
            check_cancel(progress)?;
            progress.event(ProgressEvent::Stage { stage: Stage::ScanningHistory });
            let mut hist = history::scan_history(repo, detector, opts.max_commits.max(1), max_bytes, progress)?;
            hist.findings.retain(|f| prefix.is_empty() || f.file.starts_with(&format!("{prefix}/")));
            for f in &mut hist.findings {
                f.git_status = crate::model::GitStatus::Tracked;
                if !prefix.is_empty() {
                    let old = f.file.clone();
                    f.file = old[prefix.len() + 1..].to_string();
                    f.fingerprint = if f.line == 0 {
                        crate::util::fingerprint(&f.rule_id, &f.file, &f.file)
                    } else {
                        f.fingerprint.replacen(&format!("{}:{old}:", f.rule_id), &format!("{}:{}:", f.rule_id, f.file), 1)
                    };
                }
            }
            stats.commits_scanned = hist.commits_scanned;
            if hist.truncated || repo.is_shallow() && hist.commits_scanned >= opts.max_commits {
                stats.history_truncated = true;
                let n = hist.commits_scanned;
                warnings.push(Note::new(
                    "historyLimit",
                    format!("Просканированы последние {n} коммитов. Более старые не проверялись — увеличь глубину перед проверкой."),
                    format!("Only the last {n} commits were scanned. Older ones were not checked — increase the depth before scanning."),
                ));
            }
            findings = merge_history(findings, hist.findings);
            // Находка на весь файл (.vscode/sftp.json, .env): коммит, где файл появился
            let wanted: Vec<String> = findings.iter()
                .filter(|f| f.commit.is_none() && f.line == 0 && f.git_status == crate::model::GitStatus::Tracked)
                .map(|f| if prefix.is_empty() { f.file.clone() } else { format!("{prefix}/{}", f.file) })
                .collect();
            if !wanted.is_empty() {
                let added = history::first_commits(repo, &wanted, opts.max_commits.max(1));
                for f in findings.iter_mut().filter(|f| f.commit.is_none() && f.line == 0) {
                    let path = if prefix.is_empty() { f.file.clone() } else { format!("{prefix}/{}", f.file) };
                    if let Some(info) = added.get(&path) {
                        f.commit = Some(info.clone());
                    }
                }
            }
        } else if matches!(req.target, Target::Folder(_)) {
            warnings.push(Note::new(
                "notGit",
                "Папка не является git-репозиторием — история коммитов не проверялась.",
                "The folder is not a git repository — commit history was not checked.",
            ));
        }
    }

    // Зависимости
    let mut vulns = Vec::new();
    if opts.dependencies && !files_result.manifests.is_empty() {
        check_cancel(progress)?;
        progress.event(ProgressEvent::Stage { stage: Stage::CheckingDependencies });
        warnings.extend(deps::coverage_warnings(&files_result.manifests));
        warnings.extend(deps::ecosystems_note(&files_result.manifests));
        let packages = deps::collect_packages(&files_result.manifests).len();
        progress.event(ProgressEvent::Packages { total: packages });
        let client = deps::osv::OsvClient::new(req.osv_base_url);
        match deps::check(&files_result.manifests, &client) {
            Ok(r) => {
                stats.packages_checked = r.packages;
                vulns = r.vulns;
            }
            Err(e) => warnings.push(Note::new(
                "deps",
                format!("Не удалось проверить зависимости ({packages} шт.): нет связи с api.osv.dev. Подробно: {e}"),
                format!("Could not check dependencies ({packages}): api.osv.dev is unreachable. Details: {e}"),
            )),
        }
    }

    // Список компонентов (SBOM) и замечания о лицензиях — без сети, из тех же манифестов
    // Манифесты читаются всегда: список пакетов не требует сети и нужен даже при --no-deps
    let components = crate::sbom::components(&files_result.manifests);
    warnings.extend(crate::sbom::license_notes(&components));

    progress.event(ProgressEvent::Stage { stage: Stage::Finishing });

    // Сначала убираем дубли (одна позиция — одна находка), потом игнор-лист:
    // иначе после игнора на том же месте «всплыла» бы находка другого правила
    sort_and_dedup(&mut findings);
    let (mut local_secrets, mut findings): (Vec<_>, Vec<_>) = findings.into_iter()
        .partition(|f| f.git_status == crate::model::GitStatus::Ignored && f.is_secret());
    let before = findings.len();
    findings.retain(|f| !req.ignored.contains(&f.fingerprint) && !repo_ignores.allows(f));
    stats.ignored_findings = before - findings.len();
    // Склейка одинаковых значений — после игнор-листа: игнор одного места
    // не должен прятать остальные места с тем же значением
    collapse_same_values(&mut findings);
    collapse_same_values(&mut local_secrets);
    vulns = deps::group_vulnerabilities(vulns);
    let before = vulns.len();
    vulns = deps::filter_ignored(vulns, req.ignored);
    stats.ignored_findings += before - vulns.len();
    if let Some(web) = &source_info.web_url {
        for f in &mut findings {
            let rev = match f.location {
                Location::Current => source_info.head_commit.clone(),
                Location::HistoryOnly => f.commit.as_ref().map(|c| c.id.clone()),
            };
            if let Some(rev) = rev {
                let file = if prefix.is_empty() { f.file.clone() } else { format!("{prefix}/{}", f.file) };
                if f.git_status != crate::model::GitStatus::Untracked {
                    f.web_link = Some(web_link(web, &rev, &file, f.line));
                }
            }
        }
    }
    stats.duration_ms = started.elapsed().as_millis() as u64;

    Ok(ScanReport {
        schema_version: 2,
        local_secrets,
        id: format!("{started_at}-{:08x}", rand_u32()),
        started_at,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source: source_info,
        options: opts.clone(),
        grade: crate::model::final_grade(&findings, &vulns, &warnings),
        summary: crate::summary::build(&findings, &vulns, &warnings),
        findings,
        vulnerabilities: vulns,
        stats,
        warnings,
        components,
    })
}

/// Текущие находки получают коммит, где секрет появился; остальные из истории — «только в истории».
/// Открыть репозиторий, в котором находится путь (с поддержкой длинных путей на Windows).
pub fn open_repo(path: &std::path::Path) -> Result<git2::Repository, git2::Error> {
    git2::Repository::discover(path).map(long_paths)
}

/// На Windows libgit2 без `core.longpaths` не открывает пути длиннее 260 символов
/// (node_modules в глубине, OWASP NodeGoat) и прерывает проверку. Включаем настройку только
/// в памяти этого процесса: конфиг пользователя и репозитория не меняется.
pub fn long_paths(repo: git2::Repository) -> git2::Repository {
    #[cfg(windows)]
    {
        static FILE: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
        let file = FILE.get_or_init(|| {
            let path = std::env::temp_dir().join(format!("repoguard-longpaths-{}.gitconfig", std::process::id()));
            std::fs::write(&path, "[core]\n\tlongpaths = true\n").ok().map(|_| path)
        });
        if let (Some(file), Ok(mut config)) = (file, repo.config()) {
            let _ = config.add_file(file, git2::ConfigLevel::App, false);
        }
    }
    repo
}

pub(crate) fn secret_identity(f: &Finding) -> String {
    if f.line == 0 { return f.fingerprint.clone(); }
    format!("{}:{}", f.rule_id, f.fingerprint.rsplit(':').next().unwrap_or(&f.fingerprint))
}

/// История идёт от старых коммитов к новым. Один секрет (правило + значение) в нескольких путях —
/// это переименование или копия: показываем одну находку с текущим путём и списком прежних.
fn merge_history(mut current: Vec<Finding>, history: Vec<Finding>) -> Vec<Finding> {
    let mut groups: Vec<(String, Vec<Finding>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for f in history {
        let id = secret_identity(&f);
        match index.get(&id) {
            Some(&i) => groups[i].1.push(f),
            None => {
                index.insert(id.clone(), groups.len());
                groups.push((id, vec![f]));
            }
        }
    }
    let current_files: HashSet<(String, String)> = current.iter().map(|f| (secret_identity(f), f.file.clone())).collect();
    for f in current.iter_mut() {
        let Some(&i) = index.get(&secret_identity(f)) else { continue };
        let entries = &groups[i].1;
        f.commit = entries[0].commit.clone();
        let id = secret_identity(f);
        let mut refs: Vec<String> = entries.iter().flat_map(|h| h.reachable_from.clone()).collect();
        refs.sort();
        refs.dedup();
        f.reachable_from = refs;
        let mut previous: Vec<String> = entries.iter().map(|h| h.file.clone())
            .filter(|p| p != &f.file && !current_files.contains(&(id.clone(), p.clone())))
            .collect();
        previous.sort();
        previous.dedup();
        f.previous_paths = previous;
    }
    let current_ids: HashSet<String> = current.iter().map(secret_identity).collect();
    for (id, entries) in groups {
        if current_ids.contains(&id) { continue; }
        // Секрета уже нет в файлах: показываем последний путь, прежние — списком
        let last_file = entries.last().map(|h| h.file.clone()).unwrap_or_default();
        let mut refs: Vec<String> = entries.iter().flat_map(|h| h.reachable_from.clone()).collect();
        refs.sort();
        refs.dedup();
        let mut previous: Vec<String> = entries.iter().map(|h| h.file.clone()).filter(|p| p != &last_file).collect();
        previous.sort();
        previous.dedup();
        let mut f = entries.into_iter().rev().find(|h| h.file == last_file).expect("последняя запись есть");
        f.location = Location::HistoryOnly;
        f.reachable_from = refs;
        f.previous_paths = previous;
        current.push(f);
    }
    current
}

fn sort_and_dedup(findings: &mut Vec<Finding>) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| (a.location == Location::HistoryOnly).cmp(&(b.location == Location::HistoryOnly)))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    // «Файл ключа» не нужен, если в том же файле уже найден сам приватный ключ — это одна проблема
    let key_files: HashSet<(String, bool)> = findings
        .iter()
        .filter(|f| f.rule_id == "private-key")
        .map(|f| (f.file.clone(), f.location == Location::HistoryOnly))
        .collect();
    findings.retain(|f| {
        f.rule_id != "repoguard-private-key-file"
            || !key_files.contains(&(f.file.clone(), f.location == Location::HistoryOnly))
    });

    // Одна позиция может совпасть с несколькими правилами — оставляем первое (самое опасное)
    let mut seen = HashSet::new();
    findings.retain(|f| {
        let history = f.location == Location::HistoryOnly;
        let commit = f.commit.as_ref().map(|c| c.id.clone()).filter(|_| history).unwrap_or_default();
        if f.line == 0 {
            seen.insert((f.rule_id.clone(), f.file.clone(), 0, 0, commit))
        } else {
            seen.insert((String::new(), f.file.clone(), f.line, f.column, commit))
        }
    });

    // На той же строке есть точное правило (`kubernetes-secret-yaml`, `hashicorp-tf-password`) —
    // общая находка («пароль в коде», энтропия) о том же значении лишняя, даже если колонка
    // отличается на кавычку или ключ
    let key = |f: &Finding| {
        let history = f.location == Location::HistoryOnly;
        (f.file.clone(), f.line, history, f.commit.as_ref().map(|c| c.id.clone()).filter(|_| history).unwrap_or_default())
    };
    let strong: HashSet<_> = findings.iter()
        .filter(|f| f.is_secret() && f.line > 0 && !crate::detect::is_weak(&f.rule_id))
        .map(key)
        .collect();
    findings.retain(|f| !(f.is_secret() && f.line > 0 && crate::detect::is_weak(&f.rule_id) && strong.contains(&key(f))));
}

/// Одно и то же значение в нескольких местах (docker config и .dockercfg, две секции
/// ~/.aws/credentials) — одна находка со списком остальных мест. Остаётся первая по
/// порядку сортировки, то есть самая опасная. Текущие файлы и «только в истории»,
/// а также локальные (в .gitignore) находки не смешиваем: у них разные действия.
fn collapse_same_values(findings: &mut Vec<Finding>) {
    let mut first: HashMap<(String, bool, bool), usize> = HashMap::new();
    let mut moved: Vec<(usize, String)> = Vec::new();
    let mut keep = vec![true; findings.len()];
    for (i, f) in findings.iter().enumerate() {
        // Ошибки настройки и файлы целиком (line == 0) — не значения
        if !f.is_secret() || f.line == 0 {
            continue;
        }
        let value = f.fingerprint.rsplit(':').next().unwrap_or(&f.fingerprint).to_string();
        let key = (value, f.location == Location::HistoryOnly, f.git_status == crate::model::GitStatus::Ignored);
        match first.get(&key) {
            Some(&j) => {
                keep[i] = false;
                moved.push((j, format!("{}:{}", f.file, f.line)));
            }
            None => {
                first.insert(key, i);
            }
        }
    }
    for (j, place) in moved {
        findings[j].other_locations.push(place);
    }
    let mut i = 0;
    findings.retain(|_| {
        i += 1;
        keep[i - 1]
    });
}

/// Ссылка на файл и строку в веб-интерфейсе хостинга.
pub fn web_link(web: &str, rev: &str, file: &str, line: usize) -> String {
    let path: String = file.split('/').map(encode_segment).collect::<Vec<_>>().join("/");
    if web.starts_with("https://gitlab.com/") {
        let anchor = if line > 0 { format!("#L{line}") } else { String::new() };
        format!("{web}/-/blob/{rev}/{path}{anchor}")
    } else if web.starts_with("https://bitbucket.org/") {
        let anchor = if line > 0 { format!("#lines-{line}") } else { String::new() };
        format!("{web}/src/{rev}/{path}{anchor}")
    } else {
        let anchor = if line > 0 { format!("#L{line}") } else { String::new() };
        format!("{web}/blob/{rev}/{path}{anchor}")
    }
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~@+=,!$&'()*".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn head_info(repo: &git2::Repository) -> (Option<String>, Option<String>) {
    let Ok(head) = repo.head() else { return (None, None) };
    let branch = head.shorthand().ok().filter(|b| *b != "HEAD").map(str::to_string);
    let commit = head.target().map(|o| o.to_string());
    (branch, commit)
}

/// Для локального репозитория: origin → https://github.com/owner/repo
fn web_url_from_origin(repo: &git2::Repository) -> Option<String> {
    let remote = repo.find_remote("origin").ok()?;
    let url = remote.url().ok()?;
    source::parse_remote(url).ok()?.web_url
}

/// На Windows canonicalize даёт `\\?\C:\…` — убираем префикс для красивого отображения.
pub(crate) fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if !rest.starts_with("UNC\\") {
            return PathBuf::from(rest);
        }
    }
    p
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn rand_u32() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    nanos ^ std::process::id().rotate_left(16)
}
