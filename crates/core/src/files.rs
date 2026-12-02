//! Скан текущих файлов: из папки на диске или из дерева последнего коммита (для клона).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::deps::is_manifest;
use crate::detect::Detector;
use crate::model::{Finding, GitStatus};
use crate::progress::{check_cancel, Progress, ProgressEvent};

/// Файл-манифест зависимостей (package-lock.json и т.п.), найденный во время скана.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub path: String,
    pub content: String,
}

#[derive(Default)]
pub struct FilesResult {
    pub findings: Vec<Finding>,
    pub manifests: Vec<Manifest>,
    pub scanned: usize,
    pub skipped: usize,
    /// Бинарные файлы больше `binary::MAX_BINARY_BYTES`: не проверены (путь, размер)
    pub large_binaries: Vec<(String, u64)>,
}

/// Обрабатываем файлы пачками: прогресс обновляется, отмена срабатывает быстро, память не раздувается.
const CHUNK: usize = 256;

/// Лимит размера для lock-файлов (бывают по 10–20 МБ)
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;

/// Общая часть: пачка (путь, байты) → находки + манифесты.
fn process_chunk(
    items: Vec<(String, Vec<u8>, bool)>,
    detector: &Detector,
    want_manifests: bool,
    manifests: &Mutex<Vec<Manifest>>,
    sql: &Mutex<Vec<(String, String)>>,
    iac: &Mutex<Vec<(String, String)>>,
    _skipped: &AtomicUsize,
) -> Vec<Finding> {
    items
        .into_par_iter()
        .flat_map_iter(|(path, bytes, scan_secrets)| {
            let head = &bytes[..bytes.len().min(8192)];
            if head.contains(&0) {
                if scan_secrets {
                    // Имя (.p12, .jks, key4.db) и печатные строки внутри (ключи в скомпилированных программах)
                    return detector.scan_binary(&path, &bytes);
                }
                return Vec::new();
            }
            let text = String::from_utf8_lossy(&bytes);
            if want_manifests && (is_manifest(&path) || path.rsplit('/').next() == Some("package.json")) {
                manifests.lock().unwrap().push(Manifest { path: path.clone(), content: text.to_string() });
            }
            if scan_secrets {
                if crate::misconfig::is_supabase_sql(&path) {
                    sql.lock().unwrap().push((path.clone(), text.to_string()));
                }
                if crate::iac::wants(&path, &text) {
                    iac.lock().unwrap().push((path.clone(), text.to_string()));
                }
                let mut found = detector.scan_text(&path, &text);
                found.extend(crate::misconfig::scan_file(&path, &text));
                found.extend(crate::sast::scan_file(&path, &text));
                found.extend(crate::infra::scan_file(&path, &text));
                found
            } else {
                Vec::new()
            }
        })
        .collect()
}

/// Скан папки на диске. Скрытые файлы НЕ пропускаем: .env — главный подозреваемый.
pub fn scan_folder(
    root: &Path,
    detector: &Detector,
    max_file_bytes: u64,
    want_manifests: bool,
    progress: &dyn Progress,
) -> anyhow::Result<FilesResult> {
    let skipped = AtomicUsize::new(0);
    // (абсолютный путь, относительный, искать ли секреты). Lock-файлы gitleaks исключает из поиска
    // секретов, но для проверки зависимостей они нужны — читаем их только ради манифеста.
    let mut paths: Vec<(std::path::PathBuf, String, bool)> = Vec::new();
    let mut large_binaries: Vec<(String, u64)> = Vec::new();

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false)
        .follow_links(false)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    for entry in walker {
        check_cancel(progress)?;
        let Ok(entry) = entry else {
            skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let abs = entry.into_path();
        let rel = abs.strip_prefix(root).unwrap_or(&abs).to_string_lossy().replace('\\', "/");
        let allowed = detector.rules.path_is_allowed(&rel);
        let manifest = want_manifests && (is_manifest(&rel) || rel.rsplit('/').next() == Some("package.json")) && !rel.contains("node_modules/");
        if allowed && !manifest {
            skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let size = abs.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
        // lock-файлы бывают большими (10+ МБ) — для них лимит выше
        let limit = if manifest { max_file_bytes.max(MAX_MANIFEST_BYTES) } else { max_file_bytes };
        if size > limit {
            // Большой бинарник (программа, библиотека) проверяем до своего лимита, а больше — перечисляем
            if !allowed && is_binary_file(&abs) {
                if size <= crate::binary::MAX_BINARY_BYTES {
                    paths.push((abs, rel, true));
                } else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    large_binaries.push((rel, size));
                }
                continue;
            }
            skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if allowed {
            skipped.fetch_add(1, Ordering::Relaxed);
        }
        paths.push((abs, rel, !allowed));
    }

    let total = paths.iter().filter(|p| p.2).count();
    let skipped_before = skipped.load(Ordering::Relaxed);
    let manifests = Mutex::new(Vec::new());
    let sql = Mutex::new(Vec::new());
    let iac = Mutex::new(Vec::new());
    let mut findings = Vec::new();
    let mut done = 0usize;
    progress.event(ProgressEvent::Files { done: 0, total });

    for chunk in paths.chunks(CHUNK) {
        check_cancel(progress)?;
        let items: Vec<(String, Vec<u8>, bool)> = chunk
            .par_iter()
            .filter_map(|(abs, rel, scan)| match std::fs::read(abs) {
                Ok(bytes) => Some((rel.clone(), bytes, *scan)),
                Err(_) => {
                    if *scan {
                        skipped.fetch_add(1, Ordering::Relaxed);
                    }
                    None
                }
            })
            .collect();
        findings.extend(process_chunk(items, detector, want_manifests, &manifests, &sql, &iac, &skipped));
        done += chunk.iter().filter(|p| p.2).count();
        progress.event(ProgressEvent::Files { done, total });
        progress.event(ProgressEvent::Found { secrets: findings.len() });
    }

    findings.extend(crate::misconfig::scan_supabase_sql(&sql.into_inner().unwrap()));
    let iac_found = crate::iac::scan(iac.into_inner().unwrap(), &findings);
    findings.extend(iac_found);
    crate::misconfig::dedup(&mut findings);
    large_binaries.sort();
    if let Ok(repo) = crate::engine::open_repo(&crate::engine::strip_verbatim(root.to_path_buf())) {
        classify_git_files(&repo, root, &mut findings, progress)?;
    }
    let skipped = skipped.into_inner();
    Ok(FilesResult {
        findings,
        manifests: manifests.into_inner().unwrap(),
        scanned: total - (skipped - skipped_before).min(total),
        skipped,
        large_binaries,
    })
}

/// Первые 8 КБ содержат нулевой байт — бинарный файл (так же решает git).
fn is_binary_file(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 8192];
    std::fs::File::open(path).and_then(|mut f| f.read(&mut head)).map(|n| head[..n].contains(&0)).unwrap_or(false)
}

/// Check candidate paths against index and every locally reachable commit, even
/// when content/history scanning is disabled. Never classify a previously
/// committed file as safe merely because it is now ignored.
fn classify_git_files(
    repo: &git2::Repository,
    root: &Path,
    findings: &mut Vec<Finding>,
    progress: &dyn Progress,
) -> anyhow::Result<()> {
    use std::collections::HashMap;
    let Some(workdir) = repo.workdir() else { return Ok(()) };
    let workdir = workdir.canonicalize()?;
    let root = root.canonicalize()?;
    let prefix = root.strip_prefix(&workdir)?;
    let index = repo.index()?;
    let mut statuses = HashMap::new();
    for f in findings.iter() {
        let path = prefix.join(&f.file);
        let tracked = (0..=3).any(|stage| index.get_path(&path, stage).is_some());
        statuses.entry(path).or_insert(if tracked { GitStatus::Tracked } else { GitStatus::Untracked });
    }
    let mut walk = repo.revwalk()?;
    walk.push_glob("refs/*")?;
    // Detached HEAD is not necessarily reachable from any reference.
    if repo.head().is_ok() { walk.push_head()?; }
    for oid in walk {
        check_cancel(progress)?;
        if statuses.values().all(|s| *s == GitStatus::Tracked) { break; }
        let tree = repo.find_commit(oid?)?.tree()?;
        for (path, status) in &mut statuses {
            if *status != GitStatus::Tracked {
                match tree.get_path(path) {
                    Ok(_) => *status = GitStatus::Tracked,
                    Err(e) if e.code() == git2::ErrorCode::NotFound => {},
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    for (path, status) in &mut statuses {
        if *status != GitStatus::Tracked && is_ignored(repo, path) {
            *status = GitStatus::Ignored;
        }
    }
    for f in findings.iter_mut() {
        f.git_status = statuses[&prefix.join(&f.file)];
        if f.git_status == GitStatus::Untracked {
            crate::advice::mark_untracked(f);
        }
    }
    findings.retain(|f| f.git_status != GitStatus::Ignored || f.rule_id != "repoguard-env-file");
    Ok(())
}

/// Попадает ли путь под .gitignore. На Windows libgit2 не открывает пути длиннее 260 символов
/// (node_modules в глубине): тогда проверяем папки повыше — игнорируемая папка скрывает всё внутри.
fn is_ignored(repo: &git2::Repository, path: &Path) -> bool {
    match repo.status_should_ignore(path) {
        Ok(ignored) => ignored,
        Err(_) => path.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty())
            .any(|p| repo.status_should_ignore(p).unwrap_or(false)),
    }
}

/// Скан дерева файлов последнего коммита (HEAD) — для склонированного bare-репозитория.
pub fn scan_tree(
    repo: &git2::Repository,
    tree: &git2::Tree,
    detector: &Detector,
    max_file_bytes: u64,
    want_manifests: bool,
    progress: &dyn Progress,
) -> anyhow::Result<FilesResult> {
    let mut skipped = 0usize;
    let mut blobs: Vec<(String, git2::Oid, bool)> = Vec::new();
    let mut large_binaries: Vec<(String, u64)> = Vec::new();

    tree.walk(git2::TreeWalkMode::PreOrder, |dir, entry| {
        if entry.kind() != Some(git2::ObjectType::Blob) {
            return git2::TreeWalkResult::Ok; // папки, сабмодули
        }
        // 0o120000 — символическая ссылка: в ней путь, а не содержимое
        if entry.filemode() == 0o120000 {
            return git2::TreeWalkResult::Ok;
        }
        let name = entry.name().unwrap_or("");
        let path = format!("{dir}{name}");
        let allowed = detector.rules.path_is_allowed(&path);
        let manifest = want_manifests && (is_manifest(&path) || path.rsplit('/').next() == Some("package.json")) && !path.contains("node_modules/");
        if allowed {
            skipped += 1;
        }
        if !allowed || manifest {
            blobs.push((path, entry.id(), !allowed));
        }
        git2::TreeWalkResult::Ok
    })?;

    let total = blobs.iter().filter(|b| b.2).count();
    let skipped_atomic = AtomicUsize::new(skipped);
    let manifests = Mutex::new(Vec::new());
    let sql = Mutex::new(Vec::new());
    let iac = Mutex::new(Vec::new());
    let mut findings = Vec::new();
    let mut done = 0usize;
    progress.event(ProgressEvent::Files { done: 0, total });

    for chunk in blobs.chunks(CHUNK) {
        check_cancel(progress)?;
        // git2::Repository нельзя делить между потоками — читаем пачку последовательно, проверяем параллельно
        let mut items = Vec::with_capacity(chunk.len());
        for (path, oid, scan) in chunk {
            let limit = if *scan { max_file_bytes } else { max_file_bytes.max(MAX_MANIFEST_BYTES) };
            match repo.find_blob(*oid) {
                Ok(blob) if (blob.size() as u64) <= limit && !blob.is_binary() => {
                    items.push((path.clone(), blob.content().to_vec(), *scan));
                }
                Ok(blob) if blob.is_binary() && *scan && (blob.size() as u64) <= crate::binary::MAX_BINARY_BYTES => {
                    findings.extend(detector.scan_binary(path, blob.content()));
                }
                Ok(blob) if blob.is_binary() && *scan => {
                    skipped_atomic.fetch_add(1, Ordering::Relaxed);
                    large_binaries.push((path.clone(), blob.size() as u64));
                    findings.extend(detector.scan_path(path));
                }
                _ => {
                    if *scan {
                        skipped_atomic.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        findings.extend(process_chunk(items, detector, want_manifests, &manifests, &sql, &iac, &skipped_atomic));
        done += chunk.iter().filter(|b| b.2).count();
        progress.event(ProgressEvent::Files { done, total });
        progress.event(ProgressEvent::Found { secrets: findings.len() });
    }

    findings.extend(crate::misconfig::scan_supabase_sql(&sql.into_inner().unwrap()));
    let iac_found = crate::iac::scan(iac.into_inner().unwrap(), &findings);
    findings.extend(iac_found);
    crate::misconfig::dedup(&mut findings);
    let skipped_total = skipped_atomic.into_inner();
    for f in &mut findings { f.git_status = GitStatus::Tracked; }
    let skipped_in_blobs = skipped_total - skipped;
    Ok(FilesResult {
        findings,
        manifests: manifests.into_inner().unwrap(),
        scanned: total - skipped_in_blobs.min(total),
        skipped: skipped_total,
        large_binaries,
    })
}
