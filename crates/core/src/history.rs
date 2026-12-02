//! Скан истории git: секрет, удалённый из кода, всё равно остаётся в старых коммитах.
//!
//! Для каждого коммита берём только ДОБАВЛЕННЫЕ строки (diff с первым родителем) и прогоняем
//! их через тот же детектор, что и обычные файлы. Коммиты идём от старых к новым, поэтому
//! первая находка секрета — это коммит, где он появился.

use std::cell::RefCell;
use std::collections::HashMap;

use git2::{Delta, DiffOptions, Oid, Repository, Sort};
use rayon::prelude::*;

use crate::detect::Detector;
use crate::model::{CommitInfo, Finding, Location};
use crate::progress::{check_cancel, Progress, ProgressEvent};

pub struct HistoryResult {
    /// Первое появление каждого секрета (по отпечатку)
    pub findings: Vec<Finding>,
    pub commits_scanned: usize,
    /// В репозитории больше коммитов, чем мы просканировали
    pub truncated: bool,
}

#[derive(Default)]
struct FileAdditions {
    /// Номер строки в новой версии файла для каждой добавленной строки
    line_numbers: Vec<u32>,
    text: String,
    added_file: bool,
    binary: bool,
    /// Новая версия файла: нужна, когда смысл строки зависит от всего файла (kind: SealedSecret)
    blob: Option<Oid>,
    sealed: bool,
}

pub fn scan_history(
    repo: &Repository,
    detector: &Detector,
    max_commits: usize,
    max_file_bytes: u64,
    progress: &dyn Progress,
) -> anyhow::Result<HistoryResult> {
    let mut walk = repo.revwalk()?;
    let mut refs = Vec::new();
    for reference in repo.references()? {
        let reference = reference?;
        let Ok(name) = reference.name() else { continue };
        if !["refs/heads/", "refs/remotes/", "refs/tags/"].iter().any(|p| name.starts_with(p)) { continue; }
        if let Ok(commit) = reference.peel_to_commit() {
            walk.push(commit.id())?;
            refs.push((name.to_string(), commit.id()));
        }
    }
    if let Ok(head) = repo.head().and_then(|h| h.peel_to_commit()) { walk.push(head.id())?; }
    walk.set_sorting(Sort::TOPOLOGICAL | Sort::TIME)?;

    let mut oids: Vec<Oid> = Vec::new();
    let mut truncated = false;
    for oid in walk {
        let oid = oid?;
        if oids.len() >= max_commits {
            truncated = true;
            break;
        }
        oids.push(oid);
    }
    // Какие ветки и теги содержат коммит. Обход идёт от потомков к предкам (TOPOLOGICAL),
    // поэтому метки веток можно один раз «протолкнуть» к родителям, без обхода графа на каждую находку.
    let words = refs.len().div_ceil(64).max(1);
    let mut reach: HashMap<Oid, Vec<u64>> = HashMap::with_capacity(oids.len() * 2);
    for (r, (_, tip)) in refs.iter().enumerate() {
        reach.entry(*tip).or_insert_with(|| vec![0; words])[r / 64] |= 1 << (r % 64);
    }
    for oid in &oids {
        check_cancel(progress)?;
        let Some(bits) = reach.get(oid).cloned() else { continue };
        for parent in repo.find_commit(*oid)?.parent_ids() {
            let entry = reach.entry(parent).or_insert_with(|| vec![0; words]);
            for (a, b) in entry.iter_mut().zip(&bits) {
                *a |= b;
            }
        }
    }
    let reachable_from = |oid: &Oid| -> Vec<String> {
        let Some(bits) = reach.get(oid) else { return Vec::new() };
        let mut names: Vec<String> = refs.iter().enumerate()
            .filter(|(r, _)| bits[r / 64] & (1 << (r % 64)) != 0)
            .map(|(_, (name, _))| name.clone()).collect();
        names.sort();
        names
    };

    oids.reverse(); // от старых к новым

    let total = oids.len();
    let step = (total / 100).max(1);
    progress.event(ProgressEvent::Commits { done: 0, total });

    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut findings: Vec<Finding> = Vec::new();

    for (i, oid) in oids.iter().enumerate() {
        check_cancel(progress)?;

        let commit = repo.find_commit(*oid)?;
        let tree = commit.tree()?;
        // В неполном (shallow) клоне родителя может не быть — тогда весь коммит считаем добавленным
        let parent_tree = commit
            .parent_ids()
            .next()
            .and_then(|pid| repo.find_commit(pid).ok())
            .and_then(|p| p.tree().ok());

        let mut opts = DiffOptions::new();
        opts.context_lines(0)
            .max_size(max_file_bytes.min(i64::MAX as u64) as i64)
            .ignore_submodules(true);
        let diff = repo.diff_tree_to_tree(parent_tree.as_ref(), Some(&tree), Some(&mut opts))?;

        let files: RefCell<HashMap<String, FileAdditions>> = RefCell::new(HashMap::new());
        diff.foreach(
            &mut |delta, _| {
                if let Some(path) = delta.new_file().path_bytes() {
                    let path = String::from_utf8_lossy(path).replace('\\', "/");
                    let added = matches!(delta.status(), Delta::Added | Delta::Copied);
                    let binary = delta.new_file().is_binary();
                    if !detector.rules.path_is_allowed(&path) && (!binary || added) {
                        let mut map = files.borrow_mut();
                        let entry = map.entry(path).or_default();
                        entry.added_file = added;
                        entry.binary = binary;
                        entry.blob = Some(delta.new_file().id());
                    }
                }
                true
            },
            None,
            None,
            Some(&mut |delta, _hunk, line| {
                if line.origin() != '+' {
                    return true;
                }
                let (Some(path), Some(lineno)) = (delta.new_file().path_bytes(), line.new_lineno()) else {
                    return true;
                };
                let path = String::from_utf8_lossy(path).replace('\\', "/");
                let mut map = files.borrow_mut();
                if let Some(entry) = map.get_mut(&path).filter(|e| !e.binary) {
                    let content = String::from_utf8_lossy(line.content());
                    let content = content.trim_end_matches(['\n', '\r']);
                    if !entry.text.is_empty() {
                        entry.text.push('\n');
                    }
                    entry.text.push_str(content);
                    entry.line_numbers.push(lineno);
                }
                true
            }),
        )?;

        let info = commit_info(&commit);
        let mut files = files.into_inner();
        // В диффе видны только добавленные строки, а «kind: SealedSecret» обычно выше по файлу
        for (path, add) in files.iter_mut() {
            let l = path.to_ascii_lowercase();
            if add.binary || add.text.is_empty() || !(l.ends_with(".json") || l.ends_with(".yaml") || l.ends_with(".yml")) {
                continue;
            }
            if let Some(blob) = add.blob.and_then(|id| repo.find_blob(id).ok()) {
                add.sealed = crate::detect::is_sealed_secret(&String::from_utf8_lossy(blob.content()));
            }
        }
        let mut found: Vec<Finding> = files
            .into_par_iter()
            .flat_map_iter(|(path, add)| {
                let mut found = if add.binary { detector.scan_path(&path) } else { detector.scan_text(&path, &add.text) };
                if add.sealed {
                    detector.mark_sealed(&path, &mut found);
                }
                found
                    .into_iter()
                    .filter_map(|mut f| {
                        if f.line == 0 {
                            // правило по имени файла — только в коммите, где файл появился
                            if !add.added_file {
                                return None;
                            }
                        } else {
                            f.line = *add.line_numbers.get(f.line - 1)? as usize;
                        }
                        Some(f)
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        found.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
        let branches = if found.is_empty() { Vec::new() } else { reachable_from(oid) };
        for mut f in found {
            f.reachable_from = branches.clone();
            // Один и тот же секрет в одном файле — одна находка (первый коммит), ветки объединяем.
            // Склейку между файлами (переименования) делает engine::merge_history.
            if let Some(index) = seen.get(&f.fingerprint) {
                let old = &mut findings[*index];
                old.reachable_from.extend(f.reachable_from);
                old.reachable_from.sort();
                old.reachable_from.dedup();
            } else {
                seen.insert(f.fingerprint.clone(), findings.len());
                f.location = Location::HistoryOnly;
                f.commit = Some(info.clone());
                findings.push(f);
            }
        }

        if (i + 1) % step == 0 || i + 1 == total {
            progress.event(ProgressEvent::Commits { done: i + 1, total });
        }
    }

    Ok(HistoryResult { findings, commits_scanned: total, truncated })
}

/// Самый ранний коммит (от HEAD назад, не дальше `max_commits`), где уже есть каждый из путей.
pub fn first_commits(repo: &Repository, paths: &[String], max_commits: usize) -> std::collections::HashMap<String, CommitInfo> {
    let mut out = std::collections::HashMap::new();
    let Ok(mut walk) = repo.revwalk() else { return out };
    if walk.push_head().is_err() || walk.set_sorting(git2::Sort::TOPOLOGICAL | git2::Sort::TIME).is_err() {
        return out;
    }
    // Идём от новых к старым: последнее совпадение и есть коммит, где файл появился
    for oid in walk.take(max_commits).flatten() {
        let Ok(commit) = repo.find_commit(oid) else { continue };
        let Ok(tree) = commit.tree() else { continue };
        let mut any = false;
        for path in paths {
            if tree.get_path(std::path::Path::new(path)).is_ok() {
                out.insert(path.clone(), commit_info(&commit));
                any = true;
            }
        }
        if !any && out.len() == paths.len() {
            break;
        }
    }
    out
}

pub fn commit_info(commit: &git2::Commit) -> CommitInfo {
    let id = commit.id().to_string();
    CommitInfo {
        short_id: id.chars().take(7).collect(),
        id,
        author: commit.author().name().unwrap_or("").to_string(),
        time: commit.time().seconds(),
        summary: commit.summary().ok().flatten().unwrap_or("").chars().take(200).collect(),
    }
}
