//! Проверка перед коммитом: только то, что лежит в индексе git (`git add`), и только добавленные строки.
//! Так хук работает за доли секунды даже в большом репозитории.

use std::collections::BTreeMap;
use std::path::Path;

use git2::{DiffOptions, Repository};

use crate::detect::Detector;
use crate::model::{Finding, GitStatus, Location};

/// Больше этого из одного файла не читаем: так проверка остаётся быстрой.
const MAX_ADDED_BYTES: usize = 2 * 1024 * 1024;

/// Добавленные в индекс строки одного файла.
#[derive(Default)]
struct Added {
    text: String,
    lines: Vec<u32>,
    new_file: bool,
    binary: bool,
}

/// Найти секреты в изменениях, подготовленных к коммиту (HEAD → индекс).
/// В новом репозитории без коммитов сравнивается с пустым деревом.
pub fn scan_staged(repo_path: &Path, detector: &Detector) -> anyhow::Result<Vec<Finding>> {
    let repo = crate::engine::open_repo(repo_path)?;
    let index = repo.index()?;
    let head = repo.head().ok().and_then(|h| h.peel_to_tree().ok());
    let mut opts = DiffOptions::new();
    opts.context_lines(0).include_typechange(true);
    let diff = repo.diff_tree_to_index(head.as_ref(), Some(&index), Some(&mut opts))?;

    let files: std::cell::RefCell<BTreeMap<String, Added>> = Default::default();
    diff.foreach(
        &mut |delta, _| {
            if let Some(path) = delta.new_file().path_bytes() {
                let mut files = files.borrow_mut();
                let entry = files.entry(String::from_utf8_lossy(path).replace('\\', "/")).or_default();
                entry.new_file = delta.status() == git2::Delta::Added;
                entry.binary = delta.new_file().is_binary();
            }
            true
        },
        Some(&mut |delta, _| {
            if let Some(path) = delta.new_file().path_bytes() {
                files.borrow_mut().entry(String::from_utf8_lossy(path).replace('\\', "/")).or_default().binary = true;
            }
            true
        }),
        None,
        Some(&mut |delta, _hunk, line| {
            if line.origin() != '+' {
                return true;
            }
            let (Some(path), Some(n)) = (delta.new_file().path_bytes(), line.new_lineno()) else { return true };
            let mut files = files.borrow_mut();
            let entry = files.entry(String::from_utf8_lossy(path).replace('\\', "/")).or_default();
            if entry.text.len() > MAX_ADDED_BYTES {
                return true;
            }
            if !entry.text.is_empty() {
                entry.text.push('\n');
            }
            entry.text.push_str(String::from_utf8_lossy(line.content()).trim_end_matches(['\n', '\r']));
            entry.lines.push(n);
            true
        }),
    )?;

    let mut out = Vec::new();
    for (path, added) in files.into_inner() {
        let found = if added.binary { detector.scan_path(&path) } else { detector.scan_text(&path, &added.text) };
        for mut f in found {
            if f.line == 0 {
                // Правило по имени файла — только когда файл добавляется впервые
                if !added.new_file {
                    continue;
                }
            } else {
                let Some(&n) = added.lines.get(f.line - 1) else { continue };
                f.line = n as usize;
            }
            f.location = Location::Current;
            f.git_status = GitStatus::Tracked;
            out.push(f);
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    Ok(out)
}

/// Находки, из-за которых коммит останавливается: настоящие утечки (не тесты, не примеры,
/// не документация) уровня `min` и выше.
pub fn blocking(findings: &[Finding], min: crate::model::Severity) -> Vec<&Finding> {
    findings.iter().filter(|f| f.context.is_empty() && f.is_secret() && f.severity >= min).collect()
}

/// Текст pre-commit хука: вызывает установленный repoguard. `exe` — путь к программе.
pub fn hook_script(exe: &str) -> String {
    let exe = exe.replace('\\', "/");
    format!(
        "#!/bin/sh\n# {HOOK_MARK}: проверка секретов перед коммитом. Удалить: repoguard hook uninstall\n\
         # Пропустить один раз: git commit --no-verify\n\
         exec \"{exe}\" hook run\n"
    )
}

/// Метка, по которой узнаём свой хук и не трогаем чужой.
pub const HOOK_MARK: &str = "repoguard pre-commit hook";

/// Куда класть хук: core.hooksPath, если задан, иначе .git/hooks.
pub fn hooks_dir(repo_path: &Path) -> anyhow::Result<std::path::PathBuf> {
    let repo = Repository::discover(repo_path)?;
    if let Ok(custom) = repo.config().and_then(|c| c.get_path("core.hooksPath")) {
        let base = repo.workdir().map(Path::to_path_buf).unwrap_or_else(|| repo.path().to_path_buf());
        return Ok(if custom.is_absolute() { custom } else { base.join(custom) });
    }
    Ok(repo.path().join("hooks"))
}
