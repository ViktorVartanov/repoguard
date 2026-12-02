//! Данные приложения на диске: настройки, история сканов, игнор-лист.
//! Папка: %APPDATA%\app.repoguard.desktop (Windows).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use repoguard_core::model::SourceKind;
use repoguard_core::{ScanOptions, ScanReport, Severity};
use serde::{Deserialize, Serialize};

const MAX_HISTORY: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// "ru" | "en"
    pub language: String,
    /// "dark" | "light" | "system"
    pub theme: String,
    pub scan: ScanOptions,
    /// Пользователь подтвердил, что сканирует только свои репозитории
    pub consent_accepted: bool,
    /// Версия формата настроек (для переноса старых значений по умолчанию)
    #[serde(default)]
    pub settings_version: u32,
    /// Проверять при запуске, есть ли новая версия на strityx.com
    #[serde(default = "default_true")]
    pub check_updates: bool,
}

fn default_true() -> bool {
    true
}

/// 2: по умолчанию сканируется вся история (раньше — последние 1000 коммитов).
const SETTINGS_VERSION: u32 = 2;

impl Default for Settings {
    fn default() -> Self {
        Self { language: "ru".into(), theme: "dark".into(), scan: ScanOptions::default(), consent_accepted: false, settings_version: SETTINGS_VERSION, check_updates: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: String,
    pub started_at: i64,
    pub display_name: String,
    pub location: String,
    pub kind: SourceKind,
    pub grade: char,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub secrets: usize,
    pub vulnerabilities: usize,
    pub duration_ms: u64,
}

impl HistoryEntry {
    pub fn from_report(r: &ScanReport) -> Self {
        Self {
            id: r.id.clone(),
            started_at: r.started_at,
            display_name: r.source.display_name.clone(),
            location: r.source.location.clone(),
            kind: r.source.kind,
            grade: r.grade,
            critical: r.count(Severity::Critical),
            high: r.count(Severity::High),
            medium: r.count(Severity::Medium),
            low: r.count(Severity::Low),
            secrets: r.findings.len(),
            vulnerabilities: r.vulnerabilities.len(),
            duration_ms: r.stats.duration_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IgnoredEntry {
    pub fingerprint: String,
    pub title: String,
    pub file: String,
    #[serde(default)]
    pub source: String,
    pub added_at: i64,
}

pub struct Storage {
    dir: PathBuf,
    /// Один писатель за раз: история и игнор-лист меняются из разных команд
    lock: Mutex<()>,
}

impl Storage {
    pub fn new(dir: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(dir.join("history"));
        Self { dir, lock: Mutex::new(()) }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn read_json<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Option<T> {
        let text = std::fs::read_to_string(self.dir.join(name)).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Запись через временный файл: при сбое старая версия не портится.
    fn write_json<T: Serialize>(&self, name: &str, value: &T) -> anyhow::Result<()> {
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    // ---------- настройки ----------

    pub fn settings(&self) -> Settings {
        let mut s: Settings = self.read_json("settings.json").unwrap_or_default();
        if s.settings_version < 2 {
            // Старое значение по умолчанию (1000 коммитов) не выбиралось пользователем — переходим на всю историю
            if s.scan.max_commits == 1000 {
                s.scan.max_commits = repoguard_core::engine::FULL_HISTORY;
            }
            s.settings_version = SETTINGS_VERSION;
        }
        s
    }

    pub fn save_settings(&self, s: &Settings) -> anyhow::Result<()> {
        let _g = self.lock.lock().unwrap();
        self.write_json("settings.json", s)
    }

    // ---------- история ----------

    pub fn history(&self) -> Vec<HistoryEntry> {
        let mut list: Vec<HistoryEntry> = self.read_json("history/index.json").unwrap_or_default();
        list.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.id.cmp(&a.id)));
        list
    }

    pub fn save_report(&self, report: &ScanReport) -> anyhow::Result<()> {
        let _g = self.lock.lock().unwrap();
        self.write_json(&format!("history/{}.json", report.id), report)?;
        let mut list: Vec<HistoryEntry> = self.read_json("history/index.json").unwrap_or_default();
        list.retain(|e| e.id != report.id);
        list.insert(0, HistoryEntry::from_report(report));
        list.sort_by_key(|e| std::cmp::Reverse(e.started_at));
        for old in list.iter().skip(MAX_HISTORY) {
            let _ = std::fs::remove_file(self.dir.join(format!("history/{}.json", old.id)));
        }
        list.truncate(MAX_HISTORY);
        self.write_json("history/index.json", &list)
    }

    pub fn report(&self, id: &str) -> anyhow::Result<ScanReport> {
        check_id(id)?;
        let text = std::fs::read_to_string(self.dir.join(format!("history/{id}.json")))
            .map_err(|_| anyhow::anyhow!("Отчёт не найден — возможно, он был удалён."))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn delete_report(&self, id: &str) -> anyhow::Result<()> {
        check_id(id)?;
        let _g = self.lock.lock().unwrap();
        let _ = std::fs::remove_file(self.dir.join(format!("history/{id}.json")));
        let mut list: Vec<HistoryEntry> = self.read_json("history/index.json").unwrap_or_default();
        list.retain(|e| e.id != id);
        self.write_json("history/index.json", &list)
    }

    pub fn clear_history(&self) -> anyhow::Result<()> {
        let _g = self.lock.lock().unwrap();
        let dir = self.dir.join("history");
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        self.write_json("history/index.json", &Vec::<HistoryEntry>::new())
    }

    // ---------- игнор-лист ----------

    pub fn ignored(&self) -> Vec<IgnoredEntry> {
        self.read_json("ignored.json").unwrap_or_default()
    }

    pub fn add_ignored(&self, entry: IgnoredEntry) -> anyhow::Result<()> {
        let _g = self.lock.lock().unwrap();
        let mut list: Vec<IgnoredEntry> = self.read_json("ignored.json").unwrap_or_default();
        if !list.iter().any(|e| e.fingerprint == entry.fingerprint) {
            list.insert(0, entry);
        }
        self.write_json("ignored.json", &list)
    }

    pub fn remove_ignored(&self, fingerprint: &str) -> anyhow::Result<()> {
        let _g = self.lock.lock().unwrap();
        let mut list: Vec<IgnoredEntry> = self.read_json("ignored.json").unwrap_or_default();
        list.retain(|e| e.fingerprint != fingerprint);
        self.write_json("ignored.json", &list)
    }
}

/// id отчёта попадает в путь к файлу — разрешаем только безопасные символы.
fn check_id(id: &str) -> anyhow::Result<()> {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        anyhow::bail!("Некорректный id отчёта");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(check_id("../../etc/passwd").is_err());
        assert!(check_id("a/b").is_err());
        assert!(check_id("1764486900-0a1b2c3d").is_ok());
    }
}
