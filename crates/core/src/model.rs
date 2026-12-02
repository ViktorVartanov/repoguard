//! Типы результатов, которые уходят в интерфейс (через serde → JSON, поля в camelCase).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GitStatus {
    Tracked,
    Untracked,
    Ignored,
    #[default]
    None,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DependencyScope {
    Runtime,
    Dev,
    #[default]
    Unknown,
    /// Манифест-фикстура в тестах или примерах (tests/, examples/, syntax-tests/): не влияет на оценку
    Fixture,
}

impl DependencyScope {
    /// Две записи об одном пакете: боевая важнее, «для сборки» важнее фикстуры.
    pub fn merge(self, other: Self) -> Self {
        use DependencyScope::*;
        match (self, other) {
            (Runtime, _) | (_, Runtime) => Runtime,
            (Fixture, Fixture) => Fixture,
            (Dev, Dev) | (Dev, Fixture) | (Fixture, Dev) => Dev,
            _ => Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label_ru(self) -> &'static str {
        match self {
            Severity::Critical => "КРИТИЧНО",
            Severity::High => "ВЫСОКИЙ",
            Severity::Medium => "СРЕДНИЙ",
            Severity::Low => "НИЗКИЙ",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

/// Где найден секрет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Location {
    /// Есть в текущей версии файлов
    Current,
    /// Уже удалён из файлов, но остался в истории git — всё равно утечка
    HistoryOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitInfo {
    pub id: String,
    pub short_id: String,
    pub author: String,
    /// Время коммита, секунды Unix
    pub time: i64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// "" — секрет, "config" — ошибка настройки (открытая база, ключ во фронтенде)
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub context: String,
    #[serde(default)]
    pub reachable_from: Vec<String>,
    #[serde(default)]
    pub previous_paths: Vec<String>,
    /// То же значение найдено ещё здесь («файл:строка»): одна находка вместо нескольких
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_locations: Vec<String>,
    #[serde(default)]
    pub git_status: GitStatus,
    pub rule_id: String,
    /// Читаемое название: «GitHub PAT»
    pub title: String,
    pub description: String,
    /// Что делать — на русском
    pub advice: String,
    /// То же на английском
    pub advice_en: String,
    pub severity: Severity,
    /// Путь относительно корня, всегда с `/`
    pub file: String,
    /// Строка, с 1 (0 — находка по имени файла, а не по содержимому)
    pub line: usize,
    /// Колонка в символах, с 1
    pub column: usize,
    /// Замаскированный секрет: `AKIA••••••••`. Полное значение не сохраняется нигде.
    pub masked_secret: String,
    /// Энтропия Шеннона секрета (насколько он «случайный»)
    pub entropy: f64,
    /// Отпечаток для игнор-листа: rule_id + файл + хеш секрета (сам секрет не хранится)
    pub fingerprint: String,
    pub location: Location,
    /// Коммит, в котором секрет появился (если сканировали историю)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitInfo>,
    /// Ссылка на строку на GitHub/GitLab/Bitbucket
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_link: Option<String>,
    /// Найдено в строках бинарного файла (программа, библиотека); `line` — номер строки в выводе strings
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_binary: bool,
    /// Ключ известного формата в документации (*.md, docs/): показываем с пометкой
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_docs: bool,
}

/// Уязвимость в зависимости (из базы OSV.dev).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnFinding {
    /// Типы проблем по всем advisory пакета: «SQL-инъекции ×6»
    #[serde(default)]
    pub issue_types: Vec<crate::summary::IssueCount>,
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default)]
    pub fixes: Vec<String>,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub scope: DependencyScope,
    #[serde(default)]
    pub advisories: Vec<Advisory>,
    #[serde(default)]
    pub advice: String,
    #[serde(default)]
    pub advice_en: String,
    pub package: String,
    pub version: String,
    /// npm, PyPI, Go, crates.io, NuGet, Packagist, RubyGems
    pub ecosystem: String,
    /// Файл, где объявлена зависимость
    pub file: String,
    /// GHSA-…, PYSEC-…, RUSTSEC-…
    pub id: String,
    /// CVE-… и другие идентификаторы
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    /// Оценка CVSS, если известна
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    /// Первая версия с исправлением
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_in: Option<String>,
    pub url: String,
    pub fingerprint: String,
    /// Все предупреждения пакета — «informational» (RustSec unmaintained и т. п.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub informational: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisory {
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default)]
    pub fixes: Vec<String>,
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: Severity,
    pub cvss: Option<f64>,
    pub fixed_in: Option<String>,
    pub url: String,
    pub fingerprint: String,
    /// RustSec «informational» (unmaintained, unsound, notice): предупреждение, а не уязвимость
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub informational: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceKind {
    LocalFolder,
    RemoteRepo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceInfo {
    pub kind: SourceKind,
    /// Что показать пользователю: owner/repo или имя папки
    pub display_name: String,
    /// Путь к папке или URL репозитория
    pub location: String,
    /// https://github.com/owner/repo — для ссылок «открыть на GitHub»
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStats {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub commits_scanned: usize,
    pub packages_checked: usize,
    pub rules_loaded: usize,
    pub ignored_findings: usize,
    pub duration_ms: u64,
    /// История просмотрена не до первого коммита: у старых секретов коммит неизвестен
    #[serde(default)]
    pub history_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    #[serde(default = "legacy_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub local_secrets: Vec<Finding>,
    /// Уникальный id скана (для истории)
    pub id: String,
    /// Время начала, секунды Unix
    pub started_at: i64,
    pub tool_version: String,
    pub source: SourceInfo,
    pub options: crate::engine::ScanOptions,
    pub findings: Vec<Finding>,
    pub vulnerabilities: Vec<VulnFinding>,
    pub stats: ScanStats,
    /// Некритичные проблемы: не удалось проверить зависимости, правило не загрузилось и т.п.
    pub warnings: Vec<crate::msg::Note>,
    pub grade: char,
    /// Блок «Итог»: вердикт и до 5 действий
    #[serde(default)]
    pub summary: crate::summary::Summary,
    /// Все пакеты проекта (для SBOM)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<crate::sbom::Component>,
}

fn legacy_schema() -> u32 { 1 }

impl ScanReport {
    pub fn count(&self, severity: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == severity).count()
            + self.vulnerabilities.iter().filter(|v| v.severity == severity).count()
    }

    /// Самый высокий уровень среди того, что влияет на оценку: утечки и ошибки настройки в рабочем коде,
    /// уязвимости в боевых зависимостях. Тесты, примеры, документация, файлы из .gitignore,
    /// пакеты для сборки, фикстуры и «informational» (пакет без поддержки) порог CI не срабатывают.
    pub fn worst(&self) -> Option<Severity> {
        self.findings
            .iter()
            .filter(|f| f.context.is_empty() && f.git_status != GitStatus::Ignored)
            .map(|f| f.severity)
            .chain(self.vulnerabilities.iter()
                .filter(|v| !v.informational && v.scope != DependencyScope::Dev && v.scope != DependencyScope::Fixture)
                .map(|v| v.severity))
            .max()
    }
}

/// Оценка с учётом замечаний: без lock-файла или без связи с OSV нельзя сказать «всё чисто», поэтому не выше B.
pub fn final_grade(findings: &[Finding], vulns: &[VulnFinding], warnings: &[crate::msg::Note]) -> char {
    let g = grade(findings, vulns);
    if g == 'A' && warnings.iter().any(|w| w.kind == "dependencyCoverage" || w.kind == "deps") { 'B' } else { g }
}

/// Оценка A–F: каждая находка добавляет штрафные баллы.
impl Finding {
    /// Утёкший секрет (а не ошибка настройки или уязвимость в коде)
    pub fn is_secret(&self) -> bool {
        self.kind.is_empty()
    }

    /// Уязвимость в коде (SQL-инъекция, XSS, eval…)
    pub fn is_code(&self) -> bool {
        self.kind == "code"
    }
}

pub fn grade(findings: &[Finding], vulns: &[VulnFinding]) -> char {
    // Also accept legacy reports with one row per advisory.
    let mut packages = std::collections::BTreeMap::new();
    for v in vulns {
        // Только «informational» (пакет не поддерживается) — повод присмотреться, а не уязвимость
        let informational = if v.advisories.is_empty() { v.informational } else { v.advisories.iter().all(|a| a.informational) };
        if informational || v.scope == DependencyScope::Fixture {
            continue;
        }
        let entry = packages.entry((&v.ecosystem, &v.package, &v.version, &v.file))
            .or_insert((v.severity, v.scope));
        entry.0 = entry.0.max(v.severity);
        entry.1 = entry.1.merge(v.scope);
    }
    let secrets: u32 = findings
        .iter()
        .filter(|f| f.git_status != GitStatus::Ignored && f.context.is_empty() && !f.is_code())
        .filter(|f| f.is_secret() || f.severity > Severity::Low)
        .map(|f| match f.severity {
            Severity::Critical => 40,
            Severity::High => 15,
            Severity::Medium => 5,
            Severity::Low => 1,
        })
        .sum();
    // Уязвимости в коде находятся правилами, а не проверкой работы программы: весят как уязвимые
    // пакеты, а «низкие» (MD5 для контрольной суммы, CORS *, образ без версии) — только повод проверить
    let code_findings = || findings.iter().filter(|f| f.is_code() && f.context.is_empty() && f.git_status != GitStatus::Ignored);
    let code: u32 = code_findings().map(|f| match f.severity {
        Severity::Critical => 15,
        Severity::High => 8,
        Severity::Medium => 3,
        Severity::Low => 0,
    }).sum::<u32>();
    let prod = || packages.values().filter(|(_, scope)| *scope != DependencyScope::Dev);
    // Уязвимости уровня «Низкий» в библиотеках сами по себе не опускают проект ниже B
    let low = prod().filter(|(severity, _)| *severity == Severity::Low).count() as u32;
    let deps: u32 = prod()
        .map(|(severity, _)| match severity {
            Severity::Critical => 15,
            Severity::High => 8,
            Severity::Medium => 3,
            Severity::Low => 0,
        })
        .sum::<u32>() + low.min(3);
    let dev: u32 = packages.values().filter(|(_, scope)| *scope == DependencyScope::Dev)
        .map(|(severity, _)| if *severity == Severity::Low { 1 } else { 3 }).sum();
    // Инструменты сборки и тестовые данные вместе — не больше 2 баллов: сами по себе дают B,
    // а рядом с одной средней уязвимостью в рабочем коде не опускают проект до C.
    let tests = findings.iter().filter(|f| !f.context.is_empty() && f.git_status != GitStatus::Ignored).count() as u32;
    match secrets + code + deps + (dev + tests).min(2) {
        0 => 'A',
        1..=5 => 'B',
        6..=15 => 'C',
        16..=40 => 'D',
        _ => 'F',
    }
}
