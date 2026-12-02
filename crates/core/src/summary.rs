//! Блок «Итог»: одна фраза-вердикт и до пяти действий по приоритету.
//! Строится из готового отчёта и показывается первым в HTML, CLI и приложении.

use serde::{Deserialize, Serialize};

use crate::model::{DependencyScope, Finding, GitStatus, Location, Severity, VulnFinding};
use crate::msg::Note;

pub const MAX_ACTIONS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub verdict: String,
    pub verdict_en: String,
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    pub severity: Severity,
    pub text: String,
    pub text_en: String,
    /// Команда, которую можно скопировать (пусто, если безопасной команды нет)
    #[serde(default)]
    pub command: String,
}

/// Сколько уязвимостей какого типа у пакета: «SQL-инъекции ×6».
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCount {
    pub label: String,
    pub label_en: String,
    pub count: usize,
}

/// Русское множественное число: 1 секрет, 2 секрета, 5 секретов.
pub fn plural<'a>(n: usize, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    let (d10, d100) = (n % 10, n % 100);
    if d10 == 1 && d100 != 11 {
        one
    } else if (2..=4).contains(&d10) && !(12..=14).contains(&d100) {
        few
    } else {
        many
    }
}

fn en_plural(n: usize, word: &str) -> String {
    if n == 1 { format!("{n} {word}") } else { format!("{n} {word}s") }
}

/// Утечка в git: не тестовые данные и не файл, который ещё не добавлен в git.
pub fn is_leak(f: &Finding) -> bool {
    f.is_secret() && f.context.is_empty() && f.git_status != GitStatus::Untracked && f.git_status != GitStatus::Ignored
}

/// Ошибка настройки в рабочем коде (не в тестах).
pub fn is_config_issue(f: &Finding) -> bool {
    f.kind == crate::misconfig::KIND && f.context.is_empty()
}

/// Уязвимость в рабочем коде (не в тестах и примерах).
pub fn is_code_issue(f: &Finding) -> bool {
    f.is_code() && f.context.is_empty() && f.git_status != GitStatus::Ignored
}

/// «файл:строка», а для находки на весь файл — просто «файл» (без «:0»).
pub fn place(f: &Finding) -> String {
    // В бинарном файле номер строки — это номер в выводе strings, читателю он ничего не скажет
    if f.line > 0 && !f.from_binary { format!("{}:{}", f.file, f.line) } else { f.file.clone() }
}

/// Утечки, сгруппированные по месту (файл:строка), в порядке важности: уровень,
/// затем «есть в текущем коде» выше «только в истории», затем у кого больше мест.
/// Один и тот же секрет в нескольких местах считается один раз; разные значения
/// в одном месте (строку переписывали в истории) — один пункт.
pub fn leak_places<'a>(leaks: &[&'a Finding]) -> Vec<(String, Vec<&'a Finding>)> {
    let mut ordered = leaks.to_vec();
    ordered.sort_by(|a, b| {
        b.severity.cmp(&a.severity)
            .then((a.location == Location::HistoryOnly).cmp(&(b.location == Location::HistoryOnly)))
            .then(b.other_locations.len().cmp(&a.other_locations.len()))
    });
    let mut seen = std::collections::HashSet::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut places: Vec<(String, Vec<&'a Finding>)> = Vec::new();
    for f in ordered {
        if !seen.insert(crate::engine::secret_identity(f)) { continue; }
        let at = place(f);
        match index.get(&at) {
            Some(&i) => places[i].1.push(f),
            None => {
                index.insert(at.clone(), places.len());
                places.push((at, vec![f]));
            }
        }
    }
    places
}

pub fn build(findings: &[Finding], vulns: &[VulnFinding], warnings: &[Note]) -> Summary {
    let leaks: Vec<&Finding> = findings.iter().filter(|f| is_leak(f)).collect();
    let history = leaks.iter().filter(|f| f.location == Location::HistoryOnly).count();
    let untracked: Vec<&Finding> = findings.iter().filter(|f| f.is_secret() && f.context.is_empty() && f.git_status == GitStatus::Untracked).collect();
    let config: Vec<&Finding> = findings.iter().filter(|f| is_config_issue(f)).collect();
    let code: Vec<&Finding> = findings.iter().filter(|f| is_code_issue(f)).collect();
    let tests = findings.iter().filter(|f| !f.context.is_empty()).count();
    let prod = |v: &&VulnFinding| v.scope != DependencyScope::Dev && v.scope != DependencyScope::Fixture;
    let runtime: Vec<&VulnFinding> = vulns.iter().filter(prod).filter(|v| !v.informational).collect();
    let urgent = runtime.iter().filter(|v| v.severity >= Severity::High).count();
    let minor = runtime.len() - urgent;
    let unmaintained = vulns.iter().filter(prod).filter(|v| v.informational).count();
    let dev: Vec<&VulnFinding> = vulns.iter().filter(|v| v.scope == DependencyScope::Dev && !v.informational).collect();
    let fixtures = vulns.iter().filter(|v| v.scope == DependencyScope::Fixture).count();
    let coverage = warnings.iter().any(|w| w.kind == "dependencyCoverage");

    // ---------- вердикт
    let mut ru = Vec::new();
    let mut en = Vec::new();
    if !leaks.is_empty() {
        let n = leaks.len();
        let mut s = format!("{n} {} в git", plural(n, "секрет", "секрета", "секретов"));
        let mut e = format!("{} in git", en_plural(n, "secret"));
        if history > 0 {
            s.push_str(&format!(" (из них {history} только в истории)"));
            e.push_str(&format!(" ({history} only in history)"));
        }
        ru.push(s);
        en.push(e);
    }
    if !config.is_empty() {
        let n = config.len();
        ru.push(format!("{n} {} настройки (открытая база, ключ во фронтенде и т.п.)", plural(n, "ошибка", "ошибки", "ошибок")));
        en.push(format!("{} (open database, key in frontend code, etc.)", en_plural(n, "misconfiguration")));
    }
    if !code.is_empty() {
        let n = code.len();
        ru.push(format!("{n} {} в коде (инъекции, XSS и т.п.)", plural(n, "уязвимость", "уязвимости", "уязвимостей")));
        en.push(format!("{} in the code (injection, XSS, etc.)", en_plural(n, "vulnerability").replace("vulnerabilitys", "vulnerabilities")));
    }
    if urgent > 0 {
        ru.push(format!("{urgent} {} с критичными или высокими уязвимостями", plural(urgent, "пакет", "пакета", "пакетов")));
        en.push(format!("{} with critical or high vulnerabilities", en_plural(urgent, "package")));
    }
    if minor > 0 {
        ru.push(format!("{minor} {} с менее опасными уязвимостями", plural(minor, "пакет", "пакета", "пакетов")));
        en.push(format!("{} with lower-risk vulnerabilities", en_plural(minor, "package")));
    }
    if !dev.is_empty() {
        let n = dev.len();
        ru.push(format!("{n} {} для сборки и тестов с уязвимостями", plural(n, "пакет", "пакета", "пакетов")));
        en.push(format!("{} with vulnerabilities in build and test tooling", en_plural(n, "package")));
    }
    if unmaintained > 0 {
        ru.push(format!("{unmaintained} {} без поддержки (не уязвимость)", plural(unmaintained, "пакет", "пакета", "пакетов")));
        en.push(format!("{} no longer maintained (not a vulnerability)", en_plural(unmaintained, "package")));
    }
    if !untracked.is_empty() {
        let n = untracked.len();
        ru.push(format!("{n} {} вне git, но не в .gitignore", plural(n, "секрет", "секрета", "секретов")));
        en.push(format!("{} outside git but not in .gitignore", en_plural(n, "secret")));
    }
    let (mut verdict, mut verdict_en) = if ru.is_empty() {
        ("Утечек, ошибок настройки и известных уязвимостей не найдено.".to_string(), "No leaks, misconfigurations or known vulnerabilities found.".to_string())
    } else {
        (format!("Найдено: {}.", ru.join(", ")), format!("Found: {}.", en.join(", ")))
    };
    if tests > 0 {
        verdict.push_str(&format!(" В тестах, примерах и документации ещё {tests}, скорее всего фейковые."));
        verdict_en.push_str(&format!(" {tests} more in tests, examples and docs, most likely fake."));
    }
    if fixtures > 0 {
        verdict.push_str(&format!(" Пакеты из тестовых данных и примеров ({fixtures}) на оценку не влияют."));
        verdict_en.push_str(&format!(" Packages from test fixtures and examples ({fixtures}) do not affect the grade."));
    }
    if coverage {
        verdict.push_str(" Часть зависимостей проверена приблизительно: нет lock-файла.");
        verdict_en.push_str(" Some dependencies were checked approximately: no lockfile.");
    }

    // ---------- действия по приоритету: строго по уровню, при равном — текущий код выше истории
    let mut actions: Vec<(Action, bool)> = Vec::new();
    for (at, group) in leak_places(&leaks) {
        let f = group[0];
        let n = group.len();
        let history = group.iter().all(|g| g.location == Location::HistoryOnly);
        let (text, text_en) = if f.line == 0 {
            (format!("Убрать {} из репозитория и сменить все секреты из него", f.file),
             format!("Remove {} from the repository and rotate every secret in it", f.file))
        } else if n > 1 {
            let (ru, en) = if history { ("в истории git", "in git history") } else { ("в коде и истории git", "in the code and git history") };
            (format!("Отозвать {} ({at}): {n} {} {ru}", secret_ru(&f.title, true), plural(n, "значение", "значения", "значений")),
             format!("Revoke the {} ({at}): {n} values {en}", secret_en(&f.title, true)))
        } else if history {
            (format!("Отозвать {} ({at}): он остался в истории git", secret_ru(&f.title, false)),
             format!("Revoke the {} ({at}): it is still in git history", secret_en(&f.title, false)))
        } else {
            (format!("Отозвать {} и убрать его из кода ({at})", secret_ru(&f.title, false)),
             format!("Revoke the {} and remove it from the code ({at})", secret_en(&f.title, false)))
        };
        actions.push((Action { severity: f.severity, text, text_en, command: String::new() }, history));
    }
    let mut cfg = config.clone();
    cfg.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in cfg {
        let (text, text_en) = crate::misconfig::action_text(f);
        actions.push((Action { severity: f.severity, text, text_en, command: String::new() }, false));
    }
    // Уязвимости в коде: одна строка на правило и файл, чтобы десять SQL-запросов в одном файле не вытеснили остальное
    let mut code_sorted = code.clone();
    code_sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut code_seen = std::collections::HashSet::new();
    for f in code_sorted {
        if !code_seen.insert((f.rule_id.clone(), f.file.clone())) {
            continue;
        }
        let (text, text_en) = crate::sast::action_text(f);
        actions.push((Action { severity: f.severity, text, text_en, command: String::new() }, false));
    }
    let mut rt = runtime.clone();
    rt.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.cvss.unwrap_or(0.0).total_cmp(&a.cvss.unwrap_or(0.0))));
    for v in rt.iter().filter(|v| v.severity >= Severity::High) {
        actions.push((upgrade_action(v), false));
    }
    for f in &untracked {
        actions.push((Action {
            severity: f.severity,
            text: format!("Добавить {} в .gitignore, пока он не попал в коммит", f.file),
            text_en: format!("Add {} to .gitignore before it gets committed", f.file),
            command: String::new(),
        }, false));
    }
    for v in rt.iter().filter(|v| v.severity < Severity::High) {
        actions.push((upgrade_action(v), false));
    }
    if !dev.is_empty() {
        let npm = dev.iter().all(|v| v.ecosystem == "npm");
        let n = dev.len();
        actions.push((Action {
            severity: dev.iter().map(|v| v.severity).max().unwrap_or(Severity::Low),
            text: format!("Обновить {n} {} для сборки и тестов", plural(n, "пакет", "пакета", "пакетов")),
            text_en: format!("Upgrade {} used for building and testing", en_plural(n, "package")),
            command: if npm { "npm audit fix".into() } else { String::new() },
        }, false));
    }
    if coverage {
        actions.push((Action {
            severity: Severity::Medium,
            text: "Добавить lock-файл, чтобы проверить все зависимости точно".into(),
            text_en: "Commit a lockfile so every dependency can be checked exactly".into(),
            command: String::new(),
        }, false));
    }
    // Стабильная сортировка: внутри уровня сохраняется порядок «секреты → настройки → пакеты»
    actions.sort_by(|a, b| b.0.severity.cmp(&a.0.severity).then(a.1.cmp(&b.1)));
    let mut seen = std::collections::HashSet::new();
    let mut actions: Vec<Action> = actions.into_iter().map(|(a, _)| a).filter(|a| seen.insert(a.text.clone())).collect();
    actions.truncate(MAX_ACTIONS);
    Summary { verdict, verdict_en, actions }
}

/// Название уже говорит, что это ключ или токен («Private key», «AWS secret access key»):
/// не дописываем «key» второй раз.
fn names_secret(title: &str) -> bool {
    let last = title.rsplit(' ').next().unwrap_or(title).to_ascii_lowercase();
    ["key", "token", "password", "secret", "credentials", "webhook", "hash", "keys", "tokens", "pat", "url"].contains(&last.as_str())
}

/// «the Private key» / «the GitHub PAT key», во множественном — «Private keys» / «GitHub PAT keys».
pub fn secret_en(title: &str, many: bool) -> String {
    match (names_secret(title), many) {
        (true, false) => title.to_string(),
        (true, true) if title.ends_with('s') => title.to_string(),
        (true, true) => format!("{title}s"),
        (false, false) => format!("{title} key"),
        (false, true) => format!("{title} keys"),
    }
}

/// «ключ «GitHub PAT»», но «Private key» без лишнего «ключ».
pub fn secret_ru(title: &str, many: bool) -> String {
    match (names_secret(title), many) {
        (true, _) => format!("«{title}»"),
        (false, false) => format!("ключ «{title}»"),
        (false, true) => format!("ключи «{title}»"),
    }
}

fn upgrade_action(v: &VulnFinding) -> Action {
    let Some(fix) = &v.fixed_in else {
        return Action {
            severity: v.severity,
            text: format!("Заменить {}@{}: исправленной версии нет", v.package, v.version),
            text_en: format!("Replace {}@{}: no fixed version yet", v.package, v.version),
            command: String::new(),
        };
    };
    let major = crate::advice::is_major_upgrade(&v.version, fix);
    Action {
        severity: v.severity,
        text: format!("Обновить {} {} → {fix}{}", v.package, v.version,
            if major { " (мажорное обновление, проверь список изменений)" } else { "" }),
        text_en: format!("Upgrade {} {} → {fix}{}", v.package, v.version,
            if major { " (major upgrade, review the changelog)" } else { "" }),
        command: crate::advice::upgrade_command(&v.ecosystem, &v.package, fix).unwrap_or_default(),
    }
}

/// Типы проблем по CWE из OSV, иначе по словам в описании.
const KINDS: &[(&str, &str, &[&str], &[&str])] = &[
    ("SQL-инъекции", "SQL injection", &["CWE-89"], &["sql injection"]),
    ("выполнение кода", "code execution", &["CWE-94", "CWE-77", "CWE-78", "CWE-502", "CWE-95", "CWE-1336"],
        &["remote code execution", "code execution", "command injection", "code injection", "arbitrary code",
          "deserializ", "rce", "sandbox escape", "template injection"]),
    ("XSS", "XSS", &["CWE-79", "CWE-80"], &["cross-site scripting", "cross site scripting", "xss"]),
    ("загрязнение прототипа", "prototype pollution", &["CWE-1321", "CWE-915"], &["prototype pollution", "__proto__"]),
    ("обход путей", "path traversal", &["CWE-22", "CWE-23", "CWE-27", "CWE-59", "CWE-367"],
        &["path traversal", "directory traversal", "symlink", "arbitrary file"]),
    ("SSRF", "SSRF", &["CWE-918"], &["server-side request forgery", "ssrf"]),
    ("обход доступа", "access bypass", &["CWE-287", "CWE-285", "CWE-863", "CWE-284", "CWE-639", "CWE-269", "CWE-1259"],
        &["bypass", "improper authentication", "authorization", "privilege", "spoofing", "session"]),
    ("слабая криптография", "weak cryptography", &["CWE-327", "CWE-328", "CWE-347", "CWE-338", "CWE-330", "CWE-1240", "CWE-916"],
        &["signature", "cryptograph", "random", "forgeable", "timing attack"]),
    ("открытый редирект", "open redirect", &["CWE-601"], &["open redirect"]),
    ("утечка данных", "data exposure", &["CWE-200", "CWE-201", "CWE-532", "CWE-538"],
        &["exposure", "information disclosure", "leak", "sensitive"]),
    ("ошибки памяти", "memory safety", &["CWE-125", "CWE-126", "CWE-787", "CWE-119", "CWE-120", "CWE-416"],
        &["out-of-bounds", "buffer overflow", "use after free", "memory corruption"]),
    ("отказ в обслуживании", "denial of service",
        &["CWE-400", "CWE-1333", "CWE-770", "CWE-674", "CWE-835", "CWE-407", "CWE-405", "CWE-1050", "CWE-1176", "CWE-248", "CWE-617", "CWE-703", "CWE-755"],
        &["denial of service", "redos", "regular expression", "dos ", "resource consumption", "infinite loop",
          "memory exhaustion", "uncaught", "crash", "hang"]),
    ("инъекции", "injection", &["CWE-74", "CWE-116", "CWE-117", "CWE-113", "CWE-93", "CWE-943"],
        &["injection", "log forging", "header", "smuggling", "cache poisoning"]),
];

pub fn classify(cwes: &[String], summary: &str) -> (&'static str, &'static str) {
    for (ru, en, ids, _) in KINDS {
        if cwes.iter().any(|c| ids.iter().any(|id| c.eq_ignore_ascii_case(id))) {
            return (ru, en);
        }
    }
    let s = format!("{} ", summary.to_ascii_lowercase());
    for (ru, en, _, words) in KINDS {
        if words.iter().any(|w| s.contains(w)) {
            return (ru, en);
        }
    }
    ("другое", "other")
}

pub fn issue_types(v: &VulnFinding) -> Vec<IssueCount> {
    let mut counts: Vec<IssueCount> = Vec::new();
    let advisories: Vec<(Vec<String>, String)> = if v.advisories.is_empty() {
        vec![(v.cwes.clone(), v.summary.clone())]
    } else {
        v.advisories.iter().map(|a| (a.cwes.clone(), a.summary.clone())).collect()
    };
    for (cwes, summary) in advisories {
        let (ru, en) = classify(&cwes, &summary);
        match counts.iter_mut().find(|c| c.label == ru) {
            Some(c) => c.count += 1,
            None => counts.push(IssueCount { label: ru.into(), label_en: en.into(), count: 1 }),
        }
    }
    // «другое» всегда последним
    counts.sort_by(|a, b| (a.label == "другое").cmp(&(b.label == "другое")).then(b.count.cmp(&a.count)));
    counts
}

/// «SQL-инъекции ×6, XSS ×4, DoS ×8, ещё 12»: три самых частых типа, остальное одним числом.
pub fn issue_line(types: &[IssueCount], en: bool) -> String {
    let mut parts: Vec<String> = types.iter().take(3).map(|t| {
        let label = if en { &t.label_en } else { &t.label };
        if t.count > 1 { format!("{label} ×{}", t.count) } else { label.clone() }
    }).collect();
    let rest: usize = types.iter().skip(3).map(|t| t.count).sum();
    if rest > 0 {
        parts.push(if en { format!("{rest} more") } else { format!("ещё {rest}") });
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(rule: &str, severity: Severity, file: &str, line: usize, value: &str, history: bool) -> Finding {
        Finding {
            kind: String::new(), context: String::new(), reachable_from: Vec::new(), previous_paths: Vec::new(),
            other_locations: Vec::new(), git_status: GitStatus::Tracked, rule_id: rule.into(), title: rule.into(),
            description: String::new(), advice: String::new(), advice_en: String::new(), severity,
            file: file.into(), line, column: 1, masked_secret: "abcd••••".into(), entropy: 4.0,
            fingerprint: crate::util::fingerprint(rule, file, value),
            location: if history { Location::HistoryOnly } else { Location::Current },
            commit: None, web_link: None, from_binary: false, in_docs: false,
        }
    }

    #[test]
    fn actions_group_by_place_and_put_critical_first() {
        let mut findings = vec![
            // одна строка истории переписывалась трижды — один пункт
            leak("generic-api-key", Severity::High, ".github/scripts/.bash_history", 350, "v1", true),
            leak("generic-api-key", Severity::High, ".github/scripts/.bash_history", 350, "v2", true),
            leak("generic-api-key", Severity::High, ".github/scripts/.bash_history", 350, "v3", true),
            leak("generic-api-key", Severity::High, "js/index.js", 3, "a1", true),
            leak("generic-api-key", Severity::High, "js/index.js", 3, "a2", true),
            leak("private-key", Severity::Critical, ".ssh/wrongsecrets.keys", 1, "k1", false),
            leak("vault-service-token", Severity::Critical, "k8s/secrets.yml", 4, "t1", false),
            leak("private-key", Severity::Critical, "old/key.pem", 1, "k2", true),
            leak("hardcoded-secret", Severity::High, "src/App.java", 10, "s1", false),
        ];
        findings[6].other_locations = vec!["k8s/a.yml:4".into(), "k8s/b.yml:4".into()];
        let s = build(&findings, &[], &[]);
        let texts: Vec<&str> = s.actions.iter().map(|a| a.text.as_str()).collect();
        assert_eq!(s.actions.len(), 5, "{texts:#?}");
        // критичные первыми; среди них текущие выше «только в истории», больше мест — выше
        assert!(texts[0].contains("k8s/secrets.yml:4"), "{texts:#?}");
        assert!(texts[1].contains(".ssh/wrongsecrets.keys:1"), "{texts:#?}");
        assert!(texts[2].contains("old/key.pem:1"), "{texts:#?}");
        assert!(texts[3].contains("src/App.java:10"), "{texts:#?}");
        assert!(texts[4].contains(".bash_history:350") && texts[4].contains("3 значения"), "{texts:#?}");
        // одно место — один пункт
        let mut places: Vec<_> = s.actions.iter().map(|a| a.text.split('(').nth(1).unwrap_or("").to_string()).collect();
        let n = places.len();
        places.dedup();
        assert_eq!(places.len(), n);
        assert!(s.actions.iter().all(|a| a.severity >= Severity::High));
    }

    #[test]
    fn russian_plural() {
        assert_eq!(plural(1, "a", "b", "c"), "a");
        assert_eq!(plural(3, "a", "b", "c"), "b");
        assert_eq!(plural(11, "a", "b", "c"), "c");
        assert_eq!(plural(21, "a", "b", "c"), "a");
        assert_eq!(plural(14, "a", "b", "c"), "c");
        assert_eq!(plural(0, "a", "b", "c"), "c");
    }

    #[test]
    fn classify_by_cwe_then_words() {
        assert_eq!(classify(&["CWE-89".into()], "whatever").1, "SQL injection");
        assert_eq!(classify(&[], "Prototype Pollution in lodash").1, "prototype pollution");
        assert_eq!(classify(&[], "Regular Expression Denial of Service").1, "denial of service");
        assert_eq!(classify(&[], "Something odd").1, "other");
    }

    #[test]
    fn issue_line_limits_to_three() {
        let t = |l: &str, c| IssueCount { label: l.into(), label_en: l.into(), count: c };
        let line = issue_line(&[t("a", 6), t("b", 4), t("c", 2), t("d", 5), t("e", 7)], false);
        assert_eq!(line, "a ×6, b ×4, c ×2, ещё 12");
    }
}
