//! Экспорт отчёта: HTML (для людей, открывается в любом браузере, печатается в PDF),
//! JSON (для своих скриптов) и SARIF 2.1.0 (загружается во вкладку Security на GitHub).

use serde_json::{json, Value};

use crate::model::{DependencyScope, Finding, GitStatus, Location, ScanReport, Severity, SourceKind, VulnFinding};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

impl Lang {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("en") {
            Lang::En
        } else {
            Lang::Ru
        }
    }
}

pub fn to_json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

// ---------------------------------------------------------------- SARIF

pub fn to_sarif(report: &ScanReport) -> String {
    let level = |s: Severity| match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    };

    let mut rule_ids: Vec<String> = report.findings.iter().map(|f| f.rule_id.clone()).collect();
    rule_ids.extend(report.vulnerabilities.iter().map(|v| v.id.clone()));
    rule_ids.sort();
    rule_ids.dedup();

    let rules: Vec<Value> = rule_ids
        .iter()
        .map(|id| {
            if let Some(f) = report.findings.iter().find(|f| &f.rule_id == id) {
                json!({
                    "id": id,
                    "shortDescription": { "text": f.description },
                    "help": { "text": f.advice_en },
                    "properties": {
                        "tags": if f.is_code() {
                            json!(["security", "code", crate::sast::cwe(id).unwrap_or("")])
                        } else if f.is_secret() { json!(["security", "secret"]) } else { json!(["security", "configuration"]) },
                        "security-severity": security_severity(f.severity)
                    }
                })
            } else {
                let v = report.vulnerabilities.iter().find(|v| &v.id == id).unwrap();
                json!({
                    "id": id,
                    "shortDescription": { "text": v.summary },
                    "helpUri": v.url,
                    "properties": {
                        "tags": ["security", "vulnerability", "dependency"],
                        "security-severity": v.cvss.map(|c| format!("{c:.1}")).unwrap_or_else(|| security_severity(v.severity))
                    }
                })
            }
        })
        .collect();

    let mut results: Vec<Value> = report
        .findings
        .iter()
        .filter(|f| f.git_status != GitStatus::Ignored)
        .map(|f| {
            let mut region = json!({});
            if f.line > 0 {
                region = json!({ "startLine": f.line, "startColumn": f.column.max(1) });
            }
            let mut r = json!({
                "ruleId": f.rule_id,
                "level": level(f.severity),
                "message": { "text": format!("{} ({})", f.description, f.masked_secret) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": f.file },
                    "region": if f.line > 0 { region } else { json!({ "startLine": 1 }) }
                }}],
                "partialFingerprints": { "repoguard/v1": f.fingerprint },
                "properties": { "gitStatus": f.git_status },
            });
            if let Some(c) = &f.commit {
                r["properties"] = json!({ "gitStatus": f.git_status, "commit": c.id, "author": c.author, "historyOnly": f.location == Location::HistoryOnly });
            }
            r
        })
        .collect();

    results.extend(report.vulnerabilities.iter().map(|v| {
        json!({
            "ruleId": v.id,
            "level": level(v.severity),
            "message": { "text": format!(
                "{}@{} ({}): {}{}",
                v.package, v.version, v.ecosystem, v.summary,
                v.fixed_in.as_ref().map(|f| format!(" Fixed in {f}.")).unwrap_or_default()
            )},
            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": v.file }, "region": { "startLine": 1 } } }],
            "partialFingerprints": { "repoguard/v1": v.fingerprint },
            "properties": { "scope": v.scope, "advisories": v.advisories, "advice": v.advice_en,
                "scopeExplanation": if v.scope == DependencyScope::Dev { "Build/development only; not normally shipped to production. Build systems can still be affected." } else { "" } },
        })
    }));

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "RepoGuard",
                "version": report.tool_version,
                "informationUri": "https://github.com/",
                "rules": rules
            }},
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_default()
}

fn security_severity(s: Severity) -> String {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "2.0",
    }
    .to_string()
}

// ---------------------------------------------------------------- HTML

struct T {
    title: &'static str,
    generated: &'static str,
    grade: &'static str,
    vulns: &'static str,
    no_secrets: &'static str,
    no_vulns: &'static str,
    files: &'static str,
    commits: &'static str,
    packages: &'static str,
    severity: [&'static str; 4],
    col_level: &'static str,
    col_what: &'static str,
    col_where: &'static str,
    col_commit: &'static str,
    col_todo: &'static str,
    col_package: &'static str,
    history_only: &'static str,
    whole_file: &'static str,
    no_fix: &'static str,
    warnings: &'static str,
    masked_note: &'static str,
    branch: &'static str,
    folder: &'static str,
    repo: &'static str,
    ignored: &'static str,
}

const RU: T = T {
    title: "Отчёт RepoGuard",
    generated: "Сформирован",
    grade: "Оценка",
    vulns: "Уязвимые зависимости",
    no_secrets: "Секретов не найдено.",
    no_vulns: "Известных уязвимостей в зависимостях не найдено.",
    files: "файлов",
    commits: "коммитов",
    packages: "пакетов",
    severity: ["Низкий", "Средний", "Высокий", "Критично"],
    col_level: "Уровень",
    col_what: "Что найдено",
    col_where: "Где",
    col_commit: "Коммит",
    col_todo: "Что делать",
    col_package: "Пакет",
    history_only: "только в истории",
    whole_file: "весь файл",
    no_fix: "нет исправления",
    warnings: "Замечания",
    masked_note: "Значения секретов замаскированы: RepoGuard не сохраняет их целиком.",
    branch: "ветка",
    folder: "Папка",
    repo: "Репозиторий",
    ignored: "помечено как ложные",
};

const EN: T = T {
    title: "RepoGuard report",
    generated: "Generated",
    grade: "Grade",
    vulns: "Vulnerable dependencies",
    no_secrets: "No secrets found.",
    no_vulns: "No known vulnerabilities in dependencies.",
    files: "files",
    commits: "commits",
    packages: "packages",
    severity: ["Low", "Medium", "High", "Critical"],
    col_level: "Severity",
    col_what: "Finding",
    col_where: "Location",
    col_commit: "Commit",
    col_todo: "What to do",
    col_package: "Package",
    history_only: "history only",
    whole_file: "whole file",
    no_fix: "no fix yet",
    warnings: "Notes",
    masked_note: "Secret values are masked: RepoGuard never stores them in full.",
    branch: "branch",
    folder: "Folder",
    repo: "Repository",
    ignored: "marked as false positives",
};

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Только http(s)-ссылки — чтобы в отчёт не попал `javascript:`.
fn safe_url(url: &str) -> Option<String> {
    (url.starts_with("https://") || url.starts_with("http://")).then(|| esc(url))
}

/// Unix-время → «2026-11-30 07:15 UTC» (без внешних крейтов).
pub fn format_time(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // алгоритм civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60)
}

fn sev_class(s: Severity) -> &'static str {
    s.as_str()
}

pub fn to_html(report: &ScanReport, lang: Lang) -> String {
    let t = if lang == Lang::En { &EN } else { &RU };
    let sev = |s: Severity| t.severity[s as usize];
    let mut h = String::with_capacity(64 * 1024);

    let grade_class = match report.grade {
        'A' => "ga",
        'B' => "gb",
        'C' => "gc",
        'D' => "gd",
        _ => "gf",
    };
    let source_label = match report.source.kind {
        SourceKind::LocalFolder => t.folder,
        SourceKind::RemoteRepo => t.repo,
    };

    h.push_str(&format!(
        r#"<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — {name}</title><style>{css}</style></head><body><main>"#,
        lang = if lang == Lang::En { "en" } else { "ru" },
        title = t.title,
        name = esc(&report.source.display_name),
        css = CSS
    ));

    // Шапка
    let web = report.source.web_url.as_deref().and_then(safe_url);
    let name_html = match &web {
        Some(url) => format!(r#"<a href="{url}">{}</a>"#, esc(&report.source.display_name)),
        None => esc(&report.source.display_name),
    };
    let branch = report
        .source
        .branch
        .as_ref()
        .map(|b| format!(" · {} <code>{}</code>", t.branch, esc(b)))
        .unwrap_or_default();
    let commit = report
        .source
        .head_commit
        .as_ref()
        .map(|c| format!(" · <code>{}</code>", esc(&c.chars().take(7).collect::<String>())))
        .unwrap_or_default();
    h.push_str(&format!(
        r#"<header><div class="grade {grade_class}" title="{gl}">{g}</div><div><div class="brand">RepoGuard</div><h1>{name_html}</h1>
<p class="muted">{source_label}{branch}{commit} · {generated} {date}</p></div></header>"#,
        gl = t.grade,
        g = report.grade,
        generated = t.generated,
        date = format_time(report.started_at),
    ));

    let en = lang == Lang::En;
    let tr = |ru: &'static str, e: &'static str| if en { e } else { ru };

    // Итог: вердикт и что сделать сначала
    let sm = &report.summary;
    h.push_str(&format!(r#"<section class="summary"><h2>{}</h2><p class="verdict">{}</p>"#,
        tr("Итог", "Summary"), esc(if en { &sm.verdict_en } else { &sm.verdict })));
    if !sm.actions.is_empty() {
        h.push_str(&format!("<h3>{}</h3><ol class=actions>", tr("Что сделать сначала", "Do this first")));
        for a in &sm.actions {
            let cmd = if a.command.is_empty() { String::new() } else { format!("<br><code>{}</code>", esc(&a.command)) };
            h.push_str(&format!(r#"<li><span class="badge {c}">{lvl}</span> {text}{cmd}</li>"#,
                c = sev_class(a.severity), lvl = sev(a.severity), text = esc(if en { &a.text_en } else { &a.text })));
        }
        h.push_str("</ol>");
    }
    let s = &report.stats;
    let mut meta = vec![format!("{} {}", s.files_scanned, t.files)];
    if s.commits_scanned > 0 { meta.push(format!("{} {}", s.commits_scanned, t.commits)); }
    if s.packages_checked > 0 { meta.push(format!("{} {}", s.packages_checked, t.packages)); }
    if s.ignored_findings > 0 { meta.push(format!("{} {}", s.ignored_findings, t.ignored)); }
    h.push_str(&format!(r#"<p class="muted">{} {}</p></section>"#, tr("Проверено:", "Checked:"), meta.join(", ")));

    // Утечки в git (и файлы с секретами, которые ещё не в git и не в .gitignore)
    let leaks: Vec<&Finding> = report.findings.iter()
        .filter(|f| f.is_secret() && f.context.is_empty() && f.git_status != GitStatus::Ignored)
        .collect();
    h.push_str(&format!("<h2>{} <small>{}</small></h2>", tr("Утечки в git", "Leaks in git"), leaks.len()));
    if leaks.is_empty() {
        h.push_str(&format!(r#"<p class="ok">✓ {}</p>"#, t.no_secrets));
    } else {
        h.push_str(&format!(
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            t.col_level, t.col_what, t.col_where, t.col_commit, t.col_todo
        ));
        for f in &leaks {
            let place = if f.from_binary { esc(&f.file) } else if f.line > 0 { format!("{}:{}", esc(&f.file), f.line) } else { format!("{} <i>({})</i>", esc(&f.file), t.whole_file) };
            let place = match f.web_link.as_deref().and_then(safe_url) {
                Some(url) => format!(r#"<a href="{url}">{place}</a>"#),
                None => place,
            };
            let value = if f.masked_secret.is_empty() { String::new() } else { format!(r#"<br><code class="secret">{}</code>"#, esc(&f.masked_secret)) };
            let mut tags = String::new();
            if f.location == Location::HistoryOnly { tags.push_str(&format!(r#" <span class="tag">{}</span>"#, t.history_only)); }
            if f.git_status == GitStatus::Untracked { tags.push_str(&format!(r#" <span class="tag">{}</span>"#, tr("ещё не в git", "not in git yet"))); }
            if f.from_binary { tags.push_str(&format!(r#" <span class="tag">{}</span>"#, tr("из бинарного файла", "from a binary file"))); }
            if f.in_docs { tags.push_str(&format!(r#" <span class="tag">{}</span>"#, tr("в документации", "in documentation"))); }
            let mut extra = String::new();
            if !f.other_locations.is_empty() {
                extra.push_str(&format!(r#"<br><span class="muted">{} {}</span>"#, tr("то же значение ещё в:", "same value also in:"), esc(&f.other_locations.join(", "))));
            }
            if !f.previous_paths.is_empty() {
                extra.push_str(&format!(r#"<br><span class="muted">{} {}</span>"#, tr("раньше:", "previously:"), esc(&f.previous_paths.join(", "))));
            }
            let branches: Vec<&str> = f.reachable_from.iter().map(|r| short_ref(r)).collect();
            if !branches.is_empty() && f.location == Location::HistoryOnly {
                extra.push_str(&format!(r#"<br><span class="muted">{} {}</span>"#, tr("есть в:", "reachable from:"), esc(&branches.join(", "))));
            }
            let commit = f.commit.as_ref()
                .map(|c| format!(r#"<code>{}</code><br><span class="muted">{} · {}</span>"#, esc(&c.short_id), esc(&c.author), &format_time(c.time)[..10]))
                .unwrap_or_else(|| if report.stats.history_truncated && f.location == Location::Current && f.git_status == crate::model::GitStatus::Tracked {
                    format!(r#"<span class="muted">{}</span>"#, if en {
                        format!("added before the scanned depth ({} commits checked)", report.stats.commits_scanned)
                    } else {
                        format!("внесено раньше проверенной глубины (проверено коммитов: {})", report.stats.commits_scanned)
                    })
                } else { "—".into() });
            let advice = if en { &f.advice_en } else { &f.advice };
            // Описание правила только в EN-отчёте: по-русски оно повторяло бы заголовок
            let desc = if en && f.line > 0 { format!(r#"<br><span class="muted">{}</span>"#, esc(&f.description)) } else { String::new() };
            h.push_str(&format!(
                r#"<tr><td><span class="badge {c}">{lvl}</span></td><td><b>{rule}</b>{tags}{desc}</td><td>{place}{value}{extra}</td><td>{commit}</td><td>{advice}</td></tr>"#,
                c = sev_class(f.severity), lvl = sev(f.severity), rule = esc(&f.title), advice = esc(advice),
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Ошибки настройки: открытая база, ключ во фронтенде
    let config: Vec<&Finding> = report.findings.iter().filter(|f| crate::summary::is_config_issue(f)).collect();
    if !config.is_empty() {
        h.push_str(&format!("<h2>{} <small>{}</small></h2><p class=muted>{}</p>",
            tr("Ошибки настройки", "Misconfigurations"), config.len(),
            tr("Не секрет в коде, а настройка, из-за которой данные или ключи доступны посторонним.",
               "Not a leaked secret but a setting that exposes data or keys to strangers.")));
        h.push_str(&format!("<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            t.col_level, t.col_what, t.col_where, t.col_todo));
        for f in &config {
            let place = format!("{}:{}", esc(&f.file), f.line);
            let place = match f.web_link.as_deref().and_then(safe_url) {
                Some(url) => format!(r#"<a href="{url}">{place}</a>"#),
                None => place,
            };
            h.push_str(&format!(
                r#"<tr><td><span class="badge {c}">{lvl}</span></td><td><b>{title}</b></td><td>{place}<br><code>{what}</code></td><td>{advice}</td></tr>"#,
                c = sev_class(f.severity), lvl = sev(f.severity), title = esc(if en { &f.title } else { crate::misconfig::title_ru(&f.rule_id).unwrap_or(&f.title) }), what = esc(&f.masked_secret),
                advice = esc(if en { &f.advice_en } else { &f.advice }),
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Уязвимости в коде
    let code: Vec<&Finding> = report.findings.iter().filter(|f| crate::summary::is_code_issue(f)).collect();
    if !code.is_empty() {
        h.push_str(&format!("<h2>{} <small>{}</small></h2><p class=muted>{}</p>",
            tr("Уязвимости в коде", "Code vulnerabilities"), code.len(),
            tr("Места, где данные пользователя попадают в опасную операцию без проверки. Найдено правилами: проверь каждое место глазами.",
               "Places where user input reaches a dangerous operation unchecked. Found by rules: review each one.")));
        h.push_str(&format!("<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            t.col_level, t.col_what, t.col_where, t.col_todo));
        for f in &code {
            let place = format!("{}:{}", esc(&f.file), f.line);
            let place = match f.web_link.as_deref().and_then(safe_url) {
                Some(url) => format!(r#"<a href="{url}">{place}</a>"#),
                None => place,
            };
            h.push_str(&format!(
                r#"<tr><td><span class="badge {c}">{lvl}</span></td><td><b>{title}</b><br><small>{cwe}</small></td><td>{place}<br><code>{what}</code></td><td>{advice}</td></tr>"#,
                c = sev_class(f.severity), lvl = sev(f.severity),
                title = esc(if en { &f.title } else { crate::sast::title_ru(&f.rule_id).unwrap_or(&f.title) }),
                cwe = esc(crate::sast::cwe(&f.rule_id).unwrap_or("")), what = esc(&f.masked_secret),
                advice = esc(if en { &f.advice_en } else { &f.advice }),
            ));
        }
        h.push_str("</tbody></table>");
    }

    // Зависимости: одна строка на пакет, подробности под спойлером
    if report.options.dependencies {
        let runtime: Vec<&VulnFinding> = report.vulnerabilities.iter().filter(|v| v.scope != DependencyScope::Dev && v.scope != DependencyScope::Fixture).collect();
        let dev: Vec<&VulnFinding> = report.vulnerabilities.iter().filter(|v| v.scope == DependencyScope::Dev).collect();
        let fixtures: Vec<&VulnFinding> = report.vulnerabilities.iter().filter(|v| v.scope == DependencyScope::Fixture).collect();
        h.push_str(&format!("<h2>{} <small>{}</small></h2>", t.vulns, runtime.len()));
        if runtime.is_empty() {
            h.push_str(&format!(r#"<p class="ok">✓ {}</p>"#, t.no_vulns));
        } else {
            vuln_table(&mut h, &runtime, t, lang);
        }
        if !dev.is_empty() {
            h.push_str(&format!("<h2>{} <small>{}</small></h2><p class=muted>{}</p>",
                tr("Зависимости для сборки и тестов", "Build and test dependencies"), dev.len(),
                tr("Обычно не попадают в продакшен (devDependencies, scope test/provided, папки test/, e2e/): риск для сборки и CI, на оценку влияют мало.",
                   "Usually not shipped to production: a risk for builds and CI, small effect on the grade.")));
            vuln_table(&mut h, &dev, t, lang);
        }
        if !fixtures.is_empty() {
            h.push_str(&format!("<details class=group><summary>{} ({})</summary><p class=muted>{}</p>",
                tr("Пакеты в тестах и примерах", "Packages in tests and examples"), fixtures.len(),
                tr("Манифесты-фикстуры (tests/, examples/, testdata/): это данные для тестов, а не зависимости проекта. На оценку не влияют.",
                   "Fixture manifests (tests/, examples/, testdata/): test data, not project dependencies. They do not affect the grade.")));
            vuln_table(&mut h, &fixtures, t, lang);
            h.push_str("</details>");
        }
    }

    if !report.warnings.is_empty() {
        h.push_str(&format!(r#"<div class="warn"><b>{}</b><ul>"#, t.warnings));
        let code = if en { "en" } else { "ru" };
        for w in &report.warnings {
            h.push_str(&format!("<li>{}</li>", esc(w.get(code))));
        }
        h.push_str("</ul></div>");
    }

    // Тестовые данные и локальные секреты: свёрнуто, одной строкой каждая
    let tests: Vec<&Finding> = report.findings.iter().filter(|f| !f.context.is_empty()).collect();
    if !tests.is_empty() {
        h.push_str(&format!("<details class=group><summary>{} ({})</summary><ul>",
            tr("В тестах, примерах и документации, скорее всего фейковые", "In tests, examples and docs, most likely fake"), tests.len()));
        for f in tests {
            let value = if f.masked_secret.is_empty() { String::new() } else { format!(" · <code>{}</code>", esc(&f.masked_secret)) };
            let kind = match f.context.as_str() {
                "example" => tr("пример", "example"),
                "docs" => tr("документация", "docs"),
                _ => tr("тест", "test"),
            };
            h.push_str(&format!(r#"<li><span class="badge {c}">{lvl}</span> <span class="tag">{kind}</span> {} · {}{value}</li>"#,
                esc(&f.title), esc(&crate::summary::place(f)), c = sev_class(f.severity), lvl = sev(f.severity)));
        }
        h.push_str("</ul></details>");
    }
    if !report.local_secrets.is_empty() {
        h.push_str(&format!("<details class=group><summary>{} ({})</summary><ul>",
            tr("Локальные секреты вне git (в .gitignore, не утечка)", "Local secrets outside git (gitignored, not a leak)"), report.local_secrets.len()));
        for f in &report.local_secrets {
            let at = esc(&crate::summary::place(f));
            let value = if f.masked_secret.is_empty() { String::new() } else { format!(" · <code>{}</code>", esc(&f.masked_secret)) };
            h.push_str(&format!("<li>{} · {at}{value}</li>", esc(&f.title)));
        }
        h.push_str("</ul></details>");
    }

    h.push_str(&format!(
        r#"<footer>{} · RepoGuard {}</footer></main></body></html>"#,
        t.masked_note,
        esc(&report.tool_version)
    ));
    h
}

/// refs/heads/main → main, refs/tags/v1 → v1, refs/remotes/origin/x → origin/x
fn short_ref(r: &str) -> &str {
    r.strip_prefix("refs/heads/").or_else(|| r.strip_prefix("refs/tags/")).or_else(|| r.strip_prefix("refs/remotes/")).unwrap_or(r)
}

fn vuln_table(h: &mut String, vulns: &[&VulnFinding], t: &T, lang: Lang) {
    let en = lang == Lang::En;
    h.push_str(&format!(
        "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
        t.col_level, t.col_package, if en { "Problems" } else { "Проблемы" }, t.col_todo
    ));
    for v in vulns {
        let level = t.severity[v.severity as usize];
        let approx = if v.confidence == "approximate" {
            format!(r#" <span class="tag">{}</span>"#, if en { "approximate version" } else { "версия примерная" })
        } else { String::new() };
        let n = v.advisories.len().max(1);
        let types = crate::summary::issue_line(&v.issue_types, en);
        let mut details = format!("<details><summary>{} {n}</summary><ul>", if en { "Advisories:" } else { "Предупреждений:" });
        let list: Vec<(&str, &str, &str, Severity)> = if v.advisories.is_empty() {
            vec![(v.id.as_str(), v.summary.as_str(), v.url.as_str(), v.severity)]
        } else {
            v.advisories.iter().map(|a| (a.id.as_str(), a.summary.as_str(), a.url.as_str(), a.severity)).collect()
        };
        for (id, summary, url, s) in list {
            let id = match safe_url(url) { Some(u) => format!(r#"<a href="{u}">{}</a>"#, esc(id)), None => esc(id) };
            details.push_str(&format!(r#"<li><span class="badge {c}">{}</span> {id}: {}</li>"#, t.severity[s as usize], esc(summary), c = sev_class(s)));
        }
        details.push_str("</ul></details>");
        let fix = match &v.fixed_in {
            Some(fix) => {
                let major = crate::advice::is_major_upgrade(&v.version, fix);
                let cmd = crate::advice::upgrade_command(&v.ecosystem, &v.package, fix)
                    .map(|c| format!("<br><code>{}</code>", esc(&c))).unwrap_or_default();
                let warn = if major {
                    format!(r#"<br><span class="tag">{}</span>"#, if en { "major upgrade, review the changelog" } else { "мажорное обновление, проверь список изменений" })
                } else { String::new() };
                format!("{} <b>{}</b>{warn}{cmd}", if en { "Upgrade to" } else { "Обновить до" }, esc(fix))
            }
            None => format!(r#"<span class="muted">{}</span>"#, t.no_fix),
        };
        h.push_str(&format!(
            r#"<tr><td><span class="badge {c}">{level}</span></td><td><b>{pkg}</b> <code>{ver}</code>{approx}<br><span class="muted">{eco} · {file}</span></td><td>{types}{details}</td><td>{fix}</td></tr>"#,
            c = sev_class(v.severity), pkg = esc(&v.package), ver = esc(&v.version), eco = esc(&v.ecosystem), file = esc(&v.file), types = esc(&types),
        ));
    }
    h.push_str("</tbody></table>");
}

const CSS: &str = r#"
:root{--fg:#1a1d24;--muted:#646b7a;--line:#e4e6eb;--bg:#f6f7f9;--crit:#c62828;--high:#e65100;--med:#b88a00;--low:#5c6b80;--ok:#1b7f3b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 24px;background:#fff;min-height:100vh}
header{display:flex;gap:20px;align-items:center;border-bottom:1px solid var(--line);padding-bottom:20px}
.brand{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);font-weight:600}
h1{margin:2px 0;font-size:24px}h1 a{color:inherit}h2{margin:32px 0 12px;font-size:18px}h2 small{color:var(--muted);font-weight:400}
.grade{width:72px;height:72px;border-radius:16px;display:grid;place-items:center;font-size:40px;font-weight:700;color:#fff;flex:none}
.ga{background:var(--ok)}.gb{background:#4e8f2f}.gc{background:var(--med)}.gd{background:var(--high)}.gf{background:var(--crit)}
.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0 8px}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 16px;border-left-width:4px}.card b{font-size:24px;display:block}
.card.critical{border-left-color:var(--crit)}.card.high{border-left-color:var(--high)}.card.medium{border-left-color:var(--med)}.card.low{border-left-color:var(--low)}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--muted);font-weight:600;border-bottom:2px solid var(--line);padding:8px}
td{border-bottom:1px solid var(--line);padding:10px 8px;vertical-align:top;word-break:break-word}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:12px;font-weight:600;white-space:nowrap}
.badge.critical{background:var(--crit)}.badge.high{background:var(--high)}.badge.medium{background:var(--med)}.badge.low{background:var(--low)}
.tag{background:#eef0f4;border-radius:4px;padding:1px 6px;font-size:11px;color:var(--muted)}
code{font-family:Consolas,"SF Mono",monospace;font-size:12px;background:#f1f2f5;padding:1px 4px;border-radius:4px}
pre{white-space:pre-wrap;overflow-wrap:anywhere}
.warn{background:#fff8e1;border:1px solid #f3d27a;border-radius:10px;padding:10px 16px;margin:16px 0}.warn ul{margin:6px 0 0;padding-left:20px}
.summary{border:1px solid var(--line);border-radius:12px;padding:4px 20px 12px;margin:20px 0}.summary h2{margin-top:14px}
.verdict{font-size:16px;font-weight:600}.summary h3{font-size:14px;margin:14px 0 6px}.actions{padding-left:22px}.actions li{margin:6px 0}
details summary{cursor:pointer;color:var(--muted)}details ul{margin:6px 0;padding-left:18px}.group{margin:18px 0;border:1px solid var(--line);border-radius:10px;padding:10px 16px}
.group summary{font-weight:600;color:var(--fg)}
.ok{color:var(--ok);font-weight:600}a{color:#1f5fbf}footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
@media print{body{background:#fff}main{padding:0}a{color:inherit;text-decoration:none}tr{break-inside:avoid}}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_764_486_900), "2025-11-30 07:15 UTC");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00 UTC");
    }

    #[test]
    fn escaping() {
        assert_eq!(esc(r#"<script>"&'"#), "&lt;script&gt;&quot;&amp;&#39;");
        assert_eq!(safe_url("javascript:alert(1)"), None);
        assert!(safe_url("https://osv.dev/x").is_some());
    }
}
