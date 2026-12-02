//! MCP-сервер (Model Context Protocol): любой ИИ-ассистент (Claude, Cursor, Copilot и др.) может
//! запустить проверку, получить находки с фильтрами, попросить объяснение с кодом вокруг строки,
//! сравнить две проверки и проверить сайт.
//!
//! Транспорт — stdio, JSON-RPC 2.0, одно сообщение на строку. В stdout пишутся только ответы
//! протокола. Значения секретов наружу не уходят: в находках они замаскированы, а строки
//! с секретами в показанном коде скрыты.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::model::{Finding, ScanReport, Severity};
use crate::{run_scan, Detector, RuleSet, ScanOptions, ScanRequest, Silent, Target};

const PROTOCOL: &str = "2025-06-18";
const MAX_LIST: usize = 200;

pub struct Server {
    detector: Option<Detector>,
    reports: HashMap<String, ScanReport>,
    /// Корень проекта для каждого отчёта (чтобы показать код вокруг строки)
    roots: HashMap<String, PathBuf>,
    last: Option<String>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Self { detector: None, reports: HashMap::new(), roots: HashMap::new(), last: None }
    }

    fn detector(&mut self) -> anyhow::Result<&Detector> {
        if self.detector.is_none() {
            self.detector = Some(Detector::new(RuleSet::builtin()?));
        }
        Ok(self.detector.as_ref().expect("detector"))
    }

    /// Обработать одно сообщение; `None` — ответ не нужен (уведомление).
    pub fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let id = id?;
        let result = match method {
            "initialize" => {
                let version = params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL).to_string();
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "repoguard", "title": "RepoGuard", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                Ok(match self.call(&name, &args) {
                    Ok(v) => json!({ "content": [{ "type": "text", "text": pretty(&v) }], "structuredContent": v, "isError": false }),
                    Err(e) => json!({ "content": [{ "type": "text", "text": format!("Ошибка: {e}") }], "isError": true }),
                })
            }
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
        })
    }

    fn call(&mut self, name: &str, a: &Value) -> anyhow::Result<Value> {
        match name {
            "scan_project" => self.scan_project(a),
            "list_findings" => self.list_findings(a),
            "explain_finding" => {
                // детектор нужен, чтобы скрыть строки с секретами в показанном коде
                self.detector()?;
                self.explain_finding(a)
            }
            "list_dependencies" => self.list_dependencies(a),
            "compare_scans" => self.compare_scans(a),
            "load_report" => self.load_report(a),
            "check_site" => {
                let url = str_arg(a, "url")?;
                Ok(serde_json::to_value(crate::website::check_site(url)?)?)
            }
            "get_sbom" => {
                let r = self.report(a)?;
                Ok(serde_json::from_str(&crate::sbom::cyclonedx(r))?)
            }
            _ => anyhow::bail!("неизвестный инструмент: {name}"),
        }
    }

    fn report(&self, a: &Value) -> anyhow::Result<&ScanReport> {
        let id = a.get("report_id").and_then(Value::as_str).map(str::to_string).or_else(|| self.last.clone())
            .ok_or_else(|| anyhow::anyhow!("сначала запусти scan_project или load_report"))?;
        self.reports.get(&id).ok_or_else(|| anyhow::anyhow!("нет отчёта {id}"))
    }

    fn keep(&mut self, report: ScanReport, root: Option<PathBuf>) -> String {
        let id = report.id.clone();
        if let Some(root) = root {
            self.roots.insert(id.clone(), root);
        }
        self.reports.insert(id.clone(), report);
        self.last = Some(id.clone());
        id
    }

    fn scan_project(&mut self, a: &Value) -> anyhow::Result<Value> {
        let target = str_arg(a, "path")?;
        let history = a.get("history").and_then(Value::as_bool).unwrap_or(false);
        let dependencies = a.get("dependencies").and_then(Value::as_bool).unwrap_or(true);
        let path = PathBuf::from(target);
        let (target, root) = if path.exists() {
            (Target::Folder(path.clone()), Some(path))
        } else {
            (Target::Remote(crate::source::parse_remote(target)?), None)
        };
        let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.trim().is_empty());
        let ignored = HashSet::new();
        let req = ScanRequest {
            target,
            options: ScanOptions { history, dependencies, ..Default::default() },
            token: token.as_deref(),
            ignored: &ignored,
            osv_base_url: crate::deps::osv::DEFAULT_BASE_URL,
        };
        let report = {
            let detector = self.detector()?;
            run_scan(&req, detector, &Silent)?
        };
        let overview = overview(&report);
        let id = self.keep(report, root);
        Ok(json!({ "report_id": id, "overview": overview }))
    }

    fn load_report(&mut self, a: &Value) -> anyhow::Result<Value> {
        let path = str_arg(a, "path")?;
        let report: ScanReport = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let root = a.get("project_root").and_then(Value::as_str).map(PathBuf::from)
            .or_else(|| (report.source.kind == crate::model::SourceKind::LocalFolder).then(|| PathBuf::from(&report.source.location)));
        let overview = overview(&report);
        let id = self.keep(report, root);
        Ok(json!({ "report_id": id, "overview": overview }))
    }

    fn list_findings(&self, a: &Value) -> anyhow::Result<Value> {
        let r = self.report(a)?;
        let kind = a.get("kind").and_then(Value::as_str).unwrap_or("all");
        let min = a.get("min_severity").and_then(Value::as_str).map(parse_severity).unwrap_or(Severity::Low);
        let file = a.get("file").and_then(Value::as_str).unwrap_or("");
        let include_tests = a.get("include_tests").and_then(Value::as_bool).unwrap_or(false);
        let limit = a.get("limit").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(50).min(MAX_LIST);
        let offset = a.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let mut list: Vec<&Finding> = r.findings.iter()
            .filter(|f| match kind {
                "secret" => f.is_secret(),
                "code" => f.is_code(),
                "config" => f.kind == crate::misconfig::KIND,
                _ => true,
            })
            .filter(|f| f.severity >= min && (include_tests || f.context.is_empty()) && (file.is_empty() || f.file.contains(file)))
            .collect();
        list.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
        let total = list.len();
        let items: Vec<Value> = list.into_iter().skip(offset).take(limit).map(brief).collect();
        Ok(json!({ "total": total, "offset": offset, "findings": items }))
    }

    fn explain_finding(&self, a: &Value) -> anyhow::Result<Value> {
        let r = self.report(a)?;
        let fp = str_arg(a, "fingerprint")?;
        let f = r.findings.iter().find(|f| f.fingerprint == fp).ok_or_else(|| anyhow::anyhow!("нет находки {fp}"))?;
        let lang_en = a.get("lang").and_then(Value::as_str) == Some("en");
        let id = a.get("report_id").and_then(Value::as_str).map(str::to_string).or_else(|| self.last.clone()).unwrap_or_default();
        let context = match (self.roots.get(&id), f.line > 0 && f.location == crate::model::Location::Current) {
            (Some(root), true) => code_context(root, f, self.detector.as_ref()),
            _ => None,
        };
        let mut v = brief(f);
        v["kind_explained"] = json!(match (f.kind.as_str(), lang_en) {
            ("code", false) => "Уязвимость в коде: найдена правилом по тексту программы. Проверь, действительно ли сюда попадают данные пользователя.",
            ("code", true) => "Code vulnerability found by a rule over the source text. Check whether user input really reaches this line.",
            ("config", false) => "Ошибка настройки: не секрет, а настройка, из-за которой данные или сервер доступны посторонним.",
            ("config", true) => "Misconfiguration: not a secret but a setting that exposes data or the server.",
            (_, false) => "Утёкший секрет. Сначала отзови или смени его у сервиса, потом убери из кода (и из истории git, если он там).",
            (_, true) => "Leaked secret. Revoke or rotate it at the provider first, then remove it from the code (and git history if present).",
        });
        v["description"] = json!(f.description);
        v["advice"] = json!(if lang_en { &f.advice_en } else { &f.advice });
        if let Some(cwe) = crate::sast::cwe(&f.rule_id) {
            v["cwe"] = json!(cwe);
            v["cwe_url"] = json!(format!("https://cwe.mitre.org/data/definitions/{}.html", cwe.trim_start_matches("CWE-")));
        }
        if let Some(c) = &f.commit {
            v["commit"] = json!({ "id": c.short_id, "author": c.author, "summary": c.summary });
        }
        if !f.other_locations.is_empty() {
            v["same_value_also_in"] = json!(f.other_locations);
        }
        if let Some(ctx) = context {
            v["code_context"] = ctx;
        }
        Ok(v)
    }

    fn list_dependencies(&self, a: &Value) -> anyhow::Result<Value> {
        let r = self.report(a)?;
        let include_dev = a.get("include_dev").and_then(Value::as_bool).unwrap_or(false);
        let vulns: Vec<Value> = r.vulnerabilities.iter()
            .filter(|v| v.scope != crate::model::DependencyScope::Fixture && (include_dev || v.scope != crate::model::DependencyScope::Dev))
            .map(|v| json!({
                "package": v.package, "version": v.version, "ecosystem": v.ecosystem, "severity": v.severity,
                "scope": v.scope, "id": v.id, "summary": v.summary, "fixed_in": v.fixed_in, "file": v.file,
                "informational": v.informational,
            }))
            .collect();
        let licenses: Vec<&crate::msg::Note> = r.warnings.iter().filter(|w| w.kind == "licenses").collect();
        Ok(json!({ "components": r.components.len(), "vulnerable": vulns, "license_notes": licenses }))
    }

    fn compare_scans(&self, a: &Value) -> anyhow::Result<Value> {
        let old = self.reports.get(str_arg(a, "old_report_id")?).ok_or_else(|| anyhow::anyhow!("нет старого отчёта"))?;
        let new = self.reports.get(str_arg(a, "new_report_id")?).ok_or_else(|| anyhow::anyhow!("нет нового отчёта"))?;
        let old_fp: HashSet<&str> = old.findings.iter().map(|f| f.fingerprint.as_str()).collect();
        let new_fp: HashSet<&str> = new.findings.iter().map(|f| f.fingerprint.as_str()).collect();
        let appeared: Vec<Value> = new.findings.iter().filter(|f| !old_fp.contains(f.fingerprint.as_str())).map(brief).collect();
        let fixed: Vec<Value> = old.findings.iter().filter(|f| !new_fp.contains(f.fingerprint.as_str())).map(brief).collect();
        let old_v: HashSet<&str> = old.vulnerabilities.iter().map(|v| v.fingerprint.as_str()).collect();
        let new_v: HashSet<&str> = new.vulnerabilities.iter().map(|v| v.fingerprint.as_str()).collect();
        Ok(json!({
            "grade": { "old": old.grade.to_string(), "new": new.grade.to_string() },
            "new_findings": appeared,
            "fixed_findings": fixed,
            "new_vulnerable_packages": new.vulnerabilities.iter().filter(|v| !old_v.contains(v.fingerprint.as_str())).map(|v| format!("{}@{} {}", v.package, v.version, v.id)).collect::<Vec<_>>(),
            "fixed_vulnerable_packages": old.vulnerabilities.iter().filter(|v| !new_v.contains(v.fingerprint.as_str())).map(|v| format!("{}@{} {}", v.package, v.version, v.id)).collect::<Vec<_>>(),
        }))
    }
}

const INSTRUCTIONS: &str = "RepoGuard checks a project for leaked secrets, vulnerabilities in the code (SQL injection, XSS, eval, path traversal…), misconfigurations (Docker, Kubernetes, Terraform, GitHub Actions, Supabase/Firebase) and vulnerable dependencies. Start with scan_project (a local folder or a GitHub URL), then list_findings and explain_finding for details with code context. Secrets are always masked: never ask the user to paste a real secret. Fix order: revoke/rotate leaked secrets first, then critical/high code vulnerabilities, then dependencies.";

fn tools() -> Value {
    let report_id = json!({ "type": "string", "description": "id from scan_project/load_report; defaults to the latest scan" });
    json!([
        { "name": "scan_project", "title": "Scan a project",
          "description": "Scan a local folder or a git repository URL for leaked secrets, code vulnerabilities, misconfigurations and vulnerable dependencies. Returns report_id, grade A–F, a plain-language verdict and the prioritised action list.",
          "inputSchema": { "type": "object", "properties": {
              "path": { "type": "string", "description": "Local folder path or repository URL (https://github.com/owner/repo)" },
              "history": { "type": "boolean", "description": "Also scan the whole git history (slower). Default false." },
              "dependencies": { "type": "boolean", "description": "Check dependencies against OSV.dev (needs internet). Default true." } },
            "required": ["path"] },
          "annotations": { "readOnlyHint": true, "openWorldHint": true } },
        { "name": "list_findings", "title": "List findings",
          "description": "List findings of a scan, most severe first, with filters. Values of secrets are masked.",
          "inputSchema": { "type": "object", "properties": {
              "report_id": report_id,
              "kind": { "type": "string", "enum": ["all", "secret", "code", "config"] },
              "min_severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
              "file": { "type": "string", "description": "Only findings whose path contains this text" },
              "include_tests": { "type": "boolean", "description": "Include findings in tests, examples and docs (usually fake). Default false." },
              "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIST },
              "offset": { "type": "integer", "minimum": 0 } } },
          "annotations": { "readOnlyHint": true } },
        { "name": "explain_finding", "title": "Explain a finding",
          "description": "Details of one finding: why it is dangerous, how to fix it, CWE, commit, and the surrounding code (lines with secrets hidden).",
          "inputSchema": { "type": "object", "properties": {
              "report_id": report_id,
              "fingerprint": { "type": "string", "description": "fingerprint from list_findings" },
              "lang": { "type": "string", "enum": ["ru", "en"] } },
            "required": ["fingerprint"] },
          "annotations": { "readOnlyHint": true } },
        { "name": "list_dependencies", "title": "Vulnerable dependencies",
          "description": "Vulnerable packages with fixed versions, plus license notes (GPL/AGPL).",
          "inputSchema": { "type": "object", "properties": { "report_id": report_id, "include_dev": { "type": "boolean" } } },
          "annotations": { "readOnlyHint": true } },
        { "name": "get_sbom", "title": "SBOM (CycloneDX)",
          "description": "Software bill of materials of the scanned project in CycloneDX 1.5 JSON, with known vulnerabilities.",
          "inputSchema": { "type": "object", "properties": { "report_id": report_id } },
          "annotations": { "readOnlyHint": true } },
        { "name": "compare_scans", "title": "Compare two scans",
          "description": "What appeared and what was fixed between two scans (for example before and after a fix).",
          "inputSchema": { "type": "object", "properties": {
              "old_report_id": { "type": "string" }, "new_report_id": { "type": "string" } },
            "required": ["old_report_id", "new_report_id"] },
          "annotations": { "readOnlyHint": true } },
        { "name": "load_report", "title": "Load a saved report",
          "description": "Load a RepoGuard JSON report saved earlier (repoguard scan --format json -o report.json).",
          "inputSchema": { "type": "object", "properties": {
              "path": { "type": "string" }, "project_root": { "type": "string", "description": "Project folder, to show code context" } },
            "required": ["path"] },
          "annotations": { "readOnlyHint": true } },
        { "name": "check_site", "title": "Check your website",
          "description": "Check a deployed website you own: HTTPS, security headers, cookies, CORS, exposed .env/.git/backups and public source maps. Uses only ~20 safe GET requests. Only for sites the user owns or is allowed to test.",
          "inputSchema": { "type": "object", "properties": { "url": { "type": "string" } }, "required": ["url"] },
          "annotations": { "readOnlyHint": true, "openWorldHint": true } },
    ])
}

fn str_arg<'a>(a: &'a Value, key: &str) -> anyhow::Result<&'a str> {
    a.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).ok_or_else(|| anyhow::anyhow!("нужен параметр {key}"))
}

fn parse_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

fn kind_name(f: &Finding) -> &'static str {
    if f.is_code() { "code" } else if f.is_secret() { "secret" } else { "config" }
}

fn brief(f: &Finding) -> Value {
    let title_ru = crate::sast::title_ru(&f.rule_id).or_else(|| crate::misconfig::title_ru(&f.rule_id));
    json!({
        "fingerprint": f.fingerprint,
        "kind": kind_name(f),
        "severity": f.severity,
        "rule": f.rule_id,
        "title": f.title,
        "title_ru": title_ru,
        "file": f.file,
        "line": f.line,
        "shown": f.masked_secret,
        "in_history_only": f.location == crate::model::Location::HistoryOnly,
        "context": if f.context.is_empty() { Value::Null } else { json!(f.context) },
    })
}

fn overview(r: &ScanReport) -> Value {
    let count = |pred: &dyn Fn(&Finding) -> bool| r.findings.iter().filter(|f| f.context.is_empty() && pred(f)).count();
    json!({
        "grade": r.grade.to_string(),
        "verdict": r.summary.verdict,
        "verdict_en": r.summary.verdict_en,
        "actions": r.summary.actions.iter().map(|a| json!({ "severity": a.severity, "ru": a.text, "en": a.text_en, "command": a.command })).collect::<Vec<_>>(),
        "counts": {
            "secrets": count(&|f| f.is_secret()),
            "code": count(&|f| f.is_code()),
            "config": count(&|f| f.kind == crate::misconfig::KIND),
            "in_tests_and_examples": r.findings.iter().filter(|f| !f.context.is_empty()).count(),
            "vulnerable_packages": r.vulnerabilities.len(),
            "components": r.components.len(),
        },
        "warnings": r.warnings.iter().map(|w| &w.en).collect::<Vec<_>>(),
    })
}

/// Код вокруг строки находки (±5 строк). Строки, где есть секрет, скрываются целиком.
fn code_context(root: &Path, f: &Finding, detector: Option<&Detector>) -> Option<Value> {
    let full = root.join(&f.file);
    // Путь из отчёта не должен выводить за пределы проекта
    let canon_root = root.canonicalize().ok()?;
    let canon = full.canonicalize().ok()?;
    if !canon.starts_with(&canon_root) {
        return None;
    }
    let text = std::fs::read_to_string(&canon).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let from = f.line.saturating_sub(6);
    let to = (f.line + 5).min(lines.len());
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate().take(to).skip(from) {
        let n = i + 1;
        let secret_line = (f.is_secret() && n == f.line)
            || detector.is_some_and(|d| d.scan_text(&f.file, line).iter().any(Finding::is_secret));
        let shown = if secret_line { "[строка скрыта: в ней секрет]".to_string() } else { line.chars().take(300).collect() };
        out.push(json!({ "line": n, "text": shown, "finding": n == f.line }));
    }
    Some(json!(out))
}

/// Запустить сервер на stdin/stdout.
pub fn serve(input: impl BufRead, mut output: impl Write) -> anyhow::Result<()> {
    let mut server = Server::new();
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(Value::Array(batch)) => {
                let replies: Vec<Value> = batch.iter().filter_map(|m| server.handle(m)).collect();
                if replies.is_empty() { None } else { Some(Value::Array(replies)) }
            }
            Ok(msg) => server.handle(&msg),
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": format!("parse error: {e}") } })),
        };
        if let Some(r) = reply {
            writeln!(output, "{}", serde_json::to_string(&r)?)?;
            output.flush()?;
        }
    }
    Ok(())
}
