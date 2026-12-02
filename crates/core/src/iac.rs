//! Правила Checkmarx KICS (Apache-2.0) в обычной проверке: Terraform, Kubernetes, docker-compose,
//! CloudFormation, Ansible и Dockerfile. В программу встроены только те правила, что дают ровно
//! ожидаемые находки на собственных тестах KICS (`tests/kics_fidelity.rs`); список и лицензия —
//! в `rules/kics/`.
//!
//! KICS часто завышает важность, поэтому уровни сдвинуты на один вниз: CRITICAL → High,
//! HIGH → Medium, MEDIUM → Low (только в категориях про безопасность). LOW/INFO/TRACE не
//! показываются. Если на той же строке уже есть собственная находка RepoGuard, правило KICS молчит.

use std::collections::{BTreeMap, HashSet};
use std::sync::{LazyLock, OnceLock};

use regex::Regex;
use serde::Deserialize;

use crate::kics::{self, Kics, Meta, Query};
use crate::model::{Finding, Severity};
use crate::util::fingerprint;

pub const BUNDLE_JSON: &str = include_str!("../../../rules/kics/bundle.json");

/// Больше этого IaC-файлы не разбираются: это уже сгенерированные данные, а не настройка.
const MAX_IAC_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
struct RawQuery {
    path: String,
    meta: Meta,
    rego: String,
}

#[derive(Deserialize)]
struct Bundle {
    libraries: Vec<(String, String)>,
    common: String,
    queries: Vec<RawQuery>,
}

fn bundle() -> &'static Bundle {
    static B: OnceLock<Bundle> = OnceLock::new();
    B.get_or_init(|| serde_json::from_str(BUNDLE_JSON).expect("rules/kics/bundle.json"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    Terraform,
    Kubernetes,
    Compose,
    CloudFormation,
    Ansible,
    Dockerfile,
}

impl Platform {
    /// Папка правил в наборе KICS.
    fn dir(self) -> &'static str {
        match self {
            Platform::Terraform => "terraform/",
            Platform::Kubernetes => "k8s/",
            Platform::Compose => "dockerCompose/",
            Platform::CloudFormation => "cloudFormation/",
            Platform::Ansible => "ansible/",
            Platform::Dockerfile => "dockerfile/",
        }
    }
}

/// Категории KICS, где и MEDIUM — про безопасность, а не про порядок и мониторинг.
const SECURITY_CATEGORIES: &[&str] =
    &["Access Control", "Encryption", "Insecure Configurations", "Insecure Defaults", "Networking and Firewall"];

/// Правила, которые срабатывают почти на любом файле и тонут в шуме. Открытые наружу порты баз
/// данных в compose проверяет собственное правило RepoGuard.
const NOISY: &[&str] = &[
    "dockerCompose/container_traffic_not_bound_to_host_interface",
    "k8s/service_account_token_automount_not_disabled",
    // Любой 0.0.0.0/0, включая обычный сайт на 443; опасные порты ловят правило ниже и своё
    "terraform/aws/unrestricted_security_group_ingress",
];

/// KICS считает «чувствительными» и порты сайта (80, 443): открыть их всем — норма.
static WEB_PORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\((tcp|udp):(80|443)\)").expect("regex"));

/// Уровень находки RepoGuard для правила KICS; None — правило в обычной проверке не участвует.
fn severity(path: &str, meta: &Meta) -> Option<Severity> {
    if NOISY.contains(&path) {
        return None;
    }
    // Секреты ищет основной детектор: там значение маскируется и проверяется на «пример»
    if meta.category == "Secret Management" {
        return None;
    }
    match meta.severity.as_str() {
        "CRITICAL" => Some(Severity::High),
        "HIGH" => Some(Severity::Medium),
        "MEDIUM" if SECURITY_CATEGORIES.contains(&meta.category.as_str()) => Some(Severity::Low),
        _ => None,
    }
}

static CFN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"AWSTemplateFormatVersion|(?m)^\s*"?Type"?\s*:\s*["']?AWS::"#).expect("regex"));
static K8S_API: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^apiVersion:\s*\S").expect("regex"));
static K8S_KIND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^kind:\s*\S").expect("regex"));
static COMPOSE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(docker-)?compose[\w.-]*\.ya?ml$").expect("regex"));
static ANSIBLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^-\s+(hosts|import_playbook|include_tasks|import_tasks|name):|^\s+(ansible\.builtin\.|become:|tasks:)")
        .expect("regex")
});

/// К какой платформе KICS относится файл (по имени и содержимому).
pub fn platform(path: &str, text: &str) -> Option<Platform> {
    if text.len() > MAX_IAC_BYTES {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    // Окружение разработчика (devcontainer) не уходит в прод
    if lower.starts_with(".devcontainer/") || lower.contains("/.devcontainer/") {
        return None;
    }
    if crate::infra::is_dockerfile(path) {
        return Some(Platform::Dockerfile);
    }
    if name.ends_with(".tf") || name.ends_with(".tfvars") {
        return Some(Platform::Terraform);
    }
    let yaml = name.ends_with(".yml") || name.ends_with(".yaml");
    let json = name.ends_with(".json") || name.ends_with(".template");
    if !(yaml || json) {
        return None;
    }
    // CI, lock-файлы и чарты Helm (шаблоны с {{ }} не являются YAML)
    if lower.contains(".github/") || lower.contains("/templates/") || lower.starts_with("templates/") || name.contains("lock") {
        return None;
    }
    if CFN.is_match(text) {
        return Some(Platform::CloudFormation);
    }
    if json {
        return None;
    }
    if COMPOSE_NAME.is_match(name) {
        return Some(Platform::Compose);
    }
    if K8S_API.is_match(text) && K8S_KIND.is_match(text) {
        return Some(Platform::Kubernetes);
    }
    let ansible_path = ["/tasks/", "/handlers/", "playbook", "/roles/"].iter().any(|s| format!("/{lower}").contains(s));
    if text.trim_start().starts_with('-') && (ansible_path || ANSIBLE.is_match(text)) && text.contains(':') {
        return Some(Platform::Ansible);
    }
    None
}

/// Собирать ли файл для проверки правилами KICS.
pub fn wants(path: &str, text: &str) -> bool {
    platform(path, text).is_some()
}

/// Проверить собранные IaC-файлы. `existing` — уже найденное (чтобы не повторять свои находки).
pub fn scan(files: Vec<(String, String)>, existing: &[Finding]) -> Vec<Finding> {
    let mut by_platform: BTreeMap<Platform, Vec<(String, String)>> = BTreeMap::new();
    for (path, text) in files {
        if let Some(p) = platform(&path, &text) {
            by_platform.entry(p).or_default().push((path, text));
        }
    }
    if by_platform.is_empty() {
        return Vec::new();
    }
    let b = bundle();
    let queries: Vec<Query> = b
        .queries
        .iter()
        .filter(|q| severity(&q.path, &q.meta).is_some() && by_platform.keys().any(|p| q.path.starts_with(p.dir())))
        .map(|q| Query { path: q.path.clone(), meta: q.meta.clone(), rego: q.rego.clone() })
        .collect();
    let Ok(mut engine) = Kics::new(&b.libraries, &b.common, queries, false) else { return Vec::new() };
    let taken: HashSet<(&str, usize)> =
        existing.iter().filter(|f| f.kind == crate::misconfig::KIND).map(|f| (f.file.as_str(), f.line)).collect();
    let mut out = Vec::new();
    for (platform, files) in &by_platform {
        let docs = match platform {
            Platform::Terraform => kics::terraform_documents(files),
            Platform::Dockerfile => kics::docker_documents(files),
            _ => kics::yaml_documents(files),
        };
        if docs.is_empty() {
            continue;
        }
        let which: Vec<usize> =
            engine.queries.iter().enumerate().filter(|(_, q)| q.path.starts_with(platform.dir())).map(|(i, _)| i).collect();
        for h in engine.run(&docs, &which) {
            if taken.contains(&(h.file.as_str(), h.line)) {
                continue;
            }
            let q = &engine.queries[h.query];
            let Some(mut sev) = severity(&q.path, &q.meta) else { continue };
            if q.path.contains("sensitive_port") && WEB_PORT.is_match(&h.actual) {
                continue;
            }
            // Настройка просто не задана (а не выставлена в опасное значение) — сигнал слабее
            if is_missing(&h.actual) {
                sev = match sev {
                    Severity::Critical | Severity::High => Severity::Medium,
                    _ => Severity::Low,
                };
            }
            out.push(finding(&q.meta, sev, &h));
        }
    }
    out
}

fn is_missing(actual: &str) -> bool {
    let a = actual.to_ascii_lowercase();
    ["undefined", "not defined", "is not set", "not set", "missing", "is not present", "does not have", "doesn't have"]
        .iter()
        .any(|s| a.contains(s))
}

fn finding(meta: &Meta, sev: Severity, h: &kics::Hit) -> Finding {
    let rule = format!("kics-{}", meta.id);
    let more = if meta.description_url.is_empty() { String::new() } else { format!(" {}", meta.description_url) };
    let expected = if h.expected.is_empty() { String::new() } else { format!(" Как должно быть: {}.", h.expected.trim_end_matches('.')) };
    let expected_en = if h.expected.is_empty() { String::new() } else { format!(" Expected: {}.", h.expected.trim_end_matches('.')) };
    let ru = format!("Правило KICS «{}»: {}{}{}", meta.query_name, meta.description_text, expected, more);
    let en = format!("KICS rule “{}”: {}{}{}", meta.query_name, meta.description_text, expected_en, more);
    let mut f = crate::misconfig::make(&rule, &meta.query_name, sev, &h.file, h.line, "", &ru, &en);
    f.fingerprint = fingerprint(&rule, &h.file, &h.search_key);
    f
}

/// Все встроенные правила (для проверки набора и для `--list-rules`).
pub fn rule_count() -> usize {
    bundle().queries.iter().filter(|q| severity(&q.path, &q.meta).is_some()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms_are_detected_by_name_and_content() {
        assert_eq!(platform("infra/main.tf", "resource \"a\" \"b\" {}"), Some(Platform::Terraform));
        assert_eq!(platform("Dockerfile", "FROM node:20\n"), Some(Platform::Dockerfile));
        assert_eq!(platform("docker-compose.yml", "services:\n  a:\n    image: x\n"), Some(Platform::Compose));
        assert_eq!(platform("k8s/pod.yaml", "apiVersion: v1\nkind: Pod\n"), Some(Platform::Kubernetes));
        assert_eq!(platform("cfn/stack.yaml", "AWSTemplateFormatVersion: 2010-09-09\n"), Some(Platform::CloudFormation));
        assert_eq!(platform("roles/web/tasks/main.yml", "- name: install\n  apt: name=nginx\n"), Some(Platform::Ansible));
        assert_eq!(platform(".github/workflows/ci.yml", "on: push\njobs: {}\n"), None);
        assert_eq!(platform("pnpm-lock.yaml", "lockfileVersion: 9\n"), None);
        assert_eq!(platform("package.json", "{\"name\":\"x\"}"), None);
        assert_eq!(platform("config.yml", "debug: true\n"), None);
        assert_eq!(platform(".devcontainer/Dockerfile", "FROM node:20\n"), None);
    }

    #[test]
    fn bundle_loads_and_finds_privileged_compose_service() {
        assert!(rule_count() > 300, "правил: {}", rule_count());
        let compose = "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n".to_string();
        let found = scan(vec![("docker-compose.yml".into(), compose)], &[]);
        assert!(found.iter().any(|f| f.title == "Privileged Containers Enabled" && f.line == 4), "{found:#?}");
        // Чистый сервис — без этой находки
        let clean = "services:\n  web:\n    image: nginx:1.27\n    read_only: true\n".to_string();
        let found = scan(vec![("docker-compose.yml".into(), clean)], &[]);
        assert!(!found.iter().any(|f| f.title == "Privileged Containers Enabled"), "{found:#?}");
        // Порт без адреса хоста — шумное правило, выключено
        let ports = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n".to_string();
        let found = scan(vec![("docker-compose.yml".into(), ports)], &[]);
        assert!(!found.iter().any(|f| f.title == "Container Traffic Not Bound To Host Interface"), "{found:#?}");
    }

    fn titles(found: &[Finding]) -> Vec<(String, usize, Severity)> {
        found.iter().map(|f| (f.title.clone(), f.line, f.severity)).collect()
    }

    #[test]
    fn terraform_public_database_is_found_and_private_is_not() {
        let tf = |public: bool| {
            format!("resource \"aws_db_instance\" \"db\" {{\n  engine = \"postgres\"\n  instance_class = \"db.t3.micro\"\n  publicly_accessible = {public}\n}}\n")
        };
        let found = scan(vec![("infra/db.tf".into(), tf(true))], &[]);
        assert!(
            found.iter().any(|f| f.title == "RDS DB Instance Publicly Accessible" && f.line == 4 && f.severity == Severity::High),
            "{:#?}",
            titles(&found)
        );
        let found = scan(vec![("infra/db.tf".into(), tf(false))], &[]);
        assert!(!found.iter().any(|f| f.title == "RDS DB Instance Publicly Accessible"), "{:#?}", titles(&found));
    }

    #[test]
    fn kubernetes_explicit_risk_weighs_more_than_missing_setting() {
        let pod = |sc: &str| format!("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: web\n      image: nginx:1.27\n{sc}");
        let privileged = pod("      securityContext:\n        privileged: true\n        allowPrivilegeEscalation: true\n");
        let found = scan(vec![("k8s/pod.yaml".into(), privileged)], &[]);
        assert!(found.iter().any(|f| f.title == "Container Is Privileged" && f.line == 10), "{:#?}", titles(&found));
        let esc = found.iter().find(|f| f.title == "Privilege Escalation Allowed").expect("escalation");
        assert_eq!(esc.severity, Severity::Medium);
        // Не задано — только «Низкий», и без привилегированного режима
        let missing = pod("");
        let found = scan(vec![("k8s/pod.yaml".into(), missing)], &[]);
        assert!(!found.iter().any(|f| f.title == "Container Is Privileged"), "{:#?}", titles(&found));
        let esc = found.iter().find(|f| f.title == "Privilege Escalation Allowed").expect("escalation");
        assert_eq!(esc.severity, Severity::Low);
    }

    #[test]
    fn own_finding_on_the_same_line_wins() {
        let compose = "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n".to_string();
        let own = crate::misconfig::make("repoguard-container-privileged", "Privileged container", Severity::High, "docker-compose.yml", 4, "", "", "");
        let found = scan(vec![("docker-compose.yml".into(), compose)], &[own]);
        assert!(!found.iter().any(|f| f.line == 4), "{:#?}", titles(&found));
    }
}
