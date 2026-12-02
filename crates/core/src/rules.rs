//! Компиляция правил: из «сырого» TOML в готовые регулярки.

use regex::bytes::{Regex, RegexBuilder};

use crate::advice::severity_for;
use crate::config::{self, RawAllowlist, RawConfig, RawRule};
use crate::gore;
use crate::model::Severity;

pub const EXTRA_RULES_TOML: &str = include_str!("../../../rules/repoguard-extra.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexTarget {
    Secret,
    Match,
    Line,
}

#[derive(Debug)]
pub struct Allowlist {
    pub require_all: bool,
    pub paths: Vec<Regex>,
    pub regexes: Vec<Regex>,
    pub target: RegexTarget,
    pub stopwords: Vec<String>,
}

/// Что известно о кандидате в находку — для проверки allowlist'ов.
pub struct Candidate<'a> {
    pub path: &'a str,
    pub secret: &'a str,
    pub matched: &'a str,
    pub line: &'a str,
}

impl Allowlist {
    /// true — находку надо пропустить.
    pub fn allows(&self, c: &Candidate) -> bool {
        let mut checks: Vec<bool> = Vec::with_capacity(3);

        if !self.paths.is_empty() {
            checks.push(self.paths.iter().any(|r| r.is_match(c.path.as_bytes())));
        }
        if !self.regexes.is_empty() {
            let text = match self.target {
                RegexTarget::Secret => c.secret,
                RegexTarget::Match => c.matched,
                RegexTarget::Line => c.line,
            };
            checks.push(self.regexes.iter().any(|r| r.is_match(text.as_bytes())));
        }
        if !self.stopwords.is_empty() {
            let secret = c.secret.to_lowercase();
            checks.push(self.stopwords.iter().any(|w| secret.contains(w.as_str())));
        }

        if checks.is_empty() {
            return false;
        }
        if self.require_all {
            checks.iter().all(|&b| b)
        } else {
            checks.iter().any(|&b| b)
        }
    }
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub regex: Option<Regex>,
    pub path: Option<Regex>,
    pub secret_group: Option<usize>,
    pub entropy: Option<f64>,
    /// В нижнем регистре
    pub keywords: Vec<String>,
    pub allowlists: Vec<Allowlist>,
}

#[derive(Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    pub global: Vec<Allowlist>,
    /// Правила, которые не удалось загрузить, с причиной
    pub skipped: Vec<String>,
}

impl RuleSet {
    /// База gitleaks + дополнительные правила RepoGuard.
    pub fn builtin() -> anyhow::Result<Self> {
        let mut base = config::parse(config::DEFAULT_RULES_TOML)?;
        let extra = config::parse(EXTRA_RULES_TOML)?;
        base.rules.extend(extra.rules);
        Ok(Self::compile(base))
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(Self::compile(config::parse(text)?))
    }

    pub fn compile(raw: RawConfig) -> Self {
        let mut skipped = Vec::new();

        let global = raw
            .allowlist
            .iter()
            .chain(raw.allowlists.iter())
            .filter_map(|a| match compile_allowlist(a) {
                Ok(a) => Some(a),
                Err(e) => {
                    skipped.push(format!("global allowlist: {e}"));
                    None
                }
            })
            .collect();

        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            if r.required.is_some() {
                // Составные правила (нужно совпадение нескольких регулярок рядом) — добавим позже
                skipped.push(format!("{}: составные правила пока не поддерживаются", r.id));
                continue;
            }
            match compile_rule(&r) {
                Ok(rule) => rules.push(rule),
                Err(e) => skipped.push(format!("{}: {e}", r.id)),
            }
        }

        RuleSet { rules, global, skipped }
    }

    /// Путь попадает в глобальный allowlist (node_modules, lock-файлы, картинки и т.п.)
    pub fn path_is_allowed(&self, path: &str) -> bool {
        self.global
            .iter()
            .any(|a| !a.paths.is_empty() && a.paths.iter().any(|r| r.is_match(path.as_bytes())))
    }
}

/// Регулярки gitleaks написаны для Go: побайтовые, `\\w` и `(?i)` — только ASCII.
/// `unicode(false)` на bytes::Regex даёт ту же семантику и заметно быстрее компилируется.
pub(crate) fn build_regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(&gore::translate(pattern))
        .unicode(false)
        .size_limit(64 * 1024 * 1024) // generic-api-key большой
        .dfa_size_limit(64 * 1024 * 1024)
        .build()
}

fn compile_rule(r: &RawRule) -> anyhow::Result<Rule> {
    if r.regex.is_none() && r.path.is_none() {
        anyhow::bail!("нет ни regex, ни path");
    }
    let regex = r.regex.as_deref().map(build_regex).transpose()?;
    let path = r.path.as_deref().map(build_regex).transpose()?;
    let allowlists = r
        .allowlist
        .iter()
        .chain(r.allowlists.iter())
        .map(compile_allowlist)
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok(Rule {
        id: r.id.clone(),
        description: r.description.clone(),
        severity: severity_for(&r.id),
        regex,
        path,
        secret_group: r.secret_group,
        entropy: r.entropy,
        keywords: r.keywords.iter().map(|k| k.to_lowercase()).collect(),
        allowlists,
    })
}

fn compile_allowlist(a: &RawAllowlist) -> anyhow::Result<Allowlist> {
    let target = match a.regex_target.as_deref() {
        None | Some("secret") => RegexTarget::Secret,
        Some("match") => RegexTarget::Match,
        Some("line") => RegexTarget::Line,
        Some(other) => anyhow::bail!("неизвестный regexTarget: {other}"),
    };
    Ok(Allowlist {
        require_all: a.condition.as_deref().is_some_and(|c| c.eq_ignore_ascii_case("AND")),
        paths: a.paths.iter().map(|p| build_regex(p)).collect::<Result<_, _>>()?,
        regexes: a.regexes.iter().map(|p| build_regex(p)).collect::<Result<_, _>>()?,
        target,
        stopwords: a.stopwords.iter().map(|s| s.to_lowercase()).collect(),
    })
}
