//! Чтение файла правил в формате gitleaks (`gitleaks.toml`).
//!
//! Формат совместим с gitleaks v8, поэтому можно брать их базу из 200+ правил
//! и добавлять свои правила в том же формате.

use serde::Deserialize;

/// Встроенная база правил gitleaks (MIT, см. rules/GITLEAKS-LICENSE).
pub const DEFAULT_RULES_TOML: &str = include_str!("../../../rules/gitleaks.toml");

#[derive(Debug, Deserialize, Default)]
pub struct RawConfig {
    #[serde(default)]
    pub title: Option<String>,
    /// Глобальный allowlist (старый формат, одна таблица)
    #[serde(default)]
    pub allowlist: Option<RawAllowlist>,
    /// Глобальные allowlist'ы (новый формат, массив таблиц)
    #[serde(default)]
    pub allowlists: Vec<RawAllowlist>,
    #[serde(default)]
    pub rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RawRule {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub secret_group: Option<usize>,
    #[serde(default)]
    pub entropy: Option<f64>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// Старый формат: одна таблица allowlist
    #[serde(default)]
    pub allowlist: Option<RawAllowlist>,
    #[serde(default)]
    pub allowlists: Vec<RawAllowlist>,
    /// Правила, которые должны сработать рядом (составные правила gitleaks) — пока не поддерживаем
    #[serde(default)]
    pub required: Option<toml::Value>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RawAllowlist {
    #[serde(default)]
    pub description: Option<String>,
    /// "OR" (по умолчанию) или "AND"
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub regexes: Vec<String>,
    /// "secret" (по умолчанию), "match" или "line"
    #[serde(default)]
    pub regex_target: Option<String>,
    #[serde(default)]
    pub stopwords: Vec<String>,
    #[serde(default)]
    pub commits: Vec<String>,
}

pub fn parse(toml_text: &str) -> anyhow::Result<RawConfig> {
    Ok(toml::from_str(toml_text)?)
}
