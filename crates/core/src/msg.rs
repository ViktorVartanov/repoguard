//! Сообщения для пользователя сразу на двух языках: интерфейс выбирает нужный.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Msg {
    pub ru: String,
    pub en: String,
}

impl Msg {
    pub fn new(ru: impl Into<String>, en: impl Into<String>) -> Self {
        Self { ru: ru.into(), en: en.into() }
    }

    /// "en" → английский, всё остальное → русский
    pub fn get(&self, lang: &str) -> &str {
        if lang.eq_ignore_ascii_case("en") {
            &self.en
        } else {
            &self.ru
        }
    }
}

impl std::fmt::Display for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.ru)
    }
}

impl std::error::Error for Msg {}

/// Замечание в отчёте (скан прошёл, но что-то проверить не удалось).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    /// deps | historyLimit | notGit | gitOpen | empty | rules
    pub kind: String,
    pub ru: String,
    pub en: String,
}

impl Note {
    pub fn new(kind: &str, ru: impl Into<String>, en: impl Into<String>) -> Self {
        Self { kind: kind.into(), ru: ru.into(), en: en.into() }
    }

    pub fn get(&self, lang: &str) -> &str {
        if lang.eq_ignore_ascii_case("en") {
            &self.en
        } else {
            &self.ru
        }
    }
}

/// Понятный текст ошибки: если внутри наш Msg — на нужном языке, иначе как есть.
pub fn error_text(e: &anyhow::Error, lang: &str) -> String {
    match e.downcast_ref::<Msg>() {
        Some(m) => m.get(lang).to_string(),
        None => format!("{e:#}"),
    }
}
