//! Пометки «это не секрет», которые уже лежат в репозитории для других сканеров:
//! `.gitleaksignore` (gitleaks) и `.secrets.baseline` (detect-secrets). Мы их читаем,
//! а не сканируем как файлы с секретами.

use std::collections::HashSet;

use crate::model::Finding;

/// Файлы-пометки сканеров: в них отпечатки и хэши, а не секреты.
pub fn is_scanner_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == ".gitleaksignore" || name == ".secrets.baseline"
}

/// Места (файл, строка), которые в репозитории помечены как разрешённые.
#[derive(Default, Debug)]
pub struct RepoIgnores {
    places: HashSet<(String, usize)>,
}

impl RepoIgnores {
    /// `read` — текст файла из корня проекта по имени (из папки или из дерева git).
    pub fn load(read: impl Fn(&str) -> Option<String>) -> Self {
        let mut places = HashSet::new();
        if let Some(text) = read(".gitleaksignore") {
            places.extend(parse_gitleaksignore(&text));
        }
        if let Some(text) = read(".secrets.baseline") {
            places.extend(parse_secrets_baseline(&text));
        }
        Self { places }
    }

    pub fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    pub fn allows(&self, f: &Finding) -> bool {
        f.line > 0 && self.places.contains(&(f.file.clone(), f.line))
    }
}

/// Строки вида `file:rule-id:line` или `commit:file:rule-id:line` (отпечаток gitleaks).
pub fn parse_gitleaksignore(text: &str) -> Vec<(String, usize)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (rest, line) = l.rsplit_once(':')?;
            let line: usize = line.trim().parse().ok()?;
            let (file, _rule) = rest.rsplit_once(':')?;
            // Первым может идти коммит (40 hex-символов)
            let file = match file.split_once(':') {
                Some((commit, path)) if commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()) => path,
                _ => file,
            };
            Some((file.replace('\\', "/"), line))
        })
        .collect()
}

/// detect-secrets: `{"results": {"path": [{"line_number": 12, …}]}}`.
pub fn parse_secrets_baseline(text: &str) -> Vec<(String, usize)> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else { return Vec::new() };
    let Some(results) = json.get("results").and_then(|r| r.as_object()) else { return Vec::new() };
    results
        .iter()
        .flat_map(|(file, items)| {
            items.as_array().into_iter().flatten().filter_map(move |i| {
                let line = i.get("line_number")?.as_u64()? as usize;
                Some((file.replace('\\', "/"), line))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_formats() {
        let gl = parse_gitleaksignore("# комментарий\nsrc/a.py:generic-api-key:12\n0123456789abcdef0123456789abcdef01234567:cfg/b.yml:aws-access-token:3\nмусор\n");
        assert_eq!(gl, [("src/a.py".to_string(), 12), ("cfg/b.yml".to_string(), 3)]);
        let ds = parse_secrets_baseline(r#"{"version":"1.4.0","results":{"app/settings.py":[{"type":"Secret Keyword","line_number":7,"hashed_secret":"x"}]}}"#);
        assert_eq!(ds, [("app/settings.py".to_string(), 7)]);
        assert!(parse_secrets_baseline("не json").is_empty());
        assert!(is_scanner_file("sub/.secrets.baseline") && is_scanner_file(".gitleaksignore") && !is_scanner_file("baseline.json"));
    }
}
