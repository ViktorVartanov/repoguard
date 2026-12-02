//! Номер строки находки KICS: сначала по `searchLine` (путь в документе с `_kics_lines`),
//! иначе по `searchKey` — поиском частей ключа по тексту файла сверху вниз.
//! Повторяет `pkg/detector` KICS (Apache-2.0, Checkmarx).

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

fn get<'a>(doc: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = doc;
    for p in path {
        cur = match cur {
            Value::Object(o) => o.get(p)?,
            Value::Array(a) => a.get(p.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn line_at(doc: &Value, path: &[String]) -> Option<usize> {
    get(doc, path)?.as_i64().filter(|&n| n > 0).map(|n| n as usize)
}

/// `searchLine` → строка (как `searchLineDetector.preparePath` + `getResult`, «старый» способ).
pub fn by_search_line(doc: &Value, items: &[String]) -> Option<usize> {
    let first = items.first()?;
    let obj = items.last()?.clone();
    let mut array_objects = Vec::new();
    let mut found_idx = false;
    for it in items.iter().rev() {
        if it.parse::<i64>().is_ok() {
            found_idx = true;
            continue;
        }
        if found_idx {
            array_objects.push(it.clone());
            found_idx = false;
        }
    }
    let mut next = array_objects.len() as isize - 1;
    let mut obj_path = vec![first.clone()];
    let mut arr_paths: Vec<Vec<String>> = if next >= 0 && &array_objects[next as usize] == first {
        next -= 1;
        vec![vec!["_kics_lines".into(), format!("_kics_{first}"), "_kics_arr".into()], vec![first.clone()]]
    } else {
        vec![vec![first.clone()]]
    };
    let treated: &[String] = if items.len() > 1 { &items[1..items.len() - 1] } else { &[] };
    for it in treated {
        if next >= 0 && *it == array_objects[next as usize] {
            let last = arr_paths.len() - 1;
            let last_array = arr_paths[last].clone();
            arr_paths[last].push("_kics_lines".into());
            for p in arr_paths.iter_mut() {
                p.push(format!("_kics_{it}"));
                p.push("_kics_arr".into());
            }
            let mut n = last_array;
            n.push(it.clone());
            arr_paths.push(n);
            next -= 1;
        } else {
            for p in arr_paths.iter_mut() {
                p.push(it.clone());
            }
        }
        obj_path.push(it.clone());
    }
    let old = &arr_paths[if arr_paths.len() > 1 { arr_paths.len() - 2 } else { 0 }];
    let join = |base: &[String], tail: &[&str]| -> Vec<String> { base.iter().cloned().chain(tail.iter().map(|s| s.to_string())).collect() };
    let k = format!("_kics_{obj}");
    let candidates = [
        join(&obj_path, &["_kics_lines", &k, "_kics_line"]),
        join(&obj_path, &[&obj, "_kics_lines", "_kics__default", "_kics_line"]),
        join(old, &[&obj, "_kics__default", "_kics_line"]),
        join(old, &[&k, "_kics_line"]),
    ];
    candidates.iter().find_map(|p| line_at(doc, p))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Слово вокруг найденной подстроки: от пробела до пробела, без `:` и кавычек по краям.
fn fragment(line: &str, sub: &str) -> String {
    let b = line.as_bytes();
    let Some(s) = line.find(sub) else { return String::new() };
    let mut start = s as isize;
    let mut end = s + sub.len();
    while start >= 0 && b[start as usize] != b' ' {
        start -= 1;
    }
    while end < b.len() && b[end] != b' ' {
        end += 1;
    }
    if end > 0 && b[end - 1] == b':' {
        end -= 1;
    }
    if end > 0 && b[end - 1] == b'"' {
        end -= 1;
    }
    let mut from = (start + 1) as usize;
    if from < b.len() && b[from] == b'"' {
        from += 1;
    }
    String::from_utf8_lossy(&b[from.min(end)..end]).into_owned()
}

/// Части `{{…}}` из searchKey: (с фигурными скобками, содержимое).
fn bracket_values(key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = key;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(mut close) = after.find("}}") else { break };
        while after.as_bytes().get(close + 2) == Some(&b'}') {
            close += 1;
        }
        out.push(after[..close].to_string());
        rest = &after[close + 2..];
    }
    out
}

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z\d_-]+)\[([A-Za-z\d_{}-]+)\]$").expect("name"));
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{(.*?)\}\}").expect("ph"));

fn substrings(key: &str, extracted: &[String]) -> (String, String) {
    let parts: Vec<String> = if let Some(c) = NAME.captures(key) {
        vec![c[0].to_string(), c[1].to_string(), c[2].to_string()]
    } else {
        let eq: Vec<&str> = key.split('=').collect();
        if eq.len() == 2 { eq.iter().map(|s| s.to_string()).collect() } else { vec![key.to_string(), String::new()] }
    };
    let n = parts.len();
    let (mut s1, mut s2) = (String::new(), String::new());
    if let Some(ph) = PLACEHOLDER.captures(key) {
        let whole = ph[0].to_string();
        let idx: Option<usize> = ph[1].parse().ok();
        for (i, p) in parts.iter().enumerate() {
            if *p == whole {
                if let Some(val) = idx.and_then(|k| extracted.get(k)).filter(|v| !v.is_empty()) {
                    if i + 2 == n {
                        s1 = val.clone();
                    } else if i + 1 == n {
                        s2 = val.clone();
                    }
                }
            } else {
                if s1.is_empty() {
                    s1 = parts[n - 2].clone();
                }
                if s2.is_empty() {
                    s2 = parts[n - 1].clone();
                }
            }
        }
    } else if n >= 2 {
        s1 = parts[n - 2].clone();
        s2 = parts[n - 1].clone();
    }
    (s1, s2)
}

/// `searchKey` → строка (как `defaultDetectLine.DetectLine`).
pub fn by_search_key(text: &str, search_key: &str) -> Option<usize> {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    by_search_key_lines(&lines, search_key, 0, false)
}

/// То же по готовым строкам. `start` — с какой строки (0-based) искать; `docker` — первая
/// часть `{{…}}` обрезается до `(` (так KICS отличает одинаковые FROM).
pub fn by_search_key_lines(lines: &[String], search_key: &str, start: usize, docker: bool) -> Option<usize> {
    let mut extracted = bracket_values(search_key);
    let mut sanitized = search_key.to_string();
    for (i, e) in extracted.iter().enumerate() {
        sanitized = sanitized.replacen(&format!("{{{{{e}}}}}"), &format!("{{{{{i}}}}}"), 1);
    }
    if docker {
        if let Some(first) = extracted.first_mut() {
            if let Some((head, _)) = first.split_once('(') {
                *first = head.to_string();
            }
        }
    }
    let mut current = start;
    let mut found = false;
    for key in sanitized.split('.') {
        let (s1, s2) = substrings(key, &extracted);
        let mut best: Option<(usize, usize)> = None;
        for (i, raw) in lines.iter().enumerate().skip(current) {
            let line = raw.trim_start();
            let d = if !s1.is_empty() && !s2.is_empty() && line.contains(&s1) {
                let rest = &line[line.find(&s1).unwrap_or(0) + s1.len()..];
                if rest.contains(&s2) {
                    Some(levenshtein(&fragment(line, &s1), &s1) + levenshtein(&fragment(rest, &s2), &s2))
                } else {
                    None
                }
            } else if !s1.is_empty() && line.contains(&s1) {
                Some(levenshtein(&fragment(line, &s1), &s1))
            } else {
                None
            };
            if let Some(d) = d {
                if best.map_or(true, |(bd, _)| d < bd) {
                    best = Some((d, i));
                }
            }
        }
        match best {
            Some((_, i)) => {
                current = i;
                found = true;
            }
            None => break,
        }
    }
    found.then_some(current + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_key_finds_attribute_inside_resource() {
        let tf = "resource \"aws_db_instance\" \"a\" {\n  x = 1\n}\n\nresource \"aws_db_instance\" \"b\" {\n  storage_encrypted = false\n}\n";
        assert_eq!(by_search_key(tf, "aws_db_instance[b].storage_encrypted"), Some(6));
        assert_eq!(by_search_key(tf, "aws_db_instance[a]"), Some(1));
        assert_eq!(by_search_key(tf, "aws_db_instance[{{b}}]"), Some(5));
    }
}
