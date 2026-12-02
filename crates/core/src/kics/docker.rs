//! Dockerfile → документ KICS (`pkg/parser/docker/parser.go`, Apache-2.0, Checkmarx):
//! `{"command": {"<образ из FROM>": [команды]}, "args": [ARG до первого FROM]}`.
//! Разбор повторяет то, что отдаёт парсер BuildKit: имя команды, флаги `--x=y`, значения.

use std::collections::HashMap;

use serde_json::{json, Value};

struct Instr {
    start: usize,
    end: usize,
    text: String,
}

/// Строки инструкций: продолжения `\` склеены, комментарии и пустые строки пропущены.
fn instructions(src: &str) -> Vec<Instr> {
    let mut out = Vec::new();
    let mut cur: Option<Instr> = None;
    for (i, raw) in src.lines().enumerate() {
        let line_no = i + 1;
        let trimmed = raw.trim();
        if trimmed.starts_with('#') || (trimmed.is_empty() && cur.is_none()) {
            continue;
        }
        let (body, cont) = match trimmed.strip_suffix('\\') {
            Some(b) => (b, true),
            None => (trimmed, false),
        };
        match cur.as_mut() {
            Some(c) => {
                if !body.is_empty() {
                    if !c.text.is_empty() && !c.text.ends_with(' ') {
                        c.text.push(' ');
                    }
                    c.text.push_str(body.trim());
                }
                c.end = line_no;
            }
            None => cur = Some(Instr { start: line_no, end: line_no, text: body.trim_end().to_string() }),
        }
        if !cont {
            if let Some(c) = cur.take() {
                out.push(c);
            }
        }
    }
    out.extend(cur);
    out
}

fn split_ws(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// `["a", "b"]` → (значения, true); иначе None.
fn json_list(s: &str) -> Option<Vec<String>> {
    let t = s.trim();
    if !t.starts_with('[') {
        return None;
    }
    serde_json::from_str::<Vec<String>>(t).ok()
}

/// `A=1 B="x y"` или старая форма `A 1`.
fn name_vals(s: &str, legacy_two: bool) -> Vec<String> {
    let s = s.trim();
    let first = s.split_whitespace().next().unwrap_or("");
    if !first.contains('=') && legacy_two {
        let mut it = s.splitn(2, char::is_whitespace);
        let k = it.next().unwrap_or("").to_string();
        let v = it.next().unwrap_or("").trim().to_string();
        return vec![k, v];
    }
    let mut out = Vec::new();
    let mut token = String::new();
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), '\\') => {
                if let Some(n) = chars.next() {
                    token.push(n);
                }
            }
            (Some(_), c) => token.push(c),
            (None, '"' | '\'') => quote = Some(c),
            (None, c) if c.is_whitespace() => {
                if !token.is_empty() {
                    tokens.push(std::mem::take(&mut token));
                }
            }
            (None, c) => token.push(c),
        }
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    for t in tokens {
        match t.split_once('=') {
            Some((k, v)) => {
                out.push(k.to_string());
                out.push(v.to_string());
            }
            None => out.push(t),
        }
    }
    out
}

fn substitute(values: &mut [String], vars: &HashMap<String, String>) {
    for v in values.iter_mut() {
        for (k, val) in vars {
            *v = v.replacen(&format!("${{{k}}}"), val, 1);
            *v = v.replacen(&format!("${k}"), val, 1);
        }
    }
}

/// Команда в форме KICS.
fn command(instr: &Instr, args: &mut HashMap<String, String>, envs: &mut HashMap<String, String>) -> Value {
    let text = instr.text.trim();
    let (word, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let cmd = word.to_ascii_lowercase();
    let mut rest = rest.trim().to_string();
    // Флаги --platform, --from, --chown, --mount… идут сразу после команды
    let mut flags = Vec::new();
    if matches!(cmd.as_str(), "from" | "copy" | "add" | "run" | "healthcheck") {
        while rest.starts_with("--") {
            let (f, r) = rest.split_once(char::is_whitespace).unwrap_or((rest.as_str(), ""));
            flags.push(f.to_string());
            rest = r.trim_start().to_string();
        }
    }
    let mut sub_cmd = String::new();
    let mut inner = cmd.clone();
    if matches!(cmd.as_str(), "onbuild" | "healthcheck") {
        let (w, r) = rest.split_once(char::is_whitespace).unwrap_or((rest.as_str(), ""));
        if !w.is_empty() && !(cmd == "healthcheck" && w.eq_ignore_ascii_case("none")) {
            sub_cmd = w.to_ascii_lowercase();
            inner = sub_cmd.clone();
            rest = r.trim().to_string();
        } else if cmd == "healthcheck" {
            rest = w.to_string();
        }
    }
    let mut is_json = false;
    let mut value: Vec<String> = match inner.as_str() {
        "run" | "cmd" | "entrypoint" | "shell" => match json_list(&rest) {
            Some(v) => {
                is_json = true;
                v
            }
            None if rest.is_empty() => Vec::new(),
            None => vec![rest.clone()],
        },
        "copy" | "add" | "volume" => match json_list(&rest) {
            Some(v) => {
                is_json = true;
                v
            }
            None => split_ws(&rest),
        },
        "env" => name_vals(&rest, true),
        "label" => name_vals(&rest, false),
        "arg" => vec![rest.clone()],
        "from" | "expose" | "user" => split_ws(&rest),
        _ if rest.is_empty() => Vec::new(),
        _ => vec![rest.clone()],
    };
    if inner == "arg" {
        if let Some((k, v)) = rest.split_once('=') {
            args.insert(k.to_string(), v.to_string());
        }
    } else {
        substitute(&mut value, args);
    }
    if inner == "env" {
        if value.len() == 2 {
            envs.insert(value[0].clone(), value[1].clone());
        }
    } else {
        substitute(&mut value, envs);
    }
    json!({
        "Cmd": cmd,
        "SubCmd": sub_cmd,
        "Flags": flags,
        "Value": value,
        "Original": text,
        "_kics_line": instr.start,
        "EndLine": instr.end,
        "JSON": is_json,
    })
}

pub fn document(src: &str) -> Option<Value> {
    let mut stages: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut before = Vec::new();
    let mut from = String::new();
    let mut args = HashMap::new();
    let mut envs = HashMap::new();
    let list = instructions(src);
    if list.is_empty() {
        return None;
    }
    for instr in &list {
        let word = instr.text.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        if word == "from" {
            from = instr.text.trim()[4..].trim().to_string();
            let n = counts.entry(from.clone()).or_default();
            *n += 1;
            if *n > 1 {
                from = format!("{from}({})", *n - 1);
            }
        }
        let c = command(instr, &mut args, &mut envs);
        if from.is_empty() {
            before.push(c);
        } else if let Some(Value::Array(a)) = stages.get_mut(&from) {
            a.push(c);
        } else {
            stages.insert(from.clone(), Value::Array(vec![c]));
        }
    }
    Some(json!({ "command": stages, "args": before }))
}

/// Строка находки Dockerfile (как `pkg/detector/docker`): подсказка `^N` в конце ключа,
/// продолжения строк склеены.
pub fn line_by_search_key(text: &str, search_key: &str) -> Option<usize> {
    let (key, start) = match search_key.rsplit_once('^') {
        Some((k, n)) if n.parse::<usize>().is_ok() => (k, n.parse::<usize>().unwrap_or(0)),
        _ => (search_key, 0),
    };
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // Многострочная команда целиком попадает в первую строку
    let mut i = 0;
    while i < lines.len() {
        if !lines[i].trim_start().starts_with('#') {
            while lines[i].trim_end().ends_with('\\') {
                let mut j = i + 1;
                while j < lines.len() && lines[j].is_empty() {
                    j += 1;
                }
                if j >= lines.len() {
                    break;
                }
                let next = std::mem::take(&mut lines[j]);
                let cur = lines[i].trim_end().trim_end_matches('\\').to_string();
                lines[i] = cur + &next;
            }
        }
        i += 1;
    }
    super::lines::by_search_key_lines(&lines, key, start, true)
}
