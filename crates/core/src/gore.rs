//! Перевод регулярок из синтаксиса Go (RE2, как в gitleaks) в синтаксис крейта `regex`.
//!
//! Отличие, которое реально встречается в правилах gitleaks: Go считает `{`
//! обычным символом, если за ней не идёт корректный квантификатор (`{{x}}`, `import {a}`).
//! Rust в этом случае выдаёт ошибку. Мы экранируем такие `{` и парные им `}`.

/// Вернуть паттерн, который `regex` поймёт так же, как Go.
pub fn translate(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0;
    let mut in_class = false;
    // Можно ли сейчас поставить квантификатор (есть ли перед `{` что повторять)
    let mut can_repeat = false;

    while i < chars.len() {
        let c = chars[i];

        if c == '\\' {
            out.push(c);
            if let Some(&next) = chars.get(i + 1) {
                out.push(next);
                i += 2;
                can_repeat = !in_class;
                continue;
            }
            i += 1;
            continue;
        }

        if in_class {
            out.push(c);
            if c == ']' {
                in_class = false;
                can_repeat = true;
            }
            i += 1;
            continue;
        }

        match c {
            '[' => {
                in_class = true;
                out.push(c);
                // `[]...]` и `[^]...]`: первая `]` внутри класса — обычный символ
                if chars.get(i + 1) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                if chars.get(i + 1) == Some(&']') {
                    out.push(']');
                    i += 1;
                }
            }
            '{' => {
                if can_repeat && quantifier_len(&chars[i..]).is_some() {
                    let len = quantifier_len(&chars[i..]).unwrap();
                    out.extend(&chars[i..i + len]);
                    i += len;
                    can_repeat = false;
                    continue;
                }
                out.push_str("\\{");
                can_repeat = true;
            }
            '}' => {
                // Одиночная `}` вне квантификатора — всегда обычный символ
                out.push_str("\\}");
                can_repeat = true;
            }
            '(' => {
                out.push(c);
                can_repeat = false;
            }
            '|' => {
                out.push(c);
                can_repeat = false;
            }
            '*' | '+' | '?' => {
                out.push(c);
                // после квантификатора может идти `?` (ленивый), но не `{n}`
                can_repeat = false;
            }
            '^' => {
                out.push(c);
                can_repeat = false;
            }
            _ => {
                out.push(c);
                can_repeat = true;
            }
        }
        i += 1;
    }
    out
}

/// Длина корректного квантификатора `{n}`, `{n,}`, `{n,m}` в начале среза.
fn quantifier_len(s: &[char]) -> Option<usize> {
    let mut i = 1;
    let digits_start = i;
    while s.get(i).is_some_and(|c| c.is_ascii_digit()) {
        i += 1;
    }
    if i == digits_start {
        return None;
    }
    if s.get(i) == Some(&',') {
        i += 1;
        while s.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
    }
    if s.get(i) == Some(&'}') {
        Some(i + 1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::translate;

    fn compiles(p: &str) -> bool {
        regex::bytes::RegexBuilder::new(&translate(p)).unicode(false).build().is_ok()
    }

    #[test]
    fn keeps_real_quantifiers() {
        assert_eq!(translate(r"[a-z]{3,5}x{2}y{1,}"), r"[a-z]{3,5}x{2}y{1,}");
        assert_eq!(translate(r"\d{4}"), r"\d{4}");
        assert_eq!(translate(r"(?:ab){2}"), r"(?:ab){2}");
    }

    #[test]
    fn escapes_literal_braces() {
        assert_eq!(translate(r"^\{\{x}}$"), r"^\{\{x\}\}$");
        assert_eq!(translate(r"\$?{{[^}]+}}"), r"\$?\{\{[^}]+\}\}");
        assert!(compiles(r#"import[ \t]+{[ \t\w,]+}[ \t]+from"#));
        assert!(compiles(r"^\$(?:\d+|{\d+})$"));
    }

    #[test]
    fn braces_inside_class_untouched() {
        assert_eq!(translate(r"[{}]+"), r"[{}]+");
        assert_eq!(translate(r"[^]{]"), r"[^]{]");
    }

    #[test]
    fn literal_brace_semantics_match_go() {
        let re = regex::bytes::Regex::new(&translate(r"^\$(?:\d+|{\d+})$")).unwrap();
        assert!(re.is_match(b"${12}"));
        assert!(re.is_match(b"$7"));
        assert!(!re.is_match(b"$x"));
    }
}
