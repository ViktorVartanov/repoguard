//! Маленькие функции: энтропия, маскирование, отпечаток.

use std::collections::HashMap;

/// Энтропия Шеннона в битах на символ. У «aaaa» — 0, у случайного base64 — около 5–6.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_default() += 1;
        total += 1;
    }
    let total = total as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

pub const KNOWN_EXAMPLES_TOML: &str = include_str!("../../../rules/known-examples.toml");

#[derive(serde::Deserialize)]
struct KnownList {
    example: Vec<KnownExample>,
}

#[derive(serde::Deserialize)]
struct KnownExample {
    value: String,
}

/// Значения из rules/known-examples.toml в нижнем регистре.
static KNOWN: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    let list: KnownList = toml::from_str(KNOWN_EXAMPLES_TOML).expect("rules/known-examples.toml");
    list.example.into_iter().map(|e| e.value.to_ascii_lowercase()).filter(|v| v.len() >= 16).collect()
});

/// Публичные значения из документации и стандартов (тестовые векторы AES, примеры AWS, RFC),
/// одинаковые у всех, — не секрет. Список — в rules/known-examples.toml.
pub fn is_known_public(value: &str) -> bool {
    let l = value.to_ascii_lowercase();
    // Значение содержит пример целиком, или найдена длинная часть примера
    KNOWN.iter().any(|k| l.contains(k.as_str()) || (l.len() >= 20 && k.contains(l.as_str())))
}

/// Первые 4 символа видны, остальное — точки (не больше 8).
pub fn mask(secret: &str) -> String {
    // У PEM-ключа заголовок не секретный и полезнее, чем «----»: показываем тип ключа
    if let Some(rest) = secret.strip_prefix("-----BEGIN ") {
        if let Some(end) = rest.find("-----") {
            return format!("-----BEGIN {}-----••••••••", &rest[..end]);
        }
    }
    const VISIBLE: usize = 4;
    const MAX_DOTS: usize = 8;
    let len = secret.chars().count();
    if len <= VISIBLE {
        return "•".repeat(len);
    }
    let head: String = secret.chars().take(VISIBLE).collect();
    format!("{head}{}", "•".repeat((len - VISIBLE).min(MAX_DOTS)))
}

/// Стабильный отпечаток находки без хранения самого секрета.
/// FNV-1a — одинаковый результат на любой версии и машине (важно для игнор-листа).
pub fn fingerprint(rule_id: &str, file: &str, secret: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in secret.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{rule_id}:{file}:{hash:016x}")
}

/// Декодирование base64 (обычный и URL-алфавит), пробелы и переводы строк пропускаются.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a') as u32 + 26,
            b'0'..=b'9' => (c - b'0') as u32 + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Приватные ключи, закодированные в base64 целиком: (смещение, закодированный текст).
/// «-----» в base64 при любом выравнивании даёт «LS0tLS», «tLS0tL» или «0tLS0t».
pub fn base64_private_keys(content: &str) -> Vec<(usize, String)> {
    if !["LS0tLS", "tLS0tL", "0tLS0t"].iter().any(|m| content.contains(m)) {
        return Vec::new();
    }
    let bytes = content.as_bytes();
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !is_b64(bytes[i]) {
            i += 1;
            continue;
        }
        // Серия base64; переводы строк внутри допускаем, если строки длинные (многострочный base64)
        let start = i;
        let mut end = i;
        let mut j = i;
        while j < bytes.len() {
            if is_b64(bytes[j]) {
                j += 1;
                end = j;
            } else if (bytes[j] == b'\n' || bytes[j] == b'\r') && end - line_start(bytes, end) >= 60 {
                j += 1;
            } else {
                break;
            }
        }
        i = j.max(i + 1);
        let encoded: String = content[start..end].chars().filter(|c| !c.is_whitespace()).collect();
        if encoded.len() < 200 {
            continue;
        }
        let Some(decoded) = base64_decode(&encoded) else { continue };
        let text = String::from_utf8_lossy(&decoded);
        // «generated for example purposes only» — пример из документации
        if text.contains("PRIVATE KEY") && crate::detect::is_real_private_key(&text) && !text.to_ascii_lowercase().contains("example") {
            out.push((start, encoded));
        }
    }
    out
}

fn line_start(bytes: &[u8], pos: usize) -> usize {
    bytes[..pos].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_repeated_char_is_zero() {
        assert_eq!(shannon_entropy("aaaaaaaa"), 0.0);
    }

    #[test]
    fn entropy_of_two_symbols_is_one_bit() {
        assert!((shannon_entropy("abababab") - 1.0).abs() < 1e-9);
    }

    #[test]
    fn known_examples_load_and_match() {
        assert!(KNOWN.len() >= 15);
        assert!(is_known_public("2b7e151628aed2a6abf7158809cf4f3c"));
        assert!(is_known_public("key = \"2B7E151628AED2A6ABF7158809CF4F3C\""));
        assert!(is_known_public("AKIAIOSFODNN7EXAMPLE"));
        assert!(!is_known_public("2b7e151628aed2a6abf7158809cf4f3d"));
    }

    #[test]
    fn mask_hides_tail() {
        assert_eq!(mask("AKIA1234567890ABCDEF"), "AKIA••••••••");
        assert_eq!(mask("abc"), "•••");
        assert_eq!(mask("abcdef"), "abcd••");
        assert_eq!(mask("-----BEGIN RSA PRIVATE KEY-----\nMIIE"), "-----BEGIN RSA PRIVATE KEY-----••••••••");
    }
}
