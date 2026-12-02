//! Строки, похожие на случайный ключ, без известного формата: проверка энтропии Шеннона.
//!
//! Сам по себе такой поиск даёт лавину ложных срабатываний, поэтому фильтров много:
//! только алфавит base64/base64url, длина от 20, обязательно буквы и цифры, порог 4.5 бита
//! на символ. Исключаются hex-строки (хэши коммитов, sha256, UUID), integrity и checksum в
//! lock-файлах, minified-код, PEM-блоки, части JWT и доменов (рядом точка), идентификаторы
//! (snake_case, kebab-case), тесты и документация. Если в файле больше 10 таких строк — это
//! данные (словарь, фикстура), а не утечка: файл пропускаем целиком.

use std::sync::LazyLock;

use regex::Regex;

use crate::util::shannon_entropy;

pub const RULE: &str = "repoguard-high-entropy-string";

const THRESHOLD: f64 = 4.5;
const MAX_LINE: usize = 400;
const MAX_HITS_PER_FILE: usize = 10;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").expect("TOKEN"));

/// Строки с этими словами содержат хэши и идентификаторы, а не секреты.
const SKIP_LINE: &[&str] = &[
    "integrity", "sha1", "sha256", "sha384", "sha512", "checksum", "hash", "digest", "-----", "data:", "base64,",
    "fingerprint", "etag", "uuid", "guid", "commit", "revision", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2",
    "sourcemappingurl", "xmlns", "w3.org", "nonce", "://", "alphabet", "charset", "chars",
];

/// (байтовое смещение, строка) для каждой подозрительной строки.
pub fn scan(path: &str, content: &str) -> Vec<(usize, String)> {
    if !wanted(path) {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut offset = 0usize;
    let mut in_pem = false;
    for raw in content.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\n', '\r']);
        let start = offset;
        offset += raw.len();
        if line.contains("-----BEGIN") {
            in_pem = !line.contains("-----END");
            continue;
        }
        if in_pem {
            in_pem = !line.contains("-----END");
            continue;
        }
        if line.len() > MAX_LINE {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if SKIP_LINE.iter().any(|w| lower.contains(w)) {
            continue;
        }
        for m in TOKEN.find_iter(line) {
            if suspicious(line, m.start(), m.end()) {
                hits.push((start + m.start(), m.as_str().trim_end_matches('=').to_string()));
            }
        }
    }
    if hits.len() > MAX_HITS_PER_FILE {
        return Vec::new();
    }
    hits
}

fn wanted(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if crate::detect::is_test_path(&lower) {
        return false;
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    const SKIP_EXT: &[&str] = &[
        "md", "markdown", "rst", "adoc", "lock", "sum", "map", "svg", "css", "scss", "sass", "less", "snap", "ipynb", "pem",
        "crt", "cer", "csr", "pub", "asc", "gpg", "sig", "csv", "tsv", "log", "html", "htm", "xml", "xsd", "wsdl", "po", "pot",
        "graffle",
    ];
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    !(SKIP_EXT.contains(&ext)
        || name.ends_with(".min.js")
        || name.contains("lock.")
        || name.contains("-lock")
        || name == "go.sum"
        || name.ends_with(".d.ts"))
}

fn suspicious(line: &str, start: usize, end: usize) -> bool {
    let token = &line[start..end];
    let core = token.trim_end_matches('=');
    if crate::util::is_known_public(core) {
        return false;
    }
    let before = line[..start].chars().last();
    let after = line[end..].chars().next();
    // Часть домена, файла, JWT, email, URL-кодирования или вызова функции
    if before.is_some_and(|c| ".\\@%&$".contains(c)) || after.is_some_and(|c| ".@(\\%".contains(c)) {
        return false;
    }
    // Путь, а не ключ
    if core.starts_with('/') || core.ends_with('/') || core.contains("//") || core.matches('/').count() > 3 {
        return false;
    }
    // hex: хэши коммитов, sha256, md5, UUID
    if core.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return false;
    }
    let digits = core.chars().filter(|c| c.is_ascii_digit()).count();
    if digits < 2 || !core.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Идентификаторы: THIS_IS_A_CONSTANT_2, my-long-component-name-v2
    let wordy = core.split(['_', '-']).filter(|p| p.len() >= 3 && p.chars().all(|c| c.is_ascii_alphabetic())).count();
    if wordy >= 2 {
        return false;
    }
    // Алфавит или раскладка: 0123456789ABCDEF…, abcdefgh…
    if has_sequence(core, 5) {
        return false;
    }
    shannon_entropy(core) >= THRESHOLD
}

/// Есть ли подряд `n` символов, идущих по порядку (abcde, 01234).
fn has_sequence(s: &str, n: usize) -> bool {
    let b = s.as_bytes();
    let mut run = 1;
    for i in 1..b.len() {
        run = if b[i] == b[i - 1].wrapping_add(1) && b[i].is_ascii_alphanumeric() { run + 1 } else { 1 };
        if run >= n {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rnd(seed: u64, alphabet: &str, len: usize) -> String {
        let chars: Vec<char> = alphabet.chars().collect();
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                chars[(x % chars.len() as u64) as usize]
            })
            .collect()
    }
    const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const UPPER_NUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const HEX: &str = "0123456789abcdef";

    #[test]
    fn random_strings_are_found() {
        let a = rnd(1, UPPER_NUM, 64);
        let b = rnd(2, B64, 88);
        let text = format!("HES1:{a}\nHES2:{b}=\n");
        let hits = scan("high-entropy-misc.txt", &text);
        assert_eq!(hits.iter().map(|h| h.1.as_str()).collect::<Vec<_>>(), [a.as_str(), b.as_str()]);
        assert_eq!(hits[0].0, 5);
        let key = rnd(3, B64, 40);
        assert_eq!(scan("src/app.js", &format!("const k = \"{key}\";")).len(), 1);
    }

    #[test]
    fn hashes_ids_and_code_are_not_flagged() {
        let sha = rnd(4, HEX, 40);
        let sha256 = rnd(5, HEX, 64);
        let b = rnd(6, B64, 60);
        let cases = [
            format!("commit {sha}"),
            format!("\"resolved\": \"https://registry.npmjs.org/x/-/x-1.0.0.tgz#{sha}\""),
            format!("const id = \"{sha256}\";"),
            "const uuid = \"6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b\";".into(),
            format!("\"integrity\": \"sha512-{b}==\""),
            "const THIS_IS_A_VERY_LONG_CONSTANT_NAME_V2 = 1;".into(),
            "import Component from './components/MyVeryLongComponentName2024';".into(),
            "const s = 'abcdefghijklmnopqrstuvwxyzabcdefgh';".into(),
            format!("const jwt = \"eyJhbGciOiJIUzI1NiJ9.{b}.{}\";", rnd(7, B64, 43)),
            format!("background: url(data:image/png;base64,{b});"),
            format!("<img src=\"https://cdn.example.com/{b}.png\">"),
            format!("-----BEGIN CERTIFICATE-----\n{b}\n{}\n-----END CERTIFICATE-----", rnd(8, B64, 64)),
            "BASE62 = \"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\"".into(),
            format!("# https://groups.google.com/forum/#!msg/dev/{}/{}", rnd(11, B64, 12), rnd(12, B64, 12)),
        ];
        for text in &cases {
            assert!(scan("src/app.js", text).is_empty(), "ложное срабатывание: {text}\n{:?}", scan("src/app.js", text));
        }
    }

    #[test]
    fn noisy_files_and_skipped_paths_are_ignored() {
        let key = rnd(9, B64, 40);
        let line = format!("k = \"{key}\"\n");
        for path in ["tests/data.js", "README.md", "yarn.lock", "dist/app.min.js", "static/logo.svg", "fixtures/keys.txt"] {
            assert!(scan(path, &line).is_empty(), "{path}");
        }
        // Файл-словарь: десятки случайных строк — это данные, не утечка
        let many: String = (0..30).map(|i| format!("\"{}\",\n", rnd(100 + i, B64, 40))).collect();
        assert!(scan("src/wordlist.js", &many).is_empty());
        // Минифицированная длинная строка
        let long = format!("var a=\"{}\";{}", rnd(10, B64, 40), "x".repeat(500));
        assert!(scan("src/bundle.js", &long).is_empty());
    }
}
