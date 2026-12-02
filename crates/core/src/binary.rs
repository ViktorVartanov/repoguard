//! Бинарные файлы: скомпилированные программы и библиотеки тоже содержат зашитые ключи.
//! Достаём из них печатные строки, как утилита `strings`, и прогоняем через те же правила.

/// Минимальная длина строки (короче — почти всегда мусор из машинного кода).
pub const MIN_LEN: usize = 8;

/// Бинарники больше не проверяем (сборки по 40+ МБ), а перечисляем в замечаниях.
pub const MAX_BINARY_BYTES: u64 = 16 * 1024 * 1024;

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// Печатные строки длиной от `MIN_LEN`: сначала ASCII, затем UTF-16LE (строки Windows и .NET).
/// Каждая строка — отдельная строка результата, поэтому правила не склеивают соседние.
pub fn strings(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut push = |s: &[u8]| {
        if s.len() >= MIN_LEN {
            out.push_str(&String::from_utf8_lossy(s));
            out.push('\n');
        }
    };

    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        match (printable(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                push(&bytes[s..i]);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        push(&bytes[s..]);
    }

    // UTF-16LE: печатный байт, затем ноль. Проверяем оба выравнивания.
    for offset in 0..2 {
        let mut cur: Vec<u8> = Vec::new();
        let mut i = offset;
        while i + 1 < bytes.len() {
            if printable(bytes[i]) && bytes[i + 1] == 0 {
                cur.push(bytes[i]);
            } else {
                push(&cur);
                cur.clear();
            }
            i += 2;
        }
        push(&cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_utf16_strings() {
        let mut bin = vec![0u8, 1, 2, 0x7f];
        bin.extend_from_slice(b"short\0");
        bin.extend_from_slice(b"hello world, this is text\0\x01\x02");
        for c in "Wide string here".bytes() {
            bin.push(c);
            bin.push(0);
        }
        bin.extend_from_slice(&[0xff, 0xfe]);
        let s = strings(&bin);
        let lines: Vec<&str> = s.lines().collect();
        assert!(lines.contains(&"hello world, this is text"), "{lines:?}");
        assert!(lines.contains(&"Wide string here"), "{lines:?}");
        assert!(!lines.contains(&"short"));
    }
}
