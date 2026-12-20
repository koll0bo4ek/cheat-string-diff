//! Фильтр «похоже на packed/obfuscated строку».
//!
//! Правила те же, что в `cheat_string_diff.py`. Фильтр НЕ определяет
//! принадлежность чита к процессу: он только отбрасывает читаемый и
//! технический текст. Строки всегда в диапазоне 0x20-0x7e.

/// Строка найдена в ASCII.
pub const ENC_ASCII: u8 = 1;
/// Строка найдена в UTF-16LE.
pub const ENC_UTF16: u8 = 2;

pub const DEFAULT_MIN_LEN: usize = 8;
pub const DEFAULT_MIN_ENTROPY: f64 = 2.6;
pub const DEFAULT_MAX_VOWEL_RATIO: f64 = 0.30;
pub const DEFAULT_MIN_UNIQUE: usize = 4;

/// Параметры фильтра.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Params {
    pub min_len: usize,
    pub min_entropy: f64,
    pub max_vowel: f64,
    pub min_unique: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            min_len: DEFAULT_MIN_LEN,
            min_entropy: DEFAULT_MIN_ENTROPY,
            max_vowel: DEFAULT_MAX_VOWEL_RATIO,
            min_unique: DEFAULT_MIN_UNIQUE,
        }
    }
}

#[inline]
fn is_vowel(b: u8) -> bool {
    matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'A' | b'E' | b'I' | b'O' | b'U')
}

/// Пробельные байты в смысле Python `bytes.strip()` и `\s` в bytes-регулярках.
#[inline]
fn is_py_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn strip(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| !is_py_space(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|&b| !is_py_space(b)).map_or(start, |i| i + 1);
    &s[start..end]
}

fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ends_with_ci(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Частые расширения файлов/ресурсов (с точкой).
const FILE_EXTS: &[&[u8]] = &[
    b".dll", b".exe", b".jar", b".zip", b".7z", b".rar", b".class", b".json", b".xml",
    b".cfg", b".ini", b".log", b".txt", b".png", b".jpg", b".jpeg", b".gif", b".webp",
    b".wav", b".mp3", b".ogg", b".dat", b".db", b".sqlite", b".pak",
];

/// Энтропия Шеннона по байтам.
///
/// Слагаемые суммируются в порядке первого появления байта, как у
/// `collections.Counter` в Python: результат совпадает до последнего бита.
pub fn shannon_entropy(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts = [0u32; 256];
    let mut order = [0u8; 256];
    let mut unique = 0usize;

    for &b in s {
        if counts[b as usize] == 0 {
            order[unique] = b;
            unique += 1;
        }
        counts[b as usize] += 1;
    }

    entropy_of(&counts, &order[..unique], s.len())
}

#[inline]
fn entropy_of(counts: &[u32; 256], order: &[u8], n: usize) -> f64 {
    let length = n as f64;
    let mut entropy = 0.0f64;

    for &b in order {
        let p = counts[b as usize] as f64 / length;
        entropy -= p * p.log2();
    }

    entropy
}

/// Доля латинских гласных среди всех символов строки.
pub fn vowel_ratio(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 1.0;
    }

    s.iter().filter(|&&b| is_vowel(b)).count() as f64 / s.len() as f64
}

/// Отбрасывает URL, Windows/Unix пути и известные файловые имена.
pub fn looks_like_path_or_url(s: &[u8]) -> bool {
    let s = strip(s);

    if s.is_empty() {
        return true;
    }

    // ^(?:https?|ftp)://  (без учёта регистра)
    if starts_with_ci(s, b"http://") || starts_with_ci(s, b"https://") || starts_with_ci(s, b"ftp://") {
        return true;
    }

    // ^(?:[A-Za-z]:[\\/]|\\\\)
    if s.len() >= 3 && s[0].is_ascii_alphabetic() && s[1] == b':' && (s[2] == b'\\' || s[2] == b'/') {
        return true;
    }

    if s.starts_with(b"\\\\") {
        return true;
    }

    // ^/(?:[^/\s]+/)+  - достаточно одного сегмента «что-то/».
    if s[0] == b'/' {
        let mut j = 1;

        while j < s.len() && s[j] != b'/' && !is_py_space(s[j]) {
            j += 1;
        }

        if j > 1 && j < s.len() && s[j] == b'/' {
            return true;
        }
    }

    // \.(?:dll|exe|...)$  (без учёта регистра)
    if FILE_EXTS.iter().any(|ext| ends_with_ci(s, ext)) {
        return true;
    }

    // Очевидные разделители путей.
    if s.contains(&b'\\') && s.contains(&b'/') {
        return true;
    }

    false
}

/// Простые повторяющиеся паттерны: abab abab, abc abc, 123123 и т.п.
pub fn is_periodic(s: &[u8]) -> bool {
    let n = s.len();

    for period in 1..(n / 2 + 1).min(8) {
        if n % period == 0 {
            let pattern = &s[..period];

            if s.chunks_exact(period).all(|chunk| chunk == pattern) {
                return true;
            }
        }
    }

    false
}

/// Отбрасывает повторяющиеся/вырожденные строки.
pub fn is_degenerate(s: &[u8], min_unique: usize) -> bool {
    let mut seen = [false; 256];
    let mut unique = 0usize;

    for &b in s {
        if !seen[b as usize] {
            seen[b as usize] = true;
            unique += 1;
        }
    }

    unique < min_unique || unique == 1 || is_periodic(s)
}

/// Фильтр с переиспользуемым буфером счётчиков: в горячем цикле
/// не нужно обнулять 256 ячеек на каждую строку.
pub struct Filter {
    params: Params,
    counts: [u32; 256],
    order: [u8; 256],
}

impl Filter {
    pub fn new(params: Params) -> Self {
        Self {
            params,
            counts: [0; 256],
            order: [0; 256],
        }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Проверяет, похожа ли строка на packed/obfuscated мусор.
    ///
    /// Проверки идут от дешёвых к дорогим: результат тот же, что при
    /// любом другом порядке, но до тяжёлых шагов доходит меньше строк.
    pub fn is_packed_candidate(&mut self, s: &[u8]) -> bool {
        let n = s.len();
        let p = self.params;

        if n < p.min_len {
            return false;
        }

        // Один проход: счётчики байтов в порядке первого появления.
        let mut unique = 0usize;

        for &b in s {
            let slot = &mut self.counts[b as usize];

            if *slot == 0 {
                self.order[unique] = b;
                unique += 1;
            }

            *slot += 1;
        }

        let verdict = self.judge(s, unique, &p);

        // Обнуляем только то, что трогали.
        for &b in &self.order[..unique] {
            self.counts[b as usize] = 0;
        }

        verdict
    }

    fn judge(&self, s: &[u8], unique: usize, p: &Params) -> bool {
        let n = s.len();
        let counts = &self.counts;
        let order = &self.order[..unique];

        // Много пробелов обычно означает обычный текст/сообщение.
        let spaces = counts[b' ' as usize] as usize;

        if spaces > (n / 5).max(1) {
            return false;
        }

        // Читаемый текст обычно имеет более высокую долю гласных.
        let vowels: u32 = b"aeiouAEIOU".iter().map(|&v| counts[v as usize]).sum();

        if vowels as f64 / n as f64 > p.max_vowel {
            return false;
        }

        // Минимальное разнообразие символов.
        if unique < p.min_unique {
            return false;
        }

        // Нужен хотя бы один символ, который не является буквой.
        if order.iter().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }

        if entropy_of(counts, order, n) < p.min_entropy {
            return false;
        }

        // Строка только из пробелов.
        if strip(s).is_empty() {
            return false;
        }

        if looks_like_path_or_url(s) {
            return false;
        }

        // Повторяющиеся паттерны: уникальность уже проверена выше.
        !is_periodic(s)
    }
}

/// Удобная обёртка без переиспользования буфера (для тестов и разовых вызовов).
pub fn is_packed_candidate(s: &[u8], params: &Params) -> bool {
    Filter::new(*params).is_packed_candidate(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> bool {
        is_packed_candidate(s.as_bytes(), &Params::default())
    }

    #[test]
    fn accepts_packed_looking_strings() {
        assert!(ok("x9$Kq2#Lm7"));
        assert!(ok("Zr8!pQ3wT@"));
    }

    #[test]
    fn rejects_readable_and_technical_text() {
        assert!(!ok("short")); // короче min_len
        assert!(!ok("readme_value_1")); // много гласных
        assert!(!ok("a1 b2 c3 d4 e5")); // много пробелов
        assert!(!ok("bcdfghjklm")); // только буквы
        assert!(!ok("C:\\x9$Kq2#Lm7")); // путь Windows
        assert!(!ok("https://x9$Kq2#Lm7")); // URL
        assert!(!ok("/zq9$/x7#Km")); // путь Unix
        assert!(!ok("x9$Kq2#Lm7.dll")); // имя файла
        assert!(!ok("x9$K/q2#L\\m7")); // оба слеша
        assert!(!ok("1234512345")); // период 5
        assert!(!ok("x1x1x1x1x1")); // мало уникальных
    }

    #[test]
    fn path_rules_match_python_regexes() {
        assert!(looks_like_path_or_url(b"   "));
        assert!(looks_like_path_or_url(b"FTP://host"));
        assert!(looks_like_path_or_url(b"\\\\server"));
        assert!(looks_like_path_or_url(b"/a/"));
        assert!(!looks_like_path_or_url(b"//a/"));
        assert!(!looks_like_path_or_url(b"/a b/"));
        assert!(!looks_like_path_or_url(b"/abc"));
        assert!(looks_like_path_or_url(b"  file.JPEG  "));
        assert!(!looks_like_path_or_url(b"file.jpeg2"));
    }

    #[test]
    fn periodic_only_up_to_seven() {
        assert!(is_periodic(b"abcabcabc"));
        assert!(is_periodic(b"aaaa"));
        // период 8 уже не проверяется, как в оригинале
        assert!(!is_periodic(b"abcdefghabcdefgh"));
        assert!(!is_periodic(b"abcabcab"));
    }

    #[test]
    fn entropy_values() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
        assert!((shannon_entropy(b"abcd") - 2.0).abs() < 1e-12);
        assert!((vowel_ratio(b"aEbc") - 0.5).abs() < 1e-12);
    }

    #[test]
    fn reused_filter_gives_same_answers() {
        let mut filter = Filter::new(Params::default());
        let samples = ["x9$Kq2#Lm7", "hello world", "1234512345", "Zr8!pQ3wT@", "aaaaaaaaaa"];

        for _ in 0..3 {
            for s in samples {
                assert_eq!(filter.is_packed_candidate(s.as_bytes()), ok(s), "{s}");
            }
        }
    }
}
