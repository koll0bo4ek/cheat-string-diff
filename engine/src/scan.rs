//! Извлечение строк из байтов и разбиение файла на куски.
//!
//! Поведение совпадает с регулярками Python-версии:
//!   ASCII:  `[\x20-\x7e]{N,}`
//!   UTF-16: `(?:[\x20-\x7e]\x00){N,}`  (re.finditer, любые смещения)

/// Печатный ASCII: 0x20 (пробел) .. 0x7e (~).
#[inline(always)]
pub fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// ASCII printable-строки длиной от `min_len` в `data[start..end]`.
///
/// `found(смещение, байты)` возвращает `false`, чтобы остановить проход.
/// Возвращает `false`, если проход был остановлен.
pub fn scan_ascii(
    data: &[u8],
    start: usize,
    end: usize,
    min_len: usize,
    mut found: impl FnMut(usize, &[u8]) -> bool,
) -> bool {
    let end = end.min(data.len());
    let min_len = min_len.max(1);
    let mut i = start;

    while i < end {
        while i < end && !is_printable(data[i]) {
            i += 1;
        }

        let run = i;

        while i < end && is_printable(data[i]) {
            i += 1;
        }

        if i - run >= min_len && !found(run, &data[run..i]) {
            return false;
        }
    }

    true
}

/// Printable ASCII в UTF-16LE. Отдаёт строку уже без нулевых байтов:
/// дальше она ничем не отличается от ASCII-варианта.
///
/// Как и `re.finditer`, пробует каждое смещение (чётное и нечётное);
/// после совпадения продолжает с его конца.
pub fn scan_utf16le(
    data: &[u8],
    start: usize,
    end: usize,
    min_len: usize,
    mut found: impl FnMut(usize, &[u8]) -> bool,
) -> bool {
    let end = end.min(data.len());
    let min_len = min_len.max(1);
    let mut buffer: Vec<u8> = Vec::with_capacity(256);
    let mut pos = start;

    while pos + 1 < end {
        // Сколько пар «печатный байт, ноль» подряд начинается в pos.
        let mut q = pos;

        while q + 1 < end && is_printable(data[q]) && data[q + 1] == 0 {
            q += 2;
        }

        let pairs = (q - pos) / 2;

        if pairs >= min_len {
            buffer.clear();
            buffer.extend(data[pos..q].iter().step_by(2));

            if !found(pos, &buffer) {
                return false;
            }

            pos = q;
        } else {
            // Смещения pos+1 .. pos+2*pairs совпадения дать не могут:
            // нечётные начинаются с нуля, чётные содержат меньше пар,
            // а в pos+2*pairs пары нет вовсе. Регулярка пришла бы к тому же.
            pos = q + 1;
        }
    }

    true
}

/// Байт, через который не проходит ни ASCII-, ни UTF-16-строка:
/// не печатный и не ноль (нули входят в UTF-16).
#[inline]
pub fn is_hard_separator(b: u8) -> bool {
    b != 0 && !is_printable(b)
}

/// Файлы меньше этого размера не режутся на куски.
pub const MIN_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Делит `[0, size)` не более чем на `parts` частей по безопасным границам.
///
/// Граница - позиция байта-разделителя: ни одна строка не может его
/// пересечь, поэтому результат не зависит от разбиения.
pub fn plan_chunks(data: &[u8], parts: usize) -> Vec<(usize, usize)> {
    let size = data.len();

    if parts <= 1 || size <= MIN_CHUNK_BYTES {
        return vec![(0, size)];
    }

    let parts = parts.min((size / MIN_CHUNK_BYTES).max(1));

    if parts <= 1 {
        return vec![(0, size)];
    }

    let step = size / parts;
    let mut bounds = vec![0usize];

    for i in 1..parts {
        let from = step * i;
        let cut = data[from..].iter().position(|&b| is_hard_separator(b)).map(|p| from + p);

        match cut {
            Some(cut) if cut < size => {
                if cut > *bounds.last().unwrap() {
                    bounds.push(cut);
                }
            }
            _ => break,
        }
    }

    bounds.push(size);

    bounds.windows(2).map(|w| (w[0], w[1])).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii(data: &[u8], min_len: usize) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        scan_ascii(data, 0, data.len(), min_len, |o, s| {
            out.push((o, s.to_vec()));
            true
        });
        out
    }

    fn utf16(data: &[u8], min_len: usize) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        scan_utf16le(data, 0, data.len(), min_len, |o, s| {
            out.push((o, s.to_vec()));
            true
        });
        out
    }

    fn wide(s: &str) -> Vec<u8> {
        s.bytes().flat_map(|b| [b, 0]).collect()
    }

    #[test]
    fn ascii_runs() {
        let data = b"\x01abc\x02defghij\xffxyz";
        assert_eq!(ascii(data, 3), vec![
            (1, b"abc".to_vec()),
            (5, b"defghij".to_vec()),
            (13, b"xyz".to_vec()),
        ]);
        assert_eq!(ascii(data, 4), vec![(5, b"defghij".to_vec())]);
    }

    #[test]
    fn utf16_even_and_odd_offsets() {
        let mut data = vec![0xffu8];
        data.extend(wide("hello"));
        data.push(0xff);
        data.extend(wide("ab"));
        data.extend([0xfe, 0xfe]);
        data.extend(wide("world!"));

        let found = utf16(&data, 4);
        // 0: ff | 1..11: hello | 11: ff | 12..16: ab (мало) | 16,17: fe fe | 18..: world!
        assert_eq!(found, vec![(1, b"hello".to_vec()), (18, b"world!".to_vec())]);
    }

    #[test]
    fn utf16_matches_naive_regex_semantics() {
        // Наивная реализация «как re.finditer», для сравнения на случайных данных.
        fn naive(data: &[u8], n: usize) -> Vec<(usize, Vec<u8>)> {
            let mut out = Vec::new();
            let mut pos = 0;
            while pos < data.len() {
                let mut q = pos;
                while q + 1 < data.len() && is_printable(data[q]) && data[q + 1] == 0 {
                    q += 2;
                }
                if (q - pos) / 2 >= n {
                    out.push((pos, data[pos..q].iter().step_by(2).copied().collect()));
                    pos = q;
                } else {
                    pos += 1;
                }
            }
            out
        }

        let mut seed = 0x2545F4914F6CDD1Du64;
        let alphabet = [0u8, 0, 0, b'a', b'Z', b'7', b' ', 0x80, 0x01];

        for _ in 0..200 {
            let data: Vec<u8> = (0..400)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    alphabet[(seed % alphabet.len() as u64) as usize]
                })
                .collect();

            for n in [1, 2, 3, 5] {
                assert_eq!(utf16(&data, n), naive(&data, n));
            }
        }
    }

    #[test]
    fn chunks_cut_only_on_separators() {
        let size = MIN_CHUNK_BYTES * 3 + 123;
        let mut data = vec![b'a'; size];
        for i in (0..size).step_by(1_000_003) {
            data[i] = 0xff;
        }

        let chunks = plan_chunks(&data, 4);
        assert!(chunks.len() > 1);
        assert_eq!(chunks.first().unwrap().0, 0);
        assert_eq!(chunks.last().unwrap().1, size);

        for pair in chunks.windows(2) {
            assert_eq!(pair[0].1, pair[1].0);
            assert!(is_hard_separator(data[pair[1].0]));
        }

        assert_eq!(plan_chunks(&data[..100], 4), vec![(0, 100)]);
    }
}
