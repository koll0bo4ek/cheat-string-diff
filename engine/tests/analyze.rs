use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

use csd_engine::{analyze, EngineError, Outcome, Params, Request, Sink, ENC_ASCII, ENC_UTF16};
use serde_json::Value;

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Value>>,
}

impl Sink for Recorder {
    fn enabled(&self) -> bool {
        true
    }

    fn emit(&self, event: Value) {
        self.events.lock().unwrap().push(event);
    }

    fn log(&self, _line: &str) {}
}

fn wide(s: &str) -> Vec<u8> {
    s.bytes().flat_map(|b| [b, 0]).collect()
}

/// Дамп: строки, разделённые байтом 0xff, и шум, который фильтр отбросит.
fn dump(ascii: &[&str], utf16: &[&str]) -> Vec<u8> {
    let mut data = vec![0xffu8; 16];

    for s in ascii {
        data.extend_from_slice(s.as_bytes());
        data.push(0xff);
    }

    for s in utf16 {
        data.extend(wide(s));
        data.push(0xff);
    }

    data.extend_from_slice(b"just some readable text here\xff");
    data
}

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, data).unwrap();
    path.to_string_lossy().into_owned()
}

fn request(clean: Vec<String>, cheat: Vec<String>, min_hits: usize, jobs: usize) -> Request {
    Request {
        clean,
        cheat,
        params: Params::default(),
        min_hits,
        jobs: Some(jobs),
    }
}

fn strings(outcome: &Outcome) -> Vec<String> {
    outcome.survivors.iter().map(|s| String::from_utf8(s.clone()).unwrap()).collect()
}

#[test]
fn keeps_only_cheat_strings_present_everywhere() {
    let dir = tempfile::tempdir().unwrap();

    let shared = "Qx7#kP2$vL";
    let stable = "Zr8!pQ3wT@";
    let only_one = "M4&jR9%cN1";
    let wide_only = "W5^hB8*dF2";

    let clean = vec![
        write(dir.path(), "c1.dmp", &dump(&[shared], &[])),
        write(dir.path(), "c2.dmp", &dump(&[], &[])),
    ];
    let cheat = vec![
        write(dir.path(), "h1.dmp", &dump(&[shared, stable, only_one], &[wide_only])),
        write(dir.path(), "h2.dmp", &dump(&[shared, stable], &[wide_only, stable])),
    ];

    let sink = Recorder::default();
    let cancel = AtomicBool::new(false);

    let all = analyze(&request(clean.clone(), cheat.clone(), 2, 1), &sink, &cancel).unwrap();
    assert_eq!(strings(&all), vec![wide_only.to_string(), stable.to_string()]);
    assert_eq!(all.encodings, vec![ENC_UTF16, ENC_ASCII | ENC_UTF16]);
    assert_eq!(all.hit_counts, vec![2, 2]);
    assert_eq!(all.clean_counts, vec![1, 0]);

    let any = analyze(&request(clean, cheat, 1, 1), &sink, &cancel).unwrap();
    assert_eq!(strings(&any), vec![only_one.to_string(), wide_only.to_string(), stable.to_string()]);
    assert_eq!(any.hit_counts, vec![1, 2, 2]);

    let events = sink.events.lock().unwrap();
    let done = events.iter().filter(|e| e["type"] == "file_done").count();
    assert_eq!(done, 8, "по событию file_done на каждый файл в каждом запуске");
}

#[test]
fn threads_and_chunks_do_not_change_result() {
    let dir = tempfile::tempdir().unwrap();

    // Дампы больше 16 МБ: кусок не меньше 8 МБ, значит будет хотя бы два.
    let mut seed = 0x9E3779B97F4A7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let alphabet = b"ABCDEFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz0123456789!#$%&*+-=?@^_~";
    let mut tokens = Vec::new();

    for _ in 0..3000 {
        let len = 8 + (next() % 12) as usize;
        let token: String = (0..len).map(|_| alphabet[(next() % alphabet.len() as u64) as usize] as char).collect();
        tokens.push(token);
    }

    // Последние 300 токенов бывают только в cheat-дампах.
    let common = tokens.len() - 300;

    let mut make = |keep_every: u64, size: usize| {
        let mut data = Vec::with_capacity(size + 64);
        let pool = if keep_every == 1 { tokens.len() } else { common };

        while data.len() < size {
            let token = &tokens[(next() % pool as u64) as usize];

            if next() % keep_every == 0 {
                if next() % 3 == 0 {
                    data.extend(wide(token));
                } else {
                    data.extend_from_slice(token.as_bytes());
                }
            }

            // Разные разделители: 0xff режет всё, 0x00 только ASCII.
            let gap = (next() % 64) as usize;
            data.extend((0..gap).map(|i| if i % 7 == 0 { 0xffu8 } else { 0x00 }));
            data.push(0xff);
        }

        data
    };

    let size = 17 * 1024 * 1024;
    let clean = vec![
        write(dir.path(), "c1.dmp", &make(5, size)),
        write(dir.path(), "c2.dmp", &make(5, size)),
    ];
    let cheat = vec![
        write(dir.path(), "h1.dmp", &make(1, size)),
        write(dir.path(), "h2.dmp", &make(1, size + 12345)),
    ];

    let sink = Recorder::default();
    let cancel = AtomicBool::new(false);

    for min_hits in [1, 2] {
        let single = analyze(&request(clean.clone(), cheat.clone(), min_hits, 1), &sink, &cancel).unwrap();
        let multi = analyze(&request(clean.clone(), cheat.clone(), min_hits, 8), &sink, &cancel).unwrap();

        assert!(!single.survivors.is_empty());
        assert_eq!(single.survivors, multi.survivors);
        assert_eq!(single.encodings, multi.encodings);
        assert_eq!(single.hit_counts, multi.hit_counts);
        assert_eq!(single.clean_counts, multi.clean_counts);
        assert_eq!(single.cheat_counts, multi.cheat_counts);
    }
}

#[test]
fn unreadable_and_empty_dumps_stop_the_analysis() {
    let dir = tempfile::tempdir().unwrap();
    let good = write(dir.path(), "good.dmp", &dump(&["Zr8!pQ3wT@"], &[]));
    let empty = write(dir.path(), "empty.dmp", b"");
    let missing = dir.path().join("missing.dmp").to_string_lossy().into_owned();

    let sink = Recorder::default();
    let cancel = AtomicBool::new(false);

    let error = analyze(&request(vec![good.clone(), empty], vec![good.clone()], 1, 1), &sink, &cancel).unwrap_err();
    assert!(matches!(error, EngineError::Dump(ref m) if m.starts_with("Файл пустой")), "{error}");

    let error = analyze(&request(vec![good.clone(), missing], vec![good], 1, 1), &sink, &cancel).unwrap_err();
    assert!(matches!(error, EngineError::Dump(ref m) if m.starts_with("Файл не существует")), "{error}");
}

#[test]
fn cancellation_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let a = write(dir.path(), "a.dmp", &dump(&["Zr8!pQ3wT@"], &[]));
    let b = write(dir.path(), "b.dmp", &dump(&[], &[]));
    let h = write(dir.path(), "h.dmp", &dump(&["Zr8!pQ3wT@"], &[]));

    let sink = Recorder::default();
    let cancel = AtomicBool::new(true);

    let error = analyze(&request(vec![a, b], vec![h], 1, 1), &sink, &cancel).unwrap_err();
    assert_eq!(error, EngineError::Cancelled);
}
