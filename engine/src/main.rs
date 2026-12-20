//! Консольная версия: те же флаги, что у `cheat_string_diff.py`.
//!
//!   cheat_string_diff --clean c1.dmp c2.dmp --cheat h1.dmp h2.dmp -o candidates.txt
//!
//! С `--json` в stdout идут события NDJSON (start, file_progress,
//! file_done, result, error), журнал - в stderr.

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use serde_json::{json, Value};

use csd_engine::{
    analyze, dedup_paths, result_event, sorted_strings, start_event, Params, Request, Sink,
    DEFAULT_JSON_LIMIT, DEFAULT_MAX_VOWEL_RATIO, DEFAULT_MIN_ENTROPY, DEFAULT_MIN_LEN, DEFAULT_MIN_UNIQUE,
};

#[derive(Parser, Debug)]
#[command(
    name = "cheat_string_diff",
    version,
    about = "Ищет packed/obfuscated строки в cheat-дампах и исключает всё, что встречается в clean-дампах."
)]
struct Args {
    /// Clean-дампы.
    #[arg(long, num_args = 1.., required = true, value_name = "PATH")]
    clean: Vec<String>,

    /// Cheat-дамп(ы). Можно указать только один.
    #[arg(long, num_args = 1.., required = true, value_name = "PATH")]
    cheat: Vec<String>,

    /// Файл вывода. Иначе stdout.
    #[arg(short = 'o', long, value_name = "FILE")]
    output: Option<String>,

    #[arg(long, default_value_t = DEFAULT_MIN_LEN as i64)]
    min_len: i64,

    #[arg(long, default_value_t = DEFAULT_MIN_ENTROPY)]
    min_entropy: f64,

    #[arg(long, default_value_t = DEFAULT_MAX_VOWEL_RATIO)]
    max_vowel_ratio: f64,

    #[arg(long, default_value_t = DEFAULT_MIN_UNIQUE as i64)]
    min_unique: i64,

    /// Минимальное число cheat-дампов. При одном cheat-дампе автоматически используется 1.
    #[arg(long, value_name = "N")]
    min_cheat_hits: Option<i64>,

    /// Сколько потоков использовать. По умолчанию по числу ядер (не больше 8), 1 отключает параллельность.
    #[arg(long, value_name = "N")]
    jobs: Option<i64>,

    /// Режим для GUI: события NDJSON в stdout вместо списка строк.
    #[arg(long)]
    json: bool,

    /// Максимум строк в JSON-результате (0 = без ограничения). Лучшие строки идут первыми.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_JSON_LIMIT as i64)]
    limit: i64,
}

fn fail(message: &str) -> ! {
    Args::command().error(ErrorKind::ValueValidation, message).exit()
}

fn parse_args() -> (Request, Option<String>, bool, usize) {
    let args = Args::parse();

    // Дубликаты внутри группы только замедляют работу.
    let clean = dedup_paths(&args.clean);
    let cheat = dedup_paths(&args.cheat);

    if clean.len() < 2 {
        fail("--clean должен содержать минимум 2 файла.");
    }

    if cheat.is_empty() {
        fail("Нужно указать хотя бы один cheat-дамп.");
    }

    if args.min_len < 1 {
        fail("--min-len должен быть >= 1.");
    }

    if !(args.min_entropy >= 0.0) {
        fail("--min-entropy должен быть >= 0.");
    }

    if !(0.0..=1.0).contains(&args.max_vowel_ratio) {
        fail("--max-vowel-ratio должен быть от 0 до 1.");
    }

    if args.min_unique < 1 {
        fail("--min-unique должен быть >= 1.");
    }

    if args.limit < 0 {
        fail("--limit должен быть >= 0.");
    }

    if matches!(args.jobs, Some(jobs) if jobs < 1) {
        fail("--jobs должен быть >= 1.");
    }

    // По умолчанию строка должна быть во всех cheat-дампах (при одном - в нём).
    let min_hits = args.min_cheat_hits.unwrap_or(cheat.len() as i64);

    if min_hits < 1 {
        fail("--min-cheat-hits должен быть >= 1.");
    }

    if min_hits > cheat.len() as i64 {
        fail("--min-cheat-hits не может быть больше количества cheat-дампов.");
    }

    let request = Request {
        clean,
        cheat,
        params: Params {
            min_len: args.min_len as usize,
            min_entropy: args.min_entropy,
            max_vowel: args.max_vowel_ratio,
            min_unique: args.min_unique as usize,
        },
        min_hits: min_hits as usize,
        jobs: args.jobs.map(|jobs| jobs as usize),
    };

    (request, args.output, args.json, args.limit as usize)
}

/// stdout - события NDJSON (только с --json), stderr - журнал.
struct ConsoleSink {
    json: bool,
}

impl Sink for ConsoleSink {
    fn enabled(&self) -> bool {
        self.json
    }

    fn emit(&self, event: Value) {
        if !self.json {
            return;
        }

        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{event}");
        let _ = out.flush();
    }

    fn log(&self, line: &str) {
        eprintln!("{line}");
    }
}

/// Пишет строки по одной на строку, без дополнительных данных.
fn write_output(values: &[String], output: Option<&str>) -> io::Result<()> {
    let mut text = values.join("\n");

    if !values.is_empty() {
        text.push('\n');
    }

    match output {
        Some(path) => fs::write(path, text),
        None => {
            let mut out = io::stdout().lock();
            out.write_all(text.as_bytes())?;
            out.flush()
        }
    }
}

fn main() -> ExitCode {
    let (request, output, json_mode, limit) = parse_args();
    let sink = ConsoleSink { json: json_mode };
    let cancel = AtomicBool::new(false);
    let started = Instant::now();

    if request.cheat.len() < 2 {
        sink.log("[WARN] Используется только 1 cheat-дамп: статистика по стабильности отсутствует.");
    }

    sink.emit(start_event(&request));

    let outcome = match analyze(&request, &sink, &cancel) {
        Ok(outcome) => outcome,
        Err(error) => {
            sink.log(&format!("[ERROR] {error}"));
            sink.emit(json!({ "type": "error", "message": error.to_string() }));
            return ExitCode::from(2);
        }
    };

    if output.is_some() || !json_mode {
        if let Err(error) = write_output(&sorted_strings(&outcome), output.as_deref()) {
            sink.log(&format!(
                "[ERROR] Не удалось записать результат в {}: {error}",
                output.as_deref().unwrap_or("stdout")
            ));
            return ExitCode::from(1);
        }
    }

    sink.log(&format!(
        "[INFO] Итоговых кандидатов: {} -> {}",
        outcome.survivors.len(),
        output.as_deref().unwrap_or("stdout")
    ));

    if json_mode {
        sink.emit(result_event(&outcome, limit, request.min_hits, started.elapsed()));
    }

    ExitCode::SUCCESS
}
