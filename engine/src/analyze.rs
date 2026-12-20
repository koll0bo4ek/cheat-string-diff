//! Анализ: строки из cheat-дампов минус всё, что есть в clean-дампах.
//!
//! Схема та же, что в Python-версии:
//!   1. Полный разбор (извлечение + фильтр) только тех cheat-дампов, где
//!      это нужно. По умолчанию строка обязана быть во всех cheat-дампах,
//!      поэтому разбирается один, самый маленький.
//!   2. В остальных дампах ищутся только уже найденные кандидаты: это
//!      проверка вхождения в хеш-таблицу, она в разы дешевле фильтра.
//!   3. Дампы режутся на куски по байтам, через которые не проходит ни
//!      одна строка, и куски обрабатываются параллельно (потоки rayon).

use std::collections::hash_map::Entry;
use std::fmt;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use memmap2::Mmap;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use serde_json::{json, Value};

use crate::filter::{shannon_entropy, Filter, Params, ENC_ASCII, ENC_UTF16};
use crate::scan::{plan_chunks, scan_ascii, scan_utf16le};

pub const DEFAULT_JSON_LIMIT: usize = 100_000;
pub const MAX_JOBS: usize = 8;

/// Во сколько раз полный разбор дороже проверки вхождения:
/// нужно только для честного общего прогресса.
const FILTER_COST: f64 = 2.4;

/// Как часто (в найденных строках) обновлять прогресс и проверять отмену.
const PROGRESS_EVERY: u64 = 4096;

/// Как часто отправлять событие прогресса.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);

/* ==================================
   ОШИБКИ, ЗАПРОС, РЕЗУЛЬТАТ
   ================================== */

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Дамп нельзя прочитать: сообщение уже готово для пользователя.
    Dump(String),
    /// Анализ отменён.
    Cancelled,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Dump(message) => f.write_str(message),
            EngineError::Cancelled => f.write_str("Анализ отменён."),
        }
    }
}

impl std::error::Error for EngineError {}

/// Куда движок сообщает о ходе работы.
///
/// `emit` получает события в том же формате, что NDJSON Python-версии
/// (start, file_progress, file_done, result, error). `log` - строки
/// журнала ([INFO]/[WARN]/[ERROR]).
pub trait Sink: Sync {
    /// Нужны ли события (режим --json или окно). Без них движок не
    /// тратит время на прогресс.
    fn enabled(&self) -> bool;
    fn emit(&self, event: Value);
    fn log(&self, line: &str);
}

/// Что анализировать. Пути уже без повторов (см. [`dedup_paths`]).
#[derive(Debug, Clone)]
pub struct Request {
    pub clean: Vec<String>,
    pub cheat: Vec<String>,
    pub params: Params,
    /// В скольких cheat-дампах строка должна встретиться (1..=cheat.len()).
    pub min_hits: usize,
    /// Сколько потоков использовать; `None` - по числу ядер, не больше 8.
    pub jobs: Option<usize>,
}

/// Итог анализа: строки в порядке сортировки байтов.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub survivors: Vec<Vec<u8>>,
    /// Маска кодировок для каждой строки (ENC_ASCII | ENC_UTF16).
    pub encodings: Vec<u8>,
    /// В скольких cheat-дампах найдена строка.
    pub hit_counts: Vec<usize>,
    /// Сколько кандидатов нашлось в каждом clean-дампе.
    pub clean_counts: Vec<usize>,
    /// Сколько кандидатов нашлось в каждом cheat-дампе.
    pub cheat_counts: Vec<usize>,
}

/// Убирает повторы, сохраняя порядок (как `dict.fromkeys` в Python).
pub fn dedup_paths(paths: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    paths.iter().filter(|p| seen.insert(p.as_str())).cloned().collect()
}

/// Сколько потоков запускать: не больше `ceiling` и не больше ядер.
pub fn choose_jobs(requested: Option<usize>, ceiling: usize) -> usize {
    match requested {
        Some(jobs) => jobs.min(ceiling).max(1),
        None => {
            let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
            cpus.min(ceiling).min(MAX_JOBS).max(1)
        }
    }
}

fn round_to(value: f64, digits: usize) -> f64 {
    format!("{value:.digits$}").parse().unwrap_or(value)
}

/* ==================================
   ДАМПЫ
   ================================== */

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Group {
    Clean,
    Cheat,
}

impl Group {
    fn name(self) -> &'static str {
        match self {
            Group::Clean => "clean",
            Group::Cheat => "cheat",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Group::Clean => "CLEAN",
            Group::Cheat => "CHEAT",
        }
    }
}

struct Dump {
    group: Group,
    /// Номер в своей группе, с 1.
    index: usize,
    /// Сколько файлов в группе.
    total: usize,
    path: String,
    map: Mmap,
}

/// Проверяет файл и отображает его в память.
fn open_dump(path: &str) -> Result<Mmap, EngineError> {
    let p = Path::new(path);

    if !p.exists() {
        return Err(EngineError::Dump(format!("Файл не существует: {path}")));
    }

    if !p.is_file() {
        return Err(EngineError::Dump(format!("Это не файл: {path}")));
    }

    let fail = |e: std::io::Error| EngineError::Dump(format!("Не удалось прочитать {path}: {e}"));
    let file = File::open(p).map_err(fail)?;

    if file.metadata().map_err(fail)?.len() == 0 {
        return Err(EngineError::Dump(format!("Файл пустой: {path}")));
    }

    // SAFETY: отображение только для чтения. Если другой процесс урежет
    // файл во время анализа, чтение может упасть - так же, как у mmap в Python.
    unsafe { Mmap::map(&file) }.map_err(fail)
}

/* ==================================
   ПРОГРЕСС
   ==================================
   Работа над файлом - два прохода по всем его байтам (ASCII и UTF-16),
   поэтому полный объём считаем как удвоенный размер. Полный разбор
   дороже проверки вхождения (FILTER_COST): это учитывается в общем
   проценте.
   ================================== */

struct ProgressState {
    chunks: FxHashMap<(usize, usize), u64>,
    sums: Vec<u64>,
    total: Vec<u64>,
    weight: Vec<f64>,
    last: Option<Instant>,
}

impl ProgressState {
    fn overall(&self) -> f64 {
        let mut everything = 0.0;
        let mut finished = 0.0;

        for i in 0..self.total.len() {
            everything += self.total[i] as f64 * self.weight[i];
            finished += self.sums[i].min(self.total[i]) as f64 * self.weight[i];
        }

        if everything > 0.0 {
            (finished / everything).min(1.0)
        } else {
            0.0
        }
    }
}

struct Progress<'a> {
    sink: &'a dyn Sink,
    dumps: &'a [Dump],
    state: Mutex<ProgressState>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl<'a> Progress<'a> {
    fn new(sink: &'a dyn Sink, dumps: &'a [Dump]) -> Self {
        let n = dumps.len();

        Self {
            sink,
            dumps,
            state: Mutex::new(ProgressState {
                chunks: FxHashMap::default(),
                sums: vec![0; n],
                total: dumps.iter().map(|d| (2 * d.map.len() as u64).max(1)).collect(),
                weight: vec![1.0; n],
                last: None,
            }),
        }
    }

    fn set_weight(&self, file: usize, weight: f64) {
        lock(&self.state).weight[file] = weight;
    }

    fn overall(&self) -> f64 {
        lock(&self.state).overall()
    }

    fn finish(&self, file: usize) {
        let mut state = lock(&self.state);
        state.sums[file] = state.total[file];
    }

    /// `done` - сколько байт куска пройдено (с учётом двух проходов).
    fn update(&self, file: usize, chunk: usize, done: u64) {
        if !self.sink.enabled() {
            return;
        }

        let mut state = lock(&self.state);
        let previous = state.chunks.insert((file, chunk), done).unwrap_or(0);
        state.sums[file] = (state.sums[file] + done).saturating_sub(previous);

        let now = Instant::now();

        if state.last.is_some_and(|last| now.duration_since(last) < PROGRESS_INTERVAL) {
            return;
        }

        state.last = Some(now);

        let dump = &self.dumps[file];
        let fraction = (state.sums[file] as f64 / state.total[file] as f64).min(1.0);
        let overall = state.overall();
        drop(state);

        self.sink.emit(json!({
            "type": "file_progress",
            "group": dump.group.name(),
            "index": dump.index,
            "total": dump.total,
            "path": dump.path,
            "fraction": round_to(fraction, 4),
            "overall": round_to(overall, 4),
        }));
    }
}

/* ==================================
   ПРОХОДЫ ПО ДАМПУ
   ================================== */

#[derive(Clone, Copy, Debug)]
struct Task {
    file: usize,
    chunk: usize,
    start: usize,
    end: usize,
}

/// Режет файлы на куски так, чтобы всего кусков было примерно по числу потоков.
fn build_tasks(files: &[usize], dumps: &[Dump], jobs: usize) -> Vec<Task> {
    let per_file = jobs.div_ceil(files.len().max(1)).max(1);
    let mut tasks = Vec::new();

    for &file in files {
        for (chunk, (start, end)) in plan_chunks(&dumps[file].map, per_file).into_iter().enumerate() {
            tasks.push(Task { file, chunk, start, end });
        }
    }

    tasks
}

/// Оба прохода (ASCII, затем UTF-16) по куску `data[start..end]`.
///
/// `visit(флаг кодировки, строка)` вызывается на каждую найденную строку;
/// `progress(пройдено байт)` - время от времени. При отмене возвращает
/// `Err(Cancelled)`.
fn scan_both(
    data: &[u8],
    start: usize,
    end: usize,
    min_len: usize,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64),
    mut visit: impl FnMut(u8, &[u8]),
) -> Result<(), EngineError> {
    let span = (end - start).max(1) as u64;

    for (phase, flag) in [(0u64, ENC_ASCII), (1u64, ENC_UTF16)] {
        if cancel.load(Ordering::Relaxed) {
            return Err(EngineError::Cancelled);
        }

        let mut seen = 0u64;

        let mut on_string = |offset: usize, value: &[u8]| -> bool {
            seen += 1;

            if seen % PROGRESS_EVERY == 0 {
                if cancel.load(Ordering::Relaxed) {
                    return false;
                }

                progress(phase * span + span.min(offset.saturating_sub(start) as u64));
            }

            visit(flag, value);
            true
        };

        let completed = if phase == 0 {
            scan_ascii(data, start, end, min_len, &mut on_string)
        } else {
            scan_utf16le(data, start, end, min_len, &mut on_string)
        };

        if !completed {
            return Err(EngineError::Cancelled);
        }
    }

    progress(2 * span);
    Ok(())
}

/// Полный разбор куска: извлекает строки и прогоняет их фильтром.
/// Возвращает {строка: маска кодировок}.
fn extract_candidates(
    data: &[u8],
    start: usize,
    end: usize,
    params: &Params,
    cancel: &AtomicBool,
    progress: impl FnMut(u64),
) -> Result<FxHashMap<Vec<u8>, u8>, EngineError> {
    let mut result: FxHashMap<Vec<u8>, u8> = FxHashMap::default();
    let mut filter = Filter::new(*params);

    scan_both(data, start, end, params.min_len, cancel, progress, |flag, value| {
        // Уже прошла фильтр раньше: фильтр зависит только от самой строки.
        if let Some(flags) = result.get_mut(value) {
            *flags |= flag;
        } else if filter.is_packed_candidate(value) {
            result.insert(value.to_vec(), flag);
        }
    })?;

    Ok(result)
}

/// Быстрый проход: ищет в куске только уже известных кандидатов.
///
/// Фильтр здесь не нужен: строка, которая его не прошла бы, не попала
/// бы в кандидаты, поэтому проверка вхождения даёт тот же ответ.
/// Возвращает маску кодировок по индексам кандидатов (0 - не найдена).
#[allow(clippy::too_many_arguments)]
fn match_candidates(
    data: &[u8],
    start: usize,
    end: usize,
    min_len: usize,
    index_of: &FxHashMap<&[u8], u32>,
    max_len: usize,
    cancel: &AtomicBool,
    progress: impl FnMut(u64),
) -> Result<Vec<u8>, EngineError> {
    let mut flags = vec![0u8; index_of.len()];

    scan_both(data, start, end, min_len, cancel, progress, |flag, value| {
        if value.len() <= max_len {
            if let Some(&index) = index_of.get(value) {
                flags[index as usize] |= flag;
            }
        }
    })?;

    Ok(flags)
}

/* ==================================
   АНАЛИЗ
   ================================== */

/// Итог быстрых проходов, общий для всех потоков.
struct MatchState {
    file_flags: FxHashMap<usize, Vec<u8>>,
    received: FxHashMap<usize, usize>,
    keep: Vec<bool>,
    flags_by_index: Vec<u8>,
    clean_counts: Vec<usize>,
    cheat_counts: Vec<usize>,
}

/// Считает итоговый набор строк.
pub fn analyze(req: &Request, sink: &dyn Sink, cancel: &AtomicBool) -> Result<Outcome, EngineError> {
    let params = req.params;
    let n_clean = req.clean.len();
    let n_cheat = req.cheat.len();

    // Все дампы открываем сразу: нечитаемый файл останавливает анализ
    // до долгой работы, а не после неё.
    let mut dumps = Vec::with_capacity(n_clean + n_cheat);

    for (group, list) in [(Group::Clean, &req.clean), (Group::Cheat, &req.cheat)] {
        for (i, path) in list.iter().enumerate() {
            let map = open_dump(path).inspect_err(|e| sink.log(&format!("[WARN] {e}")))?;

            dumps.push(Dump {
                group,
                index: i + 1,
                total: list.len(),
                path: path.clone(),
                map,
            });
        }
    }

    let dumps = dumps;
    let cheat_ids: Vec<usize> = (n_clean..n_clean + n_cheat).collect();
    let progress = Progress::new(sink, &dumps);

    let note_file = |file: usize, count: usize| {
        let dump = &dumps[file];

        sink.log(&format!(
            "[INFO] {} {}/{}: {} -> {} совпадений",
            dump.group.label(),
            dump.index,
            dump.total,
            dump.path,
            count
        ));

        progress.finish(file);

        if sink.enabled() {
            sink.emit(json!({
                "type": "file_done",
                "group": dump.group.name(),
                "index": dump.index,
                "total": dump.total,
                "path": dump.path,
                "candidates": count,
                "overall": round_to(progress.overall(), 4),
            }));
        }
    };

    let jobs = choose_jobs(req.jobs, MAX_JOBS);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .thread_name(|i| format!("csd-worker-{i}"))
        .build()
        .map_err(|e| EngineError::Dump(format!("Не удалось запустить рабочие потоки: {e}")))?;

    // --- шаг 1: полный разбор ---------------------------------------------
    let full_scan_all = req.min_hits < n_cheat;

    let seeds: Vec<usize> = if full_scan_all {
        cheat_ids.clone()
    } else {
        // Самый маленький; при равенстве - первый по списку.
        vec![*cheat_ids.iter().min_by_key(|&&id| dumps[id].map.len()).expect("нет cheat-дампов")]
    };

    for &file in &seeds {
        progress.set_weight(file, FILTER_COST);
    }

    let seed_tasks = build_tasks(&seeds, &dumps, jobs);

    let chunk_results: Vec<Result<(usize, FxHashMap<Vec<u8>, u8>), EngineError>> = pool.install(|| {
        seed_tasks
            .par_iter()
            .map(|task| {
                let found = extract_candidates(
                    &dumps[task.file].map,
                    task.start,
                    task.end,
                    &params,
                    cancel,
                    |done| progress.update(task.file, task.chunk, done),
                )?;

                Ok((task.file, found))
            })
            .collect()
    });

    let mut per_file: FxHashMap<usize, FxHashMap<Vec<u8>, u8>> = FxHashMap::default();

    for result in chunk_results {
        let (file, found) = result?;
        let target = per_file.entry(file).or_default();

        if target.is_empty() {
            *target = found;
        } else {
            for (value, flags) in found {
                *target.entry(value).or_insert(0) |= flags;
            }
        }
    }

    let mut cheat_counts = vec![0usize; n_cheat];
    let clean_counts = vec![0usize; n_clean];

    // строка -> (маска кодировок, в скольких разобранных дампах найдена)
    let mut merged: FxHashMap<Vec<u8>, (u8, usize)> = FxHashMap::default();

    for &file in &seeds {
        let found = per_file.remove(&file).unwrap_or_default();
        cheat_counts[dumps[file].index - 1] = found.len();
        note_file(file, found.len());

        for (value, flags) in found {
            let entry = merged.entry(value).or_insert((0, 0));
            entry.0 |= flags;
            entry.1 += 1;
        }
    }

    if merged.is_empty() {
        for file in 0..n_clean {
            note_file(file, 0);
        }

        for &file in &cheat_ids {
            if !seeds.contains(&file) {
                note_file(file, 0);
            }
        }

        return Ok(Outcome {
            clean_counts,
            cheat_counts,
            ..Outcome::default()
        });
    }

    let mut entries: Vec<(Vec<u8>, (u8, usize))> = merged.into_iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let total_candidates = entries.len();
    let mut candidates: Vec<Vec<u8>> = Vec::with_capacity(total_candidates);
    let mut flags_by_index: Vec<u8> = Vec::with_capacity(total_candidates);
    let mut counts: Vec<usize> = Vec::with_capacity(total_candidates);

    for (value, (flags, count)) in entries {
        candidates.push(value);
        flags_by_index.push(flags);
        counts.push(count);
    }

    // keep: строка ещё в игре.
    let keep: Vec<bool> = if full_scan_all {
        counts.iter().map(|&count| count >= req.min_hits).collect()
    } else {
        vec![true; total_candidates]
    };

    // --- шаг 2: быстрые проходы -------------------------------------------
    let rest: Vec<usize> = cheat_ids
        .iter()
        .copied()
        .filter(|file| !seeds.contains(file))
        .chain(0..n_clean)
        .collect();

    let state = Mutex::new(MatchState {
        file_flags: FxHashMap::default(),
        received: FxHashMap::default(),
        keep,
        flags_by_index,
        clean_counts,
        cheat_counts,
    });

    if !rest.is_empty() {
        let index_of: FxHashMap<&[u8], u32> = candidates
            .iter()
            .enumerate()
            .map(|(i, value)| (value.as_slice(), i as u32))
            .collect();

        let max_len = candidates.iter().map(Vec::len).max().unwrap_or(0);
        let tasks = build_tasks(&rest, &dumps, jobs);

        let mut expected: FxHashMap<usize, usize> = FxHashMap::default();

        for task in &tasks {
            *expected.entry(task.file).or_insert(0) += 1;
        }

        pool.install(|| {
            tasks.par_iter().try_for_each(|task| -> Result<(), EngineError> {
                let flags = match_candidates(
                    &dumps[task.file].map,
                    task.start,
                    task.end,
                    params.min_len,
                    &index_of,
                    max_len,
                    cancel,
                    |done| progress.update(task.file, task.chunk, done),
                )?;

                // Как только получены все куски файла, он сразу учитывается.
                let mut guard = lock(&state);
                let st = &mut *guard;

                match st.file_flags.entry(task.file) {
                    Entry::Vacant(slot) => {
                        slot.insert(flags);
                    }
                    Entry::Occupied(mut slot) => {
                        for (target, value) in slot.get_mut().iter_mut().zip(flags) {
                            *target |= value;
                        }
                    }
                }

                let received = {
                    let counter = st.received.entry(task.file).or_insert(0);
                    *counter += 1;
                    *counter
                };

                if received == expected[&task.file] {
                    let flags = st.file_flags.remove(&task.file).unwrap_or_default();
                    let found = flags.iter().filter(|&&f| f != 0).count();
                    let dump = &dumps[task.file];

                    match dump.group {
                        Group::Clean => {
                            st.clean_counts[dump.index - 1] = found;

                            for (keep, &flag) in st.keep.iter_mut().zip(&flags) {
                                if flag != 0 {
                                    *keep = false;
                                }
                            }
                        }
                        Group::Cheat => {
                            st.cheat_counts[dump.index - 1] = found;

                            for (i, &flag) in flags.iter().enumerate() {
                                if flag == 0 {
                                    st.keep[i] = false;
                                } else {
                                    st.flags_by_index[i] |= flag;
                                }
                            }
                        }
                    }

                    note_file(task.file, found);
                }

                Ok(())
            })
        })?;
    }

    let st = state.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut outcome = Outcome {
        clean_counts: st.clean_counts,
        cheat_counts: st.cheat_counts,
        ..Outcome::default()
    };

    for (i, value) in candidates.into_iter().enumerate() {
        if st.keep[i] {
            outcome.survivors.push(value);
            outcome.encodings.push(if st.flags_by_index[i] != 0 { st.flags_by_index[i] } else { ENC_ASCII });
            outcome.hit_counts.push(if full_scan_all { counts[i] } else { n_cheat });
        }
    }

    Ok(outcome)
}

/* ==================================
   СОБЫТИЯ ДЛЯ ИНТЕРФЕЙСА
   ================================== */

/// Событие начала анализа.
pub fn start_event(req: &Request) -> Value {
    json!({ "type": "start", "clean": req.clean.len(), "cheat": req.cheat.len() })
}

/// Строки для интерфейса: s - строка, e - кодировки, h - в скольких
/// cheat-дампах найдена, n - энтропия. Сначала самые «надёжные»:
/// больше попаданий, затем длиннее. Возвращает (строки, всего найдено).
pub fn build_json_items(outcome: &Outcome, limit: usize) -> (Vec<Value>, usize) {
    let mut order: Vec<usize> = (0..outcome.survivors.len()).collect();

    order.sort_by(|&a, &b| {
        let (sa, sb) = (&outcome.survivors[a], &outcome.survivors[b]);
        outcome.hit_counts[b]
            .cmp(&outcome.hit_counts[a])
            .then(sb.len().cmp(&sa.len()))
            .then(sa.cmp(sb))
    });

    let total = order.len();

    if limit > 0 {
        order.truncate(limit);
    }

    let rows = order
        .into_iter()
        .map(|i| {
            let value = &outcome.survivors[i];

            json!({
                "s": String::from_utf8_lossy(value),
                "e": outcome.encodings[i],
                "h": outcome.hit_counts[i],
                "n": round_to(shannon_entropy(value), 3),
            })
        })
        .collect();

    (rows, total)
}

/// Событие с результатом.
pub fn result_event(outcome: &Outcome, limit: usize, min_hits: usize, elapsed: Duration) -> Value {
    let (items, total) = build_json_items(outcome, limit);
    let truncated = total > items.len();

    json!({
        "type": "result",
        "items": items,
        "total": total,
        "truncated": truncated,
        "clean_counts": outcome.clean_counts,
        "cheat_counts": outcome.cheat_counts,
        "min_cheat_hits": min_hits,
        "elapsed": round_to(elapsed.as_secs_f64(), 2),
    })
}

/// Найденные строки как текст, отсортированные (для .txt и консоли).
pub fn sorted_strings(outcome: &Outcome) -> Vec<String> {
    let mut values: Vec<String> = outcome
        .survivors
        .iter()
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .collect();

    values.sort();
    values
}
