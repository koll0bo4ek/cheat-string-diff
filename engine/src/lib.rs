//! Движок Cheat String Diff.
//!
//! Ищет стабильные «упакованные» строки в cheat-дампах Minecraft и
//! исключает всё, что встречается хотя бы в одном clean-дампе.
//! Правила фильтрации и итоговый список строк те же, что у
//! `cheat_string_diff.py`.

pub mod analyze;
pub mod filter;
pub mod scan;

pub use analyze::{
    analyze, build_json_items, choose_jobs, dedup_paths, result_event, sorted_strings, start_event,
    EngineError, Outcome, Request, Sink, DEFAULT_JSON_LIMIT, MAX_JOBS,
};
pub use filter::{
    is_packed_candidate, shannon_entropy, Filter, Params, DEFAULT_MAX_VOWEL_RATIO, DEFAULT_MIN_ENTROPY,
    DEFAULT_MIN_LEN, DEFAULT_MIN_UNIQUE, ENC_ASCII, ENC_UTF16,
};
