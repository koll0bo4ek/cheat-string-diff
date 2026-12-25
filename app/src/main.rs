//! Cheat String Diff: окно (Tauri) и связь интерфейса с движком.
//!
//! Интерфейс изолирован: у страницы нет доступа к файлам и процессам,
//! только к командам ниже. Движок работает в этом же процессе, в
//! отдельном потоке; отмена - флаг, который движок регулярно проверяет.

// Без окна консоли в релизной сборке Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod validate;
mod yara;

use std::collections::BTreeSet;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use csd_engine::{analyze, result_event, start_event, EngineError, Request, Sink, DEFAULT_JSON_LIMIT};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tauri_plugin_dialog::DialogExt;

const MAIN_WINDOW: &str = "main";
const MAX_EXPORT_ITEMS: usize = 500_000;
const DUMP_EXTENSIONS: &[&str] = &["dmp", "mdmp", "raw", "bin", "mem", "vmem", "core"];
const YARA_EXTENSIONS: &[&str] = &["yar", "yara"];
const TXT_EXTENSIONS: &[&str] = &["txt"];

/// Идущий анализ: флаг отмены. Одновременно - не больше одного.
#[derive(Default)]
struct AppState {
    active: Mutex<Option<Arc<AtomicBool>>>,
}

impl AppState {
    fn cancel_active(&self) {
        if let Some(flag) = self.active.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

fn assert_trusted(window: &WebviewWindow) -> Result<(), String> {
    if window.label() == MAIN_WINDOW {
        Ok(())
    } else {
        Err("Запрос из неизвестного источника.".to_string())
    }
}

/// События движка уходят в окно как `engine:event`.
struct WindowSink {
    app: AppHandle,
}

impl Sink for WindowSink {
    fn enabled(&self) -> bool {
        true
    }

    fn emit(&self, event: Value) {
        let _ = self.app.emit("engine:event", event);
    }

    fn log(&self, line: &str) {
        self.emit(json!({ "type": "log", "line": line }));
    }
}

/* ==================================
   КОМАНДЫ
   ================================== */

#[tauri::command]
fn engine_info(window: WebviewWindow) -> Result<Value, String> {
    assert_trusted(&window)?;
    Ok(json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

#[tauri::command]
async fn pick_files(window: WebviewWindow, group: String) -> Result<Vec<String>, String> {
    assert_trusted(&window)?;

    let title = if group == "clean" { "Выберите clean-дампы" } else { "Выберите cheat-дампы" };

    let picked = window
        .dialog()
        .file()
        .set_parent(&window)
        .set_title(title)
        .add_filter("Все файлы", &["*"])
        .add_filter("Дампы памяти", DUMP_EXTENSIONS)
        .blocking_pick_files();

    Ok(picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|file| file.into_path().ok())
        .map(|path| path.to_string_lossy().into_owned())
        .collect())
}

#[tauri::command]
fn run_engine(app: AppHandle, window: WebviewWindow, state: State<'_, AppState>, request: Value) -> Result<Value, String> {
    assert_trusted(&window)?;

    let mut active = state.active.lock().unwrap_or_else(|p| p.into_inner());

    if active.is_some() {
        return Ok(json!({ "ok": false, "error": "Анализ уже запущен." }));
    }

    let request = match validate::validate_request(&request) {
        Ok(request) => request,
        Err(error) => return Ok(json!({ "ok": false, "error": error })),
    };

    let cancel = Arc::new(AtomicBool::new(false));
    *active = Some(Arc::clone(&cancel));
    drop(active);

    let spawned = std::thread::Builder::new()
        .name("csd-engine".into())
        .spawn(move || run_in_background(app, request, cancel));

    if let Err(error) = spawned {
        *state.active.lock().unwrap_or_else(|p| p.into_inner()) = None;
        return Ok(json!({ "ok": false, "error": format!("Не удалось запустить движок: {error}") }));
    }

    Ok(json!({ "ok": true }))
}

/// Весь анализ: события в окно, в конце `finished` или `error`.
fn run_in_background(app: AppHandle, request: Request, cancel: Arc<AtomicBool>) {
    let sink = WindowSink { app: app.clone() };
    let started = Instant::now();

    sink.emit(start_event(&request));

    if request.cheat.len() < 2 {
        sink.log("[WARN] Используется только 1 cheat-дамп: статистика по стабильности отсутствует.");
    }

    let outcome = panic::catch_unwind(AssertUnwindSafe(|| analyze(&request, &sink, &cancel)));

    match outcome {
        _ if cancel.load(Ordering::Relaxed) => {
            sink.emit(json!({ "type": "finished", "cancelled": true }));
        }
        Ok(Ok(outcome)) => {
            sink.log(&format!("[INFO] Итоговых кандидатов: {}", outcome.survivors.len()));
            sink.emit(result_event(&outcome, DEFAULT_JSON_LIMIT, request.min_hits, started.elapsed()));
            sink.emit(json!({ "type": "finished", "cancelled": false }));
        }
        Ok(Err(EngineError::Cancelled)) => {
            sink.emit(json!({ "type": "finished", "cancelled": true }));
        }
        Ok(Err(error)) => {
            sink.log(&format!("[ERROR] {error}"));
            sink.emit(json!({ "type": "error", "message": error.to_string() }));
        }
        Err(panic) => {
            let detail = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();

            sink.emit(json!({ "type": "error", "message": format!("Движок завершился с ошибкой. {detail}") }));
        }
    }

    let state = app.state::<AppState>();
    let mut active = state.active.lock().unwrap_or_else(|p| p.into_inner());

    if active.as_ref().is_some_and(|flag| Arc::ptr_eq(flag, &cancel)) {
        *active = None;
    }
}

#[tauri::command]
fn cancel_engine(window: WebviewWindow, state: State<'_, AppState>) -> Result<Value, String> {
    assert_trusted(&window)?;
    state.cancel_active();
    Ok(json!({ "ok": true }))
}

#[tauri::command]
async fn export_save(window: WebviewWindow, payload: Value) -> Result<Value, String> {
    assert_trusted(&window)?;

    match export(&window, &payload) {
        Ok(result) => Ok(result),
        Err(error) => Ok(json!({ "ok": false, "error": error })),
    }
}

fn export(window: &WebviewWindow, payload: &Value) -> Result<Value, String> {
    let raw = payload
        .get("items")
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .ok_or("Нет строк для экспорта.")?;

    if raw.len() > MAX_EXPORT_ITEMS {
        return Err("Слишком много строк для экспорта.".to_string());
    }

    let items: Vec<yara::Item> = raw
        .iter()
        .filter_map(|item| {
            let value = item.get("value")?.as_str().filter(|v| !v.is_empty())?;
            let enc = item.get("enc").and_then(Value::as_i64).unwrap_or(i64::from(csd_engine::ENC_ASCII));
            Some(yara::Item { value: value.to_string(), enc })
        })
        .collect();

    let (content, default_name, filter_name, extensions, skipped): (String, String, &str, &[&str], usize) =
        match payload.get("kind").and_then(Value::as_str) {
            Some("yara") => {
                let min_matches = payload.get("minMatches").and_then(Value::as_f64);
                let rule = yara::build_yara_rule(
                    &items,
                    &yara::Options {
                        rule_name: payload.get("ruleName").and_then(Value::as_str),
                        min_matches,
                        ..Default::default()
                    },
                )?;

                let name = format!("{}.yar", rule.rule_name);
                (rule.text, name, "YARA-правило", YARA_EXTENSIONS, rule.skipped)
            }
            Some("txt") => {
                let values: BTreeSet<&str> = items.iter().map(|item| item.value.as_str()).collect();
                let mut text = values.into_iter().collect::<Vec<_>>().join("\n");
                text.push('\n');
                (text, "candidates.txt".to_string(), "Текст", TXT_EXTENSIONS, 0)
            }
            _ => return Err("Неизвестный формат экспорта.".to_string()),
        };

    let target = window
        .dialog()
        .file()
        .set_parent(window)
        .set_title("Сохранить результат")
        .set_file_name(&default_name)
        .add_filter(filter_name, extensions)
        .blocking_save_file();

    let Some(target) = target else {
        return Ok(json!({ "ok": false, "cancelled": true }));
    };

    let path = target.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, content).map_err(|e| format!("Не удалось записать {}: {e}", path.display()))?;

    Ok(json!({ "ok": true, "path": path.to_string_lossy(), "skipped": skipped }))
}

/* ==================================
   ПРИЛОЖЕНИЕ
   ================================== */

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .setup(|app| {
            WebviewWindowBuilder::new(app, MAIN_WINDOW, WebviewUrl::App("index.html".into()))
                .title("Cheat String Diff")
                .inner_size(1240.0, 820.0)
                .min_inner_size(980.0, 640.0)
                .theme(Some(tauri::Theme::Dark))
                // Страница не уходит со своего адреса (ссылки из дампов и т.п.).
                .on_navigation(|url| url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost"))
                .build()?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                window.state::<AppState>().cancel_active();
            }
        })
        .invoke_handler(tauri::generate_handler![engine_info, pick_files, run_engine, cancel_engine, export_save])
        .run(tauri::generate_context!())
        .expect("не удалось запустить окно");
}
