//! Проверка запроса из окна до запуска движка.
//!
//! Окно присылает JSON. Ему не доверяем: пути должны быть абсолютными и
//! указывать на непустые файлы, числа - быть в допустимых пределах.
//! Правила и тексты ошибок те же, что в `lib/engine.js` Electron-версии.

use std::path::Path;

use csd_engine::{dedup_paths, Params, Request};
use serde_json::Value;

/// Как `Number(value)` в JavaScript для того, что может прийти из окна.
fn js_number(value: Option<&Value>) -> f64 {
    match value {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            let s = s.trim();

            if s.is_empty() {
                0.0
            } else {
                s.parse().unwrap_or(f64::NAN)
            }
        }
        Some(_) => f64::NAN,
    }
}

/// Пусто: null, нет поля или пустая строка.
fn is_blank(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

fn show(number: f64) -> String {
    if number.fract() == 0.0 && number.abs() < 1e15 {
        format!("{}", number as i64)
    } else {
        format!("{number}")
    }
}

fn check_number(value: Option<&Value>, label: &str, min: f64, max: f64, integer: bool) -> Result<f64, String> {
    let number = js_number(value);

    if !number.is_finite() || number < min || number > max {
        return Err(format!("{label}: допустимо от {} до {}.", show(min), show(max)));
    }

    if integer && number.fract() != 0.0 {
        return Err(format!("{label}: нужно целое число."));
    }

    Ok(number)
}

fn check_files(value: Option<&Value>, label: &str, min_count: usize) -> Result<Vec<String>, String> {
    let too_few = || format!("{label}: нужно минимум {min_count} файл(а).");
    let list = value.and_then(Value::as_array).ok_or_else(|| too_few())?;

    if list.len() < min_count {
        return Err(too_few());
    }

    let mut paths = Vec::with_capacity(list.len());

    for item in list {
        match item.as_str() {
            Some(path) if Path::new(path).is_absolute() => paths.push(path.to_string()),
            _ => return Err(format!("{label}: путь должен быть абсолютным.")),
        }
    }

    let unique = dedup_paths(&paths);

    for file in &unique {
        let meta = std::fs::metadata(file).map_err(|_| format!("{label}: файл не найден: {file}"))?;

        if !meta.is_file() {
            return Err(format!("{label}: это не файл: {file}"));
        }

        if meta.len() == 0 {
            return Err(format!("{label}: файл пустой: {file}"));
        }
    }

    Ok(unique)
}

/// Проверяет запрос и превращает его в задание для движка.
pub fn validate_request(request: &Value) -> Result<Request, String> {
    let request = request.as_object().ok_or("Некорректный запрос.")?;

    let clean = check_files(request.get("clean"), "Clean-дампы", 2)?;
    let cheat = check_files(request.get("cheat"), "Cheat-дампы", 1)?;

    if let Some(overlap) = clean.iter().find(|file| cheat.contains(file)) {
        return Err(format!("Один и тот же файл указан и как clean, и как cheat: {overlap}"));
    }

    let params = Params {
        min_len: check_number(request.get("minLen"), "Минимальная длина", 1.0, 256.0, true)? as usize,
        min_entropy: check_number(request.get("minEntropy"), "Минимальная энтропия", 0.0, 8.0, false)?,
        max_vowel: check_number(request.get("maxVowel"), "Максимальная доля гласных", 0.0, 1.0, false)?,
        min_unique: check_number(request.get("minUnique"), "Минимум уникальных символов", 1.0, 64.0, true)? as usize,
    };

    let jobs = if is_blank(request.get("jobs")) {
        None
    } else {
        Some(check_number(request.get("jobs"), "Число потоков", 1.0, 32.0, true)? as usize)
    };

    // Пусто: строка должна быть во всех cheat-дампах.
    let min_hits = if is_blank(request.get("minHits")) {
        cheat.len()
    } else {
        check_number(request.get("minHits"), "Минимум cheat-дампов", 1.0, cheat.len() as f64, true)? as usize
    };

    Ok(Request {
        clean,
        cheat,
        params,
        min_hits,
        jobs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn files() -> (tempfile::TempDir, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = (0..3)
            .map(|i| {
                let path = dir.path().join(format!("{i}.dmp"));
                std::fs::write(&path, b"data").unwrap();
                path.to_string_lossy().into_owned()
            })
            .collect();
        (dir, paths)
    }

    fn base(paths: &[String]) -> Value {
        json!({
            "clean": [paths[0], paths[1]],
            "cheat": [paths[2]],
            "minLen": 8, "minEntropy": 2.6, "maxVowel": 0.3, "minUnique": 4, "minHits": null,
        })
    }

    #[test]
    fn accepts_valid_request() {
        let (_dir, paths) = files();
        let request = validate_request(&base(&paths)).unwrap();
        assert_eq!(request.clean.len(), 2);
        assert_eq!(request.min_hits, 1);
        assert_eq!(request.params, Params::default());
        assert_eq!(request.jobs, None);
    }

    #[test]
    fn rejects_bad_input() {
        let (_dir, paths) = files();

        let mut r = base(&paths);
        r["clean"] = json!([paths[0]]);
        assert!(validate_request(&r).unwrap_err().contains("минимум 2"));

        let mut r = base(&paths);
        r["cheat"] = json!([paths[0]]);
        assert!(validate_request(&r).unwrap_err().contains("и как clean, и как cheat"));

        let mut r = base(&paths);
        r["cheat"] = json!(["relative.dmp"]);
        assert!(validate_request(&r).unwrap_err().contains("абсолютным"));

        let mut r = base(&paths);
        r["minLen"] = json!(8.5);
        assert!(validate_request(&r).unwrap_err().contains("целое"));

        let mut r = base(&paths);
        r["maxVowel"] = json!(2);
        assert_eq!(validate_request(&r).unwrap_err(), "Максимальная доля гласных: допустимо от 0 до 1.");

        let mut r = base(&paths);
        r["minHits"] = json!(2);
        assert!(validate_request(&r).unwrap_err().contains("от 1 до 1"));

        assert_eq!(validate_request(&json!([1])).unwrap_err(), "Некорректный запрос.");
    }
}
