//! Генерация YARA-правила из списка найденных строк.
//!
//! Строки приходят из движка только в диапазоне printable ASCII
//! (0x20-0x7e), но это проверяется и здесь: файл правила должен быть
//! валидным при любых входных данных.

use csd_engine::{ENC_ASCII, ENC_UTF16};

/// Слова, которые YARA не разрешает использовать как имя правила.
const RESERVED: &[&str] = &[
    "all", "and", "any", "ascii", "at", "base64", "base64wide", "condition", "contains", "endswith",
    "entrypoint", "false", "filesize", "for", "fullword", "global", "import", "in", "include", "int8",
    "int16", "int32", "matches", "meta", "nocase", "not", "of", "or", "private", "rule", "startswith",
    "strings", "them", "true", "uint8", "uint16", "uint32", "wide", "xor",
];

const DEFAULT_DESCRIPTION: &str = "Candidate strings from differential dump analysis";

/// Строка для правила и маска её кодировок.
#[derive(Debug, Clone)]
pub struct Item {
    pub value: String,
    pub enc: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Options<'a> {
    pub rule_name: Option<&'a str>,
    pub min_matches: Option<f64>,
    pub description: Option<&'a str>,
    pub date: Option<&'a str>,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(test), allow(dead_code))] // count и min_matches нужны тестам
pub struct Rule {
    pub text: String,
    pub count: usize,
    pub skipped: usize,
    pub rule_name: String,
    pub min_matches: usize,
}

pub fn sanitize_rule_name(name: Option<&str>) -> String {
    let mut result = String::new();

    for ch in name.unwrap_or("").trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            result.push(ch);
        } else {
            // Как в JavaScript: символ вне BMP - это два «символа».
            for _ in 0..ch.len_utf16() {
                result.push('_');
            }
        }
    }

    result.truncate(64);

    if result.is_empty() {
        result = "cheat_strings".to_string();
    }

    if !result.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        result = format!("r_{result}");
    }

    if RESERVED.contains(&result.to_ascii_lowercase().as_str()) {
        result.push_str("_rule");
    }

    result
}

pub fn escape_yara_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn modifiers_for(enc: i64) -> &'static str {
    let ascii = enc & i64::from(ENC_ASCII) != 0;
    let wide = enc & i64::from(ENC_UTF16) != 0;

    match (ascii, wide) {
        (true, true) => "ascii wide",
        (false, true) => "wide",
        _ => "ascii",
    }
}

fn is_printable_ascii(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub fn build_yara_rule(items: &[Item], options: &Options) -> Result<Rule, String> {
    let mut seen = std::collections::HashSet::new();
    let mut usable: Vec<&Item> = Vec::new();
    let mut skipped = 0usize;

    for item in items {
        if !is_printable_ascii(&item.value) || !seen.insert(item.value.as_str()) {
            skipped += 1;
            continue;
        }

        usable.push(item);
    }

    if usable.is_empty() {
        return Err("Нет строк, подходящих для YARA-правила.".to_string());
    }

    let rule_name = sanitize_rule_name(options.rule_name);

    let requested = options.min_matches.map(f64::trunc).filter(|n| n.is_finite()).unwrap_or(1.0);
    let min_matches = (requested.max(1.0).min(usable.len() as f64)) as usize;

    let description: String = options
        .description
        .filter(|d| !d.is_empty())
        .unwrap_or(DEFAULT_DESCRIPTION)
        .split(['\r', '\n'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect();

    // Локальная дата: по UTC ночью в Европе получился бы вчерашний день.
    let date = options
        .date
        .map(str::to_string)
        .unwrap_or_else(|| chrono::Local::now().format("%Y-%m-%d").to_string());

    let pad = usable.len().to_string().len();

    let mut lines = vec![
        format!("rule {rule_name}"),
        "{".to_string(),
        "    meta:".to_string(),
        format!("        description = \"{}\"", escape_yara_string(&description)),
        format!("        generated = \"{date}\""),
        "    strings:".to_string(),
    ];

    for (index, item) in usable.iter().enumerate() {
        lines.push(format!(
            "        $s{:0pad$} = \"{}\" {}",
            index + 1,
            escape_yara_string(&item.value),
            modifiers_for(item.enc),
        ));
    }

    lines.push("    condition:".to_string());
    lines.push(format!("        {min_matches} of them"));
    lines.push("}".to_string());

    Ok(Rule {
        text: format!("{}\n", lines.join("\n")),
        count: usable.len(),
        skipped,
        rule_name,
        min_matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(value: &str, enc: i64) -> Item {
        Item { value: value.to_string(), enc }
    }

    #[test]
    fn builds_rule() {
        let items: Vec<Item> = vec![
            item("ab\"c\\d", 1),
            item("wide_one", 2),
            item("both", 3),
            item("both", 3),
            item("кириллица", 1),
        ]
        .into_iter()
        .chain((0..7).map(|i| item(&format!("extra{i}"), 1)))
        .collect();

        let rule = build_yara_rule(
            &items,
            &Options { rule_name: Some("my rule"), min_matches: Some(3.9), date: Some("2026-01-02"), ..Default::default() },
        )
        .unwrap();

        assert_eq!(rule.rule_name, "my_rule");
        assert_eq!(rule.count, 10);
        assert_eq!(rule.skipped, 2);
        assert_eq!(rule.min_matches, 3);
        assert!(rule.text.starts_with("rule my_rule\n{\n    meta:\n"));
        assert!(rule.text.contains("        generated = \"2026-01-02\"\n"));
        assert!(rule.text.contains("        $s01 = \"ab\\\"c\\\\d\" ascii\n"));
        assert!(rule.text.contains("        $s02 = \"wide_one\" wide\n"));
        assert!(rule.text.contains("        $s03 = \"both\" ascii wide\n"));
        assert!(rule.text.contains("        $s10 = \"extra6\" ascii\n"));
        assert!(rule.text.ends_with("    condition:\n        3 of them\n}\n"));
    }

    #[test]
    fn rule_names() {
        assert_eq!(sanitize_rule_name(None), "cheat_strings");
        assert_eq!(sanitize_rule_name(Some("  ")), "cheat_strings");
        assert_eq!(sanitize_rule_name(Some("9lives")), "r_9lives");
        assert_eq!(sanitize_rule_name(Some("Rule")), "Rule_rule");
        assert_eq!(sanitize_rule_name(Some("a-b.c")), "a_b_c");
        assert_eq!(sanitize_rule_name(Some(&"x".repeat(80))).len(), 64);
    }

    #[test]
    fn min_matches_is_clamped() {
        let items = vec![item("one_1", 1), item("two_2", 1)];
        let build = |n: Option<f64>| build_yara_rule(&items, &Options { min_matches: n, ..Default::default() }).unwrap().min_matches;

        assert_eq!(build(None), 1);
        assert_eq!(build(Some(f64::NAN)), 1);
        assert_eq!(build(Some(-5.0)), 1);
        assert_eq!(build(Some(99.0)), 2);
        assert!(build_yara_rule(&[item("кот", 1)], &Options::default()).is_err());
    }
}
