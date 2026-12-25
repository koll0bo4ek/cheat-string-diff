# Cheat String Diff (Rust)

> Версия на Electron и Python находится в ветке [`main`](https://github.com/koll0bo4ek/cheat-string-diff/tree/main).

Версия Cheat String Diff на Rust. Сравнивает дампы памяти Minecraft с читом и без него
и оставляет «упакованные» строки, которые есть только в cheat-дампах.
Из найденного одной кнопкой собирается YARA-правило.

Python и Node.js больше не нужны: движок, окно, проверка ввода, YARA и запись файлов
написаны на Rust. Интерфейс остался прежним (HTML/CSS/JS), его показывает встроенный
в Windows WebView2 через [Tauri](https://tauri.app).

## Как это устроено

| Часть | Что делает | Было |
|---|---|---|
| `engine/` | Движок: чтение дампов, фильтр, вычитание clean-строк. Библиотека и консольная программа `cheat_string_diff` | `engine/cheat_string_diff.py` |
| `app/src/main.rs` | Окно, команды для интерфейса, запуск движка в отдельном потоке, отмена, сохранение файлов | `main.js`, `preload.js` |
| `app/src/validate.rs` | Проверка путей и чисел до запуска | `lib/engine.js` |
| `app/src/yara.rs` | Сборка `.yar` из выбранных строк | `lib/yara.js` |
| `ui/` | Интерфейс. Изменён только мост к системе в начале `app.js` и перетаскивание файлов | `renderer/` |

Движок работает в том же процессе, что и окно: события прогресса приходят в интерфейс
напрямую, без JSON через stdout. Отмена - флаг, который движок проверяет на ходу.

## Что не изменилось

- Правила фильтрации, параметры и итоговый список строк те же, что у Python-версии
  (это проверяет `tests/compare_with_python.py`).
- По умолчанию полностью разбирается один cheat-дамп (самый маленький), в остальных
  ищутся только уже найденные кандидаты.
- Файлы режутся на куски только по байтам, через которые не проходит ни одна строка,
  и обрабатываются параллельно. Вместо процессов теперь потоки (`--jobs`, по умолчанию
  по числу ядер, не больше 8).
- Нечитаемый или пустой дамп останавливает анализ с ошибкой.

## Что нужно для сборки (Windows)

1. Rust: https://rustup.rs (установщик `rustup-init.exe`, вариант по умолчанию).
2. Microsoft C++ Build Tools: https://visualstudio.microsoft.com/visual-cpp-build-tools/
   (рабочая нагрузка «Разработка классических приложений на C++»). Rust на Windows
   пользуется её компоновщиком.
3. Windows SDK. Если места на диске мало, достаточно одного компонента «Desktop C++ x64»
   (заметно меньше полного SDK): установщик `winsdksetup.exe /features OptionId.DesktopCPPx64`.
   Полный SDK из Build Tools требует несколько гигабайт свободного места на C:.
4. WebView2 уже есть в Windows 10/11.

Сборка окна в release занимает около 8 минут и 1-1,5 ГБ в папке `target`.

## Запуск

Из папки `cheat-string-diff-rs`:

```
cargo run --release -p cheat-string-diff
```

Первая сборка занимает несколько минут (скачиваются и собираются зависимости), дальше быстро.
Готовый файл: `target\release\cheat-string-diff.exe`, его можно запускать напрямую.

Установщик (`.exe` NSIS) собирает Tauri CLI:

```
cargo install tauri-cli --version "^2"
cd app
cargo tauri build
```

## Консольный движок

```
cargo build --release -p csd-engine
target\release\cheat_string_diff.exe --clean c1.dmp c2.dmp --cheat h1.dmp h2.dmp -o candidates.txt
```

Флаги те же, что у Python-скрипта: `--min-len`, `--min-entropy`, `--max-vowel-ratio`,
`--min-unique`, `--min-cheat-hits`, `--jobs`, `--json`, `--limit`, `-o`.

## Проверки

```
cargo test -p csd-engine                 # фильтр, извлечение строк, куски, анализ, отмена
cargo test -p cheat-string-diff          # проверка запроса и YARA

# сверка с Python-оригиналом на случайных дампах (нужен Python 3.8+)
cargo build --release -p csd-engine
python tests\compare_with_python.py --python-engine ..\cheat-string-diff-gui\engine\cheat_string_diff.py --rust-engine target\release\cheat_string_diff.exe
```

## Безопасность

Строки из дампов недоверенные: чит может положить в память что угодно. Поэтому:

- у страницы нет доступа к файлам и процессам, только к пяти командам из `main.rs`;
  файлы открывает и пишет только Rust-сторона, через системные диалоги;
- строки выводятся только через `textContent`, никогда через `innerHTML`;
- политика CSP (в `app/tauri.conf.json`) запрещает встроенные скрипты и внешние ресурсы,
  страница не может уйти со своего адреса;
- пути и числа из окна проверяются до запуска движка.

## Известные ограничения

- Дампы отображаются в память (`mmap`). Если другой процесс урежет файл во время анализа,
  программа может упасть.
- Результат в окне ограничен 100000 строк (лучшие первыми); сколько всего найдено, видно в сводке.
