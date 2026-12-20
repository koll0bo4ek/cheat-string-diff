#!/usr/bin/env python3
"""
Сверка Rust-движка с Python-оригиналом на случайных дампах.

    python tests/compare_with_python.py ^
        --python-engine ..\\cheat-string-diff-gui\\engine\\cheat_string_diff.py ^
        --rust-engine target\\release\\cheat_string_diff.exe

Для каждого набора параметров запускает оба движка и сравнивает:
  - список строк (режим -o файл);
  - JSON-результат (строки, кодировки, попадания, энтропия, счётчики).
Только стандартная библиотека.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!#$%&*+-=?@^_~/\\.:; "
)


def random_token(rng: random.Random) -> str:
    kind = rng.random()
    length = rng.randint(4, 24)

    if kind < 0.1:
        return "C:\\" + "".join(rng.choice(ALPHABET) for _ in range(length))
    if kind < 0.2:
        return "".join(rng.choice("aeiou bcd") for _ in range(length))
    if kind < 0.25:
        return rng.choice(["ab", "xyz", "1234"]) * rng.randint(3, 6)

    return "".join(rng.choice(ALPHABET) for _ in range(length))


def make_dump(rng: random.Random, tokens: list[str], keep: float, size: int) -> bytes:
    out = bytearray()

    while len(out) < size:
        token = rng.choice(tokens)

        if rng.random() < keep:
            raw = token.encode("ascii")
            out += raw if rng.random() < 0.7 else bytes(b for ch in raw for b in (ch, 0))

        # Разные разделители, в том числе сдвиги UTF-16 на нечётные адреса.
        out += bytes(rng.choice([0x00, 0xFF, 0x01, 0x80, 0x00]) for _ in range(rng.randint(1, 5)))

    return bytes(out)


def run(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, timeout=600)


def json_result(stdout: bytes) -> dict:
    for line in stdout.decode("utf-8").splitlines():
        event = json.loads(line)
        if event.get("type") == "result":
            return event
    raise AssertionError("нет события result")


def normalize(result: dict) -> dict:
    return {
        "items": [(i["s"], i["e"], i["h"], round(i["n"], 3)) for i in result["items"]],
        "total": result["total"],
        "truncated": result["truncated"],
        "clean_counts": result["clean_counts"],
        "cheat_counts": result["cheat_counts"],
        "min_cheat_hits": result["min_cheat_hits"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--python-engine", required=True)
    parser.add_argument("--rust-engine", required=True)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--size", type=int, default=400_000, help="размер дампа в байтах")
    args = parser.parse_args()

    failures = 0

    with tempfile.TemporaryDirectory(prefix="csd-cmp-") as tmp:
        tmpdir = Path(tmp)

        for round_index in range(args.rounds):
            rng = random.Random(1000 + round_index)
            tokens = [random_token(rng) for _ in range(600)]

            clean = []
            cheat = []

            for i in range(rng.randint(2, 3)):
                path = tmpdir / f"r{round_index}_clean{i}.dmp"
                path.write_bytes(make_dump(rng, tokens, 0.35, args.size + rng.randint(0, 999)))
                clean.append(str(path))

            for i in range(rng.randint(1, 3)):
                path = tmpdir / f"r{round_index}_cheat{i}.dmp"
                path.write_bytes(make_dump(rng, tokens, 0.9, args.size + rng.randint(0, 999)))
                cheat.append(str(path))

            variants = [[], ["--min-cheat-hits", "1"], ["--min-len", "5", "--min-entropy", "2.0"]]

            for extra in variants:
                common = ["--clean", *clean, "--cheat", *cheat, *extra]
                label = f"раунд {round_index}, {' '.join(extra) or 'по умолчанию'}"

                py_txt = tmpdir / "py.txt"
                rs_txt = tmpdir / "rs.txt"

                py = run([args.python, args.python_engine, *common, "--jobs", "1", "-o", str(py_txt)])
                rs = run([args.rust_engine, *common, "-o", str(rs_txt)])

                if py.returncode != 0 or rs.returncode != 0:
                    print(f"[FAIL] {label}: коды {py.returncode} / {rs.returncode}")
                    print(py.stderr.decode("utf-8", "replace")[-500:])
                    print(rs.stderr.decode("utf-8", "replace")[-500:])
                    failures += 1
                    continue

                same_txt = py_txt.read_bytes() == rs_txt.read_bytes()

                py_json = normalize(json_result(run([args.python, args.python_engine, *common, "--jobs", "1", "--json"]).stdout))
                rs_json = normalize(json_result(run([args.rust_engine, *common, "--json"]).stdout))
                same_json = py_json == rs_json

                count = len(py_txt.read_text().splitlines())

                if same_txt and same_json:
                    print(f"[ OK ] {label}: {count} строк")
                else:
                    failures += 1
                    print(f"[FAIL] {label}: txt {'совпал' if same_txt else 'РАЗНЫЙ'}, json {'совпал' if same_json else 'РАЗНЫЙ'}")

                    py_set = set(py_txt.read_text().splitlines())
                    rs_set = set(rs_txt.read_text().splitlines())
                    print("  только в Python:", sorted(py_set - rs_set)[:10])
                    print("  только в Rust:  ", sorted(rs_set - py_set)[:10])

    print("Готово: расхождений нет." if failures == 0 else f"Расхождений: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
