#!/usr/bin/env python3
"""Cross-build the AVR examples of the embedded profile and report their footprint (#8).

Every tests/embedded/avr/*.cpp is built for each part with the modern-avr GCC 14.2 toolchain
(freestanding libstdc++, C++23, no exceptions, no RTTI), sized with avr-size, and compared with the
part's flash and RAM: the script fails when an example does not fit. Run with avr-g++ and avr-size
on PATH:  python3 tests/embedded/avr/run.py [--markdown report.md]
"""
import argparse
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent

# part: (flash bytes, RAM bytes, F_CPU)
PARTS = {
    "atmega328p": (32 * 1024, 2 * 1024, 16_000_000),
    "atmega1284p": (128 * 1024, 16 * 1024, 16_000_000),
    "atmega2560": (256 * 1024, 8 * 1024, 16_000_000),
    "atmega4809": (48 * 1024, 6 * 1024, 16_000_000),
    "avr128da48": (128 * 1024, 16 * 1024, 16_000_000),
}

FLAGS = ["-std=c++23", "-Os", "-fno-exceptions", "-fno-rtti", "-ffunction-sections", "-fdata-sections",
         "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wl,--gc-sections"]


def size(elf):
    out = subprocess.run(["avr-size", str(elf)], check=True, capture_output=True, text=True).stdout
    text, data, bss = (int(x) for x in out.splitlines()[1].split()[:3])
    return text + data, data + bss  # flash, RAM


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown", help="write the report as a Markdown table")
    ap.add_argument("--stack-reserve", type=int, default=256,
                    help="RAM bytes left for the stack, added to .data and .bss when checking the fit")
    args = ap.parse_args()

    rows, failed = [], False
    with tempfile.TemporaryDirectory() as tmp:
        for src in sorted(HERE.glob("*.cpp")):
            for mcu, (flash, ram, f_cpu) in PARTS.items():
                elf = pathlib.Path(tmp) / f"{src.stem}-{mcu}.elf"
                cmd = ["avr-g++", f"-mmcu={mcu}", f"-DF_CPU={f_cpu}UL", *FLAGS, str(src), "-o", str(elf)]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    sys.stderr.write(r.stdout + r.stderr)
                    rows.append((src.stem, mcu, "build failed", "", "FAIL"))
                    failed = True
                    continue
                f, m = size(elf)
                fits = f <= flash and m + args.stack_reserve <= ram
                failed |= not fits
                rows.append((src.stem, mcu, f"{f} / {flash} B ({100 * f / flash:.1f}%)",
                             f"{m} / {ram} B ({100 * m / ram:.1f}%)", "ok" if fits else "TOO BIG"))

    lines = ["| Example | Part | Flash | RAM (.data + .bss) | |", "|---|---|---|---|---|"]
    lines += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows]
    report = "\n".join(lines)
    print(report)
    if args.markdown:
        pathlib.Path(args.markdown).write_text(report + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
