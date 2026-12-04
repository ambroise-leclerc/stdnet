#!/usr/bin/env python3
"""Footprint of the embedded spike (#1): the echo server written with senders against the same server
written with callbacks, cross-built for the ATmega328P and the ATmega2560 with the modern-avr GCC 14.2
toolchain (freestanding libstdc++, -Os, no exceptions, no RTTI, no thread-safe statics).

Reports .text, .data and .bss (avr-size), the size of the application object, and a static estimate of
the worst-case stack depth from GCC's call graph (-fcallgraph-info=su). Fails when a build does not
fit the part. Run with avr-g++, avr-size and avr-nm on PATH:
    python3 embedded/tools/footprint.py [--markdown embedded/docs/FOOTPRINT.md]
"""
import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN = ROOT / "examples" / "avr" / "main.cpp"

PARTS = {  # part: (flash, RAM, bytes of a return address)
    "atmega328p": (32 * 1024, 2 * 1024, 2),
    "atmega1284p": (128 * 1024, 16 * 1024, 2),
    "atmega2560": (256 * 1024, 8 * 1024, 3),
    "atmega4809": (48 * 1024, 6 * 1024, 2),
    "avr128da48": (128 * 1024, 16 * 1024, 2),
}
VARIANTS = {"senders": "ECHO_SENDERS", "callbacks": "ECHO_CALLBACKS"}
# The profile's other examples (#3), sized by the same build; they have no callback twin.
EXAMPLES = {"http status page": "HTTP_STATUS", "http client with DNS": "HTTP_CLIENT"}
BUFFER_BYTES = 2 * 64  # two connections, 64 bytes each, in both echo versions
FLAGS = ["-std=c++23", "-Os", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics", "-ffunction-sections",
         "-fdata-sections", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-Wl,--gc-sections", "-fstack-usage",
         "-fcallgraph-info=su"]


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(f"failed: {' '.join(cmd[:4])}")
    return r.stdout


def stack_depth(ci, return_address):
    """Worst-case stack of main, from the call graph. A call through a pointer (the context's poll
    calls ready and complete of the operation in front of it) is taken to reach every ready and
    complete of the program, and the callback version's data handler."""
    text = ci.read_text()
    use, label = {}, {}
    for m in re.finditer(r'node: \{ title: "([^"]*)" label: "((?:[^"\\]|\\.)*)"', text):
        title, lab = m.group(1), m.group(2)
        label[title] = lab
        b = re.search(r"(\d+) bytes \(static\)", lab)
        use[title] = int(b.group(1)) if b else 0
    edges = {}
    for m in re.finditer(r'edge: \{ sourcename: "([^"]*)" targetname: "([^"]*)"', text):
        edges.setdefault(m.group(1), set()).add(m.group(2))
    indirect = [t for t, lab in label.items() if re.search(r"::(ready|complete|echo)\(", lab)]
    memo = {}

    def depth(f, stack=()):
        if f in memo:
            return memo[f]
        if f in stack:
            return 0
        callees = []
        for c in edges.get(f, ()):
            if c in use:
                callees.append(depth(c, stack + (f,)))
            else:  # external or indirect
                callees.append(max((depth(t, stack + (f,)) for t in indirect if t != f), default=0)
                               if "indirect" in c else 0)
        d = use.get(f, 0) + return_address + max(callees, default=0)
        memo[f] = d
        return d

    main = next(t for t, lab in label.items() if lab.startswith("int main()"))
    return depth(main)


def build(mcu, macro, tmp, ra):
    elf = tmp / f"{macro}-{mcu}.elf"
    run(["avr-g++", f"-mmcu={mcu}", "-DF_CPU=16000000UL", f"-D{macro}", *FLAGS,
         f"-I{ROOT / 'include'}", str(MAIN), "-o", str(elf)], cwd=tmp)
    text, data, bss = (int(x) for x in run(["avr-size", str(elf)]).splitlines()[1].split()[:3])
    app = 0
    for line in run(["avr-nm", "-S", "--size-sort", str(elf)]).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[3].endswith("3app"):  # main()'s static `app`
            app = int(parts[1], 16)
    ci = next(tmp.glob(f"{elf.name}-*.ci"))
    return text + data, data + bss, bss, app, stack_depth(ci, ra)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown", help="write the report there")
    args = ap.parse_args()
    rows, failed = [], False
    with tempfile.TemporaryDirectory() as t:
        tmp = pathlib.Path(t)
        for mcu, (flash, ram, ra) in PARTS.items():
            for name, macro in {**VARIANTS, **EXAMPLES}.items():
                f, m, bss, app, stack = build(mcu, macro, tmp, ra)
                fits = f <= flash and m + stack <= ram
                failed |= not fits
                rows.append((mcu, name, f, bss, bss - BUFFER_BYTES if name in VARIANTS else bss, app, stack, flash, ram, fits))

    out = ["| Part | Version | Flash (.text + .data) | RAM (.bss) | RAM without the buffers (echo: 2 x 64 B) | Application object | Stack (worst case) |",
           "|---|---|---|---|---|---|---|"]
    for mcu, name, f, bss, nobuf, app, stack, flash, ram, fits in rows:
        out.append(f"| {mcu} | {name} | {f} B ({100 * f / flash:.1f}%) | {bss} B ({100 * bss / ram:.1f}%) | {nobuf} B | "
                   f"{app} B | {stack} B{'' if fits else '  **DOES NOT FIT**'} |")
    for mcu in PARTS:
        s = next(r for r in rows if r[0] == mcu and r[1] == "senders")
        c = next(r for r in rows if r[0] == mcu and r[1] == "callbacks")
        out.append(f"\n{mcu}: senders cost {s[2] - c[2]:+d} B of flash ({s[2] / c[2]:.2f}x), "
                   f"{s[4] - c[4]:+d} B of RAM beyond the buffers, {s[6] - c[6]:+d} B of stack.")
    report = "\n".join(out)
    print(report)
    if args.markdown:
        pathlib.Path(args.markdown).write_text(report + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
