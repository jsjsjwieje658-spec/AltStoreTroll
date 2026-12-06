#!/usr/bin/env python3
"""Syntax-check the DarkSword engine sources on Linux with minimal Darwin shims.

Catches typos/type errors in ds_chain.c (and friends) BEFORE paying a macOS CI
round-trip. Not a substitute for the real SDK build — the shim only stubs the
few mach types the headers reference.
"""
import subprocess
import sys
import tempfile
import os

ENGINE = "AltStore/DarkSword/engine"
SHIM = "/tmp/dsshim"

sources = [os.path.join(ENGINE, f) for f in sys.argv[1:]] or [
    os.path.join(ENGINE, "ds_chain.c"),
]

ok = True
for src in sources:
    cmd = [
        "gcc", "-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "-Werror",
        f"-I{SHIM}", f"-I{ENGINE}", "-DDS_PURE_SYNTAX_CHECK",
        src,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    status = "OK" if r.returncode == 0 else "FAIL"
    if r.returncode != 0:
        ok = False
    print(f"[{status}] {src}")
    if r.returncode != 0:
        print(r.stderr[:4000])

sys.exit(0 if ok else 1)
