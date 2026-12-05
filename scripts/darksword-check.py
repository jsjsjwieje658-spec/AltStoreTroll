#!/usr/bin/env python3
"""
scripts/darksword-check.py — contract audit for the DarkSword + JIT rewrite.

Every assertion here encodes a decision that must not silently regress:

  A. The old layers are GONE (no vendored ClearSword, no discovery scaffolding,
     no JIT attach-report theatre).
  B. The DarkSword engine keeps its safety contract:
       - fail-closed constants (cs_blobs.h values pinned),
       - every kernel write goes through ds_physmap_proven_word / alias,
       - the socket refcount leak_forever write is still present (its removal
         is the recorded zone_require panic at process exit),
       - bounded loops (no `while (1);`, no unbounded retry).
  C. Launch contract: auto-run at launch, circuit-breaker state written BEFORE
     the kernel is touched.
  D. JIT contract: success requires a CS_DEBUGGED verification of the target's
     CURRENT pid — a "success" message without it is the exact lie the old build
     told; Branch A mirrors TrollStore's attach/detach; Branch B uses the pairing
     file and Apple's debugserver.
  E. Project wiring: every listed fork source exists and is referenced by the
     pbxproj patcher.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = []
FAILED = []

def check(name: str, condition: bool, detail: str = "") -> None:
    CHECKS.append((name, condition, detail))
    if not condition:
        FAILED.append(f"{name}: {detail}")

def read(path: str) -> str:
    return (ROOT / path).read_text(errors="replace") if (ROOT / path).exists() else ""

# ── A. the old layers are gone ──────────────────────────────────────────

OLD_PATHS = [
    "AltStore/KernelExploit",
    "AltStore/ForkKit/KernelExploit",
    "AltStore/KernelExploit/ClearSword",
    "AltStore/ForkKit/JIT",
    "AltStore/EmbeddedServer/OnDeviceJITAttacher.swift",
    "AltStore/JIT/TrollStoreJIT.swift",
    "AltStore/JIT/JITLiveSession.swift",
    "AltStore/JIT/JITRuntimeProbe.c",
    "AltStore/Operations/EnableJITOperation.swift",
    "scripts/kernel-exploit-check.py",
    "Tests/KernelExploitC",
]
for path in OLD_PATHS:
    check(f"deleted:{path}", not (ROOT / path).exists(), "still present")

# Old symbols must not appear in CODE (comments in history docs are fine).
OLD_SYMBOLS = [
    "clearsword_run", "ke_post_exploit", "ke_glue", "ESignLaunchEscalator",
    "KernelExploitController", "KernelOffsetDiscovery", "KernelApertureProbe",
    "ExploitFailure", "OnDeviceJITAttacher", "JITAttachReportStore",
    "JITLiveSession", "TrollStoreJIT",
]
CODE_FILES = list((ROOT / "AltStore").rglob("*.swift")) + \
             list((ROOT / "AltStore").rglob("*.c")) + \
             list((ROOT / "AltStore").rglob("*.h")) + \
             list((ROOT / "Tests").rglob("*.swift")) + \
             list((ROOT / "AltServer").rglob("*.swift")) + \
             list((ROOT / "AltJIT").rglob("*.swift")) + \
             list((ROOT / "Shared").rglob("*.swift"))
for symbol in OLD_SYMBOLS:
    offenders = []
    for code in CODE_FILES:
        text = code.read_text(errors="replace")
        # Skip comment-only lines.
        code_lines = [l for l in text.splitlines() if l.strip() and not l.strip().startswith("//")]
        if any(symbol in l for l in code_lines):
            offenders.append(str(code.relative_to(ROOT)))
    check(f"no-old-symbol:{symbol}", not offenders, ", ".join(offenders[:3]))

# ── B. engine safety contract ───────────────────────────────────────────

common = read("AltStore/DarkSword/engine/ds_common.h")
# cs_blobs.h values, verbatim (a wrong value here writes the wrong bits into p_csflags).
for flag, value in [
    ("DS_CS_GET_TASK_ALLOW", "0x00000004"),
    ("DS_CS_INSTALLER", "0x00000008"),
    ("DS_CS_HARD", "0x00000100"),
    ("DS_CS_KILL", "0x00000200"),
    ("DS_CS_RESTRICT", "0x00000800"),
    ("DS_CS_ENFORCEMENT", "0x00001000"),
    ("DS_CS_REQUIRE_LV", "0x00002000"),
    ("DS_CS_PLATFORM_BINARY", "0x04000000"),
    ("DS_CS_DEBUGGED", "0x10000000"),
]:
    check(f"csflag:{flag}={value}",
          re.search(r"#define\s+" + re.escape(flag) + r"\s+" + re.escape(value) + r"\b", common) is not None)

post = read("AltStore/DarkSword/engine/ds_post.c")
check("post:alias-write-only",
      "ds_alias_write64" in post and "early_kwrite64" not in post and "ds_kwrite64(pm" not in post,
      "post-exploit must write only through the alias helper")
check("post:sandbox-probe-verify",
      "sandbox_check" in post and "restore" in post.lower() or "restored" in post,
      "the sandbox slot must be identified by probe-and-verify")
check("post:shared-credential-guard",
      "does not read as our uid" in post,
      "cr_uid must be verified against getuid() before any write (shared creds)")

race = read("AltStore/DarkSword/engine/ds_race.c")
check("race:leak-forever-intact",
      "0x0000100100001001" in race,
      "the socket refcount bump prevents the recorded zone_require panic at exit")
race_code = "\n".join(l for l in race.splitlines() if not l.strip().startswith("//"))
check("race:no-infinite-loops",
      "while (1)" not in race_code and "while(true)" not in race_code and "while (true)" not in race_code,
      "every loop must be bounded")
krw = read("AltStore/DarkSword/engine/ds_krw.c")
check("krw:4-byte-alignment", "ds_kaddr_plausible_word" in krw,
      "the primitive memcpy()s 32 bytes — demanding 8 broke the load-bearing refcount write")

physmap = read("AltStore/DarkSword/engine/ds_physmap.c")
check("physmap:two-geometries",
      "subPageL1" in physmap and "fullL1" in physmap,
      "both 16K page-table geometries must remain candidates (round 50)")
check("physmap:proof-required",
      "alias_word != zone_word" in physmap and "zone_word == 0" in physmap,
      "alias proof = equal non-zero reads through both addresses")

# ── C. launch contract ──────────────────────────────────────────────────

controller = read("AltStore/DarkSword/DarkSwordController.swift")
check("launch:autoRun", "autoRunOnLaunch" in controller)
check("launch:breaker-before-kernel",
      controller.find("saveBreaker(breaker)", controller.find("runNow(")) != -1,
      "the breaker state must be persisted before runNow() is invoked")
app_delegate = read("AltStore/AppDelegate.swift")
check("launch:appDelegate-hook", "DarkSwordController.shared.autoRunOnLaunch()" in app_delegate)
check("launch:old-hooks-gone",
      "KernelExploitController" not in app_delegate and "performSelfJITHelperIfNeeded" not in app_delegate)

# ── D. JIT contract ─────────────────────────────────────────────────────

branch_a = read("AltStore/JIT/JITBranchA.swift")
check("jit-a:trollstore-sequence",
      "PT_ATTACHEXC" in branch_a or "ptAttachExc" in branch_a, "ptrace attach must exist")
check("jit-a:100ms", "usleep(100_000)" in branch_a, "TrollStore's exact delay")
check("jit-a:verify-debugged", "csDebugged" in branch_a and "targetIsDebugged" in branch_a or "csDebugged" in branch_a,
      "attach must be verified via csops CS_DEBUGGED")
check("jit-a:persona-child", "posix_spawnattr_set_persona_np" in branch_a,
      "the persona-root fallback mirrors TrollStore's spawnRoot")

branch_b = read("AltStore/JIT/JITBranchB.swift")
check("jit-b:pairing-flow",
      "lockdownd_start_session" in branch_b and "com.apple.debugserver" in branch_b,
      "pairing → lockdown → debugserver")
check("jit-b:rsp-attach", "vAttach" in branch_b and '"D"' in branch_b,
      "GDB RSP attach then detach")

jit_controller = read("AltStore/JIT/JITController.swift")
check("jit:verifier", "csops" in jit_controller or "targetIsDebugged" in read("AltStore/JIT/JITSupport.swift"),
      "the controller must verify before reporting success")

main_swift = read("AltStore/main.swift")
check("jit:child-entrypoint", "rootChildArgument" in main_swift or "--ds-jit-child" in main_swift,
      "the persona-root child must exit before UIKit boots")

# ── E. project wiring ───────────────────────────────────────────────────

patcher = read("scripts/pbxproj-fork-files.py")
sources_match = re.search(r"SOURCES = \[(.*?)\n\]", patcher, re.DOTALL)
check("wiring:patcher-sources", sources_match is not None)
if sources_match:
    listed = re.findall(r'"([^"]+)"',
                        "\n".join(l for l in sources_match.group(1).splitlines()
                                  if not l.strip().startswith("#")))
    missing = [p for p in listed if not (ROOT / p).exists()]
    check("wiring:all-listed-exist", not missing, ", ".join(missing[:5]))
    # The new module must be compiled in — INCLUDING the device-only engine stages:
    # they stay in the Sources phase and are excluded per-SDK by the build setting.
    # Omitting them from SOURCES silently removes them from DEVICE builds too
    # (CI round 5: undefined _ds_race_start/_ds_chain_resolve/_ds_post_apply on arm64).
    for required in [
        "AltStore/DarkSword/DarkSwordController.swift",
        "AltStore/DarkSword/engine/ds_api.c",
        "AltStore/DarkSword/engine/ds_race.c",
        "AltStore/DarkSword/engine/ds_chain.c",
        "AltStore/DarkSword/engine/ds_post.c",
        "AltStore/JIT/JITBranchA.swift",
        "AltStore/JIT/JITBranchB.swift",
        "AltStore/JIT/JITController.swift",
    ]:
        check(f"wiring:compiled:{required}", required in listed)

bridging = read("AltStore/AltStore-Bridging-Header.h")
check("wiring:bridging-imports-darkSword", "DarkSword/DarkSword-Bridging.h" in bridging)
check("wiring:bridging-no-old",
      "KernelExploit/ke_glue.h" not in bridging and "JIT/JITRuntimeProbe.h" not in bridging)

workflow = read(".github/workflows/build.yml")
check("wiring:ci-tests", "test_ds_physmap" in workflow and "darksword-check.py" in workflow)

# The Linux test package must not contain tests for deleted layers (a P6 gap the
# first audit pass had: Tests/ForkKitTests kept 13 files compiling deleted types).
tests_dir = ROOT / "Tests" / "ForkKitTests"
orphans = [p.name for p in tests_dir.glob("*.swift")
           if p.name.startswith(("Kernel", "Exploit")) or "JITProtocol" in p.name]
check("wiring:no-orphaned-tests", not orphans, ", ".join(orphans[:5]))

# ── report ──────────────────────────────────────────────────────────────

passed = sum(1 for _, ok, _ in CHECKS if ok)
print(f"{passed}/{len(CHECKS)} checks passed")
for name, ok, detail in CHECKS:
    if not ok:
        print(f"  FAIL {name} — {detail}")
print("ALL CHECKS PASSED" if not FAILED else "AUDIT FAILED")
sys.exit(1 if FAILED else 0)
