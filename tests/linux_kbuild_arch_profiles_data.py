#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite data checks of the new fixed-source architecture selector projection."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/linux_kbuild_arch_profiles.py"
SPEC = importlib.util.spec_from_file_location("new_linux_arch_data_projection", TOOL)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
M = MODULE
TOOL_ID = {"bytes": 30114,
           "sha256": "c6a1aa1e2c8b6d8bd9a3bafb48e218fb946863500a1b7491d45416b4a2afd15a",
           "git_blob": "f4008ea029e638f73c838c160b2ed9e5286863e9"}
M.check_identity(TOOL.read_bytes(), TOOL_ID, "new parser source")
BUNDLE = M.load_sources(ROOT)
checks = 0
requests = []
negative_controls = []


def check(ok, message):
    global checks
    checks += 1
    if not ok:
        raise AssertionError(message)


def check_values(actual, expected, label):
    for key, want in expected.items():
        value = actual[key]
        if want is None:
            check(value["state"] == "unresolved" and value["value"] is None,
                  label + ":" + key + " must remain unresolved")
        elif want == ("undefined", ""):
            check(value["state"] == "undefined" and value["value"] == "",
                  label + ":" + key + " must remain undefined")
        else:
            check(value["state"] == "known" and value["value"] == want,
                  label + ":" + key + " differs")


def run(label, request, root_expected, projected_expected, path):
    result = M.derive(BUNDLE, request)
    check_values(result["root_selector_values_before_arch_makefile"], root_expected, label)
    check_values(result["direct_architecture_selector_projection"], projected_expected, label)
    check(result["selected_architecture_makefile"] == path, label + ": selected source")
    check(result["status"] ==
          "PARTIAL_PINNED_KBUILD_SELECTOR_PROJECTION_NOT_EVALUATED_KCONFIG",
          label + ": partial status")
    for key in ("full_Make_evaluated", "full_Kconfig_evaluated",
                "activated_config", "inventory_complete", "full_rewrite_complete"):
        check(result[key] is False, label + ": no false completion")
    for key in ("shell_macros_executed", "make_invocations", "compiler_invocations",
                "native_invocations", "old_inventory_method_invocations"):
        check(result[key] == 0, label + ": data scope")
    requests.append({"label": label, "request": request,
                     "root_expected": root_expected,
                     "projected_expected": projected_expected,
                     "actual_root": result["root_selector_values_before_arch_makefile"],
                     "actual_projection": result["direct_architecture_selector_projection"],
                     "selected_architecture_makefile": path,
                     "include_obligations": result["architecture_include_obligations"],
                     "full_Kconfig_evaluated": False})
    return result


# Literal independently specified expected directory and name tables. They do
# not use the parser's conditions, regexes, assignments or derived aliases.
directory_defaults = {
    "alpha": "defconfig", "arc": "haps_hs_smp_defconfig",
    "arm": "multi_v7_defconfig", "arm64": "defconfig",
    "csky": "defconfig", "hexagon": "comet_defconfig",
    "loongarch": "loongson64_defconfig", "m68k": "multi_defconfig",
    "microblaze": "mmu_defconfig", "mips": "32r2el_defconfig",
    "nios2": "3c120_defconfig", "openrisc": "or1ksim_defconfig",
    "parisc": "generic-32bit_defconfig", "powerpc": "ppc64le_defconfig",
    "riscv": "defconfig", "s390": "defconfig", "sh": "shx3_defconfig",
    "sparc": "sparc32_defconfig", "um": "x86_64_defconfig",
    "x86": "x86_64_defconfig", "xtensa": "iss_defconfig",
}
alias_expectations = {
    "i386": ("x86", "i386_defconfig"),
    "x86_64": ("x86", "x86_64_defconfig"),
    "sparc32": ("sparc", "sparc32_defconfig"),
    "sparc64": ("sparc", "sparc64_defconfig"),
    "parisc64": ("parisc", "generic-64bit_defconfig"),
}
check(list(directory_defaults) == BUNDLE["manifest"]["arch_directories"],
      "independent 21 directory table matches fixed lock")
matrix = []
full_examples = {}
for arch, default in directory_defaults.items():
    result = run("directory:" + arch, M.request_for(arch, host="x86_64"),
                 {"ARCH": arch, "SUBARCH": "x86", "SRCARCH": arch,
                  "HEADER_ARCH": ("undefined", "")},
                 {"HEADER_ARCH": "x86" if arch == "um" else ("undefined", ""),
                  "KBUILD_DEFCONFIG": default},
                 "arch/" + arch + "/Makefile")
    matrix.append(requests[-1])
    if arch in ("um", "x86", "mips"):
        full_examples["directory:" + arch] = result
for arch, (source, default) in alias_expectations.items():
    result = run("alias:" + arch, M.request_for(arch, host="x86_64"),
                 {"ARCH": arch, "SRCARCH": source},
                 {"HEADER_ARCH": ("undefined", ""), "KBUILD_DEFCONFIG": default},
                 "arch/" + source + "/Makefile")
    matrix.append(requests[-1])

host_expectations = [
    ("i386", "x86", "x86"), ("i486", "x86", "x86"),
    ("i586", "x86", "x86"), ("i686", "x86", "x86"),
    ("i786", "x86", "x86"), ("x86_64", "x86", "x86"),
    ("sun4u", "sparc64", "sparc"), ("arm64", "arm64", "arm64"),
    ("armv7l", "arm", "arm"), ("armv8l", "arm", "arm"),
    ("sa110", "arm", "arm"), ("s390x", "s390", "s390"),
    ("ppc", "powerpc", "powerpc"), ("ppc64", "powerpc", "powerpc"),
    ("ppc64le", "powerpc", "powerpc"), ("mips", "mips", "mips"),
    ("mipsel", "mips", "mips"), ("mips64el", "mips", "mips"),
    ("sh2", "sh", "sh"), ("sh3", "sh", "sh"), ("sh4a", "sh", "sh"),
    ("aarch64", "arm64", "arm64"), ("aarch64_be", "arm64", "arm64"),
    ("riscv32", "riscv", "riscv"), ("riscv64", "riscv", "riscv"),
    ("loongarch32", "loongarch", "loongarch"),
    ("loongarch64", "loongarch", "loongarch"),
    ("alpha", "alpha", "alpha"), ("nios2", "nios2", "nios2"),
    # Explicit guards and first-match, unanchored substitution behavior.
    ("arm64be", "arm", "arm"), ("riscv64foo", "riscv", "riscv"),
    ("i686x", "x86x", "x86x"), ("s390xy", "s390y", "s390y"),
    ("wasm32", "wasm32", "wasm32"),
]
for host, subarch, source in host_expectations:
    selected = "arch/" + source + "/Makefile" if source in directory_defaults else None
    run("host-default:" + host, M.request_for(host=host),
        {"SUBARCH": subarch, "ARCH": subarch, "SRCARCH": source}, {}, selected)

for arch in ("aarch64", "ppc64", "riscv64"):
    run("literal-target-not-host-alias:" + arch, M.request_for(arch, host=arch),
        {"ARCH": arch, "SRCARCH": arch}, {}, None)
run("explicit-empty-ARCH", M.request_for("", host="x86_64"),
    {"ARCH": "", "SRCARCH": ""}, {}, None)
run("no-target-no-host", M.request_for(),
    {"ARCH": None, "SRCARCH": None, "SUBARCH": None}, {}, None)
run("explicit-alias-without-host", M.request_for("x86_64"),
    {"ARCH": "x86_64", "SRCARCH": "x86", "SUBARCH": None, "cross_compiling": None},
    {"KBUILD_DEFCONFIG": "x86_64_defconfig"}, "arch/x86/Makefile")
for arch in ("x86", "loongarch", "powerpc"):
    run("host-dependent-defconfig-unresolved:" + arch, M.request_for(arch),
        {"ARCH": arch, "SRCARCH": arch, "SUBARCH": None},
        {"KBUILD_DEFCONFIG": None}, "arch/" + arch + "/Makefile")
result = run("UML-host-unresolved", M.request_for("um"),
             {"ARCH": "um", "SRCARCH": "um", "SUBARCH": None},
             {"HEADER_ARCH": None, "KBUILD_DEFCONFIG": None}, "arch/um/Makefile")
check(result["um_Kconfig_path_projection"]["path"] is None,
      "UML path is not guessed without host")
full_examples["UML-host-unresolved"] = result

for subarch, host, default in [
    ("x86", "x86_64", "x86_64_defconfig"),
    ("x86", "i686", "i386_defconfig"),
    ("x86_64", None, "x86_64_defconfig"),
    ("i386", "x86_64", "i386_defconfig"),
]:
    result = run("UML-SUBARCH-override:" + subarch + ":" + str(host),
                 M.request_for("um", host=host, subarch=subarch),
                 {"ARCH": "um", "SRCARCH": "um", "SUBARCH": subarch},
                 {"HEADER_ARCH": "x86", "KBUILD_DEFCONFIG": default},
                 "arch/um/Makefile")
    check(result["um_Kconfig_path_projection"]["path"] == "arch/x86/um/Kconfig",
          "UML x86 headers use host architecture")
result = run("UML-unbound-nonx86-host", M.request_for("um", subarch="arm"),
             {"ARCH": "um", "SUBARCH": "arm", "SRCARCH": "um"},
             {"HEADER_ARCH": "arm", "KBUILD_DEFCONFIG": "arm_defconfig"},
             "arch/um/Makefile")
check(any(item["linux_path"] == "arch/arm/Makefile.um" and
          not item["complete_source_supplied"]
          for item in result["architecture_include_obligations"]),
      "non-x86 UML include remains unbound")
request = M.request_for("x86_64", host="x86_64", arch_origin="environment")
request["variables"]["SUBARCH"] = {"origin": "environment", "value": "arm"}
result = run("environment-SUBARCH-overridden", request,
             {"ARCH": "x86_64", "SUBARCH": "x86", "SRCARCH": "x86"}, {},
             "arch/x86/Makefile")
check(result["root_selector_values_before_arch_makefile"]["ARCH"]["origin"] == "environment",
      "ARCH ?= preserves environment origin")
check(result["root_selector_values_before_arch_makefile"]["SUBARCH"]["origin"] == "file",
      "SUBARCH := replaces environment value without -e")
result = run("command-line-SUBARCH-retained", M.request_for(host="x86_64", subarch="arm"),
             {"ARCH": "arm", "SUBARCH": "arm", "SRCARCH": "arm"}, {},
             "arch/arm/Makefile")
check(result["root_selector_values_before_arch_makefile"]["SUBARCH"]["origin"] == "command_line",
      "command-line SUBARCH overrides the file assignment")

# Negative controls cover refusal or uncertainty, never running the text.
for label, mutate in [
    ("environment-override-option", lambda r: r.update(make_environment_override=True)),
    ("wrong-phase", lambda r: r.update(stage="unknown")),
    ("unknown-request-field", lambda r: r.update(SHELL="sh")),
    ("external-SRCARCH", lambda r: r["variables"].update(SRCARCH={"origin":"command_line","value":"x86"})),
    ("external-HEADER_ARCH", lambda r: r["variables"].update(HEADER_ARCH={"origin":"command_line","value":"x86"})),
    ("unknown-origin", lambda r: r["variables"]["ARCH"].update(origin="override")),
    ("host-shell-punctuation", lambda r: r.update(host_machine="x86_64; echo data")),
    ("macro-in-ARCH", lambda r: r["variables"]["ARCH"].update(value="$(ARCH)")),
    ("empty-host", lambda r: r.update(host_machine="")),
]:
    request = M.request_for("x86")
    mutate(request)
    try:
        M.derive(BUNDLE, request)
    except M.ProfileError as error:
        negative_controls.append({"label": label, "result": "REJECTED", "reason": str(error)})
    else:
        raise AssertionError("invalid input admitted: " + label)

unknown_source = "ifdef CONFIG_NOT_SUPPLIED\nHEADER_ARCH := arm\nelse\nHEADER_ARCH := x86\nendif\n"
program = M.projection(unknown_source, "synthetic-unknown-condition", {"HEADER_ARCH"})
env = {"HEADER_ARCH": M.undefined()}
trace = []
M.apply_projection(program, env, None, trace)
check(env["HEADER_ARCH"]["state"] == "unresolved", "unknown condition cannot choose a branch")
check(all(row["guard_result"] is None for row in trace), "unknown branch trace retained")
negative_controls.append({"label":"unknown-condition","result":"UNRESOLVED","trace":trace})

unmodelled_shell = M.expand("$(shell echo SHOULD_REMAIN_DATA)", {}, None)
check(unmodelled_shell["state"] == "unresolved", "unsupported shell macro remains data")
negative_controls.append({"label":"unsupported-shell-macro","result":"UNRESOLVED",
                          "value":unmodelled_shell})
for text in ("ifeq (a,b)\nHEADER_ARCH := x86\n", "else\n", "endef\n"):
    try:
        M.projection(text, "synthetic-malformed-source", {"HEADER_ARCH"})
    except M.ProfileError as error:
        negative_controls.append({"label":"malformed-syntax","result":"REJECTED","reason":str(error)})
    else:
        raise AssertionError("malformed source structure admitted")

# Complete Makefile identity is enforced even when only a comment outside the
# root-selector range changes. This isolated negative tree is newly created;
# no original evidence or fixed source snapshot is modified.
with tempfile.TemporaryDirectory(prefix="arch-profile-negative-", dir=ROOT) as name:
    temporary = Path(name)
    manifest = temporary / M.MANIFEST_PATH
    manifest.parent.mkdir(parents=True)
    manifest.write_bytes((ROOT / M.MANIFEST_PATH).read_bytes())
    row = BUNDLE["receipts"][0]
    original = temporary / row["repository_path"]
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(BUNDLE["sources"]["Makefile"].encode("utf-8") + b"# changed outside selected range\n")
    try:
        M.load_sources(temporary)
    except M.ProfileError as error:
        check(str(error) == "identity: Makefile", "full source pin catches exterior change")
        negative_controls.append({"label":"whole-Makefile-exterior-byte-change",
                                  "result":"REJECTED","reason":str(error)})
    else:
        raise AssertionError("modified full source admitted")

check(len(requests) < 100, "finite request bound")
check(len(matrix) == 26, "21 directories plus five distinct aliases")
readback = M.verify_inputs(BUNDLE)
M.check_identity(TOOL.read_bytes(), TOOL_ID, "parser reread")
report = {
    "schema":"heptakernel.linux-kbuild-arch-data-checks.v1",
    "status":"PASS_BOUNDED_SOURCE_PROJECTION_DATA_CHECKS",
    "tool_source":TOOL_ID,
    "method_source":M.identity(Path(__file__).read_bytes()),
    "source_manifest":M.MANIFEST_ID,
    "request_count":len(requests), "assertion_count":checks,
    "negative_controls":negative_controls,
    "negative_control_count":len(negative_controls),
    "host_inputs_are_finite_fixture_data_not_machine_observations":True,
    "requests":requests,
    "whole_input_readback":readback,
    "root_profile_cases":26,
    "old_directory_matrix_changed":False,
    "Make_or_Kconfig_evaluated":False,
    "activated_configs":0, "shell_macros_executed":0, "make_calls":0,
    "compiler_calls":0, "native_calls":0, "original_project_method_calls":0,
    "inventory_complete":False, "full_rewrite_complete":False,
}
output = ROOT / "validation/linux-kbuild-arch-profiles-8180"
for path, data in [(output/"data-checks.json",report),
                   (output/"derived-profiles.json",{"schema":"heptakernel.linux-kbuild-direct-profile-matrix.v1",
                     "status":"PARTIAL_SOURCE_SELECTOR_PROJECTIONS_ONLY","fixture_host_machine":"x86_64",
                     "profiles":matrix,"count":26,"whole_source_manifest":M.MANIFEST_ID,
                     "activated_configs":0,"full_Kconfig_evaluated":False}),
                   (output/"projection-examples.json",full_examples)]:
    with path.open("x",encoding="utf-8") as stream:
        stream.write(json.dumps(data,indent=2,sort_keys=True)+"\n")
print(json.dumps({"status":report["status"],"requests":len(requests),
                  "assertions":checks,"negative_controls":len(negative_controls),
                  "output":str(output/"data-checks.json"),
                  "make_calls":0,"compiler_calls":0,"native_calls":0},sort_keys=True))

