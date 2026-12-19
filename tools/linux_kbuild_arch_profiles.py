#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive bounded architecture-selector projections from complete fixed Linux sources.

This is a data parser, not a GNU Make or Kconfig evaluator. It never executes a
Makefile, shell macro, compiler, configurator, or old project inventory method.
The full source set is fixed before parsing. Unknown values remain unresolved.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import shlex
import stat

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
MANIFEST_PATH = "validation/linux-kbuild-arch-profiles-8180/sources.json"
MANIFEST_ID = {
    "bytes": 16626,
    "sha256": "74db837d7b93cb11f631781f3bf5e48c7858ef1fdf9e50b208ffe6d01b4133e0",
    "git_blob": "049b5e423c849031cbc276469b6b35be718de054",
}
FOCUS = frozenset(("ARCH", "SUBARCH", "SRCARCH", "HEADER_ARCH",
                   "UTS_MACHINE", "cross_compiling", "KBUILD_DEFCONFIG",
                   "ARCH_DIR", "HOST_DIR", "uname"))
ARCH_FOCUS = FOCUS - {"UTS_MACHINE", "cross_compiling"}
MAX_SOURCE_BYTES = 128 * 1024
MAX_TOTAL_BYTES = 512 * 1024
MAX_LOGICAL_LINES = 20000
MAX_EXPR_BYTES = 4096
MAX_NESTING = 64
VALUE = re.compile(r"[A-Za-z0-9_.-]{0,128}\Z")
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


class ProfileError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise ProfileError(message)


def identity(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                  + b"\0" + raw).hexdigest(),
    }


def check_identity(raw, expected, label):
    actual = identity(raw)
    require(all(actual[k] == expected[k] for k in actual), "identity: " + label)
    return actual


def read_regular(root, relative, maximum):
    require(isinstance(relative, str) and relative and "\\" not in relative,
            "relative source path")
    parts = relative.split("/")
    require(not relative.startswith("/") and
            all(p not in ("", ".", "..") for p in parts), "source traversal")
    current = root
    for index, part in enumerate(parts):
        current = current / part
        before = current.lstat()
        require(not stat.S_ISLNK(before.st_mode), "source symlink")
        if index < len(parts) - 1:
            require(stat.S_ISDIR(before.st_mode), "source ancestor")
    require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum,
            "source regular file and size")
    raw = current.read_bytes()
    after = current.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
             before.st_ctime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
             after.st_ctime_ns), "source changed during read")
    require(len(raw) == before.st_size, "short source read")
    return raw


def load_sources(repo):
    root = Path(repo).resolve(strict=True)
    manifest_raw = read_regular(root, MANIFEST_PATH, 32768)
    check_identity(manifest_raw, MANIFEST_ID, "fixed source manifest")
    manifest = json.loads(manifest_raw)
    require(manifest["schema"] == "heptakernel.linux-kbuild-arch-sources.v1"
            and manifest["linux_commit"] == LINUX_COMMIT
            and manifest["source_count"] == 34
            and manifest["total_bytes"] == 255646
            and manifest["full_kconfig_evaluated"] is False, "manifest contract")
    sources, receipts = {}, []
    total = 0
    for row in manifest["sources"]:
        key = row["key"]
        require(key not in sources and row["bytes"] <= MAX_SOURCE_BYTES,
                "duplicate or oversized source")
        raw = read_regular(root, row["repository_path"], MAX_SOURCE_BYTES)
        check_identity(raw, row, key)
        text = raw.decode("utf-8", errors="strict")
        require(text.encode("utf-8") == raw and "\0" not in text, "source encoding")
        sources[key] = text
        receipts.append(dict(row))
        total += len(raw)
        require(total <= MAX_TOTAL_BYTES, "source aggregate bound")
    require(len(sources) == 34 and total == manifest["total_bytes"],
            "complete fixed source set")
    lock = json.loads(sources["hepta/linux-source-lock.json"])
    require(lock["linux"]["commit"] == LINUX_COMMIT
            and lock["inventories"]["arch_directories"] ==
            manifest["arch_directories"], "pinned directory lock")
    return {"root": root, "manifest": manifest, "sources": sources,
            "receipts": receipts, "source_bytes": total}


def verify_inputs(bundle):
    check_identity(read_regular(bundle["root"], MANIFEST_PATH, 32768),
                   MANIFEST_ID, "manifest reread")
    for row in bundle["receipts"]:
        raw = read_regular(bundle["root"], row["repository_path"], MAX_SOURCE_BYTES)
        check_identity(raw, row, row["key"] + " reread")
        require(raw == bundle["sources"][row["key"]].encode("utf-8"),
                "complete source reread mismatch")
    return {"status": "ALL_FIXED_SOURCE_BYTES_REREAD_EQUAL",
            "files": len(bundle["receipts"]),
            "bytes": bundle["source_bytes"],
            "manifest": MANIFEST_ID}


def known(value, origin="file"):
    require(isinstance(value, str) and len(value) <= MAX_EXPR_BYTES, "value bound")
    return {"state": "known", "value": value, "origin": origin, "dependencies": []}


def undefined():
    return {"state": "undefined", "value": "", "origin": "undefined",
            "dependencies": []}


def unresolved(*reasons):
    return {"state": "unresolved", "value": None, "origin": "unresolved",
            "dependencies": sorted(set(str(r) for r in reasons))}


def merged(left, right, reason):
    if left["state"] == right["state"] and left["value"] == right["value"]:
        result = copy.deepcopy(left)
        result["dependencies"] = sorted(set(left["dependencies"] + right["dependencies"]))
        return result
    return unresolved(reason, *left["dependencies"], *right["dependencies"])


def trim_comment(text):
    # Used only on immutable Makefile source. A backslash protects a literal #.
    for index, char in enumerate(text):
        if char == "#":
            slashes, cursor = 0, index - 1
            while cursor >= 0 and text[cursor] == "\\":
                slashes += 1
                cursor -= 1
            if slashes % 2 == 0:
                return text[:index].rstrip()
    return text.rstrip()


def logical_lines(text, source, line_offset=0):
    physical = text.splitlines()
    require(len(physical) <= MAX_LOGICAL_LINES, "physical line bound")
    out, index = [], 0
    while index < len(physical):
        first = index
        raw = physical[index]
        index += 1
        while raw.endswith("\\"):
            require(index < len(physical), "unterminated continuation")
            raw = raw[:-1] + " " + physical[index].lstrip()
            index += 1
        out.append({"text": trim_comment(raw).strip(), "raw": raw,
                    "source": source, "line": first + 1 + line_offset,
                    "end_line": index + line_offset})
    return out


def condition(raw, location):
    return {"kind": "condition", "text": raw, "location": location}


def negate(value):
    return {"kind": "not", "operand": value}


def all_of(values):
    return {"kind": "and", "operands": copy.deepcopy(values)}


def projection(text, source, focus=ARCH_FOCUS, line_offset=0):
    """Retain direct assignments and their lexical guards; do not expand includes."""
    statements, includes, frames = [], [], []
    define_depth = 0
    opaque = 0
    for row in logical_lines(text, source, line_offset):
        line = row["text"]
        location = {k: row[k] for k in ("source", "line", "end_line")}
        if not line:
            continue
        if re.match(r"^(?:override\s+|export\s+)?define(?:\s|$)", line):
            define_depth += 1
            continue
        if line == "endef":
            require(define_depth > 0, "unmatched endef")
            define_depth -= 1
            continue
        if define_depth:
            continue
        if re.match(r"^(ifeq|ifneq|ifdef|ifndef)(?:\s|\()", line):
            atom = condition(line, location)
            frames.append({"seen": [atom], "active": atom, "else_seen": False})
            require(len(frames) <= MAX_NESTING, "conditional nesting")
            continue
        if line == "else" or line.startswith("else "):
            require(bool(frames) and not frames[-1]["else_seen"], "unmatched else")
            frame = frames[-1]
            previous_false = all_of([negate(item) for item in frame["seen"]])
            tail = line[4:].strip()
            if tail:
                require(re.match(r"^(ifeq|ifneq|ifdef|ifndef)(?:\s|\()", tail),
                        "unsupported else form")
                atom = condition(tail, location)
                frame["active"] = all_of([previous_false, atom])
                frame["seen"].append(atom)
            else:
                frame["active"] = previous_false
                frame["else_seen"] = True
            continue
        if line == "endif":
            require(bool(frames), "unmatched endif")
            frames.pop()
            continue
        guards = all_of([frame["active"] for frame in frames])
        match = re.fullmatch(r"(?:(export|override)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(:=|\?=|\+=|=)\s*(.*)", line)
        if match and match.group(2) in focus:
            modifier, name, operator, expression = match.groups()
            statements.append({"kind": "assignment", "name": name,
                               "operator": operator, "expression": expression,
                               "modifier": modifier, "guards": guards,
                               "location": location, "source_text": line})
            continue
        inc = re.fullmatch(r"(-?include|sinclude)\s+(.+)", line)
        if inc:
            includes.append({"kind": inc.group(1), "expression": inc.group(2),
                             "guards": guards, "location": location,
                             "source_text": line})
            continue
        opaque += 1
    require(not frames and define_depth == 0, "unterminated source structure")
    return {"assignments": statements, "includes": includes,
            "other_logical_statements_not_evaluated": opaque,
            "scope": "DIRECT_ASSIGNMENT_PROJECTION_NOT_FULL_MAKE"}


def split_commas(text):
    out, start, depth, index = [], 0, 0, 0
    while index < len(text):
        if text.startswith("$(", index):
            depth += 1
            index += 2
            continue
        if text[index] == ")" and depth:
            depth -= 1
        elif text[index] == "," and depth == 0:
            out.append(text[start:index])
            start = index + 1
        index += 1
    require(depth == 0, "unbalanced expansion")
    out.append(text[start:])
    return out


def restricted_bre(pattern):
    # These characters cover the fixed uname/sed rules; no alternation,
    # backreference, brace interval or locale-sensitive character class.
    require(bool(pattern) and re.fullmatch(r"[A-Za-z0-9_^$.\[\]*-]+", pattern),
            "unsupported sed BRE syntax")
    require(pattern.count("[") == pattern.count("]") and
            all(body == "234" for body in re.findall(r"\[([^]]*)\]", pattern)),
            "unsupported sed bracket expression")
    try:
        return re.compile(pattern)
    except re.error as error:
        raise ProfileError("invalid restricted BRE") from error


def sed_pipeline(command):
    """Parse the fixed uname-to-token pipeline as data; never start a shell."""
    words = shlex.split(command, posix=True)
    require(words[:4] == ["uname", "-m", "|", "sed"]
            and len(words) >= 6 and (len(words) - 4) % 2 == 0,
            "unsupported host pipeline")
    rules = []
    for index in range(4, len(words), 2):
        require(words[index] == "-e", "only sed -e forms are supported")
        token = words[index + 1].replace("$$", "$")
        require("$(" not in token and "\\" not in token, "dynamic sed expression")
        match = re.fullmatch(r"(?:/([^/]+)/(!)?)?s/([^/]+)/([A-Za-z0-9_]+)/", token)
        require(match is not None, "unsupported sed substitution")
        guard, inverse, pattern, replacement = match.groups()
        restricted_bre(pattern)
        if guard is not None:
            restricted_bre(guard)
        rules.append({"address": guard, "address_negated": bool(inverse),
                      "pattern": pattern, "replacement": replacement,
                      "replacement_limit": 1, "source_token": token})
    require(len(rules) <= 32, "sed rule count")
    return rules


def apply_sed(rules, value):
    for rule in rules:
        enabled = True
        if rule["address"] is not None:
            enabled = restricted_bre(rule["address"]).search(value) is not None
            if rule["address_negated"]:
                enabled = not enabled
        if enabled:
            value = restricted_bre(rule["pattern"]).sub(rule["replacement"], value, count=1)
    return value


def host_value(host):
    return known(host, "provided_host_machine_data") if host is not None else unresolved("host_machine_not_provided")


def make_filter(patterns, words):
    result = []
    for word in words.split():
        for pattern in patterns.split():
            require(pattern.count("%") <= 1 and
                    re.fullmatch(r"[A-Za-z0-9_.%:-]+", pattern),
                    "unsupported filter pattern")
            regex = re.escape(pattern).replace("%", ".*")
            if re.fullmatch(regex, word):
                result.append(word)
                break
    return " ".join(result)


def expand_inner(inner, env, host, depth):
    if VARIABLE.fullmatch(inner):
        return copy.deepcopy(env.get(inner, unresolved("unprovided_make_variable:" + inner)))
    match = re.fullmatch(r"([A-Za-z_-]+)\s+(.*)", inner, flags=re.S)
    if not match:
        return unresolved("unsupported_expansion:" + inner)
    name, argument = match.groups()
    if name == "shell":
        if argument.strip() == "uname -m":
            return host_value(host)
        try:
            rules = sed_pipeline(argument.strip())
        except ProfileError:
            return unresolved("shell_macro_not_in_supported_host_data_subset:" + argument)
        value = host_value(host)
        if value["state"] == "unresolved":
            return value
        return known(apply_sed(rules, value["value"]), "provided_host_machine_transformation")
    parts = split_commas(argument)
    if name == "filter" and len(parts) == 2:
        pattern = expand(parts[0], env, host, depth + 1)
        words = expand(parts[1], env, host, depth + 1)
        if any(v["state"] == "unresolved" for v in (pattern, words)):
            return unresolved("filter_inputs_unresolved", *pattern["dependencies"], *words["dependencies"])
        try:
            return known(make_filter(pattern["value"], words["value"]))
        except ProfileError as error:
            return unresolved(str(error))
    if name == "if" and len(parts) in (2, 3):
        test = expand(parts[0].strip(), env, host, depth + 1)
        yes = parts[1]
        no = parts[2] if len(parts) == 3 else ""
        if test["state"] == "unresolved":
            return merged(expand(yes, env, host, depth + 1),
                          expand(no, env, host, depth + 1),
                          "if_expression_condition_unresolved")
        return expand(yes if test["value"] else no, env, host, depth + 1)
    return unresolved("unsupported_make_function:" + name)


def expand(expression, env, host, depth=0):
    require(len(expression) <= MAX_EXPR_BYTES and depth <= MAX_NESTING,
            "expression budget")
    values, literal, index = [], [], 0
    while index < len(expression):
        if expression.startswith("$(", index):
            if literal:
                values.append(known("".join(literal)))
                literal = []
            start, index, nesting = index + 2, index + 2, 1
            while index < len(expression) and nesting:
                if expression.startswith("$(", index):
                    nesting += 1
                    index += 2
                    continue
                if expression[index] == ")":
                    nesting -= 1
                    if nesting == 0:
                        break
                index += 1
            require(nesting == 0, "unclosed Make expansion")
            values.append(expand_inner(expression[start:index], env, host, depth + 1))
            index += 1
        elif expression[index] == "$":
            return unresolved("unsupported_single_dollar_expansion")
        else:
            literal.append(expression[index])
            index += 1
    if literal or not values:
        values.append(known("".join(literal)))
    unknown = [v for v in values if v["state"] == "unresolved"]
    if unknown:
        return unresolved(*(reason for v in unknown for reason in v["dependencies"]))
    return known("".join(v["value"] for v in values))


def evaluate_condition(node, env, host):
    kind = node["kind"]
    if kind == "not":
        result = evaluate_condition(node["operand"], env, host)
        return None if result is None else not result
    if kind == "and":
        values = [evaluate_condition(item, env, host) for item in node["operands"]]
        return False if False in values else None if None in values else True
    raw = node["text"]
    match = re.fullmatch(r"(ifdef|ifndef)\s+([A-Za-z_][A-Za-z0-9_]*)", raw)
    if match:
        value = env.get(match.group(2), unresolved("unprovided_make_variable:" + match.group(2)))
        if value["state"] == "unresolved":
            return None
        result = value["state"] != "undefined" and value["value"] != ""
        return not result if match.group(1) == "ifndef" else result
    match = re.fullmatch(r"(ifeq|ifneq)\s*\((.*)\)", raw, flags=re.S)
    if not match:
        return None
    arguments = split_commas(match.group(2))
    if len(arguments) != 2:
        return None
    left, right = (expand(part.strip(), env, host) for part in arguments)
    if left["state"] == "unresolved" or right["state"] == "unresolved":
        return None
    result = left["value"] == right["value"]
    return not result if match.group(1) == "ifneq" else result


def apply_projection(program, env, host, trace):
    for item in program["assignments"]:
        name = item["name"]
        before = copy.deepcopy(env.get(name, undefined()))
        enabled = evaluate_condition(item["guards"], env, host)
        record = {**copy.deepcopy(item), "guard_result": enabled,
                  "before": before}
        if enabled is False:
            record["disposition"] = "INACTIVE_IN_PROJECTION"
        elif before["origin"] == "command_line" and item["modifier"] != "override":
            record["disposition"] = "COMMAND_LINE_BINDING_PRESERVED"
        elif item["operator"] == "?=" and before["state"] != "undefined":
            record["disposition"] = "ALREADY_DEFINED_QUESTION_ASSIGNMENT_SKIPPED"
        else:
            if item["modifier"] == "override" or item["operator"] not in ("=", ":=", "?="):
                after = unresolved("unsupported_selected_assignment:" + item["source_text"])
            else:
                after = expand(item["expression"], env, host)
                if after["state"] != "unresolved":
                    after["origin"] = "file"
            if enabled is None:
                after = merged(before, after, "selected_statement_guard_unresolved")
            env[name] = after
            record["disposition"] = ("ASSIGNED_IN_PROJECTION" if enabled
                                     else "UNRESOLVED_CONDITIONAL_ASSIGNMENT")
        record["after"] = copy.deepcopy(env.get(name, before))
        trace.append(record)


def root_selector(sources):
    physical = sources["Makefile"].splitlines(keepends=True)
    start = [i for i, line in enumerate(physical) if re.match(r"ARCH\s+\?=", line)]
    end = [i for i, line in enumerate(physical) if re.match(r"KCONFIG_CONFIG\s+\?=", line)]
    require(len(start) == len(end) == 1 and start[0] < end[0], "unique root selector span")
    text = "".join(physical[start[0]:end[0]])
    program = projection(text, "Makefile", FOCUS, line_offset=start[0])
    require(not program["includes"] and program["other_logical_statements_not_evaluated"] == 0,
            "unsupported root selector statement")
    require([a["name"] for a in program["assignments"]] ==
            ["ARCH", "UTS_MACHINE", "SRCARCH", "SRCARCH", "SRCARCH",
             "SRCARCH", "SRCARCH", "SRCARCH", "cross_compiling",
             "cross_compiling"], "root selector assignment shape")
    return program


def validate_request(request):
    require(isinstance(request, dict) and set(request) ==
            {"schema", "stage", "variables", "host_machine", "make_environment_override"},
            "exact request fields")
    require(request["schema"] == "heptakernel.linux-kbuild-arch-request.v1"
            and request["stage"] == "final_nonmixed_config_invocation"
            and request["make_environment_override"] is False,
            "unsupported Make invocation context")
    host = request["host_machine"]
    require(host is None or (isinstance(host, str) and bool(host)
                            and VALUE.fullmatch(host)), "host machine token")
    variables = request["variables"]
    require(isinstance(variables, dict) and set(variables) <= {"ARCH", "SUBARCH"},
            "only ARCH/SUBARCH inputs are supported; SRCARCH/HEADER_ARCH overrides are excluded")
    for name, entry in variables.items():
        require(isinstance(entry, dict) and set(entry) == {"origin", "value"}
                and entry["origin"] in ("command_line", "environment")
                and isinstance(entry["value"], str)
                and VALUE.fullmatch(entry["value"]), "variable input " + name)
    return host, variables


def include_obligations(program, env, host, source_keys):
    out = []
    include_env = copy.deepcopy(env)
    include_env["srctree"] = known("@LINUX")
    for item in program["includes"]:
        guard = evaluate_condition(item["guards"], env, host)
        path = expand(item["expression"], include_env, host)
        candidate = None
        if path["state"] == "known" and path["value"].startswith("@LINUX/"):
            candidate = path["value"][7:]
        out.append({**copy.deepcopy(item), "guard_result": guard,
                    "path_projection": path, "linux_path": candidate,
                    "complete_source_supplied": candidate in source_keys,
                    "include_executed": False,
                    "transitive_Make_effects_evaluated": False,
                    "status": ("INACTIVE_IN_SELECTED_GUARD_PROJECTION" if guard is False
                               else "UNRESOLVED_FULL_MAKE_INCLUDE_EFFECTS")})
    return out


def derive(bundle, request):
    host, variables = validate_request(request)
    sources = bundle["sources"]
    env = {name: undefined() for name in FOCUS}
    for name, entry in variables.items():
        env[name] = known(entry["value"], entry["origin"])
    trace = []
    subprogram = projection(sources["scripts/subarch.include"],
                            "scripts/subarch.include", {"SUBARCH"})
    require(len(subprogram["assignments"]) == 1 and not subprogram["includes"]
            and subprogram["other_logical_statements_not_evaluated"] == 0,
            "subarch source shape")
    command = subprogram["assignments"][0]["expression"]
    require(command.startswith("$(shell ") and command.endswith(")"),
            "subarch expression shape")
    rules = sed_pipeline(command[8:-1])
    require(len(rules) == 12, "fixed subarch rule count")
    apply_projection(subprogram, env, host, trace)
    apply_projection(root_selector(sources), env, host, trace)
    root_values = {key: copy.deepcopy(env[key]) for key in
                   ("ARCH", "SUBARCH", "SRCARCH", "HEADER_ARCH",
                    "UTS_MACHINE", "cross_compiling")}
    srcarch = env["SRCARCH"]
    architecture_program, obligations, selected_path = None, [], None
    gaps = []
    if srcarch["state"] == "known" and srcarch["value"] in bundle["manifest"]["arch_directories"]:
        selected_path = "arch/" + srcarch["value"] + "/Makefile"
        architecture_program = projection(sources[selected_path], selected_path)
        apply_projection(architecture_program, env, host, trace)
        obligations = include_obligations(architecture_program, env, host, set(sources))
        fallback = projection(sources["scripts/kconfig/Makefile"],
                              "scripts/kconfig/Makefile", {"KBUILD_DEFCONFIG"})
        require(len(fallback["assignments"]) == 1, "defconfig fallback source")
        apply_projection(fallback, env, host, trace)
    elif srcarch["state"] == "unresolved":
        gaps.append("ARCH/SRCARCH requires an explicit target or host observation.")
    elif srcarch["value"] == "":
        gaps.append("Explicit empty ARCH remains empty under ?=; no architecture Makefile is selected.")
    else:
        gaps.append("The literal SRCARCH has no member in the fixed 21-directory inventory.")
    if obligations:
        gaps.append("Architecture include effects are listed but are not evaluated.")
    gaps.extend((
        "Root recursion/mixed-target/target-selection and earlier helper effects are premises, not executed or fully evaluated.",
        "No generated .config, include/config/auto.conf, Kconfig expression, compiler/toolchain probe or recipe is evaluated.",
        "KBUILD_DEFCONFIG is a projected name; file existence, merge rules and fallback targets are not resolved.",
        "The actual complete Make environment and full post-include architecture profile remain unqualified.",
    ))
    selected_values = {key: copy.deepcopy(env[key]) for key in
                       ("ARCH", "SUBARCH", "SRCARCH", "HEADER_ARCH", "KBUILD_DEFCONFIG")}
    uml_source = None
    if selected_path == "arch/um/Makefile":
        header = env["HEADER_ARCH"]
        uml_source = {"source_literal": 'source "arch/$(HEADER_ARCH)/um/Kconfig"',
                      "source_file": "arch/um/Kconfig",
                      "path": ("arch/" + header["value"] + "/um/Kconfig"
                               if header["state"] == "known" and header["value"] else None),
                      "Kconfig_evaluated": False,
                      "scope": "SOURCE_PATH_SUBSTITUTION_ONLY"}
        require(uml_source["source_literal"] in sources["arch/um/Kconfig"],
                "fixed UML source relation")
    return {
        "schema": "heptakernel.linux-kbuild-arch-profile.v1",
        "status": "PARTIAL_PINNED_KBUILD_SELECTOR_PROJECTION_NOT_EVALUATED_KCONFIG",
        "linux_commit": LINUX_COMMIT,
        "request": copy.deepcopy(request),
        "root_selector_values_before_arch_makefile": root_values,
        "selected_architecture_makefile": selected_path,
        "direct_architecture_selector_projection": selected_values,
        "um_Kconfig_path_projection": uml_source,
        "subarch_data_rules": rules,
        "assignment_trace": trace,
        "architecture_include_obligations": obligations,
        "unresolved_dependencies": gaps,
        "preconditions": {
            "final_recursive_invocation_reached": "ASSUMED_NOT_EXECUTED",
            "mixed_build": False,
            "config_build": True,
            "external_module_build": False,
            "external_SRCARCH_HEADER_ARCH_KBUILD_DEFCONFIG_overrides": False,
            "environment_override_option_e": False,
            "host_machine": "EXPLICIT_INPUT_ONLY_NEVER_QUERIED",
        },
        "whole_source_manifest": MANIFEST_ID,
        "whole_source_files": len(bundle["receipts"]),
        "whole_source_bytes": bundle["source_bytes"],
        "full_Make_evaluated": False, "full_Kconfig_evaluated": False,
        "activated_config": False, "inventory_complete": False,
        "full_rewrite_complete": False,
        "shell_macros_executed": 0, "make_invocations": 0,
        "compiler_invocations": 0, "native_invocations": 0,
        "old_inventory_method_invocations": 0,
    }


def request_for(arch=None, host=None, subarch=None, arch_origin="command_line"):
    variables = {}
    if arch is not None:
        variables["ARCH"] = {"origin": arch_origin, "value": arch}
    if subarch is not None:
        variables["SUBARCH"] = {"origin": "command_line", "value": subarch}
    return {"schema": "heptakernel.linux-kbuild-arch-request.v1",
            "stage": "final_nonmixed_config_invocation",
            "variables": variables, "host_machine": host,
            "make_environment_override": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw = args.request.read_bytes()
    require(len(raw) <= 16384, "request size")
    request = json.loads(raw)
    bundle = load_sources(args.repo)
    result = derive(bundle, request)
    result["input_readback"] = verify_inputs(bundle)
    result["request_file_identity"] = identity(raw)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    require(not args.output.exists(), "refuse existing output")
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "selected_architecture_makefile": result["selected_architecture_makefile"],
                      "full_Kconfig_evaluated": False, "native_invocations": 0},
                     sort_keys=True))


if __name__ == "__main__":
    main()

