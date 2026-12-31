#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare the runner-local runtime105 default after complete guest qualification.

This keeps the workflow's original report, image and source checks. It accepts
the explicit runtime102/v1 and runtime104/v2 default selections; it never marks
a build as guest-qualified or changes the repository's remote default itself.
"""
from __future__ import annotations
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Default preparation requires assertions")

SCHEMA = "heptakernel.runner-default105-adoption-control.v1"
WORKFLOW = ".github/workflows/hia-production-kernel-entry-v3.yml"
DEFAULTS = {
    b"all: production-kernel\n": ("production-kernel", b"include tools/hia_production_boot_v1.mk\n"),
    b"all: production-kernel-v2\n": ("production-kernel-v2", b"include tools/hia_production_boot_v2.mk\n"),
}
NEW_INCLUDE = b"include tools/hia_production_boot_v3.mk\n"
NEW_GOAL = b"all: production-kernel-v3\n"


def identity(path):
    path = Path(path).resolve(strict=True)
    assert path.is_file()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs)


def checked(row):
    assert identity(row["path"]) == row, ("changed identity", row["path"])
    return Path(row["path"])


def save(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def canonical_v3_route(before, lines, goal):
    """Recognize only the exact route emitted by an ancestor transformation.

    This checks the production include declarations and the root all rule.
    Source/image custody and complete guest admission remain mandatory in
    prepare(); recognizing a route never substitutes for those checks.
    """
    includes = {version: f"include tools/hia_production_boot_v{version}.mk\n".encode()
                for version in (1, 2, 3)}
    mentions = [line for line in lines
                if re.match(rb"^[ \t]*(?:-?include|sinclude)\b", line)
                and b"hia_production_boot_" in line]
    assert mentions.count(includes[1]) == mentions.count(includes[3]) == 1
    assert mentions.count(includes[2]) in (0, 1)
    assert all(line in includes.values() for line in mentions), "noncanonical production include"
    for version, include in includes.items():
        assert lines.count(include) == mentions.count(include), ("hidden production include", version)
    added_at = lines.index(includes[3])
    assert added_at > 0 and lines[added_at - 1] in (includes[1], includes[2]), \
        "runtime105 include must immediately follow its canonical ancestor include"
    anchor = 1 if lines[added_at - 1] == includes[1] else 2

    # The canonical entry rule has no inline or following recipe. Reject an
    # alternate recipe prefix and direct root redefinitions of included entry
    # targets as well; their recipes belong to the admitted .mk files.
    assert not any(re.match(rb"^[ \t]*(?:(?:override|export|private)\s+)*(?:(?:define|undefine)\s+)?[.]RECIPEPREFIX\b", line)
                   for line in lines), "custom recipe prefix in default route"
    direct_targets = {b"production-kernel", b"production-kernel-v2", b"production-kernel-v3",
                      b"build-production-kernel-v3", b"verify-production-kernel-v3"}
    in_all = False
    conditional_depth = define_depth = 0
    critical = {lines.index(goal)} | {i for i, line in enumerate(lines) if line in includes.values()}
    for index, line in enumerate(lines):
        if line.startswith(b"\t"):
            assert not in_all, "root all rule acquired a recipe"
            continue
        code = line.split(b"#", 1)[0].strip()
        if not code:
            continue
        if re.match(rb"(?:(?:override|export|private)\s+)*define\b", code):
            define_depth += 1
        elif code == b"endef":
            define_depth -= 1
            assert define_depth >= 0
        elif not define_depth:
            if re.match(rb"(?:ifeq|ifneq|ifdef|ifndef)\b", code):
                conditional_depth += 1
            elif code == b"endif":
                conditional_depth -= 1
                assert conditional_depth >= 0
        if index in critical:
            assert define_depth == conditional_depth == 0, "conditional or defined production route"
        if define_depth:
            continue
        # A new target ends the preceding recipe region. Assignments and
        # conditional directives do not license a recipe on the all rule.
        if b":" in code:
            colon = code.index(b":")
            assignment = ((b"=" in code and code.index(b"=") < colon)
                          or code[colon:].startswith((b":=", b"::=", b":::=")))
            if not assignment:
                targets = code[:colon].split()
                assert not direct_targets.intersection(targets), "root redefines an included entry target"
                in_all = b"all" in targets
    assert define_depth == conditional_depth == 0, "unbalanced route directives"
    old_goal = b"all: production-kernel\n" if anchor == 1 else b"all: production-kernel-v2\n"
    restored = before.replace(NEW_INCLUDE, b"", 1).replace(NEW_GOAL, old_goal, 1)
    reproduced, _ = transform_makefile(restored)
    assert reproduced == before, "already-selected route lacks an exact canonical source inverse"
    return before, dict(previous_default_target="production-kernel-v3",
                        selected_default_target="production-kernel-v3", root_make_changes=0,
                        complete_source_inverse=True, already_selected_default=True)


def transform_makefile(before):
    """Transform an ancestor route, or verify a canonical already-selected v3."""
    assert type(before) is bytes
    lines = before.splitlines(keepends=True)
    defaults = [line for line in lines if re.match(
        rb"^[ \t]*(?:(?:override|export|private)\s+)*(?:(?:define|undefine)\s+)?[.]DEFAULT_GOAL\b", line)]
    assert defaults == [b".DEFAULT_GOAL := all\n"], "unexpected default-goal assignment"
    # Recognize additional grouped/multiple-target rules as ambiguous too;
    # recipe text and comments containing "all:" are not target declarations.
    goals = []
    for line in lines:
        code = line.split(b"#", 1)[0]
        if not line.startswith(b"\t") and b":" in code and b"all" in code.split(b":", 1)[0].split():
            goals.append(line)
    assert len(goals) == 1 and (goals[0] in DEFAULTS or goals[0] == NEW_GOAL), \
        "ambiguous or unsupported all target"
    if goals[0] == NEW_GOAL:
        return canonical_v3_route(before, lines, goals[0])
    old_goal = goals[0]
    previous_target, old_include = DEFAULTS[old_goal]
    for version in (1, 2, 3):
        include = f"include tools/hia_production_boot_v{version}.mk\n".encode()
        mentions = [line for line in lines if re.match(rb"^[ \t]*(?:-?include|sinclude)\b", line)
                    and f"hia_production_boot_v{version}.mk".encode() in line]
        if version == 1 or include == old_include:
            assert mentions == [include], ("missing or ambiguous entry include", version)
        elif version == 2:
            assert mentions in ([], [include]), "ambiguous runtime104 include"
        else:
            assert not mentions, "runtime105 include already present"
    assert before.count(old_goal) == before.count(old_include) == 1
    assert before.count(NEW_INCLUDE) == before.count(NEW_GOAL) == 0
    after = before.replace(old_include, old_include + NEW_INCLUDE, 1).replace(old_goal, NEW_GOAL, 1)
    assert after.replace(NEW_INCLUDE, b"", 1).replace(NEW_GOAL, old_goal, 1) == before
    return after, dict(previous_default_target=previous_target,
                       selected_default_target="production-kernel-v3",
                       root_make_changes=2, complete_source_inverse=True)


def prepare(root, checkout):
    root, checkout = Path(root).resolve(), Path(checkout).resolve()
    original_root = root / "entry"
    entry = read(original_root / "report.json")
    assert entry["schema"] == "heptakernel.production-kernel-entry.v3"
    assert entry["status"] == "BUILT" and entry["native_objects"] == 105 and entry["mode"] == "fresh"
    assert entry["source_inputs"]["Makefile"] == identity(checkout / "Makefile")
    selected = entry["composition_report"]
    current = checked(selected)
    images = entry["kernel"]
    assert set(images) == {"linked", "image"}
    for row in images.values():
        checked(row)
    execution_path = original_root / "execution/report.json"
    aggregate_path = original_root / "aggregate/report.json"
    execution, aggregate = read(execution_path), read(aggregate_path)
    schema = "heptakernel.disk-init-user-entry-runtime-qualification.v1"
    for value, wanted in ((execution, schema), (aggregate, schema + ".aggregate")):
        assert value["schema"] == wanted and value["status"] == "PASS"
        assert value["build_report"] == selected and value["runtime_image"] == images["image"]
        assert value["native_linked_object_count"] == 105
        assert value["runtime_qualified"] is True and value["complete_production_matrix_qualified"] is True
        assert value["counts"]["boots"] == 24 and value["counts"]["complete_24_case_matrix"] is True
        assert len(value["results"]) == len({(r["suite"], r["case"]["name"]) for r in value["results"]}) == 24
        assert value["all_captured_cases_semantically_replayed"] is True
        assert value["default_runtime_installed"] is False and value["full_linux_acceptance"] == "HOLD"
    assert execution["new_guest_executions"] == 24 and execution["development_filtered"] is False
    assert execution["selected_suites"] == ["runtime", "anon", "mprotect", "usercopy"]
    assert aggregate["new_guest_executions"] == 0 and aggregate["qualified_observed_guest_boots"] == 24
    assert aggregate["execution_reports"] == [identity(execution_path)]
    assert execution["counts"] == aggregate["counts"]
    forbidden = {"Makefile", "README.md", "docs/build.md"}
    forbidden_paths = {(checkout / name).resolve() for name in forbidden}
    closures = {}
    for count, stem in ((105, "user-entry"), (104, "memory-commit"), (103, "paging-config"), (102, "anon-config")):
        assert current.is_relative_to(original_root)
        built = read(current)
        assert built["schema"] == "heptakernel.disk-init-" + stem + "-runtime-build.v1"
        assert built["status"] == "BUILT" and built["native_linked_object_count"] == count
        if count == 105:
            assert {key: built["executable"][key] for key in ("linked", "image")} == images
        sources = built["source_inputs"]
        assert type(sources) is dict and sources
        for name, row in sources.items():
            source = (checkout / name).resolve()
            assert source.is_relative_to(checkout) and str(source.relative_to(checkout)) == name
            assert name not in forbidden and source not in forbidden_paths, ("default file in original closure", count, name)
            assert checked(row) == source
        closures[str(count)] = dict(report=identity(current), source_inputs=sources)
        if count != 102:
            current = checked(built["baseline_report"])
    custody = {str(p.relative_to(original_root)): identity(p)
               for p in sorted(original_root.rglob("report.json")) if p.is_file()}
    makefile = checkout / "Makefile"
    before = makefile.read_bytes()
    after, transformation = transform_makefile(before)
    output = root / "default-check"
    output.mkdir(mode=0o700)
    (output / "Makefile.before").write_bytes(before)
    (output / "Makefile.after").write_bytes(after)
    patch = "".join(difflib.unified_diff(before.decode().splitlines(True), after.decode().splitlines(True),
                                       fromfile="a/Makefile", tofile="b/Makefile"))
    (output / "Makefile.patch").write_text(patch)
    report = dict(schema=SCHEMA, status="PREPARED", original_entry=identity(original_root / "report.json"),
                  original_root=str(original_root), composition_report=selected, kernel=images,
                  source_closures=closures, original_reports=custody,
                  execution=identity(execution_path), aggregate=identity(aggregate_path),
                  make_before=identity(makefile), make_before_copy=identity(output / "Makefile.before"),
                  make_after_copy=identity(output / "Makefile.after"), make_patch=identity(output / "Makefile.patch"),
                  unchanged_documentation_inputs={name: identity(checkout / name) for name in ("README.md", "docs/build.md")},
                  workflow=identity(checkout / WORKFLOW), preparation_tool=identity(__file__),
                  make_transformation=transformation, root_make_changes=transformation["root_make_changes"],
                  main_default_changed=False, default_runtime_installed=False,
                  new_guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    assert makefile.read_bytes() == before
    if after != before:
        makefile.write_bytes(after)
    assert makefile.read_bytes() == after
    report.update(status="READY_FOR_ADOPTION", make_after=identity(makefile))
    save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--checkout", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.root, args.checkout)
    print(json.dumps({key: result[key] for key in
                      ("schema", "status", "composition_report", "make_before", "make_after", "make_transformation")},
                     sort_keys=True))


if __name__ == "__main__":
    main()
