"""Execute standalone HIA combined searches and retain complete replay evidence."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes
import gzip
import json
import mmap
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_find_combined_bit_v1 as author
import hia_primitives_native as native
from hia_link_views_support import GuardedView
import linux_find_combined_bit_v1_cases as catalog

SCHEMA = "heptakernel.linux-find-combined-bit-v1-native.v1"
LOCK = ROOT / "compatibility/native-linux-find-bit-v1-linux-source-lock.json"
UPSTREAM = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
REFERENCE_PATHS = ("lib/find_bit.c", "include/linux/find.h", "include/linux/bitmap.h",
                   "include/asm-generic/bitops/__ffs.h")
SCOPE = dict(guest_executions=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def same(actual, expected, message):
    native.require(encoded(actual) == encoded(expected), message)


def inputs():
    paths = [author.SOURCE, author.CONTRACT, Path(author.__file__), Path(catalog.__file__), Path(__file__),
             ROOT / "tests/test_linux_find_combined_bit_v1_replay.py", Path(native.__file__),
             ROOT / "tests/test_hia_primitives_native_stack.py", ROOT / "tests/test_hia_primitives_native_oracle.py",
             ROOT / "tests/hia_link_scalar_support.py",
             ROOT / "tests/hia_link_views_support.py", ROOT / "tools/check_stack_unsigned_core_arithmetic.py",
             ROOT / "tools/bootstrap_hia_link_disjoint.py", ROOT / "tools/hia_ordinary_elf.py",
             ROOT / "tools/hia_view_prelink24.py", ROOT / "compatibility/hia-toolchain-lock.json",
             ROOT / "compatibility/hia-link-disjoint-toolchain-lock.json"]
    return {str(path.relative_to(ROOT)): native.identity(path) for path in paths}


def root_bytes(payload, alignment):
    return b"\xa5" * (32 + alignment) + payload + b"\x5a" * 32


class Buffer:
    def __init__(self, payload, alignment=0):
        self.payload, self.alignment = payload, alignment
        self.initial = root_bytes(payload, alignment)
        self.owner = (ctypes.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = ctypes.addressof(self.owner) + 32 + alignment
        native.require(self.address % 8 == alignment, "Actual input alignment differs from the planned offset")
        self.length = len(payload)

    def observation(self):
        return dict(alignment=self.alignment, extent=self.length, payload_hex=self.payload.hex(),
                    before_hex=self.initial.hex(), after_hex=bytes(self.owner).hex())


def expected_root(payload, alignment):
    raw = root_bytes(payload, alignment).hex()
    return dict(alignment=alignment, extent=len(payload), payload_hex=payload.hex(), before_hex=raw, after_hex=raw)


def expected_row(index, case):
    width, operation, lhs, rhs, nbits, offset, label = case
    result = catalog.model(*case)
    reference = (dict(result=result, roots=[expected_root(lhs, 0), expected_root(rhs, 0)])
                 if catalog.oracle_eligible(case) else None)
    return dict(index=index, width=width, operation=operation, nbits=nbits, offset=offset, label=label,
                result=result, roots=[expected_root(lhs, index % 8), expected_root(rhs, (index // 8) % 8)],
                oracle=reference)


def locked_sources():
    lock = json.loads(LOCK.read_bytes())
    same(lock["commit"], UPSTREAM, "Wrong Linux commit")
    sources, identities = {}, {}
    for relative in REFERENCE_PATHS:
        selected = [row for row in lock["files"] if row["upstream_path"] == relative]
        native.require(len(selected) == 1, "Missing unique Linux source lock entry")
        pin = selected[0]
        path = ROOT / "tests/linux_reference/find_bit_locked" / relative
        same(pin["local_path"], str(path.relative_to(ROOT)), "Wrong locked source path")
        raw = path.read_bytes()
        native.require(len(raw) == pin["bytes"] and native.sha(raw) == pin["sha256"], "Pinned Linux bytes differ")
        same(pin["commit"], UPSTREAM, "Wrong per-file Linux commit")
        sources[relative], identities[relative] = raw.decode(), native.identity(path)
    return sources, dict(lock=native.identity(LOCK), commit=UPSTREAM, files=identities)


def extract(pattern, text):
    matches = re.findall(pattern, text, re.MULTILINE)
    native.require(len(matches) == 1, "Locked Linux definition is not unique")
    return matches[0]


def oracle_source(width):
    sources, unused = locked_sources()
    macro = extract(r"^#define FIND_NEXT_BIT\([^\n]*\n[\s\S]*?^\}\)\n", sources["lib/find_bit.c"])
    mask = extract(r"^#define BITMAP_FIRST_WORD_MASK\(start\)[^\n]*", sources["include/linux/bitmap.h"])
    ffs = extract(r"^static __always_inline __attribute_const__ unsigned int generic___ffs\([^\n]*\n\{[\s\S]*?^\}\n",
                  sources["include/asm-generic/bitops/__ffs.h"])
    bodies = [extract(r"^unsigned long _find_next_" + operation + r"_bit\([\s\S]*?^\}\n", sources["lib/find_bit.c"])
              for operation in catalog.OPERATIONS]
    for operation in catalog.OPERATIONS:
        extract(r"^unsigned long find_next_" + operation + r"_bit\([\s\S]*?^\}\n", sources["include/linux/find.h"])
    header = ("#include <stdint.h>\n#undef __always_inline\n#undef __attribute_const__\n"
              "#define __always_inline inline __attribute__((always_inline))\n"
              "#define __attribute_const__ __attribute__((const))\n"
              "#define unlikely(condition) (condition)\n"
              "#define min(first,second) ((first) < (second) ? (first) : (second))\n"
              "#define __ffs(word) generic___ffs(word)\n"
              f"#define BITS_PER_LONG {width}\n"
              f'_Static_assert(sizeof(unsigned long) * 8 == {width}, "word width");\n'
              '#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__\n#error "little-endian required"\n#endif\n')
    text = header + mask + "\n" + ffs + "\n" + macro + "\n" + "\n".join(bodies)
    if width == 32:
        text = text.replace("unsigned long", "uint32_t").replace("~0UL", "UINT32_MAX")
    for operation in catalog.OPERATIONS:
        text = text.replace("_find_next_" + operation + "_bit", f"oracle{width}_{operation}")
    return text


def oracle_command(compiler, library, source):
    return [compiler, "-std=gnu11", "-O2", "-fno-builtin", "-fno-strict-aliasing", "-Wall", "-Wextra", "-Werror",
            "-shared", "-fPIC", "-Wl,-Bsymbolic", "-Wl,-z,noexecstack", "-o", library, source]


def inspect_oracle_library(path, width):
    expected_exports = [f"oracle{width}_{operation}" for operation in catalog.OPERATIONS]
    try:
        parsed = native.inspect_oracle_library(path, expected_exports)
    except ValueError as error:
        raise ValueError("C oracle ELF admission failed: " + str(error)) from error
    text = parsed["sections"][".text"]["data"]
    return dict(elf_type="ET_DYN", machine="x86_64", callable_dynamic_exports=expected_exports,
                text_bytes=len(text), text_sha256=native.sha(text), structurally_admitted=True)


def linux_reference(output):
    compiler = shutil.which("cc")
    native.require(compiler is not None, "C compiler required for the pinned Linux oracle")
    compiler = str(Path(compiler).resolve())
    unused, report = locked_sources()
    report["variants"], loaded = {}, {}
    for width in catalog.WIDTHS:
        source, library = output / f"linux-reference{width}.c", output / f"linux-reference{width}.so"
        source.write_text(oracle_source(width))
        argv = oracle_command(compiler, str(library), str(source))
        result = subprocess.run(argv, capture_output=True, timeout=60)
        stdout, stderr = output / f"linux-reference{width}.stdout", output / f"linux-reference{width}.stderr"
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        native.require(result.returncode == 0 and not result.stderr, "Locked C oracle compilation failed")
        admission = inspect_oracle_library(library, width)
        instance = ctypes.CDLL(str(library))
        word = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
        for operation in catalog.OPERATIONS:
            function = getattr(instance, f"oracle{width}_{operation}")
            function.argtypes, function.restype = [ctypes.c_void_p, ctypes.c_void_p, word, word], word
        loaded[width] = instance
        report["variants"][str(width)] = dict(source=native.identity(source), library=native.identity(library),
            compiler=native.identity(compiler), stdout=native.identity(stdout), stderr=native.identity(stderr),
            argv=argv, exit_code=result.returncode, elf=admission)
    return loaded, report


def verify_reference(report):
    unused, expected = locked_sources()
    same({key: report[key] for key in expected}, expected, "Locked oracle provenance differs")
    same(sorted(report["variants"]), ["32", "64"], "Wrong Linux oracle variants")
    for width in catalog.WIDTHS:
        row = report["variants"][str(width)]
        for key in ("source", "library", "compiler", "stdout", "stderr"):
            same(native.identity(row[key]["path"]), row[key], "Changed C oracle artifact " + key)
        same(inspect_oracle_library(row["library"]["path"], width), row["elf"], "Changed C oracle ELF admission")
        native.require(Path(row["source"]["path"]).read_text() == oracle_source(width), "Changed extracted C definitions")
        same(row["exit_code"], 0, "C oracle compilation did not succeed")
        native.require(not Path(row["stdout"]["path"]).read_bytes() and not Path(row["stderr"]["path"]).read_bytes(),
                       "Unexpected C compiler output")
        same(row["argv"], oracle_command(row["compiler"]["path"], row["library"]["path"], row["source"]["path"]),
             "Changed C oracle command")


def guarded_bytes(payload, page):
    size = ((len(payload) + 64 + page - 1) // page) * page
    return b"\xa5" * (size - len(payload)) + payload


def guarded_observation(view):
    return dict(logical_extent=view.length, readonly=True, guard_before=True, guard_after=True,
                before_hex=view.initial.hex(), after_hex=view.mapping[view.prefix:view.prefix + view.accessible_size].hex())


def guarded_expected(payload, page):
    raw = guarded_bytes(payload, page).hex()
    return dict(logical_extent=len(payload), readonly=True, guard_before=True, guard_after=True, before_hex=raw, after_hex=raw)


class SkippedView:
    def __init__(self, payload):
        self.page, self.length = mmap.PAGESIZE, mmap.PAGESIZE + len(payload)
        self.mapping = mmap.mmap(-1, 3 * self.page, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping[:] = b"\xa5" * (3 * self.page)
        self.mapping[self.page:self.page + len(payload)] = payload
        self.address = ctypes.addressof(ctypes.c_ubyte.from_buffer(self.mapping))
        self.initial = self.mapping[self.page:2 * self.page]
        self.system = ctypes.CDLL(None, use_errno=True)
        self.system.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.system.mprotect.restype = ctypes.c_int
        for base, protection in ((self.address, 0), (self.address + self.page, mmap.PROT_READ),
                                 (self.address + 2 * self.page, 0)):
            native.require(self.system.mprotect(base, self.page, protection) == 0, "Cannot protect skipped-prefix mapping")

    def observation(self):
        return dict(logical_extent=self.length, protected_prefix_bytes=self.page, readonly=True,
                    before_hex=self.initial.hex(), after_hex=self.mapping[self.page:2 * self.page].hex())

    def close(self):
        native.require(self.system.mprotect(self.address, 3 * self.page, mmap.PROT_READ | mmap.PROT_WRITE) == 0,
                       "Cannot release skipped-prefix mapping")
        self.mapping.close()


def protected_expected(page):
    for index, case in enumerate(catalog.protected_cases()):
        width, operation, lhs, rhs, nbits, offset, label = case
        yield dict(kind="guarded", index=index, width=width, operation=operation, nbits=nbits, offset=offset, label=label,
                   result=catalog.model(*case), roots=[guarded_expected(lhs, page), guarded_expected(rhs, page)])
    for index, case in enumerate(catalog.alias_cases()):
        payload = case["payload"]
        metadata = {key: value for key, value in case.items() if key != "payload"}
        result = catalog.model(case["width"], case["operation"], payload[case["left"]:], payload[case["right"]:],
                               case["nbits"], case["offset"])
        yield dict(kind="alias", index=index, **metadata, result=result, roots=[guarded_expected(payload, page)])
    for index, case in enumerate(catalog.pointer_cases()):
        yield dict(kind="inaccessible", index=index, **case)
    for index, case in enumerate(catalog.skipped_prefix_cases(page)):
        metadata = {key: value for key, value in case.items() if key != "payloads"}
        roots = []
        for payload in case["payloads"]:
            raw = (payload + b"\xa5" * (page - len(payload))).hex()
            roots.append(dict(logical_extent=page + len(payload), protected_prefix_bytes=page,
                              readonly=True, before_hex=raw, after_hex=raw))
        yield dict(kind="skipped-prefix", index=index, **metadata, roots=roots)
    for index, case in enumerate(catalog.padding_cases()):
        metadata = {key: value for key, value in case.items() if key != "payloads"}
        yield dict(kind="unused-padding", index=index, **metadata,
                   roots=[guarded_expected(payload, page) for payload in case["payloads"]])


def protected_worker(build_report, trace):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    loaded = native.Loaded(json.loads(build_report.read_bytes()))
    counts = Counter()
    with gzip.open(trace, "xt", encoding="utf-8") as stream:
        def record(row):
            stream.write(encoded(row) + "\n")
            counts[row["kind"]] += 1
        for index, case in enumerate(catalog.protected_cases()):
            width, operation, lhs, rhs, nbits, offset, label = case
            views = [GuardedView(data, readonly=True, guard_end=True) for data in (lhs, rhs)]
            try:
                result = loaded[author.entry(width, operation)](views[0].address, views[0].length,
                           views[1].address, views[1].length, nbits, offset)
                same(result, catalog.model(*case), "Protected result differs")
                for view, data in zip(views, (lhs, rhs), strict=True):
                    view.check(data)
                record(dict(kind="guarded", index=index, width=width, operation=operation, nbits=nbits, offset=offset,
                            label=label, result=result, roots=[guarded_observation(view) for view in views]))
            finally:
                for view in views:
                    view.close()
        for index, case in enumerate(catalog.alias_cases()):
            payload = case["payload"]
            view = GuardedView(payload, readonly=True, guard_end=True)
            try:
                result = loaded[author.entry(case["width"], case["operation"])](
                    view.address + case["left"], len(payload) - case["left"],
                    view.address + case["right"], len(payload) - case["right"], case["nbits"], case["offset"])
                expected = catalog.model(case["width"], case["operation"], payload[case["left"]:], payload[case["right"]:],
                                         case["nbits"], case["offset"])
                same(result, expected, "Aliased result differs")
                view.check(payload)
                metadata = {key: value for key, value in case.items() if key != "payload"}
                record(dict(kind="alias", index=index, **metadata, result=result, roots=[guarded_observation(view)]))
            finally:
                view.close()
        view = GuardedView(b"", readonly=True, guard_end=True)
        try:
            for index, case in enumerate(catalog.pointer_cases()):
                result = loaded[author.entry(case["width"], case["operation"])](
                    view.address, case["lengths"][0], view.address, case["lengths"][1], case["nbits"], case["offset"])
                same(result, case["result"], "Inaccessible pointer was touched or shape result differs")
                record(dict(kind="inaccessible", index=index, **{**case, "result": result}))
        finally:
            view.close()
        for index, case in enumerate(catalog.skipped_prefix_cases(mmap.PAGESIZE)):
            views = [SkippedView(payload) for payload in case["payloads"]]
            try:
                result = loaded[author.entry(case["width"], case["operation"])](
                    views[0].address, views[0].length, views[1].address, views[1].length, case["nbits"], case["offset"])
                same(result, case["result"], "Skipped prefix was read or search result differs")
                metadata = {key: value for key, value in case.items() if key != "payloads"}
                record(dict(kind="skipped-prefix", index=index, **{**metadata, "result": result},
                            roots=[view.observation() for view in views]))
            finally:
                for view in views:
                    view.close()
        for index, case in enumerate(catalog.padding_cases()):
            views = [GuardedView(payload, readonly=True, guard_end=True) for payload in case["payloads"]]
            try:
                result = loaded[author.entry(case["width"], case["operation"])](
                    views[0].address, case["lengths"][0], views[1].address, case["lengths"][1], case["nbits"], case["offset"])
                same(result, case["result"], "Unused final-word padding was read or result differs")
                for view, payload in zip(views, case["payloads"], strict=True):
                    view.check(payload)
                metadata = {key: value for key, value in case.items() if key != "payloads"}
                record(dict(kind="unused-padding", index=index, **{**metadata, "result": result},
                            roots=[guarded_observation(view) for view in views]))
            finally:
                for view in views:
                    view.close()
    loaded.check()
    print(encoded(dict(status="PASS", page_size=mmap.PAGESIZE, calls=sum(counts.values()), categories=dict(counts),
                       trace=native.identity(trace), loaded_text_unchanged=True)))


def verify_protected(receipt, build_report, python):
    same(receipt["exit_code"], 0, "Protected worker failed")
    for key in ("stdout", "stderr"):
        same(native.identity(receipt[key]["path"]), receipt[key], "Changed protected process bytes")
    native.require(not Path(receipt["stderr"]["path"]).read_bytes(), "Protected worker diagnostics")
    observed = json.loads(Path(receipt["stdout"]["path"]).read_bytes())
    same(observed["page_size"], mmap.PAGESIZE, "Changed guard-page size")
    same(native.identity(observed["trace"]["path"]), observed["trace"], "Changed protected trace")
    same(receipt["argv"], [python["path"], "-I", "-S", "-B", str(Path(__file__).resolve()),
         "--protected-worker", build_report["path"], "--protected-trace", observed["trace"]["path"]],
         "Changed protected worker command")
    counts = Counter()
    with gzip.open(observed["trace"]["path"], "rt", encoding="utf-8") as stream:
        for expected in protected_expected(mmap.PAGESIZE):
            line = stream.readline()
            native.require(bool(line), "Missing protected observation")
            same(json.loads(line), expected, "Complete protected observation differs")
            counts[expected["kind"]] += 1
        native.require(stream.read() == "", "Trailing protected observations")
    same(observed, dict(status="PASS", page_size=mmap.PAGESIZE, calls=sum(counts.values()), categories=dict(counts),
                        trace=observed["trace"], loaded_text_unchanged=True), "Protected accounting differs")
    return observed


def control_source(plan):
    name = author.entry(plan["width"], plan["operation"])
    text = author.function(plan["width"], plan["operation"])
    native.require(text.count(plan["old"]) == 1, "Control edit is not unique")
    return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + name + ")\n"
            + text.replace(plan["old"], plan["new"], 1))


def control_observation(plan, build_report, result, roots):
    width, operation, lhs, rhs, nbits, offset, label = plan["case"]
    return dict(name=plan["name"], width=width, operation=operation, nbits=nbits, offset=offset,
                expected=catalog.model(*plan["case"]), actual=result, roots=roots, detected=True,
                native_calls=1, loaded_text_unchanged=True, build_report=build_report)


def controls(output, core, compiler_directory):
    observations = []
    for plan in catalog.controls():
        directory = output / plan["name"]
        directory.mkdir()
        path = directory / "subject.hepta"
        path.write_text(control_source(plan))
        name = author.entry(plan["width"], plan["operation"])
        built = native.build(directory / "build", path, {name: author.EXPORTS[name]}, core, compiler_directory)
        loaded = native.Loaded(built)
        width, operation, lhs, rhs, nbits, offset, label = plan["case"]
        roots = [Buffer(lhs), Buffer(rhs)]
        actual = loaded[name](roots[0].address, roots[0].length, roots[1].address, roots[1].length, nbits, offset)
        same(actual, plan["actual"], "Compiled control did not exhibit its predicted defect")
        native.require(actual != catalog.model(*plan["case"]), "Incorrect implementation escaped its witness")
        same([root.observation() for root in roots], [expected_root(lhs, 0), expected_root(rhs, 0)], "Control altered input roots")
        loaded.check()
        observations.append(control_observation(plan, native.identity(directory / "build/report.json"), actual,
                                                [root.observation() for root in roots]))
    return observations


def verify_controls(observations):
    plans = catalog.controls()
    same(len(observations), len(plans), "Missing compiled mutation controls")
    for plan, row in zip(plans, observations, strict=True):
        same(native.identity(row["build_report"]["path"]), row["build_report"], "Changed mutation build report")
        built = json.loads(Path(row["build_report"]["path"]).read_bytes())
        native.verify_build(built)
        name = author.entry(plan["width"], plan["operation"])
        same(built["exports"], {name: author.EXPORTS[name]}, "Wrong control exports")
        native.require(Path(built["source"]["path"]).read_text() == control_source(plan), "Wrong compiled mutation")
        lhs, rhs = plan["case"][2:4]
        expected = control_observation(plan, row["build_report"], plan["actual"], [expected_root(lhs, 0), expected_root(rhs, 0)])
        native.require(expected["actual"] != expected["expected"], "Vacuous mutation witness")
        same(row, expected, "Changed mutation observations")


def verify_report(report):
    same(report["schema"], SCHEMA, "Wrong native report schema")
    same(report["status"], "PASS", "Incomplete native campaign")
    same(report["scope"], SCOPE, "Scope promotion is not part of this component")
    same(report["loaded_text_unchanged"], True, "Incomplete loaded-text evidence")
    same(report["observed"], dict(complete_input_roots=True, complete_accessible_mappings=True, readonly_aliases=True),
         "Incomplete memory observations")
    same(report["source_inputs"], inputs(), "Campaign source closure changed")
    same(report["literal_controls"], catalog.literals(), "Independent literal controls differ")
    for name, identity in report["source_inputs"].items():
        raw = (Path(report["source_snapshot"]) / name).read_bytes()
        native.require(len(raw) == identity["bytes"] and native.sha(raw) == identity["sha256"], "Source snapshot differs")
    for key in ("python", "build_report", "journal", "protected_process"):
        same(native.identity(report[key]["path"]), report[key], "Changed campaign artifact " + key)
    author.check()
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    same(built["source"], native.identity(author.SOURCE), "Wrong native HIA source")
    same(built["exports"], author.EXPORTS, "Wrong native exports")
    native.verify_build(built)
    verify_reference(report["linux_reference"])
    counts, categories, alignments = Counter(), Counter(), set()
    oracle_count = refused = 0
    with gzip.open(report["journal"]["path"], "rt", encoding="utf-8") as stream:
        for index, case in enumerate(catalog.cases()):
            line = stream.readline()
            native.require(bool(line), "Missing native observation")
            wanted = expected_row(index, case)
            same(json.loads(line), wanted, "Saved complete result/root differs at " + str(index))
            counts[author.entry(case[0], case[1])] += 1
            categories[case[-1]] += 1
            alignments.add((index % 8, (index // 8) % 8))
            oracle_count += wanted["oracle"] is not None
            refused += catalog.shape(case[0], len(case[2]), len(case[3]), case[4], case[5]) == catalog.INVALID
        native.require(stream.read() == "", "Trailing native observations")
    same(report["native_calls"], sum(counts.values()), "Changed native count")
    same(report["calls_by_export"], dict(counts), "Changed per-export counts")
    same(report["categories"], dict(categories), "Changed corpus categories")
    same(report["alignments"], [list(item) for item in sorted(alignments)], "Changed root alignment coverage")
    same(report["linux_oracle_calls"], oracle_count, "Changed Linux oracle count")
    same(report["bounded_refusals"], refused, "Changed refusal count")
    protected = verify_protected(json.loads(Path(report["protected_process"]["path"]).read_bytes()),
                                 report["build_report"], report["python"])
    same(report["protected_calls"], protected["calls"], "Changed protected count")
    same(report["protected_categories"], protected["categories"], "Changed protected categories")
    verify_controls(report["controls"])
    return dict(status="PASS", saved_observations=sum(counts.values()), linux_oracle_observations=oracle_count,
                bounded_refusals=refused, protected_observations=protected["calls"],
                compiled_incorrect_observations=len(report["controls"]),
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), scope=SCOPE.copy(),
                  python=native.identity(sys.executable))
    try:
        author.check()
        report["literal_controls"] = catalog.literals()
        report["source_inputs"], report["source_snapshot"] = inputs(), str(output / "source")
        for name, identity in report["source_inputs"].items():
            target = output / "source" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(identity["path"]).read_bytes())
        if args.build_report:
            build_path = args.build_report.resolve()
            built = json.loads(build_path.read_bytes())
            same(built["source"], native.identity(author.SOURCE), "Prebuilt source differs")
            same(built["exports"], author.EXPORTS, "Prebuilt exports differ")
            native.verify_build(built)
        else:
            built = native.build(output / "build", author.SOURCE, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
            build_path = output / "build/report.json"
        report["build_report"] = native.identity(build_path)
        loaded = native.Loaded(built)
        oracles, report["linux_reference"] = linux_reference(output)
        counts, categories, alignments = Counter(), Counter(), set()
        oracle_count = refused = 0
        journal = output / "observations.jsonl.gz"
        with gzip.open(journal, "xt", encoding="utf-8") as stream:
            for index, case in enumerate(catalog.cases()):
                width, operation, lhs, rhs, nbits, offset, label = case
                roots = [Buffer(lhs, index % 8), Buffer(rhs, (index // 8) % 8)]
                result = loaded[author.entry(width, operation)](roots[0].address, roots[0].length,
                            roots[1].address, roots[1].length, nbits, offset)
                reference = None
                if catalog.oracle_eligible(case):
                    c_roots = [Buffer(lhs), Buffer(rhs)]
                    native.require(all(root.address % (width // 8) == 0 for root in c_roots), "Unaligned C oracle input")
                    value = getattr(oracles[width], f"oracle{width}_{operation}")(
                        c_roots[0].address, c_roots[1].address, nbits, offset)
                    reference = dict(result=value, roots=[root.observation() for root in c_roots])
                    oracle_count += 1
                row = dict(index=index, width=width, operation=operation, nbits=nbits, offset=offset, label=label,
                           result=result, roots=[root.observation() for root in roots], oracle=reference)
                same(row, expected_row(index, case), "Native/C/model mismatch at case " + str(index))
                stream.write(encoded(row) + "\n")
                counts[author.entry(width, operation)] += 1
                categories[label] += 1
                alignments.add((index % 8, (index // 8) % 8))
                refused += catalog.shape(width, len(lhs), len(rhs), nbits, offset) == catalog.INVALID
        loaded.check()
        argv = [report["python"]["path"], "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(build_path), "--protected-trace", str(output / "protected.jsonl.gz")]
        process = subprocess.run(argv, capture_output=True, timeout=180)
        stdout, stderr = output / "protected.stdout", output / "protected.stderr"
        stdout.write_bytes(process.stdout)
        stderr.write_bytes(process.stderr)
        receipt = dict(argv=argv, exit_code=process.returncode, stdout=native.identity(stdout), stderr=native.identity(stderr))
        native.save(output / "protected-process.json", receipt)
        protected = verify_protected(receipt, report["build_report"], report["python"])
        report.update(journal=native.identity(journal), protected_process=native.identity(output / "protected-process.json"),
                      protected_calls=protected["calls"], protected_categories=protected["categories"],
                      native_calls=sum(counts.values()), calls_by_export=dict(counts), categories=dict(categories),
                      alignments=[list(item) for item in sorted(alignments)], linux_oracle_calls=oracle_count,
                      bounded_refusals=refused, loaded_text_unchanged=True,
                      observed=dict(complete_input_roots=True, complete_accessible_mappings=True, readonly_aliases=True))
        report["controls"] = controls(output, built["core"]["path"], Path(built["compiler"]["path"]).parent)
        report["status"] = "PASS"
        result = verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(encoded(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("core-compiler", "disjoint-compiler-dir", "output", "build-report", "verify-only",
                 "protected-worker", "protected-trace"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.protected_worker:
        if args.protected_trace is None:
            parser.error("Protected worker requires --protected-trace")
        return protected_worker(args.protected_worker, args.protected_trace)
    if args.verify_only:
        print(encoded(verify_report(json.loads(args.verify_only.read_bytes()))))
        return
    if not args.output or not (args.build_report or (args.core_compiler and args.disjoint_compiler_dir)):
        parser.error("Run requires a fresh --output and either both compiler paths or --build-report")
    campaign(args)


if __name__ == "__main__":
    main()
