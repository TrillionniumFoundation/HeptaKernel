#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the pinned two-object six-frame lease over private host buffers.

This is an explicit native consumer of a complete, previously restored static
build. It neither recompiles that build nor changes its original zero-execution
reports. Whole-buffer source/native comparison is supplemented by an independent
set-based allocation/receipt oracle and protected invalid-extent calls.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import sys
import time
import traceback
from types import ModuleType, SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native frame-reserve qualification requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-exec-frame-reserve-native.v1"
OWNER_SHA = "d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80"
PROVIDER_SHA = "d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
CHECKER_PIN = (32247, "292b893194b5f2070d58003374398c2ae14bf6f9153f57c23f8589a2f88deda8")
BUILD_REPORT_PIN = (202883, "39c23ba8c49e4e13119566a166b7d14e9e60cae9d06b339b76f69caa97c29b8e")
LIBRARY_PIN = (84672, "3a3ffe5ffd2788dc84e5080c2a7fe75380ca66ab0e6e218eb1f407bb8291a1b4")
SOURCE_MANIFEST_PIN = (243735, "3d3deeccbb50810aba639f3ae78bd943a5d75e906300451de9131661fbd3823e")
SOURCE_REPORT_PIN = (14571052, "1dc839c1efbcd7d281f92151bee386c9e86e2042348914af10340d6370079cc7")
SOURCE_ARCHIVE_SHA = "77e1687a5858b626178b6cef208dc59fcf56775bc1a622ad5dbb10570e277505"
CORPUS = Path("final-source-data/data")
ENTRIES = ("native_disk_init_exec_frame_reserve_v1",
           "native_disk_init_exec_frame_abort_v1",
           "native_disk_init_exec_frame_handoff_v1")
PROVIDER = "native_disk_init_pmm_pages"
NAMES = ("pool", "metadata", "work")
SIZES = (12288, 4096, 20480)
BEFORE, AFTER = 12288, 16384
U64 = (1 << 64) - 1
LOW, HIGH = 0xc01000, 0x4000000


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def identity(path):
    path = Path(path)
    require(path == path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode),
            "Canonical regular input required: " + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                mode=stat.S_IMODE(path.stat().st_mode))


def checked(path, pin):
    before = identity(path)
    require((before["bytes"], before["sha256"]) == tuple(pin),
            "Pinned input differs: " + str(path))
    raw = Path(path).read_bytes()
    require(identity(path) == before, "Input changed while reading: " + str(path))
    return raw, before


def save(path, value):
    raw = json_bytes(value)
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as handle:
        handle.write(raw)
    os.replace(temporary, path)


def load_checker(path):
    raw, row = checked(path, CHECKER_PIN)
    module = ModuleType("frame_reserve_native_original_checker")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, row


def bind_build(root, checker):
    checked(root / "report.json", BUILD_REPORT_PIN)
    original, receipt, observed = checker.inventory(root)
    sources = {}
    for name, pin in checker.READER_PINS.items():
        _, sources[name] = checked(root / "inputs" / name, pin)
    closure = []
    scalar = checker.nodes(root / "inputs/tests/hia_link_scalar_support.py",
                           ("elf",), dict(struct=struct), closure)
    views = checker.nodes(root / "inputs/tests/hia_link_views_support.py",
                          ("abi_records", "GuardedView"),
                          dict(Path=Path, struct=struct, elf=scalar.elf,
                               C=C, mmap=mmap, sha=sha), closure)
    binder = checker.nodes(root / "inputs/tools/build_disk_init_exec_frame_reserve_static_v1.py",
        ("bind_abi", "linked_bindings"),
        dict(Path=Path, ORDER=("owner", "pages"), EXPORTS=ENTRIES, PROVIDER=PROVIDER,
             require=require, struct=struct, sha=sha,
             original=SimpleNamespace(production=SimpleNamespace(
                 abi_records=views.abi_records,
                 retained=SimpleNamespace(object_elf=scalar.elf)))), closure)
    old = Path(original["output"])
    objects = {role: root / Path(original["objects"][role]["path"]).relative_to(old)
               for role in ("owner", "pages")}
    compiles = checker.compile_inputs(root, original, objects, scalar)
    linked = root / Path(original["graph"]["shared_library"]["path"]).relative_to(old)
    library_raw, library_row = checked(linked, LIBRARY_PIN)
    require(struct.unpack_from("<HH", library_raw, 16) == (3, 62),
            "Pinned x86-64 shared object required")
    binding = binder.linked_bindings(list(objects.values()), linked)
    require(binding == original["graph"]["linked_text_and_metadata"] and
            len(binding["objects"]) == 2 and
            sum(len(r["rel32"]) for r in binding["objects"]) == 1,
            "Complete two-object text/relocation binding differs")
    mapped = {role: dict(original["objects"][role], path=str(path))
              for role, path in objects.items()}
    abi = binder.bind_abi(mapped)
    require(abi == original["graph"]["ordinary_abi_binding"],
            "Ordinary ABI binding differs")
    require(set(binding["closed_exports"]) == set(ENTRIES) | {PROVIDER},
            "Export closure differs")
    for role in objects:
        require(original["objects"][role]["abi"] == abi["records"][role],
                "Recorded object ABI differs")
    parsed = scalar.elf(library_raw)
    require(".rela.dyn" not in parsed["sections"] and
            ".rela.plt" not in parsed["sections"] and
            ".hia.uabi" not in parsed["sections"], "Unexpected native metadata/relocations")
    text = parsed["sections"][".text"]
    require((len(text["data"]), sha(text["data"])) ==
            (73634, "a38b891584dd7a94f487a61aa8b314f92b9a06d7e6dd202d731d1219ed2ef829"),
            "Complete linked text differs")
    result = dict(original_report=receipt, source_count=len(original["source_inputs"]),
        artifact_count=len(observed), complete_original_inventory=observed,
        pinned_sources=sources, original_function_closures=closure,
        complete_compile_inputs=compiles, complete_linked_binding=binding,
        ordinary_abi_binding=abi, library=library_row,
        original_reports_preserved=True, original_compiler_invocations=4,
        original_subject_executions=0, new_compiler_invocations=0,
        new_decoder_invocations=0, static_decoder_guard_not_installed=True,
        no_static_execution_guard_changed=True)
    return result, library_raw, parsed, views.GuardedView


def source_inventory(root, manifest_path):
    raw, manifest_identity = checked(manifest_path, SOURCE_MANIFEST_PIN)
    document = json.loads(raw)
    require(document["schema"] == "heptakernel.disk-init-exec-frame-reserve-source-capsule.v1"
            and document["archive"]["sha256"] == SOURCE_ARCHIVE_SHA
            and document["member_count"] == 1100 and
            document["uncompressed_file_bytes"] == 62267517,
            "Complete source capsule differs")
    rows = {}
    for row in document["members"]:
        name = row["path"]
        rel = Path(name)
        require(name == rel.as_posix() and not rel.is_absolute() and
                not any(p in (".", "..") for p in rel.parts) and name not in rows,
                "Invalid source member")
        require(row["kind"] == "file", "Nonregular source member")
        _, seen = checked(root / rel, (row["bytes"], row["sha256"]))
        require(seen["mode"] == row["mode"], "Source member mode differs")
        rows[name] = row
    actual = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Source capsule symlink refused")
        if path.is_file():
            actual.add(path.relative_to(root).as_posix())
        else:
            require(path.is_dir(), "Source capsule special file refused")
    require(actual == set(rows) | {"restore-readback.json"}, "Source capsule inventory differs")
    restoration = json.loads((root / "restore-readback.json").read_bytes())
    require(restoration["schema"] == "heptakernel.disk-init-exec-frame-reserve-source-restore.v1"
            and restoration["status"] == "PASS"
            and restoration["complete_member_readback"] is True
            and restoration["archive_sha256"] == SOURCE_ARCHIVE_SHA
            and restoration["manifest_sha256"] == SOURCE_MANIFEST_PIN[1]
            and restoration["member_count"] == len(rows)
            and restoration["uncompressed_file_bytes"] == 62267517
            and restoration["new_native_subject_executions"] == 0
            and restoration["new_guest_executions"] == 0,
            "Original source restoration receipt differs")
    declared = {r["path"]: {k:r[k] for k in ("bytes", "sha256", "mode")}
                for r in restoration["members"]}
    require(declared == {name:{k:r[k] for k in ("bytes", "sha256", "mode")}
                         for name, r in rows.items()}, "Restoration/member declarations differ")
    return rows, dict(manifest=manifest_identity, member_count=len(rows),
        uncompressed_file_bytes=62267517, complete_member_byte_and_mode_readback=True,
        restoration_receipt=identity(root / "restore-readback.json"))


def load_corpus(root, indexed):
    raw, report_identity = checked(root / CORPUS / "report.json", SOURCE_REPORT_PIN)
    source = json.loads(raw)
    require(source["schema"] == "heptakernel.disk-init-exec-frame-reserve-source.v1"
            and source["status"] == "PASS" and source["source"] == OWNER_SHA
            and source["provider_source"] == PROVIDER_SHA and source["groups"] == 9
            and source["cases"] == len(source["tests"]) == 68
            and source["new_native_subject_executions"] == 0
            and source["new_guest_executions"] == 0 and not source["failures"],
            "Final corrected source corpus required")
    selected, excluded = [], []
    for index, declaration in enumerate(source["tests"]):
        folder = CORPUS / ("call-%04d" % index)
        rel = (folder / "trace.json").as_posix()
        row = indexed[rel]
        trace_raw, trace_identity = checked(root / rel, (row["bytes"], row["sha256"]))
        trace = json.loads(trace_raw)
        require(trace == declaration, "Per-case trace differs from final source report")
        reasons = []
        if trace["fault"] is not None:
            reasons.append("interpreter_provider_fault_injection")
        if trace["subject_sha256"] != OWNER_SHA:
            reasons.append("altered_hia_source")
        if reasons:
            excluded.append(dict(corpus_index=index, reasons=reasons,
                export=trace["export"], subject_sha256=trace["subject_sha256"],
                fault=trace["fault"], trace=trace_identity))
            continue
        require(trace["export"] in ENTRIES, "Unadmitted native export")
        item = dict(corpus_index=index, export=trace["export"],
                    expected_status=trace["status"], folder=str(folder),
                    trace=trace_identity, before={}, after={}, files={})
        for phase in ("before", "after"):
            for name in NAMES:
                relative = (folder / (name + "." + phase)).as_posix()
                row = indexed[relative]
                data, identity_ = checked(root / relative, (row["bytes"], row["sha256"]))
                item[phase][name] = data
                item["files"][name + "." + phase] = identity_
        require([sha(item["after"][n]) for n in NAMES] == trace["root_sha256"],
                "Source post-state bytes differ from trace")
        selected.append(item)
    counts = collections.Counter(reason for row in excluded for reason in row["reasons"])
    require(len(selected) == 49 and len(excluded) == 19 and
            counts == {"interpreter_provider_fault_injection":16, "altered_hia_source":3},
            "Predeclared native selection differs")
    return selected, dict(report=report_identity, corpus_calls=68,
        selection="Every final-corpus call with the original HIA SHA and fault == null",
        native_selected_calls=49, excluded_calls=19, exclusions=excluded,
        excluded_reason_counts=dict(counts), selection_uses_native_results=False,
        interpreted_provider_calls_not_counted_as_native=True,
        source_comparison_is_not_an_independent_semantic_proof=True)


def word(raw, offset=0):
    return struct.unpack_from("<Q", raw, offset)[0]


def put(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value)


def authoritative(raw):
    return raw[:256] + raw[BEFORE:BEFORE+4096] + raw[AFTER:AFTER+4096]


def allocation_model(pool, metadata):
    """Independent bitmap-set first-fit specification, never evaluates HIA."""
    require((len(pool), len(metadata)) == (12288,4096), "Model view shape")
    used, arenas = word(pool,32), word(pool,40)
    require(pool[:8] == b"HKPMM001" and metadata[:8] == b"HKMA0001" and
            word(metadata,8) == 1 and word(metadata,16) == arenas and
            1 <= arenas <= 24, "Model header")
    offsets = [word(metadata,24+8*i) for i in range(arenas+1)]
    require(offsets[0] == 32+8*arenas and offsets[-1] == used <= 4096
            and all(a < b for a,b in zip(offsets, offsets[1:])), "Model offsets")
    require(metadata[:offsets[0]] == pool[4416:4416+offsets[0]], "Model geometry header")
    choices, free_before = [], 0
    expected = bytearray(metadata)
    for arena, (start, end) in enumerate(zip(offsets, offsets[1:])):
        magic, pages, base, reserved, free, zero1, zero2, zero3 = struct.unpack_from("<8Q", metadata, start)
        require(magic == 3552580688320940353 and pages > 0
                and reserved == zero1 == zero2 == zero3 == 0
                and LOW <= base < HIGH and base % 4096 == 0
                and base + pages*4096 <= HIGH and end-start == 64+(pages+7)//8,
                "Model arena geometry")
        require(metadata[start:start+32] == pool[4416+start:4416+start+32]
                and metadata[start+40:start+64] == pool[4416+start+40:4416+start+64],
                "Model pool/metadata geometry mismatch")
        bitmap = metadata[start+64:end]
        occupied = {page for page in range(pages) if bitmap[page//8] & (1 << (page%8))}
        require(free == pages-len(occupied), "Model free count")
        require(all(not (bitmap[page//8] & (1 << (page%8)))
                    for page in range(pages, len(bitmap)*8)), "Model bitmap tail")
        free_before += free
        added = []
        for page in range(pages):
            if page not in occupied and len(choices) < 6:
                choices.append((arena,page,base+page*4096))
                added.append(page)
        for page in added:
            expected[start+64+page//8] |= 1 << (page%8)
        put(expected,start+32,free-len(added))
    require(len(choices) == 6 and free_before >= 6, "Model six-frame capacity")
    receipt = bytearray(256)
    fixed = (int.from_bytes(b"HKXRS001","little"),1,6,4096,used,arenas,
             free_before,free_before-6,1,3,LOW,HIGH,1,0,0,0)
    struct.pack_into("<16Q",receipt,0,*fixed)
    struct.pack_into("<6Q",receipt,128,*(r[2] for r in choices))
    struct.pack_into("<6Q",receipt,176,*(r[0] for r in choices))
    require(len({r[2] for r in choices}) == 6, "Model frame uniqueness")
    return bytes(expected), bytes(receipt), dict(
        physical_values=[r[2] for r in choices], arenas=[r[0] for r in choices],
        page_indices=[r[1] for r in choices], free_before=free_before,
        free_after=free_before-6, used_bytes=used, arena_count=arenas,
        physical_values_dereferenced=False)


def independent_check(item, actual, status):
    before, export = item["before"], item["export"]
    require(actual["pool"] == before["pool"], "Readonly pool changed")
    invalid_shape = tuple(len(before[n]) for n in NAMES) != SIZES
    if invalid_shape:
        require(status == (-22 & U64) and actual == before,
                "Invalid extents must refuse without payload changes")
        return dict(kind="invalid_extents", status_and_all_bytes_unchanged=True)
    if status:
        require(actual["metadata"] == before["metadata"], "Refusal changed official allocator")
        if export != ENTRIES[0]:
            require(authoritative(actual["work"]) == authoritative(before["work"]),
                    "Refusal lost lease authority")
        elif status == (-16 & U64):
            require(actual["work"] == before["work"], "Busy reserve changed work")
        else:
            require(actual["work"][:256] == before["work"][:256] == bytes(256),
                    "Reserve refusal published a lease")
        return dict(kind="refusal", official_allocator_unchanged=True,
                    authoritative_lease_preserved=True)
    if export == ENTRIES[0]:
        expected, receipt, model = allocation_model(before["pool"], before["metadata"])
        require(actual["metadata"] == expected and actual["work"][:256] == receipt,
                "Reserve differs from independent six-frame model")
        require(actual["work"][BEFORE:BEFORE+4096] == before["metadata"] and
                actual["work"][AFTER:AFTER+4096] == expected, "Reserve snapshots differ")
        return dict(kind="reserve", independent_set_model=model,
                    complete_receipt_matches=True, before_after_snapshots_match=True)
    original = before["work"][BEFORE:BEFORE+4096]
    expected, receipt, model = allocation_model(before["pool"], original)
    require(before["metadata"] == expected and before["work"][:256] == receipt
            and before["work"][AFTER:AFTER+4096] == expected, "Input lease differs from independent model")
    require(actual["work"][BEFORE:BEFORE+4096] == original and
            actual["work"][AFTER:AFTER+4096] == expected, "Lease snapshots changed")
    if export == ENTRIES[1]:
        require(actual["metadata"] == original and actual["work"][:256] == bytes(256),
                "Abort did not restore exact metadata and clear receipt")
        return dict(kind="abort", independent_set_model=model,
                    complete_allocator_restored=True, complete_receipt_cleared=True)
    handed = bytearray(receipt)
    put(handed,96,2)
    require(actual["metadata"] == before["metadata"] and actual["work"][:256] == bytes(handed),
            "Handoff did not exclusively change authoritative phase")
    return dict(kind="handoff", independent_set_model=model,
                official_allocator_unchanged=True, only_authoritative_phase_changed=True)


def load_native(raw, parsed, report):
    fd = os.memfd_create("heptakernel-frame-reserve-native-v1",
                        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        position = 0
        while position < len(raw):
            count = os.write(fd,raw[position:])
            require(count > 0,"Short native image write")
            position += count
        seals = (fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK |
                 fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        require(seals == 15,"Unexpected Linux seal constants")
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
        require(fcntl.fcntl(fd,fcntl.F_GET_SEALS) == 15 and
                os.pread(fd,len(raw),0) == raw,"Sealed native image readback differs")
        library = C.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW)
        report["generated_library_loads"] += 1
        functions = {}
        bases = set()
        exports = {}
        for name in (*ENTRIES,PROVIDER):
            function = getattr(library,name)
            address = C.cast(function,C.c_void_p).value
            require(address is not None,"Null native export")
            value = parsed["symbols"][name]["value"]
            bases.add(address-value)
            exports[name] = dict(elf_value=value,loaded_address=address)
            if name in ENTRIES:
                function.argtypes = [C.c_void_p,C.c_uint64]*3
                function.restype = C.c_uint64
                functions[name] = function
        require(len(bases) == 1,"Native exports have inconsistent load bias")
        base = bases.pop()
        section = parsed["sections"][".text"]
        require(C.string_at(base+section["address"],section["size"]) == section["data"],
                "Complete loaded text differs before calls")
        report["native_image"] = dict(seal_mask=15,loaded_exports=exports,
            complete_sealed_file_sha256=sha(raw),loaded_text_sha256=sha(section["data"]),
            complete_loaded_text_before_matches=True,
            input_library_unchanged=True,provider_export_invocations=0)
        return fd,library,functions,base
    except BaseException:
        os.close(fd)
        raise


def execute_case(item, function, GuardedView, output, report):
    target = output / ("call-%04d" % item["corpus_index"])
    target.mkdir()
    before = item["before"]
    shape = tuple(len(before[n]) for n in NAMES) != SIZES
    row = dict(corpus_index=item["corpus_index"],export=item["export"],
        expected_status=item["expected_status"],source_trace=item["trace"],
        source_files=item["files"],status="PENDING",actual_return_observed=False,
        all_payload_mappings_prot_none=shape)
    save(target/"case.json",row)
    views,protected = [],[]
    try:
        for index,name in enumerate(NAMES):
            readonly = name == "pool" or (name == "metadata" and item["export"] == ENTRIES[2])
            views.append(GuardedView(before[name],readonly=readonly,
                                     salt=(0xa5+index*11)&255,guard_end=True))
        spans=sorted((v.base,v.base+len(v.mapping)) for v in views)
        require(all(a[1] <= b[0] for a,b in zip(spans,spans[1:])),
                "Native roots are not disjoint")
        args = [word for view in views for word in (view.address,view.length)]
        if shape:
            require(item["expected_status"] == (-22 & U64),"Invalid shape expected status")
            for view in views:
                require(view.system.mprotect(view.accessible_base,view.accessible_size,0) == 0,
                        "Could not protect invalid-extent payload")
                protected.append(view)
        row["native_call_attempted"] = True
        report["native_subject_calls_attempted"] += 1
        report["native_subject_call_count_known"] = False
        report["pending_corpus_index"] = item["corpus_index"]
        save(target/"case.json",row)
        save(output/"progress.json",report)
        start = time.monotonic_ns()
        status = int(function(*args))
        row["elapsed_ns"] = time.monotonic_ns()-start
        row["actual_return_observed"] = True
        row["actual_status"] = status
        report["native_subject_calls_returned"] += 1
        report["native_subject_call_count_known"] = True
        report["pending_corpus_index"] = None
        report["calls_by_export"][item["export"]] += 1
        for view in protected:
            protection = mmap.PROT_READ if view.readonly else mmap.PROT_READ|mmap.PROT_WRITE
            require(view.system.mprotect(view.accessible_base,view.accessible_size,protection) == 0,
                    "Could not restore payload visibility")
        protected.clear()
        actual, observations = {},{}
        for name,view in zip(NAMES,views):
            observed = C.string_at(view.address,view.length)
            actual[name] = observed
            (target/(name+".after")).write_bytes(observed)
            observation = view.check(observed)
            observation.pop("payload_hex")
            observations[name] = dict(observation,actual_sha256=sha(observed),
                                      expected_sha256=sha(item["after"][name]))
        row["memory"] = observations
        require(status == item["expected_status"],"Native return differs from frozen source case")
        for name in NAMES:
            require(actual[name] == item["after"][name],
                    "Complete native "+name+" differs from frozen source case")
        row["independent_semantics"] = independent_check(item,actual,status)
        row["complete_source_native_poststate_matches"] = True
        row["status"] = "PASS"
        report["native_cases_passed"] += 1
        if shape:
            report["zero_payload_access_protected_cases"] += 1
        return row
    finally:
        for view in protected:
            require(view.system.mprotect(view.accessible_base,view.accessible_size,
                                         mmap.PROT_READ|mmap.PROT_WRITE) == 0,
                    "Failed cleanup of private mapping")
        for view in reversed(views):
            view.close()
        save(target/"case.json",row)
        save(output/"progress.json",report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static-build",type=Path,required=True)
    parser.add_argument("--source-evidence",type=Path,required=True)
    parser.add_argument("--source-manifest",type=Path,
        default=ROOT/"validation/exec-frame-reserve-cfg-fix-v1-20261231/manifest.json")
    parser.add_argument("--static-checker",type=Path,
        default=ROOT/"tools/check_disk_init_exec_frame_reserve_stack_v1.py")
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and
            sys.byteorder == "little" and C.sizeof(C.c_void_p) == 8,
            "Linux x86-64 host required")
    build,source = args.static_build.absolute(),args.source_evidence.absolute()
    output = args.output.absolute()
    for path in (build,source):
        require(path == path.resolve(strict=True) and path.is_dir(),"Canonical evidence root required")
    require(output == output.resolve() and not output.exists() and
            not any(output.is_relative_to(p) or p.is_relative_to(output)
                    for p in (build,source,ROOT)), "Fresh output outside inputs/checkout required")
    output.mkdir(parents=True,mode=0o700)
    report = dict(schema=SCHEMA,status="FAIL",scope="ordinary private host-buffer native lease qualification",
        compiler_invocations=0,decoder_invocations=0,generated_library_loads=0,
        native_subject_calls_attempted=0,native_subject_calls_returned=0,native_cases_passed=0,
        native_subject_call_count_known=True,pending_corpus_index=None,
        calls_by_export={name:0 for name in ENTRIES},zero_payload_access_protected_cases=0,
        native_internal_provider_call_count_known=False,interpreted_calls_credited_as_native=0,
        guest_executions=0,physical_frame_reads=0,physical_frame_writes=0,
        live_pmm_operations=0,default_runtime_adopted=False,full_linux_acceptance="HOLD",
        temporal_publication_order_observed=False,concurrent_lease_semantics_claimed=False,
        copied_lease_receipts_are_not_live_authority=True,cases=[])
    fd = None
    try:
        own_raw,own_identity = checked(Path(__file__).resolve(),
                                      (len(Path(__file__).read_bytes()),sha(Path(__file__).read_bytes())))
        (output/"consumer.py").write_bytes(own_raw)
        report["consumer"] = own_identity
        checker,checker_identity = load_checker(args.static_checker.absolute())
        (output/"original-static-checker.py").write_bytes(Path(args.static_checker).read_bytes())
        report["static_checker"] = checker_identity
        binding,library_raw,parsed,GuardedView = bind_build(build,checker)
        report["build_binding"] = binding
        indexed,source_binding = source_inventory(source,args.source_manifest.absolute())
        report["source_binding"] = source_binding
        selected,selection = load_corpus(source,indexed)
        report["selection"] = selection
        save(output/"selection.json",selection)
        save(output/"preflight.json",report)
        fd,library,functions,base = load_native(library_raw,parsed,report)
        for item in selected:
            report["cases"].append(execute_case(item,functions[item["export"]],
                                                GuardedView,output,report))
        section = parsed["sections"][".text"]
        require(C.string_at(base+section["address"],section["size"]) == section["data"]
                and os.pread(fd,len(library_raw),0) == library_raw
                and fcntl.fcntl(fd,fcntl.F_GET_SEALS) == 15,
                "Complete native image changed during calls")
        report["native_image"]["complete_loaded_text_after_matches"] = True
        again,_,_ = checker.inventory(build)
        require(again["source_inputs"] and identity(build/"report.json") == binding["original_report"],
                "Original build changed during native calls")
        _,source_after = source_inventory(source,args.source_manifest.absolute())
        require(source_after == source_binding,"Complete source capsule changed during calls")
        require(identity(Path(__file__).resolve()) == own_identity and
                identity(args.static_checker.absolute()) == checker_identity,
                "Consumer/original checker changed during calls")
        require(report["native_subject_calls_attempted"] ==
                report["native_subject_calls_returned"] ==
                report["native_cases_passed"] == 49 and
                report["zero_payload_access_protected_cases"] == 18,
                "Native call/shape coverage differs")
        report["independent_case_kinds"] = dict(collections.Counter(
            row["independent_semantics"]["kind"] for row in report["cases"]))
        report["complete_input_readback_after_calls"] = True
        report["status"] = "NATIVE_PRIVATE_BUFFER_PASS"
    except BaseException as exc:
        report["failure"] = dict(type=type(exc).__name__,message=str(exc),
                                 traceback=traceback.format_exc())
        raise
    finally:
        if fd is not None:
            os.close(fd)
        save(output/"report.json",report)
        print(json.dumps({k:report[k] for k in
            ("status","native_subject_calls_attempted","native_subject_calls_returned",
             "native_cases_passed","native_subject_call_count_known",
             "zero_payload_access_protected_cases","compiler_invocations",
             "decoder_invocations","guest_executions")},sort_keys=True),flush=True)


if __name__ == "__main__":
    main()
