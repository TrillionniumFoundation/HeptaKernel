#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile a five-object memory-admission coordinator with unchanged providers."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-admit qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import disk_init_memory_build_support as memory
from hia_link_views_support import abi_records

SOURCE = ROOT / "src/disk_init_memory_admit.hepta"
ABI = ROOT / "compatibility/disk-init-memory-admit-abi.json"
EXPORT = "native_disk_init_memory_admit"
PROVIDERS = (memory.MEMORY_EXPORT, *("boot_native_" + name for name in memory.PROVIDERS))
SCHEMA = "heptakernel.disk-init-memory-admit-native.v1"
sha, identity, elf = memory.sha, memory.identity, memory.object_elf
write_json, unified, prior = memory.write_json, memory.unified, memory


def own_source_paths():
    return {SOURCE, ABI, Path(__file__).resolve(), memory.SOURCE, memory.ABI,
            *memory.PROVIDERS.values(), Path(memory.__file__).resolve()}


def source_paths():
    paths = own_source_paths() | set(memory.memory_source_paths())
    paths.update(disjoint.input_paths())
    paths.update(views.input_paths())
    paths.update(unified.prelink_input_paths())
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)


def source_binding():
    raw, c = SOURCE.read_bytes(), json.loads(ABI.read_bytes())
    assert c["schema"] == "heptakernel.disk-init-memory-admit-abi.v1"
    assert c["source"] == str(SOURCE.relative_to(ROOT)) and c["source_sha256"] == sha(raw)
    assert c["profile"] == "hepta.hia.program.disjoint.v1" and c["export"] == EXPORT
    assert c["parameters"] == ["readbuf", "readbuf", "mutbuf"] and c["result"] == "u64"
    assert c["effects"] == ["read", "write", "trap"] and c["root_count"] == 3
    assert c["exact_root_bytes"] == [1048576, None, 184240]
    assert c["startup_base_symbol"] == "boot_request" and c["startup_end_symbol"] == "boot_stack"
    assert c["startup_regions"] == dict(request=[0,32],phase=[48,8],memory_count=[160,8],
        memory_status=[168,8],captured_rsp=[264,8],work=[167856,16384])
    assert c["untouched_startup_regions"] == [[0,48],[56,104],[176,167680]]
    assert c["call_order"] == ["phase=1","memory_count=u64_wrap(memory_count+1)",
        "copy request[0:32] to work[0:32]","native_disk_boot_memory(low,extra,work)",
        "memory_status=complete provider u64","return complete provider u64"]
    assert c["counter_increment"] == "u64 wrap before request copy and provider"
    assert c["status"] == dict(shape_refusal=-22,provider="original complete u64 saved then returned")
    assert c["closed_graph"] == dict(objects=5,abi_records=9,rel32_calls=4,original_provider_objects=4,native_gate_capacity=24)
    for name in ("shape_refusal_before_any_write","copy_before_provider_including_busy_refusal",
                 "no_extra_shape_or_content_prevalidation","previous_status_preserved_until_provider_returns",
                 "read_roots_immutable","all_gap_bytes_preserved","provider_status_never_truncated_or_remapped",
                 "no_outer_zeroing_or_rollback","original_provider_bodies_unchanged"):
        assert c[name] is True
    assert c["runtime_qualified"] is False and c["guest_executions"] == 0 and c["full_linux_acceptance"] == "HOLD"
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(",raw,re.M) == [EXPORT.encode(),b"memory_admit_copy_request",b"memory_admit_read_word",b"memory_admit_write_word"]
    assert raw.count(b'"function":"native_disk_boot_memory"') == 1
    assert all(token not in raw for token in (b"x86.",b"buffer.address",b"borrow.address"))
    return dict(source=identity(SOURCE),abi=identity(ABI),contract=c,original_memory_binding=memory.load_abi())


def expected_sources():
    return {memory.MEMORY_EXPORT:memory.SOURCE.read_bytes(),
        **{"boot_native_"+name:memory.adapted_source(name,path.read_bytes()) for name,path in memory.PROVIDERS.items()}}


def retained_native_providers(native):
    """Select the complete original closure from a retained admitted inventory."""
    assert len(native["object_paths"]) == len(native["object_sha256"]) == native["linked_object_count"]
    wanted, rows = expected_sources(), {}
    for path, digest in zip(native["object_paths"], native["object_sha256"], strict=True):
        path = Path(path)
        raw = path.read_bytes()
        assert sha(raw) == digest
        if ".hia.abi" not in elf(raw)["sections"]:
            continue
        records = abi_records(path)
        for name in PROVIDERS:
            if any(record["kind"] == 2 and record["name"] == name for record in records):
                assert name not in rows
                source = path.with_suffix(".hepta")
                assert source.read_bytes() == wanted[name]
                assert [row["name"] for row in records if row["kind"] == 2] == [name]
                rows[name] = dict(object=identity(path), source=identity(source), records=records)
    assert set(rows) == set(PROVIDERS)
    return dict(native_object_count=native["linked_object_count"], providers=rows)


def retained_providers(provider_report):
    """Use the small original component report, not a full kernel report."""
    provider_report = Path(provider_report).resolve()
    original = json.loads(provider_report.read_bytes())
    assert original["schema"] == "heptakernel.disk-boot-memory-native-build.v1"
    assert original["status"] == "COMPILED" and original["runtime_qualified"] is False
    gate = original["graph"]["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"]) == (4,7,3,24,0)
    for group in ("source_inputs","compiler_identities","tools","gate_files"):
        for row in original[group].values():
            assert identity(row["path"]) == row
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        assert original["gate_files"][name]["sha256"] == gate[field]
    assert identity(original["shared_library"]["path"]) == original["shared_library"]
    inventory = dict(object_paths=original["graph"]["object_paths"],
        object_sha256=original["graph"]["object_sha256"],linked_object_count=4)
    assert gate["admitted_object_sha256"] == inventory["object_sha256"]
    return dict(provider_report=identity(provider_report), **retained_native_providers(inventory))


def build(output, *, provider_report, core_compiler, views_compiler_dir, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  runtime_qualified=False, guest_executions=0, full_linux_acceptance="HOLD")
    try:
        binding, predecessor = source_binding(), retained_providers(provider_report)
        inputs = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name,row in inputs.items():
            target = output/"inputs"/name
            target.parent.mkdir(parents=True,exist_ok=True)
            raw = (ROOT/name).read_bytes()
            assert sha(raw) == row["sha256"]
            target.write_bytes(raw)
        core = Path(core_compiler).resolve()
        lock = json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core.read_bytes()) == lock["compiler_sha256"]
        views_dir, disjoint_dir = Path(views_compiler_dir).resolve(), Path(disjoint_compiler_dir).resolve()
        qualifications = dict(views=views.validate_compiler(views_dir),disjoint=disjoint.validate_compiler(disjoint_dir))
        compilers = dict(core=identity(core),views=identity(views_dir/"compiler-rebuilt-2"),
                         disjoint=identity(disjoint_dir/"compiler-rebuilt-2"))
        objects = output/"objects"
        objects.mkdir()
        caller = unified.strict.compile_twice(Path(compilers["disjoint"]["path"]),objects,"memory-admit",SOURCE.read_bytes())
        providers = {}
        for name in PROVIDERS:
            old = predecessor["providers"][name]
            profile = "disjoint" if name == memory.MEMORY_EXPORT else "views"
            row = unified.strict.compile_twice(Path(compilers[profile]["path"]),objects,name,Path(old["source"]["path"]).read_bytes())
            assert Path(row["path"]).read_bytes() == Path(old["object"]["path"]).read_bytes()
            providers[name] = row
        paths = [caller["path"]]+[providers[name]["path"] for name in PROVIDERS]
        hashes = [caller["object_sha256"]]+[providers[name]["object_sha256"] for name in PROVIDERS]
        admission = output/"admission"
        admission.mkdir()
        graph = unified.admit_and_link(core,admission,list(map(Path,paths)),exported=EXPORT,expected_object_sha256=hashes)
        result.update(status="COMPILED",binding=binding,predecessor=predecessor,
            source_inputs=inputs,compilers=compilers,compiler_qualifications=qualifications,
            caller=caller,providers=providers,graph=dict(object_paths=paths,object_sha256=hashes,**graph),
            native_object_count=5,retained_provider_count=4,original_provider_objects_byte_identical=True,
            shared_library=identity(graph["linked"]["path"]),
            gate_files={name:identity(admission/name) for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
            compile_files={p.name:identity(p) for p in sorted(objects.iterdir()) if p.is_file()})
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        raise
    finally:
        write_json(output/"report.json",result)
    return result


def verify(result):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    assert result["binding"] == source_binding()
    assert result["predecessor"] == retained_providers(result["predecessor"]["provider_report"]["path"])
    assert {str(p.relative_to(ROOT)) for p in own_source_paths()} <= set(result["source_inputs"])
    for name,row in result["source_inputs"].items():
        assert identity(ROOT/name) == row
        assert sha((Path(result["output"])/"inputs"/name).read_bytes()) == row["sha256"]
    for row in result["compilers"].values():
        assert identity(row["path"]) == row
    assert result["compiler_qualifications"] == dict(
        views=views.validate_compiler(Path(result["compilers"]["views"]["path"]).parent),
        disjoint=disjoint.validate_compiler(Path(result["compilers"]["disjoint"]["path"]).parent))
    caller,graph = result["caller"],result["graph"]
    rows = [caller]+[result["providers"][name] for name in PROVIDERS]
    for row in rows:
        raw = Path(row["path"]).read_bytes()
        assert sha(raw) == row["object_sha256"] and row["empty_PATH_identical_compiles"] == 2
        text = elf(raw)["sections"][".text"]["data"]
        assert (len(text),sha(text)) == (row["text_bytes"],row["text_sha256"])
        assert abi_records(Path(row["path"])) == row["abi"]
    assert caller["source_sha256"] == sha(SOURCE.read_bytes())
    assert caller["compiler_sha256"] == result["compilers"]["disjoint"]["sha256"]
    assert [(r["kind"],r["name"],r["parameters"],r["result"],r["effects"],r["contract"],r["calls"]) for r in caller["abi"]] == [
        (2,EXPORT,[6,6,7],1,14,1,0),(1,memory.MEMORY_EXPORT,[6,6,7],1,14,1,1)]
    for name in PROVIDERS:
        row,old = result["providers"][name],result["predecessor"]["providers"][name]
        assert row["object_sha256"] == old["object"]["sha256"] and row["source_sha256"] == old["source"]["sha256"]
        profile = "disjoint" if name == memory.MEMORY_EXPORT else "views"
        assert row["compiler_sha256"] == result["compilers"][profile]["sha256"]
    assert graph["object_paths"] == [row["path"] for row in rows]
    assert graph["object_sha256"] == [row["object_sha256"] for row in rows]
    gate = graph["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"]) == (5,9,4,24,0)
    assert gate["admitted_object_sha256"] == graph["object_sha256"]
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row = result["gate_files"][name]
        assert identity(row["path"]) == row and row["sha256"] == gate[field]
    assert identity(graph["linked"]["path"]) == result["shared_library"]
    assert result["shared_library"]["sha256"] == graph["linked"]["shared_sha256"]
    for row in result["compile_files"].values():
        assert identity(row["path"]) == row
    for name,row in (("memory-admit",caller),*result["providers"].items()):
        for generation in range(2):
            assert Path(result["compile_files"][f"{name}.compile-{generation}.stdout"]["path"]).read_bytes() == Path(row["path"]).read_bytes()
            assert result["compile_files"][f"{name}.compile-{generation}.stderr"]["bytes"] == 0
    assert result["native_object_count"] == 5 and result["retained_provider_count"] == 4
    assert result["original_provider_objects_byte_identical"] is True
    assert result["runtime_qualified"] is False and result["guest_executions"] == 0 and result["full_linux_acceptance"] == "HOLD"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("provider-report","core-compiler","views-compiler-dir","disjoint-compiler-dir","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    built = build(args.output,provider_report=args.provider_report,core_compiler=args.core_compiler,
        views_compiler_dir=args.views_compiler_dir,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=built["status"],native_objects=5,preserved_provider_objects=4,
                         caller_text_bytes=built["caller"]["text_bytes"])))


if __name__ == "__main__":
    main()
