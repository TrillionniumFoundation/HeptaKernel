#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the bitmap anonymous coordinator with eight real HIA objects.

Ordinary imports use the existing native prelink. VM contract three remains a
separate structural binding to real providers and real arena terminals. This
component gate executes no privileged entrypoint and no guest.
"""
from __future__ import annotations
import argparse
import contextlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Anonymous bitmap component checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_disk_init_bitmap_pmm_callers_v2 as author
import disk_init_bitmap_pmm_callers_v2_native_support as bitmap
import disk_init_anon_coordinator_build_support as coordinator
import disk_init_anon_model_build_support as models
import disk_init_anon_ownership_build_support as ownership
import disk_init_anon_privileged_build_support as terminals
import bootstrap_hia_vm_views as vm_compiler
import bootstrap_hia_kernel as kernel_compiler
import build_hia_vfs_linked_io as strict
import hia_primitives_native as native
import vm_views_contract as vm_contract
from hia_link_scalar_support import elf,gate_call
from hia_link_views_support import abi_records,bundle
from hia_object_snapshot import sealed_objects,verify_originals

SOURCE=ROOT/"src/disk_init_anon_coordinator_linux_bitmap_v2.hepta"
DELTA_ABI=ROOT/"compatibility/disk-init-bitmap-pmm-callers-v2.json"
SCHEMA="heptakernel.disk-init-anon-bitmap-native-component.v2"
INIT,SYSCALL="native_disk_init_anon_init","native_disk_init_anon_syscall"
ADAPTER,LEAF="native_disk_init_pmm_pages_linux_bitmap_v2","pmm_contiguous"
IMPORTS={ADAPTER if name=="native_disk_init_pmm_pages" else name:spec
         for name,spec in coordinator.IMPORTS.items()}
EXPORTS=coordinator.EXPORT_SIGNATURES
ORDINARY={
    "adapter":(ADAPTER,[6,7,7],3,14),
    "leaf":(LEAF,[6,7,7],3,14),
    "map":("native_disk_init_anon_map",[6,7,7],3,14),
    "shadow":("native_disk_init_anon_shadow",[6,7,7],3,14),
    "ownership":("native_disk_init_anon_ownership",[6,6,6],1,10)}
sha,identity,save=bitmap.sha,bitmap.identity,bitmap.save
ENTRY_INPUTS=(
    "tools/disk_init_anon_bitmap_component_v2.mk",
    ".github/workflows/hia-disk-init-anon-bitmap-component-v2.yml",
    "tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py",
    "tools/restore_hia_kernel_vmviews_compilers.py",
    "tests/test_disk_init_anon_bitmap_component_v2_build_entry.py",
    "docs/native-disk-init-anon-bitmap-component-v2.md")
COMPILER_ARGUMENTS=("core_compiler","views_compiler_dir","disjoint_compiler_dir",
                    "kernel_compiler_dir","vm_views_compiler_dir")


@contextlib.contextmanager
def source_execution_guard(enabled):
    """Keep source-only validation independent of external/native execution."""
    events=[]
    active=[enabled]
    def audit(event,arguments):
        if active[0] and event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym",
                                  "os.system","os.exec","os.posix_spawn","os.fork","os.forkpty"):
            events.append(event)
            raise AssertionError(("source-only must not execute",event))
    if enabled:
        sys.addaudithook(audit)
    try:
        yield events
    finally:
        active[0]=False


def source_binding():
    lineage=bitmap.caller_binding()
    matches=[row for row in lineage["callers"] if row["source"]==str(SOURCE.relative_to(ROOT))]
    assert len(matches)==1
    row=matches[0]
    assert row["parent"]=="src/disk_init_anon_coordinator.hepta"
    assert row["provider"]==ADAPTER and row["parent_call"]=="ac_pmm"
    assert row["root_capacity"]==40960 and row["old_reply"]==[512,24]
    assert row["adapter_io"]==[768,64] and row["preserved_io_gap"]==[792,8]
    assert row["translated_request"]==[800,32]
    assert row["exact_parent_inverse"] and row["private_scratch_seeded_from_old_reply"]
    assert row["early_invoke_refusal_preserves_old_reply"]
    assert row["replacements"]==6 and row["appended_copy_helpers"]==2
    assert sha(SOURCE.read_bytes())==row["source_sha256"]
    return dict(source=identity(SOURCE),delta_abi=identity(DELTA_ABI),delta_contract=row,
        reference=coordinator.binding(),models=models.binding(),
        ownership=ownership.binding(),privileged_terminals=terminals.source_binding())


def local_python_dependencies(entry_module=None):
    """Return imported local dependencies, independent of the host interpreter.

    A guest builder and a saved reader may import this component alongside
    unrelated tools. Those tools are not component inputs. Follow module
    references and the defining modules of imported functions/classes instead
    of treating every entry in sys.modules as a dependency.
    """
    pending=[sys.modules[__name__] if entry_module is None else entry_module]
    seen=set()
    paths=set()
    while pending:
        module=pending.pop()
        if id(module) in seen:
            continue
        seen.add(id(module))
        filename=getattr(module,"__file__",None)
        if not isinstance(filename,str):
            continue
        path=Path(filename).resolve()
        if not path.is_relative_to(ROOT) or path.suffix!=".py" or not path.is_file():
            continue
        paths.add(path)
        for value in tuple(vars(module).values()):
            dependency=value if isinstance(value,types.ModuleType) else sys.modules.get(
                getattr(value,"__module__",None))
            if isinstance(dependency,types.ModuleType):
                pending.append(dependency)
    return paths


def source_paths():
    paths=set(coordinator.source_paths())
    paths.update((SOURCE,DELTA_ABI,Path(__file__).resolve(),Path(author.__file__).resolve()))
    paths.update(ROOT/name for name in ENTRY_INPUTS)
    paths.update(ROOT/bitmap.SOURCE_FILES[name] for name in ("adapter","leaf"))
    for spec in author.PARENTS:
        paths.update(ROOT/"src"/(spec[0]+suffix) for suffix in (".hepta","_linux_bitmap_v2.hepta"))
    paths.update(native.stack.source_paths())
    paths.update(local_python_dependencies())
    return sorted(paths)


def freeze_inputs(output):
    result={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
    for name,row in result.items():
        path=output/"inputs"/name
        path.parent.mkdir(parents=True,exist_ok=True)
        raw=Path(row["path"]).read_bytes()
        assert sha(raw)==row["sha256"]
        path.write_bytes(raw)
    return result


def inspect_ordinary(path,name):
    public,parameters,result,effects=ORDINARY[name]
    expected={public:(2,parameters,result,effects,0)}
    if name=="adapter":expected[LEAF]=(1,[6,7,7],3,14,1)
    rows=abi_records(path)
    assert len(rows)==len(expected)
    assert {row["name"] for row in rows}==set(expected)
    for row in rows:
        assert row["contract"]==1 and row["register_words"]==6
        assert (row["kind"],row["parameters"],row["result"],row["effects"],row["calls"])==expected[row["name"]]
    return rows


def compile_objects(args,output,report):
    directories=dict(views=args.views_compiler_dir.resolve(),
        disjoint=args.disjoint_compiler_dir.resolve(),kernel=args.kernel_compiler_dir.resolve(),
        vmviews=args.vm_views_compiler_dir.resolve())
    compilers={name:path/"compiler-rebuilt-2" for name,path in directories.items()}
    core=args.core_compiler.resolve()
    assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    report["compiler_qualifications"]=dict(
        views=models.views.validate_compiler(directories["views"]),
        disjoint=bitmap.original.disjoint.validate_compiler(directories["disjoint"]),
        kernel=kernel_compiler.validate_compiler(directories["kernel"]),
        vmviews=vm_compiler.validate_compiler(directories["vmviews"]))
    report["tools"]={name:identity(path) for name,path in dict(core=core,**compilers).items()}
    report["tools"].update({name:identity(shutil.which(name)) for name in ("ld","nm","objcopy","objdump")})
    report["tools"]["python"]=identity(sys.executable)
    objects=output/"objects";objects.mkdir()
    records={}
    for name in ("adapter","leaf"):
        records[name]=bitmap.compile_object(objects,name,compilers["disjoint"])
    for name in ("map","shadow","ownership"):
        path=ownership.SOURCE if name=="ownership" else models.SOURCES[name]
        row=strict.compile_twice(compilers["views"],objects,name,path.read_bytes())
        records[name]=dict(object=identity(row["path"]),source=identity(path),compilation=row)
    for name in ORDINARY:
        records[name]["ordinary_abi"]=inspect_ordinary(Path(records[name]["object"]["path"]),name)
    report["ordinary_objects"]=records
    report["coordinator"]=coordinator.compile_source(
        output/"coordinator",compilers["vmviews"],SOURCE.read_bytes(),
        imports=IMPORTS,exports=EXPORTS,name="anon-bitmap-coordinator")
    tools={name:Path(report["tools"][name]["path"]) for name in ("ld","nm","objcopy")}
    report["privileged_objects"]={}
    for name,(relative,public,_) in terminals.ENTRIES.items():
        row=terminals.standalone._compile_standalone(
            output/("terminal-"+name),(ROOT/relative).read_bytes(),compilers["kernel"],public,tools)
        assert row["adaptation"]=="public ELF symbol name only"
        assert row["empty_path_identical_compiles"]==2
        assert Path(row["source"]["path"]).read_bytes()==(ROOT/relative).read_bytes()
        for index in range(2):
            assert (Path(row["path"]).parent/f"compile-{index}.stdout").read_bytes()==Path(row["native"]["path"]).read_bytes()
        assert terminals.standalone.disk.native_binding(
            Path(row["native"]["path"]).read_bytes(),Path(row["path"]).read_bytes(),public)==row["native_binding"]
        report["privileged_objects"][name]=dict(row,original_source=identity(ROOT/relative))
    report["subject_compiler_invocations"]=16
    return core


def ordinary_admission(core,output,report):
    directory=output/"ordinary-admission";directory.mkdir()
    names=tuple(ORDINARY)
    paths=[Path(report["ordinary_objects"][name]["object"]["path"]) for name in names]
    hashes=[report["ordinary_objects"][name]["object"]["sha256"] for name in names]
    with sealed_objects(paths,hashes) as snapshot:
        library,gate,receipt=native.prelink.load_gate(directory,core)
        inputs=bundle(snapshot["payloads"])
        code,answer,workspace=gate_call(gate,inputs)
        (directory/"bundle.bin").write_bytes(inputs)
        (directory/"gate-output.bin").write_bytes(answer)
        (directory/"gate-workspace.bin").write_bytes(workspace)
        assert code==0 and answer[:8]==b"HIALVO01"
        # The real adapter retains its import while its real leaf is removed.
        missing=bundle([raw for name,raw in zip(names,snapshot["payloads"]) if name!="leaf"])
        bad_code,bad_answer,bad_workspace=gate_call(gate,missing)
        (directory/"missing-leaf-bundle.bin").write_bytes(missing)
        (directory/"missing-leaf-output.bin").write_bytes(bad_answer)
        (directory/"missing-leaf-workspace.bin").write_bytes(bad_workspace)
        assert bad_code!=0
        verify_originals(paths,snapshot["payloads"])
        report["ordinary_native_prelink"]=dict(status="PASS",object_count=5,
            code=code,missing_leaf_control_code=bad_code,native_gate_calls=2,
            actual_subject_calls=0,gate_receipt=receipt,seal_mask=snapshot["seals"])
        report["prelink_gate_compiler_invocations"]=1
    rows=[row for name in ORDINARY for row in report["ordinary_objects"][name]["ordinary_abi"]]
    report["ordinary_vm_import_bindings"]=vm_contract.bind_ordinary_providers(
        report["coordinator"]["contract"],rows)
    assert {row["name"] for row in report["ordinary_vm_import_bindings"]}==set(IMPORTS)-set(vm_contract.TERMINALS)
    return paths


def link_component(output,report,ordinary):
    paths=[Path(report["coordinator"]["path"]),*ordinary,
           *(Path(row["path"]) for row in report["privileged_objects"].values())]
    assert len(paths)==8
    assert ordinary==[Path(report["ordinary_objects"][name]["object"]["path"]) for name in ORDINARY]
    hashes=[report["coordinator"]["object_sha256"],
            *(report["ordinary_objects"][name]["object"]["sha256"] for name in ORDINARY),
            *(row["object_sha256"] for row in report["privileged_objects"].values())]
    target=output/"anon-bitmap-real-component.so"
    with sealed_objects(paths,hashes) as snapshot:
        command=[report["tools"]["ld"]["path"],"-shared","--no-undefined","-Bsymbolic",
                 "--hash-style=gnu","--build-id=none","-z","noexecstack",
                 "-o",str(target),*map(str,snapshot["paths"])]
        result=subprocess.run(command,capture_output=True,timeout=60,pass_fds=snapshot["descriptors"])
        (output/"link.stdout").write_bytes(result.stdout);(output/"link.stderr").write_bytes(result.stderr)
        save(output/"link-command.json",dict(argv=command,returncode=result.returncode))
        assert result.returncode==0 and not result.stderr,result.stderr
        bound=coordinator.linked_object_bindings(snapshot["payloads"],target)
        vm=vm_contract.linked_binding(snapshot["payloads"][0],target,imports=IMPORTS,exports=EXPORTS)
        verify_originals(paths,snapshot["payloads"])
        parsed=elf(target.read_bytes())
        public={name for name,row in parsed["symbols"].items()
                if row["info"]==18 and row["section"]==parsed["sections"][".text"]["index"]}
        expected=set(EXPORTS)|{row[0] for row in ORDINARY.values()}|set(terminals.EXPORTS.values())
        assert public==expected and len(public)==9
        assert not [row for row in parsed["records"] if row["name"] and row["info"]>>4==1 and row["section"]==0]
        report["linked"]=dict(artifact=identity(target),object_paths=list(map(str,paths)),
            object_sha256=hashes,complete_text_bindings=bound,vm_binding=vm,
            linux_memfd_seals=snapshot["seals"],exports=sorted(public),
            unresolved_imports=0,actual_privileged_executions=0)
    return parsed


def stack_check(parsed,output,report):
    policy=native.stack.load_policy()
    section=parsed["sections"][".text"]
    instructions=native.stack.decode(section["data"],section["address"],report["tools"]["objdump"]["path"])
    symbols={name:row["value"] for name,row in parsed["symbols"].items()}
    spans=sorted((row["base"],row["base"]+row["text_bytes"]) for row in report["linked"]["complete_text_bindings"])
    assert len(spans)==8 and all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    capacities={INIT:65536,SYSCALL:policy["separate_stack_bytes"]["syscall"]}
    result=dict(schema=SCHEMA+".stack",status="FAIL",entries={},
        policy=identity(native.stack.POLICY),decoder=report["tools"]["objdump"],
        checker=identity(Path(native.stack.__file__).resolve()),final_image_measured=False,
        caller_and_interrupt_entry_overhead_still_require_guest_image_binding=True,
        complete_component_text_sha256=sha(section["data"]),
        capacity_sources={
            INIT:dict(kind="candidate_component_budget_for_existing_65536_byte_boot_stack",
                configured_bytes=65536,requires_final_guest_linker_layout_binding=True),
            SYSCALL:dict(kind="unchanged_existing_stack_policy",
                policy_path=str(native.stack.POLICY.relative_to(ROOT)),
                json_key="separate_stack_bytes.syscall",
                configured_bytes=policy["separate_stack_bytes"]["syscall"],
                requires_final_guest_entry_graph_binding=True)})
    try:
        for name,capacity in capacities.items():
            analyzer=native.stack.Analyzer(instructions,spans,symbols,-1,capacity)
            bound=analyzer.function(symbols[name])
            assert bound["return_sites"]>0 and not analyzer.handoff_sites
            needed=policy["minimum_capacity_multiple"]*(bound["bytes"]+8)+policy["additional_reserve_bytes"]
            rows=[dict(row) for _,row in sorted(analyzer.functions.items())]
            result["entries"][name]=dict(body_bytes=bound["bytes"],
                call_return_address_bytes=8,required_stack_bytes=needed,evaluated_capacity_bytes=capacity,
                fits_component_margin=needed<=capacity,reachable_functions=len(rows),
                reachable_instructions=len(analyzer.decoded_reachable),
                synchronous_trap_sites=len(analyzer.trap_sites),
                arithmetic_trap_sites=len(analyzer.arithmetic_trap_sites),
                longest_chain=bound["chain"],functions=rows)
        assert all(row["fits_component_margin"] for row in result["entries"].values()),result["entries"]
        result["status"]="PASS"
        return result
    finally:
        save(output/"component-stack.json",result)


def verify_inputs(output,report):
    current={str(path.relative_to(ROOT)) for path in source_paths()}
    assert current==set(report["source_inputs"]),("source closure changed",sorted(current^set(report["source_inputs"])))
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row,("source changed",name)
        assert sha((output/"inputs"/name).read_bytes())==row["sha256"]
    for row in report.get("tools",{}).values():
        assert identity(row["path"])==row
    if "linked" in report:
        for row in report["ordinary_objects"].values():
            assert identity(row["object"]["path"])==row["object"]
        for row in (report["coordinator"],*report["privileged_objects"].values()):
            assert sha(Path(row["path"]).read_bytes())==row["object_sha256"]
        assert identity(report["linked"]["artifact"]["path"])==report["linked"]["artifact"]
    assert source_binding()==report["binding"]


def run(args):
    output=args.output.resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),source_only=args.source_only,
        source_only_execution_guard=args.source_only,source_only_execution_events=[],
        subject_compiler_invocations=0,prelink_gate_compiler_invocations=0,
        actual_subject_calls=0,actual_privileged_executions=0,guest_executions=0,
        provider_doubles=False,default_runtime_installed=False,full_linux_acceptance="HOLD",
        unified_mixed_profile_native_gate=False,physical_ownership_qualified=False,
        final_guest_image_stack_qualified=False)
    try:
        with source_execution_guard(args.source_only) as events:
            report["source_only_execution_events"]=events
            report["binding"]=source_binding()
            report["source_inputs"]=freeze_inputs(output)
            if not args.source_only:
                assert all(getattr(args,name) for name in COMPILER_ARGUMENTS)
                core=compile_objects(args,output,report)
                ordinary=ordinary_admission(core,output,report)
                parsed=link_component(output,report,ordinary)
                report["component_stack"]=stack_check(parsed,output,report)
            verify_inputs(output,report)
        report["status"]="PASS"
        return report
    except BaseException as error:
        report["error"]=repr(error)
        raise
    finally:
        report["artifacts"]={str(path.relative_to(output)):identity(path)
            for path in sorted(output.rglob("*")) if path.is_file() and path!=output/"report.json"}
        save(output/"report.json",report)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only",action="store_true")
    parser.add_argument("--core-compiler",type=Path)
    for family in ("views","disjoint","kernel","vm-views"):
        parser.add_argument("--"+family+"-compiler-dir","--"+family+"-compiler-directory",
                            dest=family.replace("-","_")+"_compiler_dir",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if not args.source_only:
        missing=["--"+name.replace("_","-") for name in COMPILER_ARGUMENTS
                 if getattr(args,name) is None]
        if missing:
            parser.error("native component build requires "+", ".join(missing))
    result=run(args)
    print(json.dumps({name:result.get(name) for name in
        ("status","source_only","subject_compiler_invocations","actual_subject_calls",
         "actual_privileged_executions","guest_executions","full_linux_acceptance")},sort_keys=True))


if __name__=="__main__":
    main()
