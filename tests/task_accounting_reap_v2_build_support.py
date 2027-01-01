#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the independent six-object wait4-options v2 reap composition."""
from __future__ import annotations
import argparse, ast, json, re, shutil, struct, sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"tools")]
import author_task_accounting_reap_options_v2 as author
import author_task_accounting_reap_v1 as original_author
import task_wait4_rusage_step_build_support as wait
sha, identity, write_json = wait.sha, wait.identity, wait.write_json
elf, abi_records, disjoint, stack = wait.elf, wait.abi_records, wait.disjoint, wait.stack
EXPORT = "native_task_accounting_reap_v2"
STEP_EXPORT = "native_task_wait4_rusage_step_v2"
PLANNER_EXPORT = "native_task_wait4_plan_v2"
ACCOUNT_EXPORTS = ("native_task_accounting_init", "native_task_accounting_publish", "native_task_accounting_snapshot")
ROLES = ("reap", "caller", "planner", "owner", "rusage", "accounting")
SOURCES = {"reap": ROOT / "src/task_accounting_reap_v2.hepta",
           "caller": ROOT / "src/task_wait4_rusage_step_v2.hepta",
           "planner": ROOT / "src/task_wait4_plan_v2.hepta",
           "owner": ROOT / "src/task_terminal_wait.hepta",
           "rusage": ROOT / "src/task_rusage_values.hepta",
           "accounting": ROOT / "src/task_accounting_owner.hepta"}
EXPORTS = (EXPORT, STEP_EXPORT, PLANNER_EXPORT, *wait.owner.EXPORTS,
           *wait.usage.EXPORTS, *ACCOUNT_EXPORTS)
NAME_MAP = {"native_task_accounting_reap_v1": EXPORT,
            "native_task_wait4_rusage_step": STEP_EXPORT,
            "native_task_wait4_plan": PLANNER_EXPORT}
# Construct independent records; no imported module or original pin is mutated.
def renamed_records(rows):
    return [[NAME_MAP.get(row[0], row[0]), *row[1:]] for row in rows]
ALLOWED = {"reap": (STEP_EXPORT, ACCOUNT_EXPORTS[1]),
           "caller": tuple(NAME_MAP.get(name, name) for name in wait.IMPORTS),
           "planner": (wait.planner.PROVIDER,), "owner": (), "rusage": (), "accounting": ()}
CONTROLS = {"step-high": ("caller", STEP_EXPORT), "publish-high": ("accounting", ACCOUNT_EXPORTS[1])}
SCHEMA = "heptakernel.task-accounting-reap-native.v2"
EXPECTED_RECORDS = {
    "reap": [[EXPORT,2,[6,7,7],1,14,6,0,1],
             [STEP_EXPORT,1,[6,7,7],1,14,6,1,1],
             [ACCOUNT_EXPORTS[1],1,[6,7],1,14,4,1,1]],
    "caller": renamed_records(wait.RECORDS), "planner": renamed_records(wait.planner.RECORDS),
    "owner": renamed_records(wait.owner.RECORDS), "rusage": renamed_records(wait.usage.RECORDS),
    "accounting": [[ACCOUNT_EXPORTS[0],2,[6,7],1,14,4,0,1],
                   [ACCOUNT_EXPORTS[1],2,[6,7],1,14,4,0,1],
                   [ACCOUNT_EXPORTS[2],2,[6,6,7],1,14,6,0,1]]}

def original_source_binding():
    inputs = {pin[0]:original_author.read_pinned(ROOT,pin) for pin in original_author.INPUT_PINS}
    raw = original_author.read_pinned(ROOT,original_author.SOURCE_PIN)
    assert raw == original_author.render_source(inputs)
    contract = json.loads(original_author.read_pinned(ROOT,original_author.ABI_PIN))
    lock = json.loads(original_author.read_pinned(ROOT,original_author.LOCK_PIN))
    assert contract["exports"][0]["root_bytes"] == [64,576,2368]
    return dict(source=identity(ROOT / original_author.SOURCE_PIN[0]), abi=identity(ROOT/original_author.ABI_PIN[0]),
        source_lock=identity(ROOT/original_author.LOCK_PIN[0]), author=identity(Path(original_author.__file__)),
        contract=contract, original_providers={name:sha(data) for name,data in inputs.items()},
        original_wait_graph=wait.source_binding(), original_source_lock=lock)

def source_binding():
    checked = author.check(ROOT)
    assert checked["status"] == "SOURCE_CHECK_PASS"
    contract = json.loads((ROOT / author.ABI).read_bytes())
    assert contract["graph"] == dict(objects=6, abi_records=20, exports=13,
        external_relocations=7, complete_original_provider_exports_required=True)
    assert contract["stack_policy"] == dict(fixed_stack_bytes=65536,
        minimum_capacity_multiple=3, additional_reserve_bytes=4096,
        all_complete_export_graphs_required=True)
    assert [row["root_bytes"] for row in contract["exports"]] == [[64,336,1224],[64,576,2368]]
    return dict(source_check=checked, sources={role:identity(path) for role,path in SOURCES.items()},
        abi=identity(ROOT / author.ABI), author=identity(Path(author.__file__)), contract=contract,
        explicit_name_mapping=NAME_MAP, original_v1_derivation_reference=original_source_binding())

def source_paths():
    paths = set(wait.source_paths()) | set(SOURCES.values())
    paths.update(ROOT / pin[0] for pin in original_author.INPUT_PINS)
    paths.update(ROOT/name for name in (original_author.ABI_PIN[0],original_author.LOCK_PIN[0],
        author.ABI, "tools/author_task_accounting_reap_v1.py", "tools/author_task_accounting_reap_options_v2.py",
        "tests/task_accounting_reap_v2_build_support.py", "tests/task_accounting_reap_v2_oracle.py",
        "tests/test_task_accounting_reap_v2.py", "tests/test_task_accounting_reap_saved_v2.py", "tests/task_wait4_rusage_step_v2_oracle.py",
        "tests/task_wait4_plan_v2_cases.py", "tests/task_accounting_owner_oracle.py"))
    pending, seen = list(paths), set()
    while pending:
        original = pending.pop()
        assert not original.is_symlink() and original.resolve() == original, original
        path = original.resolve()
        if path in seen: continue
        assert path.is_relative_to(ROOT) and path.is_file(), path
        seen.add(path)
        if path.suffix != ".py": continue
        names = set()
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:names.add(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT,ROOT/"tests",ROOT/"tools"):
                candidate = directory/(name+".py")
                if candidate.is_file():pending.append(candidate)
    return sorted(seen)

def save_inputs(output):
    result={}
    for path in source_paths():
        name=str(path.relative_to(ROOT));target=Path(output)/"inputs"/name
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
        result[name]=identity(path)
    return result

def verify_inputs(output,rows):
    assert set(rows)=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        assert (Path(output)/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
    return dict(files=len(rows),current_and_saved_equal=True)

def controlled_sources(control=None):
    result={role:path.read_bytes() for role,path in SOURCES.items()}
    if control is None:return result
    role,symbol=CONTROLS[control];text=result[role].decode("ascii")
    start=text.index("fn "+symbol+"(");end=text.index("\nend\n",start)+5
    function=text[start:end];counter=[0]
    def replace(match):
        name="reap_control_status_"+str(counter[0]);counter[0]+=1
        return "  "+name+':u64 = const() {"value":4294967296}\n  ret('+name+")"
    changed=re.sub(r"^  ret\([^\n]+\)$",replace,function,flags=re.M)
    assert counter[0] and changed!=function
    result[role]=(text[:start]+changed+text[end:]).encode("ascii")
    return result

def inspect_object(role,row):
    raw=Path(row["path"]).read_bytes();assert sha(raw)==row["object_sha256"]
    parsed=elf(raw);text=parsed["sections"][".text"]
    assert (text["size"],sha(text["data"]))==(row["text_bytes"],row["text_sha256"])
    exports={n:s for n,s in parsed["symbols"].items() if s["info"]==18 and s["section"]==text["index"]}
    wanted={"reap":(EXPORT,),"caller":(STEP_EXPORT,),"planner":(PLANNER_EXPORT,),
        "owner":wait.owner.EXPORTS,"rusage":wait.usage.EXPORTS,"accounting":ACCOUNT_EXPORTS}
    assert set(exports)==set(wanted[role]),(role,exports)
    assert {n for n,s in parsed["symbols"].items() if n and s["section"]==0}==set(ALLOWED[role])
    records=abi_records(Path(row["path"]));assert records==row["abi"]
    assert {r["name"] for r in records if r["kind"]==2}==set(wanted[role])
    assert {r["name"] for r in records if r["kind"]==1}==set(ALLOWED[role])
    assert [[r[k] for k in ("name","kind","parameters","result","effects","register_words","calls","contract")] for r in records] == EXPECTED_RECORDS[role]
    meta=parsed["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,32+320*len(records))
    assert meta["data"][:8]==b"HIALVW01"
    return raw,parsed,exports,records

def text_binding(rows,library):
    assert set(rows)==set(ROLES)
    final=elf(Path(library).read_bytes());text=final["sections"][".text"]
    result,metadata,intervals,seen={},[],[],set()
    for role in ROLES:
        raw,parsed,exports,records=inspect_object(role,rows[role]);source=parsed["sections"][".text"]
        bases={final["symbols"][n]["value"]-s["value"] for n,s in exports.items()}
        assert len(bases)==1;base=bases.pop();offset=base-text["address"]
        expected=bytearray(source["data"]);rel=parsed["sections"].get(".rela.text",dict(size=0,data=b""))
        assert rel["size"]==24*len(ALLOWED[role]);calls=[]
        for at in range(0,rel["size"],24):
            slot,info,addend=struct.unpack_from("<QQq",rel["data"],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=slot and slot+4<=len(expected)
            assert expected[slot-1]==0xe8 and expected[slot:slot+4]==bytes(4)
            symbol=parsed["records"][info>>32];target=symbol["name"]
            assert target in ALLOWED[role] and symbol["section"]==0 and symbol["info"]==18
            delta=final["symbols"][target]["value"]+addend-base-slot
            struct.pack_into("<i",expected,slot,delta)
            calls.append(dict(offset=slot,target=target,displacement=delta))
        assert Counter(c["target"] for c in calls)==Counter(ALLOWED[role])
        assert 0<=offset and offset+len(expected)<=text["size"]
        assert text["data"][offset:offset+len(expected)]==expected
        assert not seen.intersection(exports);seen.update(exports)
        for name,symbol in exports.items():
            assert final["symbols"][name]["info"]==18 and final["symbols"][name]["size"]==symbol["size"]
        intervals.append((base,base+len(expected)));metadata.append(parsed["sections"][".hia.abi"]["data"])
        result[role]=dict(object_sha256=sha(raw),original_text_sha256=sha(source["data"]),
            linked_text_sha256=sha(expected),text_base=base,text_bytes=len(expected),relocations=calls,abi=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert seen==set(EXPORTS)
    assert {n for n,s in final["symbols"].items() if s["info"]==18 and s["section"]==text["index"]}==set(EXPORTS)
    assert not {n for n,s in final["symbols"].items() if n and s["section"]==0}
    assert ".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"]
    meta=final["sections"][".hia.abi"];assert meta["data"]==b"".join(metadata) and meta["size"]==6592
    assert sum(len(result[r]["abi"]) for r in ROLES)==20
    return dict(objects=result,complete_texts_preserved=True,only_declared_rel32_changed=True,
        exports=list(EXPORTS),text_sha256=sha(text["data"]),metadata_bytes=6592,records=20,external_relocations=7)

def measure_stack(library):
    parsed=elf(Path(library).read_bytes());text=parsed["sections"][".text"]
    symbols={n:s["value"] for n,s in parsed["symbols"].items()};decoder=Path(shutil.which("objdump")).resolve()
    policy=stack.load_policy();assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    instructions=stack.decode(text["data"],text["address"],decoder);results={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(text["address"],text["address"]+text["size"])],symbols,-1,65536)
        bound=analyzer.function(symbols[name]);assert bound["return_sites"]>0 and not analyzer.handoff_sites
        required=3*(bound["bytes"]+8)+4096;assert required<=65536,(name,required)
        results[name]=dict(stack_bytes=bound["bytes"],required_bytes=required,chain=bound["chain"])
    return dict(exports=results,maximum_required_bytes=max(r["required_bytes"] for r in results.values()),
        capacity_bytes=65536,multiple=3,reserve_bytes=4096,decoder=identity(decoder),
        all_complete_exports_checked=True,actual_syscall_stack_qualified=False)

def build(output,*,core_compiler,disjoint_compiler_dir,control=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    assert control is None or control in CONTROLS
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),control=control,subject_entry_calls=0,guest_executions=0,objects={})
    try:
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        report.update(binding=source_binding(),inputs=save_inputs(output),compiler_qualification=disjoint.validate_compiler(directory),
            compilers=dict(core=identity(core),disjoint=identity(directory/"compiler-rebuilt-2")))
        sources=controlled_sources(control)
        for role in ROLES:
            report["objects"][role]=wait.owner.compile_source(output/"objects",directory/"compiler-rebuilt-2",sources[role],name="reap-"+role)
            inspect_object(role,report["objects"][role]);write_json(output/"report.json",report)
        admission=output/"admission";admission.mkdir()
        paths=[Path(report["objects"][r]["path"]) for r in ROLES];hashes=[report["objects"][r]["object_sha256"] for r in ROLES]
        graph=wait.linking.admit_and_link(core,admission,paths,exported=EXPORT,expected_object_sha256=hashes)
        report.update(status="COMPILED",graph=graph,shared_library=identity(graph["linked"]["path"]),
            native_text_binding=text_binding(report["objects"],graph["linked"]["path"]),
            stack=measure_stack(graph["linked"]["path"]),source_check=verify_inputs(output,report["inputs"]))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:write_json(output/"report.json",report)
    return report

def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="COMPILED"
    assert report["binding"]==source_binding()
    assert report["source_check"]==verify_inputs(report["output"],report["inputs"])
    for row in report["compilers"].values():assert identity(row["path"])==row
    assert report["compiler_qualification"]==disjoint.validate_compiler(Path(report["compilers"]["disjoint"]["path"]).parent)
    sources=controlled_sources(report["control"])
    for role,row in report["objects"].items():
        inspect_object(role,row);path=Path(row["path"])
        assert path.with_suffix(".hepta").read_bytes()==sources[role] and row["source_sha256"]==sha(sources[role])
        assert row["compiler_sha256"]==report["compilers"]["disjoint"]["sha256"]
        assert row["empty_PATH_identical_compiles"]==2
        for index in range(2):
            assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==path.read_bytes()
            assert not path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()
    gate=report["graph"]["prelink"]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["code"])==(6,20,7,0)
    assert gate["immutable_link_inputs"] and gate["complete_readonly_input_unchanged"] and gate["linux_memfd_seals"]==15
    assert gate["admitted_object_sha256"]==[report["objects"][r]["object_sha256"] for r in ROLES]
    admission = Path(report["output"]) / "admission"
    for name, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"),
                        ("gate-workspace.bin", "workspace_sha256")):
        assert sha((admission/name).read_bytes()) == gate[field]
    assert (admission/"bundle.bin").read_bytes() == wait.linking.bundle(
        [Path(report["objects"][role]["path"]).read_bytes() for role in ROLES])
    gate_output = (admission/"gate-output.bin").read_bytes()
    assert len(gate_output) == gate["output_bytes"] == 256 and gate_output[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", gate_output, 8) == (6, 20, 7)
    assert sorted(gate["order"]) == list(range(6))
    assert list(struct.unpack_from("<6Q", gate_output, 32)) == gate["order"]
    assert gate_output[80:] == bytes(176)
    assert report["shared_library"]==identity(report["graph"]["linked"]["path"])
    assert report["native_text_binding"]==text_binding(report["objects"],report["shared_library"]["path"])
    assert report["stack"]==measure_stack(report["shared_library"]["path"])
    assert report["subject_entry_calls"]==report["guest_executions"]==0
    return report

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("core-compiler","disjoint-compiler-dir","output","verify-only"):parser.add_argument("--"+key,type=Path)
    parser.add_argument("--control",choices=sorted(CONTROLS));args=parser.parse_args()
    if args.verify_only:result=verify(json.loads(args.verify_only.read_bytes()))
    else:
        assert args.core_compiler and args.disjoint_compiler_dir and args.output
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,control=args.control)
    print(json.dumps(dict(status=result["status"],objects=6,records=20,exports=13,required_stack_bytes=result["stack"]["maximum_required_bytes"]),sort_keys=True))
