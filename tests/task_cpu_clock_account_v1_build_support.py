#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and recheck the seven complete CPU clock/accounting objects and controls."""
from __future__ import annotations
import argparse,ast,hashlib,json,os,re,shutil,struct,sys,tempfile
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("CPU-clock-account qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
_SOURCE_CACHE=tempfile.TemporaryDirectory(prefix="heptakernel-cpu-clock-account-source-")
sys.pycache_prefix=_SOURCE_CACHE.name
sys.dont_write_bytecode=True
_REPOSITORY_READS=set()
def _record_repository_read(event,args):
    if event!="open" or not isinstance(args[0],(str,bytes,os.PathLike)):return
    path=Path(os.fsdecode(args[0])).resolve()
    if not path.is_relative_to(ROOT) or not path.is_file():return
    mode,flags=args[1:3]
    reading=("r" in mode or "+" in mode) if isinstance(mode,str) else flags&os.O_ACCMODE!=os.O_WRONLY
    if not reading:return
    assert path.suffix not in (".pyc",".pyo"),"Repository bytecode imports are outside source qualification"
    _REPOSITORY_READS.add(path)
sys.addaudithook(_record_repository_read)
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import author_task_cpu_clock_account_v1 as author

SOURCE=ROOT/"src/task_cpu_clock_account_v1.hepta"
ABI=ROOT/"compatibility/task-cpu-clock-account-v1-abi.json"
AUTHOR=ROOT/"tools/author_task_cpu_clock_account_v1.py"
DOC=ROOT/"docs/native-task-cpu-clock-account-v1.md"
ORACLE=ROOT/"tests/task_cpu_clock_account_v1_oracle.py"
HOST=ROOT/"tests/test_task_cpu_clock_account_v1.py"
SOURCES={"bridge":SOURCE,"step":ROOT/"src/task_cpu_clock_step_v1.hepta",
 "clock":ROOT/"src/hpet_clock_domain_v1.hepta","converter":ROOT/"src/hpet_epoch_ns_values_v1.hepta",
 "cpu":ROOT/"src/task_cpu_intervals_v1.hepta","publication":ROOT/"src/task_cpu_accounting_publish_v1.hepta",
 "accounting":ROOT/"src/task_accounting_owner.hepta"}
ROLE_EXPORTS={"bridge":author.EXPORTS,"step":author.step.EXPORTS,"clock":author.clock.EXPORTS,
 "converter":(author.clock.CONVERTER,),"cpu":author.cpu.EXPORTS,"publication":author.publication.EXPORTS,
 "accounting":author.accounting.EXPORTS}
IMPORTS={"bridge":(author.CLOCK_STEP,author.CPU_PUBLISH),
 "step":(author.step.CLOCK_SAMPLE,author.step.CPU_UPDATE),"clock":(author.clock.CONVERTER,),
 "converter":(),"cpu":(),"publication":(author.publication.CPU_SNAPSHOT,author.publication.ACCOUNTING_PUBLISH),"accounting":()}
ROLES=("bridge","step","clock","converter","cpu","publication","accounting")
EXPORTS=tuple(name for role in ROLES for name in ROLE_EXPORTS[role])
FUNCTIONS=author.FUNCTIONS
OBJECT_NAMES={"bridge":"cpu-clock-account-v1","step":"cpu-clock-step-v1","clock":"clock-domain-v1",
 "converter":"epoch-ns-values-v1","cpu":"cpu-intervals-v1","publication":"cpu-accounting-publish-v1","accounting":"accounting-owner"}
RECORDS={"bridge":[[author.EXPORTS[0],2,[6,6,7],1,14,6,0,1],
                   [author.CLOCK_STEP,1,[6,6,7],1,14,6,1,1],[author.CPU_PUBLISH,1,[6,6,7],1,14,6,1,1]],
 "step":[[author.step.EXPORTS[0],2,[6,6,7],1,14,6,0,1],
         [author.step.CLOCK_SAMPLE,1,[6,6,7],1,14,6,1,1],[author.step.CPU_UPDATE,1,[6,7],1,14,4,1,1]],
 "clock":[[name,2,[6,6,7],1,14,6,0,1] for name in author.clock.EXPORTS]+[[author.clock.CONVERTER,1,[6,7],1,14,4,1,1]],
 "converter":[[author.clock.CONVERTER,2,[6,7],1,14,4,0,1]],
 "cpu":[[name,2,[6,7] if i<2 else [6,6,7],1,14,4 if i<2 else 6,0,1] for i,name in enumerate(author.cpu.EXPORTS)],
 "publication":[[author.publication.EXPORTS[0],2,[6,6,7],1,14,6,0,1],
                [author.publication.CPU_SNAPSHOT,1,[6,6,7],1,14,6,1,1],
                [author.publication.ACCOUNTING_PUBLISH,1,[6,7],1,14,4,1,1]],
 "accounting":[[name,2,[6,7] if i<2 else [6,6,7],1,14,4 if i<2 else 6,0,1] for i,name in enumerate(author.accounting.EXPORTS)]}
METADATA_BYTES=7*32+320*19
SCHEMA="heptakernel.task-cpu-clock-account-native-build.v1"
CONTROL_SCHEMA="heptakernel.task-cpu-clock-account-controlled-build.v1"
CONTROL_SPEC={"step-high-zero":("step",1<<32),"step-high-stale":("step",(1<<32)+8),
 "publication-high-zero":("publication",1<<32),"publication-high-exhausted":("publication",(1<<33)-75)}
PINS={**author.PINS,**author.clock.PINS,**author.clock.converter.PINS,
      "tools/check_stack_unsigned_core_arithmetic.py":"a970feef82e987e6609af29762c49e18b08ceae23c2cbbdcfa4427b3f16d6af5"}

def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def write_json(path,value):
    path=Path(path);raw=(json.dumps(value,indent=2,sort_keys=True)+"\n").encode()
    temporary=path.with_name(path.name+".writing")
    with temporary.open("wb")as stream:
        stream.write(raw);stream.flush()
        import os
        os.fsync(stream.fileno())
    temporary.replace(path)
    assert path.read_bytes()==raw

def source_paths():
    """Fresh file existence and raw bytes; closure is never a fixed count."""
    paths={*SOURCES.values(),ABI,AUTHOR,DOC,ORACLE,HOST,Path(__file__).resolve()}
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update(ROOT/name for name in PINS)
    pending=[path for path in paths if path.suffix==".py"]
    seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path)
        assert path.is_relative_to(ROOT)and path.is_file()and not path.is_symlink()
        raw=path.read_bytes();tree=ast.parse(raw,filename=str(path))
        names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                names.update(alias.name.split(".")[0]for alias in node.names)
            elif isinstance(node,ast.ImportFrom)and node.level==0 and node.module:
                names.add(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT,ROOT/"tests",ROOT/"tools"):
                candidate=directory/(name+".py")
                if candidate.is_file():
                    assert candidate.resolve().is_relative_to(ROOT)and not candidate.is_symlink()
                    paths.add(candidate);pending.append(candidate)
    for path in paths:assert path.is_file()and path.resolve().is_relative_to(ROOT)and not path.is_symlink()
    return sorted({path.resolve()for path in paths})

def source_binding():
    pinned={}
    for name,want in PINS.items():
        assert sha((ROOT/name).read_bytes())==want,name
        pinned[name]=identity(ROOT/name)
    authored=author.check(ROOT)
    raw=SOURCE.read_bytes();contract=json.loads(ABI.read_bytes())
    assert raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    assert raw.splitlines()[0]==b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
    assert tuple(re.findall(rb"^fn ([A-Za-z_][A-Za-z0-9_]*)",raw,re.M))==tuple(name.encode() for name in FUNCTIONS)
    assert re.findall(rb"^exports\(([^\n]*)\)",raw,re.M)==[",".join(author.EXPORTS).encode()]
    expected_imports=[author.CLOCK_STEP+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)",
                      author.CPU_PUBLISH+"(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)"]
    assert re.findall(rb"^import ([^\n]+)",raw,re.M)==[name.encode() for name in expected_imports]
    assert contract["schema"]=="heptakernel.task-cpu-clock-account-abi.v1"
    assert contract["source"]==str(SOURCE.relative_to(ROOT)) and contract["source_sha256"]==sha(raw)
    assert [row["name"] for row in contract["exports"]]==list(author.EXPORTS)
    assert [row["root_bytes"] for row in contract["exports"]]==[[64,120,1880]]
    assert contract["complete_graph"]==dict(objects=7,exports=12,ABI_records=19,external_relocations=7,all_original_provider_objects_complete=True)
    assert contract["untouched_providers"]==author.PINS
    assert contract["status"]["provider_status_forwarded_full_u64"] is True
    assert contract["workspace"]["public_CPU"]==[0,128]
    assert contract["workspace"]["public_accounting"]==[128,456]
    assert contract["workspace"]["private_step_workspace"]==[456,904]
    assert contract["workspace"]["private_publication_workspace"]==[904,1832]
    assert contract["workspace"]["private_publication_request"]==[1832,1880]
    assert contract["workspace"]["every_nonzero_preserves_both_public_owners"] is True
    assert contract["numeric"]["additional_signed_range_restriction"] is False
    policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    return dict(pinned_sources=pinned,author_check=authored,contract=contract,
                metadata_bytes=METADATA_BYTES,expected_records=RECORDS,stack_policy=identity(stack.POLICY),
                scope="Ordinary supplied HPET-domain, CPU interval and accounting composition only; no hardware, current identity or fresh-time authentication")

def source_read_closure():
    """Fail closed if an actual repository read escapes the declared snapshot.

    The hook is installed before local imports. Exact byte snapshots and AST
    traversal are supplemented by the complete transitive provider PIN sets.
    Qualification outputs belong outside the repository so artifact reads do
    not become implicit source inputs. Bytecode cache files are never inputs.
    """
    declared=set(source_paths())
    extra=_REPOSITORY_READS-declared
    assert not extra,("Unbound repository reads",sorted(str(path.relative_to(ROOT)) for path in extra))
    assert sys.dont_write_bytecode and sys.pycache_prefix
    cache=Path(sys.pycache_prefix)
    assert cache.is_dir() and not any(cache.iterdir()),"Source import cache must stay empty"
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if not name:continue
        path=Path(name).resolve()
        if path.is_relative_to(ROOT) and path.is_file():
            assert path in declared and path.suffix==".py",path
            cached=getattr(module,"__cached__",None)
            assert cached is None or not Path(cached).exists(),"Existing bytecode cache cannot qualify imported sources"
    rows={str(path.relative_to(ROOT)):identity(path) for path in sorted(_REPOSITORY_READS)}
    assert set(rows)=={str(path.relative_to(ROOT)) for path in declared}
    return dict(schema="heptakernel.task-cpu-clock-account-source-read-closure.v1",
                declared_source_count=len(declared),observed_repository_files=rows,
                all_observed_repository_reads_bound=True,source_only_imports=True,
                fresh_empty_bytecode_cache=True,bytecode_writes_disabled=True)

def save_inputs(output):
    output=Path(output)
    rows={str(path.relative_to(ROOT)):identity(path)for path in source_paths()}
    for name,row in rows.items():
        raw=(ROOT/name).read_bytes();assert len(raw)==row["bytes"]and sha(raw)==row["sha256"]
        path=output/"inputs"/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    return rows

def verify_inputs(output,rows):
    assert set(rows)=={str(path.relative_to(ROOT))for path in source_paths()}
    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(HOST.relative_to(ROOT))}
    ast_rows={}
    for name,row in rows.items():
        assert identity(ROOT/name)==row
        saved=(Path(output)/"inputs"/name).read_bytes();current=(ROOT/name).read_bytes()
        assert current==saved and len(saved)==row["bytes"]and sha(saved)==row["sha256"]
        if name in reparse:
            tree=ast.parse(current,filename=str(ROOT/name))
            ast_rows[name]=sha(ast.dump(tree,include_attributes=False).encode())
    assert set(ast_rows)==reparse
    return dict(current_source_count=len(rows),fresh_critical_ASTs=ast_rows,current_and_saved_bytes_equal=True)

def tools_binding():
    rows={"python":identity(Path(sys.executable))}
    for name in ("ld","nm","objdump"):
        path=shutil.which(name);assert path,name
        rows[name]=identity(path)
    return rows

def inspect_object(row,role):
    assert role in ROLES
    raw=Path(row["path"]).read_bytes();assert sha(raw)==row["object_sha256"]
    assert raw[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HHI",raw,16)==(1,62,1)
    parsed=elf(raw);text=parsed["sections"][".text"]
    assert (text["size"],sha(text["data"]))==(row["text_bytes"],row["text_sha256"])
    exports={name:symbol for name,symbol in parsed["symbols"].items() if symbol["info"]==18 and symbol["section"]==text["index"]}
    expected_exports=set(ROLE_EXPORTS[role])
    assert set(exports)==expected_exports
    undefined={name for name,symbol in parsed["symbols"].items() if name and symbol["section"]==0}
    assert undefined==set(IMPORTS[role])
    records=abi_records(Path(row["path"]));assert records==row["abi"]
    normalized=[[r[key] for key in ("name","kind","parameters","result","effects","register_words","calls","contract")] for r in records]
    assert normalized==RECORDS[role]
    meta=parsed["sections"][".hia.abi"]
    assert (meta["type"],meta["flags"],meta["alignment"],meta["size"])==(1,0,8,32+320*len(records))
    assert meta["data"][:8]==b"HIALVW01" and struct.unpack_from("<3Q",meta["data"],8)==(1,len(records),320)
    relocation_bytes=sum(section["size"] for section in parsed["sections"].values() if section["type"] in (4,9))
    assert relocation_bytes==24*len(IMPORTS[role])
    return raw,parsed,exports,records

def text_binding(objects,library):
    assert set(objects)==set(ROLES)
    final_raw=Path(library).read_bytes();final=elf(final_raw)
    text=final["sections"][".text"];spans=[];bindings={};all_exports=set()
    for role in ROLES:
        row=objects[role];raw,parsed,exports,records=inspect_object(row,role)
        original=parsed["sections"][".text"]
        bases={final["symbols"][name]["value"]-symbol["value"] for name,symbol in exports.items()}
        assert len(bases)==1;base=bases.pop();offset=base-text["address"]
        assert 0<=offset and offset+original["size"]<=text["size"]
        expected=bytearray(original["data"]);calls=[]
        reloc=parsed["sections"][".rela.text"]
        for at in range(0,reloc["size"],24):
            slot,info,addend=struct.unpack_from("<QQq",reloc["data"],at)
            name=parsed["records"][info>>32]["name"]
            assert name in IMPORTS[role] and info&0xffffffff==4 and addend==-4
            assert 1<=slot and slot+4<=len(expected)
            assert expected[slot-1]==0xe8 and expected[slot:slot+4]==bytes(4)
            displacement=final["symbols"][name]["value"]+addend-base-slot
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into("<i",expected,slot,displacement)
            calls.append(dict(offset=slot,target=name,displacement=displacement))
        assert len(calls)==len(IMPORTS[role]) and sorted(row["target"] for row in calls)==sorted(IMPORTS[role])
        assert text["data"][offset:offset+len(expected)]==expected
        for name,symbol in exports.items():
            assert final["symbols"][name]["info"]==18 and final["symbols"][name]["size"]==symbol["size"]
        assert not all_exports.intersection(exports);all_exports.update(exports)
        spans.append((base,base+len(expected)))
        bindings[role]=dict(object_sha256=sha(raw),source_text_sha256=sha(original["data"]),
                            linked_text_sha256=sha(expected),text_bytes=len(expected),base=base,
                            relocations=calls,exports=sorted(exports),abi_records=records)
    spans.sort()
    assert spans[0][0]==text["address"] and spans[-1][1]==text["address"]+text["size"]
    # GNU x86 linker alignment padding is bound too, not an unexamined code tail.
    canonical={b"",b"\x90",b"\x66\x90",b"\x0f\x1f\x00",b"\x0f\x1f\x40\x00",
               b"\x0f\x1f\x44\x00\x00",b"\x66\x0f\x1f\x44\x00\x00",
               b"\x0f\x1f\x80\x00\x00\x00\x00",b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
               b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00"}
    canonical.add(bytes.fromhex("662e0f1f840000000000"))
    def padding_is_nops(raw):
        if len(raw)>15:return False
        remaining=raw
        while remaining:
            tokens=[token for token in canonical if token and remaining.startswith(token)]
            if not tokens:return False
            remaining=remaining[len(max(tokens,key=len)):]
        return True
    padding=[]
    for left,right in zip(spans,spans[1:]):
        assert left[1]<=right[0]
        gap=text["data"][left[1]-text["address"]:right[0]-text["address"]]
        assert padding_is_nops(gap),("unexpected linked padding",gap.hex())
        padding.append(dict(address=left[1],bytes=len(gap),hex=gap.hex()))
    assert all_exports==set(EXPORTS)
    assert {name for name,symbol in final["symbols"].items() if symbol["info"]==18 and symbol["section"]==text["index"]}==all_exports
    assert not {name for name,symbol in final["symbols"].items() if name and symbol["section"]==0}
    assert ".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"]
    metadata=b"".join(elf(Path(objects[role]["path"]).read_bytes())["sections"][".hia.abi"]["data"] for role in ROLES)
    assert final["sections"][".hia.abi"]["data"]==metadata and len(metadata)==METADATA_BYTES
    return dict(objects=bindings,shared_sha256=sha(final_raw),complete_text_sha256=sha(text["data"]),
                complete_text_bytes=text["size"],complete_text_bound=True,padding=padding,
                metadata_bytes=len(metadata),metadata_sha256=sha(metadata),all_exports_bound=True)

def measure_stack(library):
    library=Path(library).resolve();before=identity(library);parsed=elf(library.read_bytes())
    section=parsed["sections"][".text"];symbols={name:row["value"]for name,row in parsed["symbols"].items()}
    decoder=Path(shutil.which("objdump")or "").resolve();assert decoder.is_file()
    decoder_id=identity(decoder);policy=stack.load_policy()
    assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    instructions=stack.decode(section["data"],section["address"],decoder);measured={}
    for name in EXPORTS:
        analyzer=stack.Analyzer(instructions,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        assert hasattr(analyzer,"arithmetic_trap_sites"),"Reviewed exact-arithmetic stack analyzer required"
        bound=analyzer.function(symbols[name]);assert bound["return_sites"]>0 and not analyzer.handoff_sites
        complete=bound["bytes"]+8;required=3*complete+4096;assert required<=65536
        measured[name]=dict(export_stack_bytes=bound["bytes"],with_one_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),critical_chain=bound["chain"],
            explicit_trap_sites=sorted(analyzer.trap_sites),possible_divide_exception_sites=sorted(analyzer.arithmetic_trap_sites))
    worst=max(EXPORTS,key=lambda name:measured[name]["required_stack_bytes"])
    assert identity(library)==before and identity(decoder)==decoder_id
    return dict(library=before,checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id,
                exports=measured,maximum_export=worst,required_stack_bytes=measured[worst]["required_stack_bytes"],
                policy_capacity_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                complete_export_graphs_analyzed=True,standalone_only=True,divide_exception_freedom_proved=False,
                actual_syscall_stack_proved=False,full_runtime_stack_proof_required=True)

def compile_source(output,compiler,source,role):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    assert type(source) is bytes and role in ROLES
    return linking.strict.compile_twice(Path(compiler).resolve(),output,OBJECT_NAMES[role],source)

def component_source(role,control_name=None):
    assert role in ROLES
    original=SOURCES[role].read_bytes()
    if control_name is None:return original
    assert control_name in CONTROL_SPEC
    selected,status=CONTROL_SPEC[control_name]
    if role!=selected:return original
    export=author.CLOCK_STEP if role=="step" else author.CPU_PUBLISH
    start=original.index(b"fn "+export.encode()+b"(")
    end=original.index(b"\nend",start)+len(b"\nend")
    function=original[start:end]
    block_name=b"commit"
    begin=function.index(b"\nblock "+block_name+b"(")
    finish=function.index(b"\nblock ",begin+1)
    block=function[begin:finish]
    pattern=rb'  (v[0-9]+):u64 = const\(\) {"value":0}\n  ret\(\1\)'
    matches=list(re.finditer(pattern,block));assert len(matches)==1
    matched=matches[0];name=matched.group(1)
    replacement=b"  "+name+b':u64 = const() {"value":'+str(status).encode()+b"}\n  ret("+name+b")"
    changed=block[:matched.start()]+replacement+block[matched.end():]
    changed_function=function[:begin]+changed+function[finish:]
    variant=original[:start]+changed_function+original[end:]
    assert variant.replace(replacement,matched.group(0),1)==original
    assert variant!=original
    return variant

def control_record(name):
    role,status=CONTROL_SPEC[name]
    return dict(name=name,role=role,forced_success_status=status,
        changed_export=author.CLOCK_STEP if role=="step" else author.CPU_PUBLISH,
        transformation="Only the selected complete provider success-return constant changes; all checks, functions and stores retained",
        original_source_sha256=sha(SOURCES[role].read_bytes()),
        variant_source_sha256=sha(component_source(role,name)),production_qualification=False)

def scope():
    return dict(subject_entry_calls=0,actual_current_authority_authenticated=False,
                hardware_clock_connected=False,ordinary_HPET_CPU_accounting_composition=True,
                producer_freshness_authenticated=False,real_process_cpu_time=False,
                guest_executions=0,host_runtime_qualified=False,default_runtime_integrated=False,
                syscall_complete=False,full_linux_acceptance="HOLD")

def artifact_files(output):
    output=Path(output)
    return {str(path.relative_to(output)):identity(path)for path in sorted(output.rglob("*"))
            if path.is_file()and path!=output/"report.json"and not path.is_relative_to(output/"inputs")}

def build(output,*,core_compiler,disjoint_compiler_dir):
    return _build(output,core_compiler=core_compiler,disjoint_compiler_dir=disjoint_compiler_dir)

def build_control(output,production,control_name):
    production=verify(production)
    assert control_name in CONTROL_SPEC
    return _build(output,core_compiler=production["compilers"]["core"]["path"],
                  disjoint_compiler_dir=Path(production["compilers"]["disjoint"]["path"]).parent,
                  production=production,control_name=control_name)

def _build(output,*,core_compiler,disjoint_compiler_dir,production=None,control_name=None):
    output=Path(output).resolve()
    assert not output.is_relative_to(ROOT),"Qualification output must be outside the source repository"
    output.mkdir(parents=True,exist_ok=False)
    controlled=control_name is not None
    assert controlled==(production is not None)
    result=dict(schema=CONTROL_SCHEMA if controlled else SCHEMA,status="FAIL",output=str(output),
                control=None,completed_component_source_pairs=0,completed_component_compiles=0,
                compiler_invocation_total=None,
                unfinished_compile_attempts="Original attempt files retained; pair counts are not total attempts",**scope())
    try:
        binding=source_binding()
        inputs=production["source_inputs"] if controlled else save_inputs(output)
        source_output=Path(production["output"]) if controlled else output
        source_check=verify_inputs(source_output,inputs)
        core=Path(core_compiler).resolve();directory=Path(disjoint_compiler_dir).resolve()
        assert sha(core.read_bytes())==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
        qualification=disjoint.validate_compiler(directory)
        result.update(binding=binding,source_inputs=inputs,source_check=source_check,source_read_closure=source_read_closure(),
                      source_snapshot_output=str(source_output),tools=tools_binding(),
                      compilers=dict(core=identity(core),disjoint=identity(directory/"compiler-rebuilt-2")),
                      compiler_qualification=qualification)
        if controlled:
            result["production_report"]=identity(Path(production["output"])/"report.json")
            result["control"]=control_record(control_name)
        objects_dir=output/"objects";objects_dir.mkdir()
        sources={role:component_source(role,control_name) for role in ROLES}
        objects={}
        for role in ROLES:
            objects[role]=compile_source(objects_dir,directory/"compiler-rebuilt-2",sources[role],role)
            result["completed_component_source_pairs"]+=1;result["completed_component_compiles"]+=2
            inspect_object(objects[role],role)
        result["objects"]=objects
        admission=output/"admission";admission.mkdir()
        paths=[Path(objects[role]["path"]) for role in ROLES]
        hashes=[objects[role]["object_sha256"] for role in ROLES]
        graph=linking.admit_and_link(core,admission,paths,exported=EXPORTS[0],expected_object_sha256=hashes)
        result.update(status="CONTROL_COMPILED" if controlled else "COMPILED",
                      graph=dict(object_paths=[str(path) for path in paths],object_sha256=hashes,**graph),
                      object_count=7,record_count=19,external_relocations=7,export_count=12,metadata_bytes=METADATA_BYTES,
                      shared_library=identity(graph["linked"]["path"]),
                      compile_files={p.name:identity(p) for p in sorted(objects_dir.iterdir()) if p.is_file()},
                      gate_files={name:identity(admission/name) for name in ("bundle.bin","gate-output.bin","gate-workspace.bin")},
                      native_text_binding=text_binding(objects,graph["linked"]["path"]),
                      stack=measure_stack(graph["linked"]["path"]),native_admission_gate_executed=True,
                      tool_compile_receipts=dict(prelink_gate=graph["prelink"]["native_gate"]),
                      all_artifacts=artifact_files(output))
        if controlled:verify_control(result,production)
        else:verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        write_json(output/"report.json",result)
        raise
    write_json(output/"report.json",result)
    return result

def verify(result):
    assert result["schema"]==SCHEMA and result["status"]=="COMPILED" and result["control"] is None
    assert "production_report" not in result
    return verify_common(result,None)

def verify_control(result,production=None):
    assert result["schema"]==CONTROL_SCHEMA and result["status"]=="CONTROL_COMPILED"
    parent=Path(result["production_report"]["path"])
    assert identity(parent)==result["production_report"]
    if production is None:production=verify(json.loads(parent.read_bytes()))
    else:
        assert production==json.loads(parent.read_bytes())
        verify(production)
    control=result["control"];name=control["name"]
    assert name in CONTROL_SPEC and control==control_record(name)
    assert result["compilers"]==production["compilers"] and result["source_inputs"]==production["source_inputs"]
    for role in ROLES:
        if role!=control["role"]:
            assert result["objects"][role]["object_sha256"]==production["objects"][role]["object_sha256"]
    assert result["source_snapshot_output"]==production["output"]
    return verify_common(result,name)

def verify_common(result,control_name):
    assert result["binding"]==source_binding()
    assert result["source_check"]==verify_inputs(result["source_snapshot_output"],result["source_inputs"])
    assert result["tools"]==tools_binding() and set(result["compilers"])=={"core","disjoint"}
    for row in result["compilers"].values():assert identity(row["path"])==row
    assert result["compilers"]["core"]["sha256"]==json.loads((ROOT/"compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert result["compiler_qualification"]==disjoint.validate_compiler(Path(result["compilers"]["disjoint"]["path"]).parent)
    output=Path(result["output"]);assert output==output.resolve()
    if control_name is None:assert result["source_snapshot_output"]==result["output"]
    else:assert not (output/"inputs").exists()
    objects=result["objects"];assert set(objects)==set(ROLES)
    expected_names=set()
    raws=[]
    for role in ROLES:
        row=objects[role];path=Path(row["path"])
        assert path==output/"objects"/(OBJECT_NAMES[role]+".o")
        inspect_object(row,role)
        raw=path.read_bytes();raws.append(raw)
        source=component_source(role,control_name)
        assert row["source_sha256"]==sha(source) and path.with_suffix(".hepta").read_bytes()==source
        assert row["compiler_sha256"]==result["compilers"]["disjoint"]["sha256"]
        assert row["empty_PATH_identical_compiles"]==2
        for index in range(2):
            assert path.with_name(path.stem+f".compile-{index}.stdout").read_bytes()==raw
            assert path.with_name(path.stem+f".compile-{index}.stderr").read_bytes()==b""
        expected_names.update((path.name,path.with_suffix(".hepta").name))
        expected_names.update(path.stem+f".compile-{index}.{suffix}" for index in range(2) for suffix in ("stdout","stderr"))
    assert set(result["compile_files"])=={p.name for p in (output/"objects").iterdir() if p.is_file()}==expected_names
    for name,row in result["compile_files"].items():assert identity(output/"objects"/name)==row
    graph=result["graph"];gate=graph["prelink"]
    assert graph["object_paths"]==[objects[role]["path"] for role in ROLES]
    assert graph["object_sha256"]==[objects[role]["object_sha256"] for role in ROLES]
    assert (gate["objects"],gate["records"],gate["relocations"],gate["object_capacity"],gate["code"])==(7,19,7,24,0)
    assert gate["profile"]=="heptakernel.hia-view-prelink24.v1" and gate["admitted_object_sha256"]==graph["object_sha256"]
    assert sorted(gate["order"])==[0,1,2,3,4,5,6] and gate["selected_by_object_count"] is True
    assert gate["immutable_link_inputs"] is gate["complete_readonly_input_unchanged"] is True
    assert gate["linux_memfd_seals"]==15 and gate["output_bytes"]==256
    assert set(result["gate_files"])=={"bundle.bin","gate-output.bin","gate-workspace.bin"}
    for name,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
        row=result["gate_files"][name]
        assert identity(output/"admission"/name)==row and row["sha256"]==gate[field]
    answer=Path(result["gate_files"]["gate-output.bin"]["path"]).read_bytes()
    assert len(answer)==256 and answer[:8]==b"HIALVO01" and struct.unpack_from("<3Q",answer,8)==(7,19,7)
    assert list(struct.unpack_from("<7Q",answer,32))==gate["order"] and answer[88:]==bytes(168)
    assert (output/"admission/bundle.bin").read_bytes()==linking.bundle(raws)
    gate_lock_path=ROOT/"compatibility/hia-view-prelink24-lock.json"
    gate_lock=json.loads(gate_lock_path.read_bytes());tool=gate["native_gate"]
    gate_object=(output/"admission/gate.o").read_bytes();gate_text=elf(gate_object)["sections"][".text"]["data"]
    assert (output/"admission/gate.stdout").read_bytes()==gate_object
    assert (output/"admission/gate.stderr").read_bytes()==b""
    assert (output/"admission/gate.hepta").read_bytes()==(ROOT/gate_lock["source"]).read_bytes()
    assert tool["compiler_sha256"]==gate_lock["compiler_sha256"]==result["compilers"]["core"]["sha256"]
    assert tool["source_sha256"]==gate_lock["source_sha256"]==sha((output/"admission/gate.hepta").read_bytes())
    assert tool["object_sha256"]==gate_lock["object_sha256"]==sha(gate_object)
    assert tool["loaded_complete_text_sha256"]==gate_lock["text_sha256"]==sha(gate_text)
    assert elf((output/"admission/gate.so").read_bytes())["sections"][".text"]["data"]==gate_text
    assert tool["loaded_complete_text_unchanged"] is tool["original_16_object_gate_and_locks_unchanged"] is True
    assert tool["undefined_symbols"]==[] and tool["lock_sha256"]==sha(gate_lock_path.read_bytes())
    assert tool["profile"]==gate_lock["profile"]==gate["profile"]
    assert (tool["object_capacity"],tool["abi_record_capacity"],tool["output_bytes"],tool["workspace_bytes"])==(24,1024,256,65536)
    assert len((output/"admission/gate-workspace.bin").read_bytes())==65536
    linked=graph["linked"]
    assert Path(linked["path"])==output/"admission/linked"/(EXPORTS[0]+".so")
    assert linked["admitted_objects_match_linked_objects"] is linked["complete_loaded_text_unchanged"] is True
    assert linked["ctypes_result_bits"]==64 and linked["undefined_symbols"]==[] and linked["native_observations"]==[]
    assert result["shared_library"]==identity(linked["path"]) and result["shared_library"]["sha256"]==linked["shared_sha256"]
    assert result["native_text_binding"]==text_binding(objects,linked["path"])
    assert result["stack"]==measure_stack(linked["path"])
    assert (result["object_count"],result["record_count"],result["external_relocations"],result["export_count"],result["metadata_bytes"])==(7,19,7,12,METADATA_BYTES)
    assert result["native_admission_gate_executed"] is True
    assert (result["completed_component_source_pairs"],result["completed_component_compiles"])==(7,14)
    assert result["compiler_invocation_total"] is None
    assert result["tool_compile_receipts"]==dict(prelink_gate=gate["native_gate"])
    assert result["all_artifacts"]==artifact_files(output)
    assert result["source_read_closure"]==source_read_closure()
    for key,value in scope().items():assert result[key]==value
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path);parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path);parser.add_argument("--verify-only",type=Path)
    args=parser.parse_args()
    if args.verify_only:
        assert args.output is None and args.core_compiler is None and args.disjoint_compiler_dir is None
        before=identity(args.verify_only);raw=args.verify_only.read_bytes()
        result=verify(json.loads(raw))
        assert identity(args.verify_only)==before and args.verify_only.read_bytes()==raw
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        result=build(args.output,core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"],objects=7,records=19,exports=12,relocations=7,
                         metadata_bytes=METADATA_BYTES,required_stack_bytes=result["stack"]["required_stack_bytes"],
                         host_runtime_qualified=False),sort_keys=True))

if __name__=="__main__":main()
