#!/usr/bin/env python3
"""Read-only independent verification of two already produced compile-only receipts.

This file imports only Python standard-library modules. It does not import the
component checkers, compile source, run subprocesses, load native images, or
interpret HIA. Every ELF and archive input is treated as bytes.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys

BASE = Path("/workspace/scratch/8180d1087e74/heptakernel-8180")
COMPILER_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
CORE_BLOB = "42d654f749dea80cf8b0516838dc45495df65a36"
SCALAR_BLOB = "038dbfc4f29edbac9016a25a4f3d798b3ed589d7"
PINS = {
    "owner": dict(directory="task-owner-original-compile-01",
        report="d14416ff0c043df0a1601db5f5aefe31740ab074",
        checker="5e14b4b4c5a1c19063eabb8444049dc89f9a91c4",
        source="5594894c1e37ddae5c0b8bfe52c1730364e10817",
        object="96b013b213fa6025342fc13e812d2dcedb22699e",
        linked="92742aadca3101b2f8e1a80e8ada1da7bca0b24f",
        source_count=26, artifact_count=80, text_bytes=23076,
        functions=13, blocks=57, local_calls=81, typed=510,
        exports=[
            ("native_disk_init_task_owner_preflight", [6,6,6], 10, 22773, 101),
            ("native_disk_init_task_owner_publish", [6,6,7], 14, 22874, 101),
            ("native_disk_init_task_owner_retire", [6,6,7], 14, 22975, 101)],
        checker_path="tools/check_disk_init_task_owner_compile.py",
        source_path="src/disk_init_task_owner.hepta",
        preflight="root-owner-source-preflight-v2.json"),
    "guard": dict(directory="task-owner-guard-original-compile-01",
        report="d0db77c527923cfb31b8f00295ec622178a70084",
        checker="ba5368b1f9e2ee2ffd790d60f68f28b49024b2fb",
        source="f2f90698ce13311347c4d02f1e67b9ffc486f8bf",
        object="2cee50a887dcf37e83dac3a68aa93701742ee292",
        linked="67079b3a0ab89a9f7745b0edc7bc20cac961624f",
        source_count=17, artifact_count=71, text_bytes=6561,
        functions=3, blocks=19, local_calls=19, typed=149,
        exports=[("native_disk_init_task_owner_guard", [6,1,1,1], 10, 6470, 91)],
        checker_path="tools/check_disk_init_task_owner_guard_compile.py",
        source_path="src/disk_init_task_owner_guard.hepta",
        preflight="root-guard-source-preflight.json"),
}
EH = struct.Struct("<16sHHIQQQIHHHHHH")
SH = struct.Struct("<IIQQQQIIQQ")
SY = struct.Struct("<IBBHQQ")
PH = struct.Struct("<IIQQQQQQ")
SH_NAMES = b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"
EXPECTED_SH_NAMES = ["", ".text", ".symtab", ".strtab", ".shstrtab",
                     ".note.GNU-stack", ".rela.text", ".hia.abi"]

def need(value, message):
    if not value:
        raise ValueError(message)

def digest(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
        git_blob=hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest())

def identity(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "regular input: " + str(path))
    return dict(path=str(path), mode=stat.S_IMODE(path.stat().st_mode), **digest(path.read_bytes()))

def inventory(directory, exclude=()):
    directory = Path(directory)
    rows = {}
    for p in sorted(directory.rglob("*")):
        need(not p.is_symlink(), "no symbolic entry: " + str(p))
        if p.is_file():
            rel = p.relative_to(directory).as_posix()
            if rel not in exclude:
                rows[rel] = identity(p)
    return rows

def compare_row(row, seen):
    now = identity(row["path"])
    need(now == row, "original identity changed: " + row["path"])
    previous = seen.setdefault(row["path"], row)
    need(previous == row, "conflicting original identity: " + row["path"])

def literals(tree):
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                values[node.targets[0].id] = ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError):
                value = node.value
                if (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
                    and isinstance(value.func.value, ast.Name) and value.func.value.id == "json"
                    and value.func.attr == "loads" and len(value.args) == 1 and not value.keywords):
                    literal = ast.literal_eval(value.args[0])
                    need(isinstance(literal, str), "literal JSON source inventory")
                    values[node.targets[0].id] = json.loads(literal)
    return values

def cstring(data, offset):
    need(0 <= offset < len(data), "string offset")
    end = data.find(b"\0", offset)
    need(end >= offset, "terminated ELF string")
    return data[offset:end].decode("ascii")

def elf(data):
    need(len(data) >= 64, "ELF header length")
    h = EH.unpack_from(data)
    need(h[0] == b"\x7fELF\x02\x01\x01" + b"\0"*9 and h[2:4] == (62,1),
         "ELF64 little endian x86-64")
    need(h[8] == 64 and h[11] == 64 and h[12] > 0 and h[13] < h[12],
         "ELF header shape")
    need(h[6] <= len(data) and h[12]*64 <= len(data)-h[6], "section headers bounded")
    rows = [SH.unpack_from(data,h[6]+i*64) for i in range(h[12])]
    shstr = rows[h[13]]
    need(shstr[1] == 3 and shstr[4] <= len(data) and shstr[5] <= len(data)-shstr[4],
         "section-name table bounds")
    names = data[shstr[4]:shstr[4]+shstr[5]]
    sections = {}
    for i,row in enumerate(rows):
        name = cstring(names,row[0])
        need(name not in sections,"unique section name")
        if row[1] != 8:
            need(row[4] <= len(data) and row[5] <= len(data)-row[4],"section file bounds")
            payload = data[row[4]:row[4]+row[5]]
        else:
            payload = b""
        sections[name] = dict(index=i,row=row,data=payload)
    symbols = {}
    for name,s in sections.items():
        r=s["row"]
        if r[1] not in (2,11):
            continue
        need(r[9] == 24 and r[5]%24 == 0 and r[6] < len(rows),"symbol table stride")
        strings_section = rows[r[6]]
        need(strings_section[1] == 3,"symbol string table type")
        strings=data[strings_section[4]:strings_section[4]+strings_section[5]]
        symbols[name]=[]
        for at in range(0,len(s["data"]),24):
            n,info,other,index,value,size=SY.unpack_from(s["data"],at)
            symbols[name].append(dict(name=cstring(strings,n),name_offset=n,info=info,
                other=other,section=index,value=value,size=size))
    segments=[]
    if h[10]:
        need(h[9] == 56 and h[5] <= len(data) and h[10]*56 <= len(data)-h[5],
             "program-header bounds")
        for i in range(h[10]):
            row=PH.unpack_from(data,h[5]+i*56)
            need(row[2] <= len(data) and row[5] <= len(data)-row[2] and row[5] <= row[6],
                 "segment file and memory bounds")
            segments.append(row)
    return dict(header=h,rows=rows,sections=sections,symbols=symbols,segments=segments)

def original_object(raw,pin,reported):
    obj=elf(raw)
    need(list(obj["sections"])==EXPECTED_SH_NAMES,"canonical original section inventory")
    text=obj["sections"][".text"]["data"]
    need(len(text)==pin["text_bytes"],"pinned complete text bytes")
    exports=pin["exports"]
    count=len(exports)
    symbols=obj["symbols"][".symtab"]
    need(set(obj["symbols"])=={".symtab"} and len(symbols)==count+2,"complete original symbols")
    need(symbols[0]==dict(name="",name_offset=0,info=0,other=0,section=0,value=0,size=0),
         "null symbol")
    need(symbols[1]==dict(name="",name_offset=0,info=3,other=0,section=1,value=0,size=0),
         "section symbol")
    strings=b"\0"
    symtab=bytes(24)+SY.pack(0,3,0,1,0,0)
    metadata=b"HIALVW01"+struct.pack("<3Q",1,count,320)
    export_rows=[]
    for i,(name,parameters,effects,offset,size) in enumerate(exports):
        expected=dict(name=name,name_offset=len(strings),info=18,other=0,section=1,
                      value=offset,size=size)
        need(symbols[i+2]==expected,"exact original export fields: "+name)
        if i:
            need(exports[i-1][3]+exports[i-1][4]==offset,"ordered adjacent wrappers")
        need(offset+size<=len(text),"bounded original wrapper")
        symtab+=SY.pack(len(strings),18,0,1,offset,size)
        strings+=name.encode()+b"\0"
        metadata+=struct.pack("<5Q",2,len(name),len(parameters),3,effects)
        metadata+=struct.pack("<16Q",*(parameters+[0]*(16-len(parameters))))
        metadata+=name.encode().ljust(128,b"\0")+struct.pack("<3Q",i+2,0,1)
        export_rows.append(dict(name=name,parameters=parameters,result=3,effects=effects,
            machine_argument_words=sum(2 if t in (6,7) else 1 for t in parameters),
            contract=1,symbol_index=i+2,offset=offset,size=size,metadata_call_sites=0))
    need(exports[-1][3]+exports[-1][4]==len(text),"wrappers terminate text")
    symbols_at=(64+len(text)+7)&~7
    strings_at=symbols_at+len(symtab)
    names_at=strings_at+len(strings)
    abi_at=(names_at+len(SH_NAMES)+7)&~7
    sections_at=abi_at+len(metadata)
    rows=[
        (0,)*10,
        (1,1,6,0,64,len(text),0,0,16,0),
        (7,2,0,0,symbols_at,len(symtab),3,2,8,24),
        (15,3,0,0,strings_at,len(strings),0,0,1,0),
        (23,3,0,0,names_at,len(SH_NAMES),0,0,1,0),
        (33,1,0,0,names_at+len(SH_NAMES),0,0,0,1,0),
        (49,4,0,0,abi_at,0,2,1,8,24),
        (60,1,0,0,abi_at,len(metadata),0,0,8,0)]
    header=EH.pack(b"\x7fELF\x02\x01\x01"+b"\0"*9,1,62,1,0,0,sections_at,
                   0,64,0,0,64,8,4)
    rebuilt=header+text+bytes(symbols_at-64-len(text))+symtab+strings+SH_NAMES
    rebuilt+=bytes(abi_at-len(rebuilt))+metadata+b"".join(SH.pack(*row) for row in rows)
    need(rebuilt==raw,"complete original ELF reconstruction, including all padding/reserved bytes")
    need(obj["sections"][".hia.abi"]["data"]==metadata,"all raw HIALVW01 metadata")
    need(reported["metadata_bytes"]==len(metadata) and reported["records"]==count
         and reported["text_bytes"]==len(text) and reported["text_sha256"]==digest(text)["sha256"]
         and reported["metadata_sha256"]==digest(metadata)["sha256"]
         and reported["local_source_call_sites"]==pin["local_calls"]
         and reported["metadata_call_sites"]==0 and reported["imports"]==0
         and reported["external_relocations"]==0,"metadata receipt matches independent parsing")
    return obj,dict(original_entire_object_reconstructed=True,object=digest(raw),
        complete_text=digest(text),complete_metadata=digest(metadata),exports=export_rows,
        local_source_calls=pin["local_calls"],external_relocations=0,metadata_calls=0)

def linked_object(raw,original,pin,reported):
    linked=elf(raw); h=linked["header"];ss=linked["sections"]
    need(h[1]==3 and h[4]==0 and h[7]==0,"ET_DYN entry zero and flags zero")
    need(not any(x[0]==3 for x in linked["segments"]),"no interpreter segment")
    stack=[x for x in linked["segments"] if x[0]==0x6474e551]
    need(len(stack)==1 and not stack[0][1]&1,"unique nonexecutable stack")
    dynamics=[]
    for name,s in ss.items():
        row=s["row"]
        need(not(row[2]&4) or name==".text","only text executable")
        if row[1] in (4,9):
            need(row[5]==0,"no linked relocation entries")
        if row[1]==6:
            need(row[5]%16==0,"dynamic stride")
            for at in range(0,row[5],16):
                tag,value=struct.unpack_from("<qQ",s["data"],at)
                need(tag not in (1,12,13,25,26,32),"no dynamic dependency or initialization hooks")
                dynamics.append([tag,value])
    for name in (".text",".hia.abi"):
        need(ss[name]["data"]==original["sections"][name]["data"],"complete linked section "+name)
    names=[x[0] for x in pin["exports"]]
    need(set(linked["symbols"])=={".dynsym",".symtab"},"linked two symbol tables")
    bound=[]
    for table,syms in linked["symbols"].items():
        if table==".dynsym":
            need(len(syms)==len(names)+1,"complete dynsym count")
        need(all(s["section"]!=0 for s in syms[1:]),"no undefined linked symbols")
        public=[s for s in syms if s["info"]>>4]
        need(sorted(x["name"] for x in public)==sorted(names),"exact global symbols; no extra weak/public")
        for name,params,effects,offset,size in pin["exports"]:
            hits=[(i,s) for i,s in enumerate(syms) if s["name"]==name]
            need(len(hits)==1,"single symbol match")
            i,s=hits[0]
            need(s["info"]==18 and s["other"]==0 and s["section"]==ss[".text"]["index"]
                 and s["value"]==ss[".text"]["row"][3]+offset and s["size"]==size,
                 "exact linked export: "+name)
            original_index=names.index(name)+2
            rb=next(x for x in reported["exported_symbols"] if x["name"]==name)
            need(rb["linked_export_address"]==s["value"]
                 and rb["linked_symbol_indices"][table]==i
                 and rb["original_export_offset"]==offset and rb["export_bytes"]==size
                 and rb["original_symbol_index"]==original_index,
                 "linked receipt symbol binding")
            bound.append(dict(table=table,name=name,index=i,address=s["value"],size=size))
    need(reported["complete_text_identical"] is True and reported["complete_abi_identical"] is True
         and reported["entry_address"]==0 and reported["permitted_text_relocation_changes"]==0
         and reported["undefined_symbols"]==[] and reported["external_runtime_dependencies"]==[]
         and reported["subject_image_loaded"] is False,"link receipt scope")
    need(reported["original_complete_text_sha256"]==digest(ss[".text"]["data"])["sha256"]
         ==reported["linked_complete_text_sha256"]
         and reported["complete_abi_sha256"]==digest(ss[".hia.abi"]["data"])["sha256"],
         "linked complete section identities")
    return dict(analysis_elf=digest(raw),entry=0,elf_type="ET_DYN",
        whole_text_and_abi_identical=True,export_bindings=bound,dynamic_rows=dynamics,
        no_undefined_symbols=True,no_dynamic_hooks=True,no_interpreter=True,
        no_text_or_other_relocations=True,nonexecutable_stack=True)

def source_ast_review(report,pin,seen):
    source_root=BASE/"task-owner-compile-work"
    checker=source_root/pin["checker_path"]
    raw=checker.read_bytes();need(digest(raw)["git_blob"]==pin["checker"],"pinned checker bytes")
    tree=ast.parse(raw,filename=str(checker))
    vals=literals(tree)
    frozen=vals["FROZEN"]
    need(set(report["source_inputs"])==set(frozen)|{pin["checker_path"]},"exact fixed source closure")
    need(vals["SOURCE"]==pin["source_path"] and vals["SOURCE_BYTES"]==report["source_inputs"][pin["source_path"]]["bytes"]
         and vals["SOURCE_SHA"]==report["source_sha256"],"fixed source identifier")
    for name,blob in frozen.items():
        need(report["source_inputs"][name]["git_blob"]==blob,"literal source pin: "+name)
    need(report["source_inputs"][pin["checker_path"]]["git_blob"]==pin["checker"],"self source binding")
    need(report["source_inputs"]["tools/hia_linux_views_compile.py"]["git_blob"]==CORE_BLOB
         and report["source_inputs"]["tools/hia_linux_scalar_compile.py"]["git_blob"]==SCALAR_BLOB,
         "unchanged utility source pins")
    source=Path(report["source_inputs"][pin["source_path"]]["path"]).read_bytes()
    need(digest(source)["git_blob"]==pin["source"],"original HIA source pin")
    text=source.decode("ascii")
    need(text.startswith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports("+
         ",".join(x[0] for x in pin["exports"])+")\n"),"original public source declaration")
    need(not re.search(r"(?m)^(?:import|extern) ",text),"no imported native provider")
    functions={m[1]:m[0] for m in re.finditer(r"(?ms)^fn (\w+)\([^\n]*\n.*?^end\n",text)}
    calls=[json.loads(m[1])["function"] for m in re.finditer(
        r" = call\([^\n]*\) (\{[^\n]*\})$",text,re.M)]
    counts=dict(functions=len(functions),blocks=len(re.findall(r"(?m)^block ",text)),
        local_calls=len(calls),typed=len(re.findall(r"(?m)^  (?:\w+:\w+|_) = ",text)))
    need(all(counts[k]==pin[k] for k in counts),"independent complete source counts")
    need(set(calls)<=set(functions),"all source calls local")
    for name,params,effects,_,_ in pin["exports"]:
        header=functions[name].split("\n",1)[0]
        need(header.endswith(" -> (u32) effects("+("read,trap" if effects==10 else "read,write,trap")+") entry(start)"),
             "source result/effect signature")
    need("exec_module" not in raw.decode(),"checker has no cached bytecode loader")
    need('exec(compile(_CORE_BYTES' in raw.decode() and
         'hashlib.sha256(_CORE_BYTES).hexdigest() != CORE_SHA' in raw.decode(),
         "same verified raw utility bytes executed by historical checker")
    core=Path(report["source_inputs"]["tools/hia_linux_views_compile.py"]["path"]).read_bytes()
    need(b"exec(compile(_SHARED_SOURCE_BYTES" in core and b"exec_module" not in core,
         "same verified raw scalar utility source")
    core_tree=ast.parse(core)
    funcs={n.name:n for n in tree.body if isinstance(n,ast.FunctionDef)}
    calls_ast=[n for n in ast.walk(funcs["build"]) if isinstance(n,ast.Call)
               and isinstance(n.func,ast.Name) and n.func.id=="command"]
    need(len(calls_ast)==2,"exact two command call sites: fixed two-iteration compiler loop and static linker")
    compiler_loop=[n for n in ast.walk(funcs["build"]) if isinstance(n,ast.For)
                   and isinstance(n.iter,ast.Tuple)]
    need(any(ast.literal_eval(n.iter)==(1,2) for n in compiler_loop),"fixed two compiler iterations")
    need(not any(isinstance(n,ast.Attribute) and n.attr in ("CDLL","PyDLL","exec_module","Popen")
                 for n in ast.walk(tree)),"no native loader or direct process path in wrapper")
    need("bootstrap_module_imported=False" in raw.decode() and
         "bootstrap_invocations=0" in raw.decode(),"historical bootstrap validator is read-only")
    exception=[n for n in ast.walk(funcs["main"]) if isinstance(n,ast.ExceptHandler)
               and isinstance(n.type,ast.Name) and n.type.id=="BaseException"][0]
    cleanup=[n.lineno for n in ast.walk(exception) if isinstance(n,ast.Call)
             and isinstance(n.func,ast.Attribute) and n.func.attr=="unlink"]
    inv=[n.lineno for n in ast.walk(exception) if isinstance(n,ast.Call)
         and isinstance(n.func,ast.Name) and n.func.id=="inventory_tree"]
    need(cleanup and inv and min(cleanup)<min(inv),"failure cleanup precedes secondary inventory")
    ast_rows={n.name:hashlib.sha256(ast.dump(n,include_attributes=False).encode()).hexdigest()
              for n in tree.body if isinstance(n,ast.FunctionDef)}
    return dict(checker=identity(checker),complete_fixed_source_count=len(report["source_inputs"]),
        literal_frozen_dependency_count=len(frozen),source_counts=counts,
        source=digest(source),functions_ast_sha256=ast_rows,
        checker_and_project_helpers_imported_or_executed_by_reviewer=False,
        historical_loader_uses_same_verified_source_bytes=True,
        historical_tool_paths_fixed=True,original_source_unsplit=True,
        discard_unit_instruction_included=True,
        historical_failure_cleanup_precedes_secondary_IO=True,
        helper_AST_parsed_only=True)

def review(kind):
    pin=PINS[kind];root=BASE/pin["directory"];report_path=root/"report.json"
    raw=report_path.read_bytes()
    need(digest(raw)["git_blob"]==pin["report"],"original report pinned raw bytes")
    report=json.loads(raw);seen={}
    need(report["status"]=="PASS" and report["source_input_count"]==pin["source_count"],"original PASS/count")
    need(report["schema"]=="heptakernel.disk-init-task-owner"+("-guard" if kind=="guard" else "")+"-compile.v1",
         "exact original report schema")
    for group in ("source_inputs","compiler_inputs","tools","source_snapshots",
                  "compiler_snapshots","tool_snapshots","artifact_inventory","object_inventory"):
        for row in report[group].values():
            compare_row(row,seen)
    compare_row(report["original_object"],seen);compare_row(report["analysis_elf"],seen)
    need(len(report["compiler_inputs"])==43 and len(report["tools"])==3
         and len(report["artifact_inventory"])==pin["artifact_count"],"complete inventory counts")
    need(inventory(root,("report.json",))==report["artifact_inventory"],"complete artifact directory set")
    need(inventory(Path(report["views_compiler_directory"]))==report["compiler_inputs"],
         "complete live compiler directory set")
    need(report["artifact_inventory_excludes"]==["report.json"],"sole self exclusion")
    for before,after in (("source_inputs","source_snapshots"),("compiler_inputs","compiler_snapshots"),
                         ("tools","tool_snapshots")):
        need(set(report[before])==set(report[after]),"complete snapshot key set")
        for name,row in report[before].items():
            saved=report[after][name]
            need(all(saved[k]==row[k] for k in ("bytes","sha256","git_blob")),"snapshot identity: "+name)
            need(Path(row["path"]).read_bytes()==Path(saved["path"]).read_bytes(),
                 "entire live/snapshot bytes: "+name)
    counters=("subject_entries_executed","native_prelink_entries_executed","native_libraries_loaded",
        "guest_executions","privileged_executions","source_interpreter_entries",
        "bootstrap_invocations","owner_start_coordinator_entries","context_start_provider_entries")
    need(all(report[k]==0 for k in counters),"zero subject/provider/model/native-load counters")
    false_flags=("actual_callsite_integrated","actual_owner_storage_bound","architectural_return_qualified",
        "context_start_provider_compiled","current_task_authority_established","execution_semantics_qualified",
        "full_hia_rewrite_complete","full_runtime_stack_qualified","mm_authority_established",
        "native_prelink_admission_qualified","owner_publication_preconditions_qualified",
        "owner_start_coordinator_compiled","physical_effects_qualified","runtime_activation",
        "shared_vm_integrated","unchanged_views_descriptor_constructed","workflow_qualification_performed")
    need(all(report[k] is False for k in false_flags),"preserved unqualified runtime/authority scope")
    need(report["full_linux_acceptance"]=="HOLD","full Linux remains HOLD")
    for key in ("command_streams_reread_unchanged","complete_artifact_inventory_rechecked",
        "complete_compiler_inventory_rechecked","complete_input_readback","complete_source_inventory_rechecked",
        "final_report_exact_byte_self_read_required","project_python_modules_loaded_from_verified_bytes"):
        need(report[key] is True,"historical final gate: "+key)
    need(report["native_compilations"]==report["compiler_invocation_attempts"]==2
         and report["linker_invocation_attempts"]==1
         and report["identical_empty_PATH_compiles"]==2
         and report["actual_tool_process_starts"]==dict(original_compiler=2,static_linker=1),
         "exact historical compiler/linker counts")
    need([x["label"] for x in report["commands"]]==["compile-1","compile-2","link"],"three ordered tool commands")
    source=Path(report["source_inputs"][pin["source_path"]]["path"]).read_bytes()
    object_bytes=(root/"original.o").read_bytes()
    need(digest(object_bytes)["git_blob"]==pin["object"],"fixed original object")
    compiler=Path(report["views_compiler_directory"])/"compiler-rebuilt-2"
    need(digest(compiler.read_bytes())["sha256"]==COMPILER_SHA,"fixed original compiler bytes")
    for index,row in enumerate(report["commands"]):
        need(row["started"] is True and row["exit_code"]==0 and row["cwd"]==str(root),"successful tool record")
        for stream in ("stdout","stderr"):
            compare_row(row[stream],seen)
            need(row[stream]["path"]==str(root/(row["label"]+"."+stream)),"command stream file role")
        need(Path(row["stderr"]["path"]).read_bytes()==b"","empty successful original stderr")
        if index<2:
            need(row["argv"]==[str(compiler)] and row["environment"]=={"PATH":""}
                 and row["stdin_bytes"]==len(source) and row["stdin_sha256"]==digest(source)["sha256"],
                 "whole original source and empty PATH compiler invocation")
            need(Path(row["stdout"]["path"]).read_bytes()==object_bytes,"entire deterministic compiler stdout")
        else:
            need(row["argv"]==["/usr/bin/x86_64-linux-gnu-ld.bfd","-shared","--no-undefined",
                 "-Bsymbolic","-z","noexecstack","-e","0","-o",str(root/"analysis.elf"),str(root/"original.o")]
                 and row["environment"]=={"PATH":"","LC_ALL":"C"}
                 and row["stdin_bytes"]==0 and row["stdin_sha256"] is None,"single static closed link invocation")
            need(Path(row["stdout"]["path"]).read_bytes()==b"","empty linker stdout")
    need(report["compile_runs"]==report["commands"][:2] and report["link_command"]==report["commands"][2],
         "raw command records equal summaries")
    q=report["compiler_qualification"];compiler_dir=Path(report["views_compiler_directory"])
    compare_row(q["qualification_report"],seen)
    original_q=json.loads(Path(q["qualification_report"]["path"]).read_bytes())
    lock=json.loads(Path(report["source_inputs"]["compatibility/hia-link-views-toolchain-lock.json"]["path"]).read_bytes())
    need(original_q["status"]=="PASS" and original_q["schema"]=="heptakernel.hia-link-views-bootstrap.v1"
         and original_q["native_successor_rebuilds"]==3
         and original_q["all_four_native_executables_byte_identical"] is True
         and original_q["source_and_producer_reread_unchanged"] is True
         and original_q["producer_sha256"]==lock["native_producer_sha256"],"retained compiler qualification")
    need(q["compiler_sha256"]==lock["compiler_sha256"]==COMPILER_SHA
         and q["compiler_bytes"]==810457 and q["bootstrap_invocations"]==0
         and q["bootstrap_module_imported"] is False,"readonly pinned compiler qualification")
    for name in ("compiler-seed","compiler","compiler-rebuilt-1","compiler-rebuilt-2"):
        compare_row(q["compiler_binaries"][name],seen)
        need((compiler_dir/name).read_bytes()==compiler.read_bytes(),"four complete original compilers")
    seed=(compiler_dir/"candidate/candidate-seed.hepta").read_bytes()
    successor=(compiler_dir/"candidate/candidate-self.hepta").read_bytes()
    need(digest(seed)["sha256"]==lock["seed_source_sha256"]
         and digest(successor)["sha256"]==lock["compiler_source_sha256"]
         and seed.split(b"\n",1)[1]==successor.split(b"\n",1)[1]
         and seed.split(b"\n",1)[0].decode()==lock["native_producer_input_header"]
         and successor.split(b"\n",1)[0].decode()==lock["self_rebuild_input_header"],
         "whole retained bootstrap sources")
    ast_review=source_ast_review(report,pin,seen)
    obj,obj_review=original_object(object_bytes,pin,report["metadata"])
    linked_bytes=(root/"analysis.elf").read_bytes()
    need(digest(linked_bytes)["git_blob"]==pin["linked"],"fixed original analysis ELF")
    need(report["original_object"]["mode"]&0o111==0 and report["analysis_elf"]["mode"]&0o111==0,
         "nonexecutable artifact file modes")
    link_review=linked_object(linked_bytes,obj,pin,report["text_binding"])
    preflight_path=BASE/"task-owner-compile-work"/pin["preflight"]
    preflight_raw=preflight_path.read_bytes();preflight=json.loads(preflight_raw)
    need(preflight["status"]=="PASS" and preflight["compiler_calls"]==0
         and preflight["linker_calls"]==0 and preflight["subject_entries"]==0,
         "separate original preflight receipt")
    compare_row(identity(preflight_path),seen)
    notes=[]
    if kind=="owner":
        work=BASE/"task-owner-compile-work"
        previous=(work/"history/cba7c5ce-preflight-count/tools/check_disk_init_task_owner_compile.py").read_bytes()
        current=Path(report["checker_source"]["path"]).read_bytes()
        need(digest(previous)["git_blob"]=="cba7c5ce02142b07bfa4dfb0a7c620cca5dbb84e","old adapter bytes")
        before=b'len(re.findall(r"(?m)^  \\w+:\\w+ = ", text)) == 510'
        after=b'len(re.findall(r"(?m)^  (?:\\w+:\\w+|_) = ", text)) == 510'
        need(previous.count(before)==1 and previous.replace(before,after,1)==current,
             "only documented source-count observer fix")
        fix=json.loads((work/"source-count-fix.json").read_bytes())
        need(fix["original_adapter"]["git_blob"]==digest(previous)["git_blob"]
             and fix["fixed_adapter"]["git_blob"]==digest(current)["git_blob"],
             "source-count correction attribution")
        notes.append("Historical cba7c5ce pure preflight rejected before compilation; unchanged source has 509 named typed values and one unit-discard instruction. Only the count regex changed. No extra compiler/linker/subject call is credited.")
    else:
        notes.append("The historical static-self-review guard row has a stale path label naming the owner file. The frozen checker SOURCE, actual compiler stdin SHA, original ABI, raw reports and parsed bytes all bind src/disk_init_task_owner_guard.hepta; the raw historical self-review is retained without editing.")
    # Re-read all visited identities and both complete mutable-directory inventories.
    for row in seen.values():
        need(identity(row["path"])==row,"final complete file reread")
    need(inventory(root,("report.json",))==report["artifact_inventory"],"final complete artifact directory")
    need(inventory(compiler_dir)==report["compiler_inputs"],"final complete compiler directory")
    need(report_path.read_bytes()==raw,"final original report byte reread")
    return dict(schema="heptakernel.task-owner-compile-independent-readback.v1",
        component=kind,status="READONLY_SOURCE_ELF_INVENTORY_REVIEW_PASS",
        original_report=identity(report_path),source_review=ast_review,
        independently_parsed_original=obj_review,independently_parsed_link=link_review,
        complete_rechecked_identities=dict(sorted(seen.items())),
        unique_rechecked_files=len(seen),original_source_input_count=len(report["source_inputs"]),
        original_compiler_input_count=len(report["compiler_inputs"]),
        original_artifact_count=len(report["artifact_inventory"]),
        original_artifact_file_bytes=sum(x["bytes"] for x in report["artifact_inventory"].values()),
        original_command_count=3,original_command_streams=6,
        original_report_read_as_raw_bytes=True,original_report_rewritten=False,
        original_compiler_calls_observed_in_receipt=2,original_static_linker_calls_observed_in_receipt=1,
        historical_preflight=identity(preflight_path),notes=notes,
        original_compiler_deterministic_entire_outputs=True,
        complete_snapshot_live_byte_equality=True,complete_directory_sets_rechecked=True,
        final_all_input_tool_snapshot_stream_artifact_identities_reread=True,
        report_attribution="Already executed local compile-only run; not remote CI and not new execution.",
        current_review=dict(checker_imports=0,checker_invocations=0,compiler_invocations=0,
            linker_invocations=0,source_interpreter_entries=0,subject_entries=0,
            native_library_loads=0,prelink_entries=0,guest_executions=0,provider_entries=0,
            subprocess_calls=0,refs_updated=0),
        limits=dict(no_machine_value_semantics_claim=True,no_stack_qualification=True,
            original_owner_start_not_in_this_compilation=True,actual_owner_root_bound=False,
            actual_runtime_callsite_bound=False,current_task_or_mm_authority=False,
            physical_effects=False,full_linux_acceptance="HOLD"))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",choices=sorted(PINS),required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    need(not args.output.exists(),"fresh independent review receipt")
    result=review(args.component)
    result["reviewer_script"]=identity(Path(__file__).resolve())
    raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    try:
        with args.output.open("xb") as f:f.write(raw)
        need(args.output.read_bytes()==raw,"independent receipt complete byte self-read")
    except BaseException:
        args.output.unlink(missing_ok=True)
        raise
    print(json.dumps(dict(component=args.component,status=result["status"],
        unique_files=result["unique_rechecked_files"],review=identity(args.output),
        original_report=result["original_report"],new_compiler_calls=0,
        new_linker_calls=0,new_subject_calls=0),sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())

