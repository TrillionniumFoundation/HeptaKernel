#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the complete, separately admitted owner HIA object with a locked compiler."""
from __future__ import annotations
import argparse,json,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import admit_x86_owner_current_frame_v1 as admission
import bootstrap_hia_kernel as bootstrap
alpha=admission.alpha
require,sha,identity,read_receipt=alpha.require,alpha.sha,alpha.identity,admission.read_receipt
write_json=admission.write_json
SCHEMA="heptakernel.owner-current-frame-native-build.v1"
COMPILER_SHA256="b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78"
LINK=ROOT/"compatibility/x86-owner-current-frame-caller-v1-link.json"


def elf_object(raw):
    require(len(raw)>=64 and raw[:7]==b"\x7fELF\x02\x01\x01","Expected little-endian ELF64")
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    require(h[1:4]==(1,62,1) and h[4]==h[5]==h[10]==0 and h[8]==h[11]==64,
            "Expected relocatable x86-64 object")
    require(h[12]>0 and h[13]<h[12] and h[6]+64*h[12]<=len(raw),"Section table leaves object")
    rows=[struct.unpack_from("<IIQQQQIIQQ",raw,h[6]+64*i) for i in range(h[12])]
    def data(r):
        require(r[1]==8 or r[4]+r[5]<=len(raw),"Section leaves object")
        return b"" if r[1]==8 else raw[r[4]:r[4]+r[5]]
    names=data(rows[h[13]])
    def string(table,at):
        require(at<len(table) and b"\0" in table[at:],"Unterminated ELF name")
        return table[at:table.index(0,at)].decode("ascii")
    sections={}
    for index,r in enumerate(rows):
        name=string(names,r[0])
        require(name not in sections,"Duplicate ELF section name")
        sections[name]=dict(index=index,type=r[1],flags=r[2],address=r[3],
            offset=r[4],size=r[5],link=r[6],info=r[7],alignment=r[8],entry_size=r[9],data=data(r))
    require(".text" in sections and ".symtab" in sections,"Missing text or symbols")
    text=sections[".text"];sym=sections[".symtab"]
    require((text["type"],text["flags"],text["address"])==(1,6,0) and text["size"]>0,
            "Native text geometry differs")
    require(sym["type"]==2 and sym["entry_size"]==24 and sym["size"]%24==0 and sym["link"]<len(rows),
            "Symbol table geometry differs")
    strings=data(rows[sym["link"]]);symbols={}
    for at in range(0,sym["size"],24):
        n,info,other,section,value,size=struct.unpack_from("<IBBHQQ",sym["data"],at)
        name=string(strings,n)
        if name:
            require(name not in symbols,"Duplicate ELF symbol")
            symbols[name]=dict(info=info,other=other,section=section,value=value,size=size)
    return dict(sections=sections,symbols=symbols)


def contract(input_report):
    value=json.loads(LINK.read_bytes())
    require(value["schema"]=="heptakernel.owner-current-frame-caller-link.v1","Link ABI changed")
    owner=value["owner_protocol"]
    require(owner["source"]["sha256"]==alpha.SOURCE_SHA256 and
            owner["source"]["bytes"]==alpha.SOURCE_BYTES and owner["exports"]==input_report["exports"],
            "Owner source/export link contract differs")
    aliases=owner["symbol_renames"]
    require(set(aliases)=={"f"+str(n) for n in range(28)} and len(set(aliases.values()))==28,
            "Whole owner namespace differs")
    require([aliases[k] for k in ("f19","f21","f26","f27")]==
            ["hia_owner_lease_initialize","hia_owner_lease_step","hia_owner_lease_select_mutate",
             "hia_owner_current_frame"],"Caller entry aliases differ")
    return aliases


def object_binding(raw,final,exports,aliases):
    before,after=elf_object(raw),elf_object(final)
    output=[]
    for parsed,wanted in ((before,set(exports)),(after,{aliases[n] for n in exports})):
        sections=parsed["sections"];text=sections[".text"]
        public={n:r for n,r in parsed["symbols"].items() if r["info"]==18}
        require(not any((r["info"]>>4) in (1,2) and name not in public
                        for name,r in parsed["symbols"].items()),"Unmodeled public native symbol")
        require(set(public)==wanted and all(r["section"]==text["index"] and
                r["value"]+r["size"]<=text["size"] for r in public.values()),"Native exports differ")
        require(not any(r["section"]==0 for r in parsed["symbols"].values()),"Undefined native import")
        require(not any(r["size"] for r in sections.values() if r["type"] in (4,9)),"Native relocation")
        require(not any(name.startswith(".hia.") for name in sections),"Unexpected native metadata")
        require(all(not r["size"] for name,r in sections.items() if r["flags"]&2 and name!=".text"),
                "Unexpected allocated native storage")
        output.append(public)
    require(before["sections"][".text"]["data"]==after["sections"][".text"]["data"],
            "Symbol aliases changed native code")
    for name in exports:
        require(output[0][name]==output[1][aliases[name]],"Symbol alias changed wrapper ABI")
    return dict(whole_text_bytes=before["sections"][".text"]["size"],
        whole_text_sha256=sha(before["sections"][".text"]["data"]),
        original_exports=output[0],aliased_exports=output[1],declared_alias_count=28,
        actual_exported_alias_count=len(exports),internal_function_count_from_source=28,
        symbol_only_rewrite=True,external_imports=0,relocations=0,extra_allocated_state_bytes=0)


def qualification(directory):
    directory=Path(directory).resolve()
    proof=bootstrap.validate_compiler(directory)
    compiler=identity(directory/"compiler-rebuilt-2")
    require(compiler["sha256"]==COMPILER_SHA256,"Another kernel compiler was selected")
    return dict(directory=str(directory),compiler=compiler,qualification=proof)


def source_inputs():
    files=[Path(__file__).resolve(),Path(admission.__file__).resolve(),Path(alpha.__file__).resolve(),
        Path(bootstrap.__file__).resolve(),LINK,bootstrap.LOCK,
        ROOT/"compatibility/x86-native-owner-current-frame-v1-abi.json"]
    return {str(p.resolve()):identity(p) for p in files}


def build(input_report,compiler_dir,output):
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status="FAIL",output=str(output),native_target_executions=0,
        guest_executions=0,privileged_host_calls=0,runtime_qualified=False,
        default_profile_changed=False,full_linux_acceptance="HOLD")
    try:
        admitted=admission.verify(input_report)
        before=qualification(compiler_dir)
        source=read_receipt(admitted["compiler_input"])
        aliases=contract(admitted)
        result.update(admission_report=identity(input_report),qualification=before,
            source_inputs=source_inputs(),symbol_renames=aliases,source_functions=28,
            source_exports=admitted["exports"],compiler_input=admitted["compiler_input"])
        (output/"compiler.hepta").write_bytes(source)
        records=[]
        for index in (1,2):
            command=[before["compiler"]["path"]]
            process=subprocess.run(command,input=source,capture_output=True,env={"PATH":""},
                cwd=output,timeout=60)
            obj=output/("raw-%d.o"%index);obj.write_bytes(process.stdout)
            err=output/("compile-%d.stderr"%index);err.write_bytes(process.stderr)
            row=dict(command=command,environment={"PATH":""},cwd=str(output),
                returncode=process.returncode,object=identity(obj),stderr=identity(err))
            records.append(row)
            result["compilations"]=records
            require(process.returncode==0 and not process.stderr,"Locked native compiler refused admitted input")
        require(read_receipt(records[0]["object"])==read_receipt(records[1]["object"]),
                "Repeated native compiler output differs")
        objcopy_name=shutil.which("objcopy")
        require(objcopy_name is not None,"objcopy is required")
        objcopy=identity(objcopy_name)
        obj=output/"owner-current-frame.o"
        command=[objcopy["path"]]
        for name in sorted(aliases,key=lambda n:int(n[1:])):
            command.extend(["--redefine-sym",name+"="+aliases[name]])
        command.extend([records[0]["object"]["path"],str(obj)])
        process=subprocess.run(command,capture_output=True,cwd=output,timeout=60)
        out,err=output/"alias.stdout",output/"alias.stderr"
        out.write_bytes(process.stdout);err.write_bytes(process.stderr)
        result["alias_command"]=dict(command=command,cwd=str(output),returncode=process.returncode,
            stdout=identity(out),stderr=identity(err))
        require(process.returncode==0 and not process.stdout and not process.stderr,"Native symbol alias failed")
        result.update(objcopy=objcopy,object=identity(obj),
            object_binding=object_binding(read_receipt(records[0]["object"]),obj.read_bytes(),
                admitted["exports"],aliases),actual_compiler_executions=2,status="COMPILED")
        require(qualification(compiler_dir)==before,"Compiler qualification changed during compilation")
        verify(result)
    except BaseException as error:
        result.update(status="FAIL",error=repr(error))
        raise
    finally:
        write_json(output/"report.json",result)
    return result


def verify(value):
    if isinstance(value,(str,Path)):
        value=json.loads(Path(value).read_bytes())
    require(value["schema"]==SCHEMA and value["status"]=="COMPILED","Expected complete owner native object")
    require(value["native_target_executions"]==value["guest_executions"]==value["privileged_host_calls"]==0
        and value["actual_compiler_executions"]==2 and value["runtime_qualified"] is False
        and value["default_profile_changed"] is False and value["full_linux_acceptance"]=="HOLD",
        "Unsupported component scope")
    read_receipt(value["admission_report"])
    admitted=admission.verify(value["admission_report"]["path"])
    require(value["qualification"]==qualification(value["qualification"]["directory"]),
            "Kernel qualification changed")
    require(value["source_inputs"]==source_inputs(),"Component source inventory changed")
    for row in value["source_inputs"].values():read_receipt(row)
    aliases=contract(admitted)
    require(value["symbol_renames"]==aliases and value["source_functions"]==28 and
        value["source_exports"]==admitted["exports"] and
        value["compiler_input"]==admitted["compiler_input"],"Component admission contract changed")
    source=read_receipt(value["compiler_input"])
    require((Path(value["output"])/"compiler.hepta").read_bytes()==source,"Saved compiler input changed")
    rows=value["compilations"]
    require(len(rows)==2,"Expected two actual native compilations")
    raw=[read_receipt(row["object"]) for row in rows]
    for row in rows:
        require(row["command"]==[value["qualification"]["compiler"]["path"]] and
            row["environment"]=={"PATH":""} and row["cwd"]==value["output"] and row["returncode"]==0 and
            not read_receipt(row["stderr"]),"Native compiler command changed")
    require(raw[0]==raw[1],"Repeated native object differs")
    read_receipt(value["objcopy"])
    aliased=read_receipt(value["object"])
    require(value["object_binding"]==object_binding(raw[0],aliased,admitted["exports"],aliases),
            "Complete aliased native object binding changed")
    command=[value["objcopy"]["path"]]
    for name in sorted(aliases,key=lambda n:int(n[1:])):
        command.extend(["--redefine-sym",name+"="+aliases[name]])
    command.extend([rows[0]["object"]["path"],value["object"]["path"]])
    alias=value["alias_command"]
    require(alias["command"]==command and alias["cwd"]==value["output"] and alias["returncode"]==0 and
            not read_receipt(alias["stdout"]) and not read_receipt(alias["stderr"]),
            "Actual alias operation changed")
    return value


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-report",type=Path)
    parser.add_argument("--compiler-dir",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-report",type=Path)
    args=parser.parse_args(argv)
    if args.verify_report:
        require(not(args.input_report or args.compiler_dir or args.output),"Conflicting native arguments")
        result=verify(args.verify_report)
    else:
        require(args.input_report and args.compiler_dir and args.output,"Explicit native build inputs required")
        result=build(args.input_report,args.compiler_dir,args.output)
    print(json.dumps({k:result[k] for k in ("status","object","source_functions","source_exports",
        "actual_compiler_executions","native_target_executions","guest_executions","object_binding")},
        sort_keys=True))


if __name__=="__main__":
    main()
