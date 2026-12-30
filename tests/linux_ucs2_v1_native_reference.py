#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host reference containing six unchanged pinned Linux UCS-2 definitions.

The checked LP64 little-endian type bridge is reference transport, not target
kernel code. No strscpy body or warning implementation is compiled here.
"""
from __future__ import annotations
import argparse, hashlib, json, os, shutil, struct, subprocess, sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Reference qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import runtime_build_processes as processes

SCHEMA = "heptakernel.linux-ucs2-six-reference.v1"
SOURCE = "tests/linux_reference/ucs2_v1_locked/lib/ucs2_string.c"
COMPARE_SOURCE = "tests/linux_reference/ucs2_compare_v1_locked/lib/ucs2_string.c"
HEADER = "tests/linux_reference/ucs2_v1_locked/include/linux/ucs2_string.h"
SOURCE_SHA = "c5d419a2a74aa4ba6bdc8b081da99d394acb5d165ba6704e2b5439a4e373a2a8"
HEADER_SHA = "c11a10e60286a81238ec838635b1d48cc95bdd28d5c7dd6882d468cb9ae05537"
REGIONS = (
    ("ucs2_strnlen",148,168,"219c11e3a7e925ccb52b2bf55c5624bef881d794c068459939ed438a5e909a05"),
    ("ucs2_strlen",346,83,"4f6b6725c22d6bbfd8c797273fa23d5bed7d3851689766c2d7d9be33fcd13ada"),
    ("ucs2_strsize",590,162,"f83a6635fdc53057277a5da3017210d8d8785ab3d2e93b7eb58411d6123edc5c"),
    ("ucs2_strncmp",2256,251,"b15b909ca544e8e0b3cae8745cd2c9f9a9a4602c79154685b16e4c9099f39f35"),
    ("ucs2_utf8size",2538,239,"d818bc01535529db80afed9f2e99e61e7a84a374f4285cbef503c3a04588344f"),
    ("ucs2_as_utf8",3010,697,"a98e5e28521be41e54c3ccd421cb592337b5107e5d2ae5f9e2888603d4c1a719"),
)
REFERENCE_EXPORTS = tuple(row[0] for row in REGIONS)
PREAMBLE = b'''/* SPDX-License-Identifier: GPL-2.0-only */
/* Checked host type bridge; the six function definitions below are unchanged. */
typedef __UINT8_TYPE__ u8;
typedef __UINT16_TYPE__ u16;
typedef __SIZE_TYPE__ size_t;
typedef u16 ucs2_char_t;
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian required");
_Static_assert(sizeof(u8) == 1 && (u8)-1 == 255, "unsigned8 required");
_Static_assert(sizeof(u16) == 2 && (u16)-1 == 65535, "unsigned16 required");
_Static_assert(sizeof(unsigned int) == 4, "unsigned32 required");
_Static_assert(sizeof(unsigned long) == 8, "unsigned64 long required");
_Static_assert(sizeof(size_t) == 8 && (size_t)-1 > 0, "unsigned64 size required");
_Static_assert(sizeof(void *) == 8, "LP64 pointer required");
'''
FLAGS = (
    "-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding",
    "-fno-builtin","-fno-stack-protector","-fno-semantic-interposition",
    "-frandom-seed=heptakernel-ucs2-six-reference-v1","-fPIC","-shared",
    "-nostdlib","-Wl,--no-undefined","-Wl,-z,noexecstack","-Wl,--build-id=none",
    "-Wl,-soname,libheptakernel-ucs2-reference-v1.so",
)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve(strict=True)
    assert path.is_file()
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def source_paths():
    return [Path(__file__).resolve(),Path(processes.__file__).resolve(),
            ROOT/SOURCE,ROOT/COMPARE_SOURCE,ROOT/HEADER]

def original_definitions():
    original=(ROOT/SOURCE).read_bytes()
    assert len(original)==3807 and sha(original)==SOURCE_SHA
    assert (ROOT/COMPARE_SOURCE).read_bytes()==original
    header=(ROOT/HEADER).read_bytes()
    assert len(header)==740 and sha(header)==HEADER_SHA
    assert header.count(b"typedef u16 ucs2_char_t;")==1
    result,rows=bytearray(PREAMBLE),[]
    for name,offset,length,checksum in REGIONS:
        body=original[offset:offset+length]
        assert len(body)==length and sha(body)==checksum,name
        result.extend(("\n/* Exact original definition: "+name+" */\n").encode())
        start=len(result);result.extend(body);result.extend(b"\n")
        rows.append(dict(name=name,original_offset=offset,bytes=length,
                         sha256=checksum,translation_unit_offset=start))
    return bytes(result),rows

def elf_identity(path):
    """Inspect saved ELF bytes without loading the reference or invoking tools."""
    raw=Path(path).read_bytes()
    assert len(raw)>=64 and raw[:7]==b"\x7fELF\x02\x01\x01"
    head=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    assert head[1:4]==(3,62,1),"ELF64 x86-64 shared object required"
    section_at,section_size,count,strings_index=head[6],head[11],head[12],head[13]
    assert section_size==64 and 0<strings_index<count
    assert section_at+count*64<=len(raw)
    headers=[struct.unpack_from("<IIQQQQIIQQ",raw,section_at+64*i) for i in range(count)]
    def payload(row):
        offset,length=row[4:6]
        assert row[1]!=8 and offset+length<=len(raw)
        return raw[offset:offset+length]
    strings=payload(headers[strings_index])
    def name(table,offset):
        assert 0<=offset<len(table)
        end=table.index(b"\0",offset)
        return table[offset:end].decode("ascii")
    sections={}
    for row in headers[1:]:
        section_name=name(strings,row[0])
        assert section_name not in sections
        sections[section_name]=row
    symbols,symbol_strings=sections[".dynsym"],sections[".dynstr"]
    assert symbols[9]==24 and symbols[5]%24==0
    assert symbols[6]<count and headers[symbols[6]]==symbol_strings
    names,exported,undefined=payload(symbol_strings),{},[]
    symbol_data=payload(symbols)
    for offset in range(0,symbols[5],24):
        string_at,info,other,index,value,length=struct.unpack_from("<IBBHQQ",symbol_data,offset)
        symbol=name(names,string_at)
        if not symbol:continue
        if index==0:undefined.append(symbol)
        elif info>>4 in (1,2) and info&15==2 and other&3==0:
            assert symbol not in exported and index<count
            section=headers[index];delta=value-section[3]
            assert 0<=delta and length>0 and delta+length<=section[5]
            body=payload(section)[delta:delta+length]
            exported[symbol]=dict(address=value,bytes=length,sha256=sha(body))
    assert not undefined,("unexpected external reference",undefined)
    assert set(exported)==set(REFERENCE_EXPORTS),sorted(exported)
    dynamic=payload(sections[".dynamic"])
    assert len(dynamic)%16==0
    assert all(struct.unpack_from("<qQ",dynamic,i)[0]!=1 for i in range(0,len(dynamic),16)),"DT_NEEDED must be empty"
    text=payload(sections[".text"])
    return dict(exports=exported,undefined=undefined,needed_libraries=[],
                text_bytes=len(text),text_sha256=sha(text),file=identity(path))

def save(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")

def command(output,report,label,argv):
    out,err=output/(label+".stdout"),output/(label+".stderr")
    assert not out.exists() and not err.exists()
    process,error,stopped=None,None,False
    environment=dict(LC_ALL="C",LANG="C",TMPDIR=str(output/"temporary"))
    try:
        with out.open("xb") as stdout,err.open("xb") as stderr:
            process=subprocess.Popen(argv,cwd=output,stdout=stdout,stderr=stderr,
                env={**os.environ,**environment},
                start_new_session=True)
            processes.wait_without_reaping(process,60)
    except BaseException as failure:error=failure
    finally:
        stopped=processes.stop_process_group(process)
        row=dict(label=label,argv=list(argv),cwd=str(output),timeout_seconds=60,environment=environment,
                 exit=None if process is None else process.returncode,
                 process_group_stopped=stopped,error=None if error is None else repr(error),
                 stdout=identity(out),stderr=identity(err))
        report["commands"].append(row);save(output/"report.json",report)
    if error is not None:raise error
    assert row["exit"]==0 and stopped,(label,row["exit"],str(err))
    return out.read_bytes()

def build(output,*,cc="/usr/bin/gcc"):
    output=Path(output).resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True,mode=0o700);(output/"temporary").mkdir(mode=0o700)
    compiler=Path(shutil.which(cc) or cc).resolve(strict=True)
    unit,regions=original_definitions();source=output/"ucs2-reference.c";source.write_bytes(unit)
    report=dict(schema=SCHEMA,status="BUILDING",output=str(output),commands=[],
                source_inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()},
                source=identity(source),regions=regions,compiler=identity(compiler),
                original_c_compilations=0,original_c_calls=0,hia_calls=0,
                library_loads=0,guest_executions=0,default_runtime_adopted=False,
                full_linux_acceptance="HOLD")
    for path in source_paths():
        copied=output/"inputs"/path.relative_to(ROOT)
        copied.parent.mkdir(parents=True,exist_ok=True)
        copied.write_bytes(path.read_bytes());copied.chmod(path.stat().st_mode&0o777)
    save(output/"report.json",report)
    try:
        version=command(output,report,"compiler-version",[str(compiler),"--version"])
        assert b"gcc" in version.lower() or b"free software foundation" in version.lower()
        report["toolchain"]={}
        for role in ("cc1","as","ld"):
            value=command(output,report,"locate-"+role,[str(compiler),"-print-prog-name="+role]).decode().strip()
            path=Path(shutil.which(value) or value).resolve(strict=True)
            report["toolchain"][role]=identity(path)
        libraries=[]
        for index in (1,2):
            library=output/("reference-"+str(index)+".so");depfile=output/("reference-"+str(index)+".d")
            argv=[str(compiler),*FLAGS,"-MMD","-MF",str(depfile),"-MT","reference.so","-o",str(library),str(source)]
            command(output,report,"compile-"+str(index),argv)
            report["original_c_compilations"]+=1
            assert depfile.read_text().replace("\\\n","").split()==["reference.so:",str(source)]
            libraries.append(elf_identity(library))
        assert Path(libraries[0]["file"]["path"]).read_bytes()==Path(libraries[1]["file"]["path"]).read_bytes()
        report["libraries"]=libraries;report["library"]=libraries[0]["file"]
        report["output_files"]={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
                                if p.is_file() and p.name!="report.json"}
        report["status"]="BUILT";save(output/"report.json",report);verify(output/"report.json")
        return report
    except BaseException as error:
        report["status"]="FAILED";report["error"]=repr(error);save(output/"report.json",report)
        raise

def verify(report_path):
    report_path=Path(report_path).resolve(strict=True);report=json.loads(report_path.read_bytes())
    assert report["schema"]==SCHEMA and report["status"]=="BUILT"
    output=Path(report["output"]);assert report_path==output/"report.json"
    assert report["source_inputs"]=={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
    for path in source_paths():
        copied=output/"inputs"/path.relative_to(ROOT)
        assert copied.read_bytes()==path.read_bytes()
        assert copied.stat().st_mode&0o777==path.stat().st_mode&0o777
    unit,regions=original_definitions()
    assert (output/"ucs2-reference.c").read_bytes()==unit and report["regions"]==regions
    assert report["source"]==identity(output/"ucs2-reference.c")
    for row in [report["compiler"],*report["toolchain"].values()]:assert identity(row["path"])==row
    assert set(report["toolchain"])=={"cc1","as","ld"}
    expected={str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
              if p.is_file() and p.name!="report.json"}
    assert expected==report["output_files"] and len(report["commands"])==6
    compiler=report["compiler"]["path"]
    specifications=[("compiler-version",[compiler,"--version"])]
    specifications += [("locate-"+role,[compiler,"-print-prog-name="+role]) for role in ("cc1","as","ld")]
    for index in (1,2):
        specifications.append(("compile-"+str(index),[compiler,*FLAGS,"-MMD","-MF",
            str(output/("reference-"+str(index)+".d")),"-MT","reference.so","-o",
            str(output/("reference-"+str(index)+".so")),str(output/"ucs2-reference.c")]))
    for row,(label,argv) in zip(report["commands"],specifications,strict=True):
        assert row["label"]==label and row["argv"]==argv and row["cwd"]==str(output)
        assert row["timeout_seconds"]==60 and row["exit"]==0 and row["error"] is None
        assert row["environment"]==dict(LC_ALL="C",LANG="C",TMPDIR=str(output/"temporary"))
        assert row["process_group_stopped"] is True
        for stream in ("stdout","stderr"):assert row[stream]==identity(output/(label+"."+stream))
        assert Path(row["stderr"]["path"]).read_bytes()==b""
    libraries=[elf_identity(output/("reference-"+str(index)+".so")) for index in (1,2)]
    assert report["libraries"]==libraries and report["library"]==libraries[0]["file"]
    assert libraries[0]["file"]["sha256"]==libraries[1]["file"]["sha256"]
    assert report["original_c_compilations"]==2
    assert report["original_c_calls"]==report["hia_calls"]==report["library_loads"]==report["guest_executions"]==0
    assert report["default_runtime_adopted"] is False and report["full_linux_acceptance"]=="HOLD"
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__);choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--output",type=Path);choice.add_argument("--verify-only",type=Path)
    parser.add_argument("--cc",default="/usr/bin/gcc");args=parser.parse_args()
    result=verify(args.verify_only) if args.verify_only else build(args.output,cc=args.cc)
    print(json.dumps(dict(status=result["status"],library=result["library"],
                         original_c_compilations=result["original_c_compilations"],
                         new_original_c_calls=0,new_hia_calls=0),sort_keys=True))

if __name__=="__main__":main()
