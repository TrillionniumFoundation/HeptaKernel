#!/usr/bin/env python3
import hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parent;S=R/"source"
OUT=R/"static-attempt-01";OUT.mkdir(exist_ok=False)
C=R/"original-compiler-restored/selected-toolchains/profiles/disjoint/compiler-rebuilt-2"
H=lambda b:hashlib.sha256(b).hexdigest()
source=(S/"src/disk_init_exec_terminal_tables_v1.hepta").read_bytes()
assert H(source)=="cd200328ae3b9e3ba7975f6a8a1ad62aa539af7926ecac568c1669245ebc28fd"
compiler=C.read_bytes()
assert len(compiler)==853923 and H(compiler)=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
(OUT/"source.hepta").write_bytes(source)
(OUT/"compiler").write_bytes(compiler);os.chmod(OUT/"compiler",0o755)
(OUT/"empty-path").mkdir()
NM=Path(shutil.which("nm")).resolve()
allowed_compiler=str(OUT/"compiler")
def audit(event,args):
    if event=="subprocess.Popen":
        executable,argv=args[:2]
        if tuple(argv)==(allowed_compiler,) and str(executable)==allowed_compiler:return
        if str(executable)==str(NM) and list(argv[:2])==[str(NM),"-P"] and len(argv)==3 and argv[-1]==str(OUT/"compile-1.o"):return
        raise RuntimeError("Unexpected process "+repr(argv))
    if event.startswith(("ctypes.","mmap.","socket.")) or event in {"os.system","os.posix_spawn","os.posix_spawnp"}:
        raise RuntimeError("Forbidden event "+event)
sys.addaudithook(audit)
report={"schema":"heptakernel.exec-terminal-tables-original-compiler-static.v1","status":"IN_PROGRESS",
    "source_sha256":H(source),"compiler_sha256":H(compiler),"compiler_bytes":len(compiler),
    "source_capsule_commit":"5366966034d77f2ce676b0b8e3f36953b44cadc4",
    "native_subject_executions":0,"guest_executions":0,"physical_operations":0,
    "complete_graph_stack":"UNQUALIFIED","runtime_qualified":False,"invocations":[]}
try:
    env={"PATH":str(OUT/"empty-path"),"LANG":"C","LC_ALL":"C"}
    outputs=[]
    for i in (1,2):
        result=subprocess.run([allowed_compiler],input=source,capture_output=True,env=env,cwd=OUT,timeout=120)
        (OUT/("compile-"+str(i)+".o")).write_bytes(result.stdout)
        (OUT/("compile-"+str(i)+".stderr")).write_bytes(result.stderr)
        row=dict(argv=[allowed_compiler],environment=env,exit_code=result.returncode,stdin_bytes=len(source),
            stdin_sha256=H(source),stdout_bytes=len(result.stdout),stdout_sha256=H(result.stdout),
            stderr_bytes=len(result.stderr),stderr_sha256=H(result.stderr))
        report["invocations"].append(row)
        assert result.returncode==0 and result.stderr==b""
        assert result.stdout[:6]==b"\x7fELF\x02\x01"
        assert struct.unpack_from("<HH",result.stdout,16)==(1,62)
        outputs.append(result.stdout)
    assert outputs[0]==outputs[1]
    result=subprocess.run([str(NM),"-P",str(OUT/"compile-1.o")],capture_output=True,cwd=OUT,timeout=30)
    (OUT/"nm.stdout").write_bytes(result.stdout);(OUT/"nm.stderr").write_bytes(result.stderr)
    report["invocations"].append(dict(argv=[str(NM),"-P",str(OUT/"compile-1.o")],exit_code=result.returncode,
        stdout_sha256=H(result.stdout),stderr_sha256=H(result.stderr),tool_sha256=H(NM.read_bytes())))
    assert result.returncode==0 and result.stderr==b""
    rows=[line.split() for line in result.stdout.decode().splitlines()]
    undefined=[row[0] for row in rows if row[1]=="U"]
    exports=[row[0] for row in rows if row[1]=="T"]
    assert undefined==["native_disk_init_current_mm_pending_v1"]
    assert exports==["native_disk_init_exec_terminal_tables_v1"]
    raw=outputs[0];shoff=struct.unpack_from("<Q",raw,40)[0]
    shents,shnum,shstr=struct.unpack_from("<HHH",raw,58);assert shents==64
    headers=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+i*64) for i in range(shnum)]
    strings=raw[headers[shstr][4]:headers[shstr][4]+headers[shstr][5]]
    sections={}
    for row in headers:
        name=strings[row[0]:].split(b"\0",1)[0].decode()
        if row[1]==8:continue
        payload=raw[row[4]:row[4]+row[5]];assert len(payload)==row[5]
        if name in {".text",".hia.abi",".rela.text"}:
            sections[name]=dict(bytes=len(payload),sha256=H(payload))
            (OUT/("section-"+name.lstrip(".").replace(".","-")+".bin")).write_bytes(payload)
    assert {".text",".hia.abi",".rela.text"}<=set(sections)
    report.update(status="PASS",two_original_compiles_byte_identical=True,object_bytes=len(raw),object_sha256=H(raw),
        expected_ordinary_imports=undefined,public_exports=exports,sections=sections,
        full_link_graph_qualified=False,complete_graph_link_performed=False)
except BaseException as error:
    report.update(status="FAIL",error_type=type(error).__name__,error=str(error));raise
finally:
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k!="invocations"},sort_keys=True))
