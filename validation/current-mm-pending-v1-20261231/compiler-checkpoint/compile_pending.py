#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the pending source twice with the frozen original disjoint compiler.

Only the selected compiler executable is invoked. No produced object is executed.
"""
import hashlib,json,os,pathlib,stat,subprocess,sys
BASE=pathlib.Path("/tmp/HeptaKernel-current-mm-pending-532aafcf-v1")
SOURCE=BASE/"source/src/disk_init_current_mm_pending_v1.hepta"
ORIGINAL=pathlib.Path("/tmp/HeptaKernel-current-mm-transfer-532aafcf-v2/compiler-restored/selected-toolchains/profiles/disjoint/compiler-rebuilt-2")
EXPECTED="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
sha=lambda raw:hashlib.sha256(raw).hexdigest()
OUT=BASE/"compile-01";OUT.mkdir()
records=[]
def save(path,data):path.write_bytes(data)
try:
    source=SOURCE.read_bytes()
    assert len(source)==13482 and sha(source)=="1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935"
    compiler=ORIGINAL.read_bytes();mode=stat.S_IMODE(ORIGINAL.stat().st_mode)
    assert len(compiler)==853923 and sha(compiler)==EXPECTED and mode==0o755
    target=OUT/"selected-disjoint-compiler";save(target,compiler);target.chmod(mode)
    assert target.read_bytes()==compiler and stat.S_IMODE(target.stat().st_mode)==mode
    identity=dict(original_path=str(ORIGINAL),copy_path=str(target),bytes=len(compiler),sha256=EXPECTED,mode=mode,
        original_selected_capsule_commit="daa8571e5ba70ca364e7f53d357fcb9f7952687c",
        source_path=str(SOURCE),source_bytes=len(source),source_sha256=sha(source),
        full_original_copy_equal=True,generated_subject_executions=0)
    (OUT/"compiler-copy.json").write_text(json.dumps(identity,indent=2,sort_keys=True)+"\n")
    previous=None
    for i in range(2):
        root=OUT/("compile-"+str(i));root.mkdir()
        argv=[str(target)];save(root/"stdin",source)
        record=dict(argv=argv,cwd=str(OUT),env={"PATH":""},timeout_seconds=60,status="PENDING",stdin=dict(bytes=len(source),sha256=sha(source)))
        (root/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
        try:
            result=subprocess.run(argv,cwd=OUT,input=source,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={"PATH":""},timeout=60,check=False)
            stdout,stderr=result.stdout,result.stderr;record.update(status="COMPLETED",returncode=result.returncode)
        except subprocess.TimeoutExpired as error:
            stdout,stderr=error.stdout or b"",error.stderr or b"";record.update(status="TIMEOUT",returncode=None)
        save(root/"stdout",stdout);save(root/"stderr",stderr)
        record["streams"]={name:dict(bytes=len(raw),sha256=sha(raw)) for name,raw in (("stdout",stdout),("stderr",stderr))}
        (root/"command.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n");records.append(record)
        assert record["returncode"]==0,record
        assert stdout.startswith(b"\x7fELF") and not stderr
        assert previous is None or stdout==previous,"compiler outputs differ"
        previous=stdout
    assert SOURCE.read_bytes()==source and ORIGINAL.read_bytes()==compiler
    save(OUT/"pending.o",previous)
    report=dict(status="COMPILE_PASS",compiler_invocations=2,records=records,object_bytes=len(previous),object_sha256=sha(previous),
        source_bytes=len(source),source_sha256=sha(source),compiler_sha256=EXPECTED,compiler_copy=identity,
        actual_original_stdin_compiler=True,abi_link_readback="PENDING",complete_graph_stack="UNQUALIFIED",
        generated_subject_executions=0,native_subject_executions=0,guest_executions=0,runtime_qualified=False,default_runtime_adopted=False)
except BaseException as error:
    report=dict(status="FAIL",records=records,error=repr(error),generated_subject_executions=0,guest_executions=0)
    (OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
    raise
(OUT/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True),flush=True)
