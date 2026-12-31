#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile a prepublication exec errno candidate twice; inspect ELF bytes only."""
from pathlib import Path
import argparse,ast,hashlib,importlib.util,json,os,struct,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
COMPILER_SHA="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
READERS={"tests/hia_link_scalar_support.py":"def4050e08d9a2b64489d4c39e3739a8f0f7853e",
         "tests/hia_link_views_support.py":"877500b099b2c8a9e790ec6854316e0b62f18829"}
sha=lambda b:hashlib.sha256(b).hexdigest()
def save(p,v):p.write_text(json.dumps(v,indent=2,sort_keys=True)+"\n")
def extract(path,name,scope):
    raw=(ROOT/path).read_bytes()
    blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    assert blob==READERS[path]
    node=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==name]
    assert len(node)==1
    # Only the exact complete read-only function is executed. No original
    # module import, native loader, compile helper or harness is evaluated.
    exec(compile(ast.Module(body=node,type_ignores=[]),str(ROOT/path),"exec"),scope)
    return scope[name]
def inspect(path,prepare,publish):
    scope=dict(Path=Path,struct=struct)
    elf=extract("tests/hia_link_scalar_support.py","elf",scope)
    records=extract("tests/hia_link_views_support.py","abi_records",scope)(path)
    raw=path.read_bytes();parsed=elf(raw);sections=parsed["sections"]
    assert struct.unpack_from("<HHI",raw,16)==(1,62,1)
    assert set(sections)=={"",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"}
    expected={prepare:(2,[1,1,7,7],1,14,6,0),publish:(2,[1,7,7],1,14,5,0),
      "native_disk_init_exec_joint_bound_context_v1":(1,[1,6,6],1,10,5,1),
      "native_disk_init_exec_joint_abort_v1":(1,[6,7,7],1,14,6,1),
      "vfs_exec_return_frame":(1,[6,7,7],3,14,6,1)}
    assert len(records)==5 and {r["name"] for r in records}==set(expected)
    data=sections[".hia.abi"]["data"]
    assert len(data)==32+320*5
    assert (sections[".hia.abi"]["type"],sections[".hia.abi"]["flags"],sections[".hia.abi"]["alignment"])==(1,0,8)
    exports=[]
    for i,row in enumerate(records):
        at=32+320*i;kind,params,result,effects,words,calls=expected[row["name"]]
        assert [row[k] for k in ("kind","parameters","result","effects","register_words","calls","contract")]==[kind,params,result,effects,words,calls,1]
        length=struct.unpack_from("<Q",data,at+8)[0]
        assert length==len(row["name"].encode()) and not any(data[at+168+length:at+296])
        slots=struct.unpack_from("<16Q",data,at+40)
        assert list(slots[:len(params)])==params and not any(slots[len(params):])
        symbol=parsed["records"][row["symbol"]]
        assert (symbol["name"],symbol["info"],symbol["other"])==(row["name"],18,0)
        if kind==1:assert (symbol["section"],symbol["value"],symbol["size"])==(0,0,0)
        else:
            assert symbol["section"]==1 and 0<=symbol["value"]<symbol["value"]+symbol["size"]<=len(sections[".text"]["data"])
            exports.append(dict(name=row["name"],value=symbol["value"],size=symbol["size"]))
    assert len(parsed["records"])==7
    assert {n for n,s in parsed["symbols"].items() if s["info"]==18}==set(expected)
    assert max(exports[0]["value"],exports[1]["value"])>=min(e["value"]+e["size"] for e in exports)
    rel=sections[".rela.text"];text=sections[".text"]["data"]
    assert rel["type"]==4 and rel["size"]==72 and rel["stride"]==24
    relocations=[]
    for at in range(0,72,24):
        offset,info,addend=struct.unpack_from("<QQq",rel["data"],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(text)
        assert text[offset-1]==0xe8 and text[offset:offset+4]==bytes(4)
        target=parsed["records"][info>>32]["name"]
        assert target in expected and expected[target][0]==1
        relocations.append(dict(offset=offset,target=target,addend=addend))
    assert sorted(r["target"] for r in relocations)==sorted(n for n,row in expected.items() if row[0]==1)
    return dict(object_bytes=len(raw),object_sha256=sha(raw),records=records,exports=exports,
        text_bytes=len(text),text_sha256=sha(text),ordinary_only=True,
        complete_abi_and_symbol_binding=True,external_rel32=relocations,
        linked=False,generated_object_loaded=False,closed_graph_qualified=False)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    args=p.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    assert not sys.flags.optimize and __debug__
    spec=importlib.util.spec_from_file_location("exec_error_frame_author",ROOT/"tools/author_disk_init_exec_error_frame_v1.py")
    author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
    source,abi=author.compose()
    assert sha(source)=="7a53a8ec63fb8728bf076644b640687818f98d3a5f6c0d13cb0f468b8de92a8e"
    assert author.SOURCE.read_bytes()==source and author.ABI.read_bytes()==abi
    compiler=args.compiler.resolve().read_bytes()
    assert len(compiler)==853923 and sha(compiler)==COMPILER_SHA
    tool=out/"original-disjoint-compiler";tool.write_bytes(compiler);tool.chmod(0o500)
    identities=[]
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:continue
        raw=path.read_bytes();relative=path.relative_to(ROOT)
        target=out/"inputs"/relative;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
        identities.append(dict(path=relative.as_posix(),bytes=len(raw),sha256=sha(raw)))
    invocations=[]
    def audit(event,a):
        if event in ("ctypes.dlopen","mmap.__new__"):raise RuntimeError("Native subject loading is forbidden")
        if event=="subprocess.Popen":
            executable,argv,cwd,env=a
            assert str(Path(executable).resolve())==str(tool) and list(argv)==[str(tool)]
            assert env=={"PATH":""} and str(Path(cwd).resolve())==str(out) and len(invocations)<2
            invocations.append(dict(argv=list(argv),cwd=str(cwd),env=env))
    sys.addaudithook(audit)
    runs=[];report=dict(schema="heptakernel.exec-error-frame-compile.v1",status="FAILED",
        compiler=dict(bytes=len(compiler),sha256=sha(compiler)),source_sha256=sha(source),source_bytes=len(source),
        source_inputs=identities,compile_results=runs,process_invocations=invocations,
        generated_subject_executions=0,guest_executions=0,runtime_qualified=False,default_runtime_adopted=False)
    try:
        for i in range(2):
            prefix=out/("compile-"+str(i));Path(str(prefix)+".stdin").write_bytes(source)
            row=dict(argv=[str(tool)],cwd=str(out),env={"PATH":""},timeout_seconds=120)
            try:
                r=subprocess.run([str(tool)],input=source,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=out,env={"PATH":""},timeout=120,check=False)
                stdout,stderr=r.stdout,r.stderr;row["returncode"]=r.returncode
            except subprocess.TimeoutExpired as e:
                stdout,stderr=e.stdout,e.stderr;row.update(returncode=None,timed_out=True,stdout_was_none=stdout is None,stderr_was_none=stderr is None)
                Path(str(prefix)+".stdout").write_bytes(stdout or b"");Path(str(prefix)+".stderr").write_bytes(stderr or b"")
                save(Path(str(prefix)+".json"),row);runs.append(row);raise
            Path(str(prefix)+".stdout").write_bytes(stdout);Path(str(prefix)+".stderr").write_bytes(stderr)
            row.update(stdout_bytes=len(stdout),stderr_bytes=len(stderr),stdout_sha256=sha(stdout),stderr_sha256=sha(stderr),stdin_sha256=sha(source))
            save(Path(str(prefix)+".json"),row);runs.append(row)
            assert r.returncode==0 and stderr==b""
        assert len(invocations)==2 and (out/"compile-0.stdout").read_bytes()==(out/"compile-1.stdout").read_bytes()
        obj=out/"candidate.o";obj.write_bytes((out/"compile-0.stdout").read_bytes())
        report["object"]=inspect(obj,author.PREPARE,author.PUBLISH)
        assert tool.read_bytes()==compiler and author.SOURCE.read_bytes()==source and author.ABI.read_bytes()==abi
        report.update(status="COMPILED_STATIC_ABI",compiler_calls=2,identical_outputs=True,subject_calls=0)
    except BaseException as e:
        report["error"]=repr(e);raise
    finally:
        save(out/"report.json",report)
    print(json.dumps({k:v for k,v in report.items() if k not in ("source_inputs","compile_results","process_invocations")},sort_keys=True))
if __name__=="__main__":main()
