#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real component-only source binding controls; never a full provenance verdict."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import types
HERE=Path(__file__).resolve()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def codes(code):
    yield code
    for item in code.co_consts:
        if isinstance(item,types.CodeType):yield from codes(item)

def worker(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    private=output/"private";(private/"tests").mkdir(parents=True)
    for name in ("current102_provenance_v2_runtime.py","current102_provenance_v2_decoder_io.py",
                 "current102_provenance_v2_spool.py"):
        shutil.copy2(args.source_root/"tests"/name,private/"tests"/name)
    sys.path[:0]=[str(private/"tests"),str(args.source_root/"tests"),str(args.source_root/"tools")]
    import current102_provenance_v2_runtime as base
    import current102_provenance_v2_decoder_io as reviewed
    units=base.SourceUnits(args.source_root,{})
    units.load("check_disk_init_boot_stack");units.load("hia_object_snapshot")
    decoder=units.modules["check_disk_init_boot_stack"]
    tool=Path(shutil.which("objdump")).resolve()
    inputs={str(p):identity(p) for p in (HERE,Path(base.__file__),Path(reviewed.__file__),Path(base.spool.__file__))}
    modified=None;live_mismatch=False;memory_rebound=False
    role=args.case
    if role in ("helper_disk","base_disk","callback_disk","spool_disk","callback_memory"):
        module={"helper_disk":reviewed,"base_disk":base,"callback_disk":base,"spool_disk":base.spool,
                "callback_memory":base}[role]
        path=Path(module.__file__);old=path.read_bytes()
        if role=="helper_disk":
            oldtoken,newtoken=b"self.closed = False",b"self.closed = True"
            fn=reviewed.ReviewedDecoderIO.__init__
        elif role=="base_disk":
            oldtoken,newtoken=b"self.final_rereads = 0",b"self.final_rereads = 1000"
            fn=base.ReadEpoch.__init__
        elif role=="spool_disk":
            oldtoken,newtoken=b"self.total_bytes = 0",b"self.total_bytes = 1000"
            fn=base.spool.BlobStore.__init__
        else:
            oldtoken=b"Input read is outside an observed complete Path reader: "
            newtoken=b"Unreviewed replacement input-reader message: "
            fn=base.ReadEpoch._audit_open
        assert old.count(oldtoken)==1,(role,oldtoken)
        new=old.replace(oldtoken,newtoken)
        expected=list(codes(compile(new,str(path.resolve()),"exec",dont_inherit=True)))
        if role=="callback_memory":
            replacement,=[x for x in expected if x.co_qualname==fn.__code__.co_qualname]
            fn.__code__=replacement
            memory_rebound=True
            live_mismatch=not any(fn.__code__==x for x in codes(compile(old,str(path.resolve()),"exec",dont_inherit=True)))
        else:
            path.write_bytes(new)
            live_mismatch=fn.__code__ not in expected
        modified=dict(path=str(path),old_sha256=sha(old),replacement_sha256=sha(new),
                      disk_modified=role!="callback_memory",live_code_mismatch=live_mismatch)
        assert live_mismatch
    if role in ("stdlib_same_file_code", "contextmanager_same_file_code"):
        module = subprocess if role == "stdlib_same_file_code" else base.contextlib
        target, donor = ((subprocess.Popen._wait, subprocess.Popen.poll)
                         if role == "stdlib_same_file_code"
                         else (base.contextlib.contextmanager, base.contextlib.asynccontextmanager))
        path = Path(module.__file__)
        raw = path.read_bytes()
        compiled = list(codes(compile(raw, str(path.resolve()), "exec", dont_inherit=True)))
        target_locator, donor_locator = target.__code__.co_qualname, donor.__code__.co_qualname
        assert target.__code__ in compiled and donor.__code__ in compiled
        assert target.__code__ != donor.__code__ and target_locator != donor_locator
        target.__code__ = donor.__code__
        assert target.__code__ in compiled
        modified = dict(path=str(path), old_sha256=sha(raw), replacement_sha256=sha(raw),
            disk_modified=False, target_locator=target_locator, replacement_locator=donor_locator,
            complete_file_code_membership=True, exact_locator_code_match=False,
            negative_scope="constructor admission and complete read-epoch finish; no decoder call")
        memory_rebound = True
    if role == "globals_before":
        target = subprocess.Popen._wait
        replacement = types.FunctionType(target.__code__, dict(target.__globals__),
                                         target.__name__, target.__defaults__, target.__closure__)
        replacement.__kwdefaults__ = target.__kwdefaults__
        replacement.__module__ = target.__module__
        assert replacement.__code__ is target.__code__
        assert replacement.__globals__ is not subprocess.__dict__
        path = Path(subprocess.__file__)
        raw = path.read_bytes()
        modified = dict(path=str(path), old_sha256=sha(raw), replacement_sha256=sha(raw),
                        disk_modified=False, locator="Popen._wait",
                        exact_code_unchanged=True, globals_identity_mismatch=True)
        memory_rebound = True
        subprocess.Popen._wait = replacement
    proof=None;error=None;capture=None;epoch=None;result_rows=[];oldtemp=tempfile.tempdir
    try:
        with tempfile.TemporaryDirectory(dir=output,prefix="scratch-") as scratch:
            try:
                epoch=reviewed.DecoderReadEpoch(scratch,units)
                for path,raw in units.source_bytes.items():epoch.seed(path,raw)
                tempfile.tempdir=str(epoch.derived_directory)
                with epoch:
                    if role=="binding_after_init":
                        old=reviewed._fd
                        replacement=types.FunctionType(old.__code__,old.__globals__,old.__name__,old.__defaults__,old.__closure__)
                        replacement.__module__=old.__module__
                        reviewed._fd=replacement
                        memory_rebound=True
                    if role == "namespace_after_init":
                        target = subprocess.Popen._wait
                        replacement = types.FunctionType(target.__code__, target.__globals__,
                                                         target.__name__, target.__defaults__, target.__closure__)
                        replacement.__kwdefaults__ = target.__kwdefaults__
                        replacement.__module__ = target.__module__
                        path = Path(subprocess.__file__)
                        raw = path.read_bytes()
                        modified = dict(path=str(path), old_sha256=sha(raw), replacement_sha256=sha(raw),
                            disk_modified=False, locator="Popen._wait", exact_code_unchanged=True,
                            function_object_replaced_after_constructor=True)
                        memory_rebound = True
                        subprocess.Popen._wait = replacement
                    names=("tiny.o","tiny.elf","tiny32.elf") if role=="normal" else ("tiny.elf",)
                    for name in names:
                        tool.read_bytes()
                        path=args.fixtures/name
                        parsed=decoder.elf(path.read_bytes());text=parsed["sections"][".text"]
                        values=decoder.decode(text["data"],text["address"],tool)
                        result_rows.append(dict(file=name,bits=parsed["bits"],kind=parsed["kind"],
                            instructions=[dict(address=x.address,raw=x.raw.hex(),op=x.operation,operands=x.operands)
                                          for x in values.values()]))
                    if modified:
                        retained=epoch.records.get(str(Path(modified["path"]).resolve()))
                        capture={k:retained[k] for k in ("bytes","sha256")} if retained else {"captured":False}
                    proof=epoch.finish()
                    streams={}
                    for index,row in enumerate(proof["reviewed_decoder_io"]["runs"]):
                        for name in ("stdout","stderr"):
                            streams[str(index)+"."+name]=epoch.store.get(row[name]["blob"])
                for name,raw in streams.items():(output/name).write_bytes(raw)
            except base.VerificationError as failure:
                error=dict(type=type(failure).__name__,message=str(failure),
                           observation_failed=epoch.failed if epoch is not None else None)
    finally:
        tempfile.tempdir=oldtemp
        loaded_sources={p:dict(bytes=len(raw),sha256=sha(raw)) for p,raw in units.source_bytes.items()}
        for path,raw in units.source_bytes.items():assert Path(path).read_bytes()==raw
        units.close()
    expected_reject=args.expect=="reject"
    if expected_reject:
        assert error is not None and proof is None,(error,proof)
        assert any(x in error["message"] for x in ("Live function code does not match complete source",
                    "Live source namespace, wrapper, or literal binding changed",
                    "Live IO code differs from its exact source definition",
                    "Live contextmanager implementation differs from its exact source definition",
                    "Reviewed IO function globals or namespace differ from the source module",
                    "Reviewed IO namespace binding changed")),error
    else:assert error is None and proof is not None,(error,proof)
    row=dict(schema="heptakernel.provenance-v2-io-namespace-control.v1",status="EXPECTED_OUTCOME",
        case=role,expectation=args.expect,original_source_inputs=inputs,modified=modified,
        memory_rebound=memory_rebound,captured_modified_source=capture,proof=proof,error=error,
        decoded=result_rows,loaded_original_source_inputs=loaded_sources,
        complete_original_sources_final_reread=True,full_image_differential_qualified=False,
        source_scope="3 original decoder dependencies, exact private IO/helper/base/spool, reviewed stdlib",
        full_27_node_provenance_loaded=False,production_route_modified=False)
    (output/"result.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(case=role,expectation=args.expect,status=row["status"],
                         actual_outcome="REJECTED" if error else "ACCEPTED"),sort_keys=True))

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    fixtures=output/"fixtures";fixtures.mkdir()
    source=b'.section .text\n.global tiny_entry\n.type tiny_entry,@function\ntiny_entry:\n push %rbp\n mov %rsp,%rbp\n sub $16,%rsp\n xor %eax,%eax\n add $16,%rsp\n pop %rbp\n ret\n.size tiny_entry,.-tiny_entry\n.section .note.GNU-stack,"",@progbits\n'
    (fixtures/"tiny.S").write_bytes(source)
    tools={name:Path(shutil.which(name)).resolve() for name in ("as","ld","objcopy","objdump")}
    commands=[
        [str(tools["as"]),"--64","-o",str(fixtures/"tiny.o"),str(fixtures/"tiny.S")],
        [str(tools["ld"]),"-nostdlib","-z","noexecstack","-Ttext=0x100000","-e","tiny_entry",
         "-o",str(fixtures/"tiny.elf"),str(fixtures/"tiny.o")],
        [str(tools["objcopy"]),"-O","elf32-i386",str(fixtures/"tiny.elf"),str(fixtures/"tiny32.elf")]]
    journal=[]
    for index,argv in enumerate(commands):
        result=subprocess.run(argv,capture_output=True,timeout=30,check=False)
        for name in ("stdout","stderr"):(output/("compile-"+str(index)+"."+name)).write_bytes(getattr(result,name))
        journal.append(dict(argv=argv,returncode=result.returncode))
        assert result.returncode==0,result.stderr
    cases=("normal","globals_before","namespace_after_init")
    results=[]
    sources={str(p):identity(p) for root in (args.before,args.after) for p in (
        root/"tests/current102_provenance_v2_decoder_io.py",root/"tests/current102_provenance_v2_runtime.py",
        root/"tests/current102_provenance_v2_spool.py",root/"tools/check_disk_init_boot_stack.py",
        root/"tests/virtio_blk_legacy_support.py",root/"tools/hia_object_snapshot.py")}
    for version,root in (("before",args.before),("after",args.after)):
        for role in cases:
            expectation="reject" if version=="after" and role!="normal" else "accept"
            target=output/(version+"-"+role)
            argv=[sys.executable,"-I","-S","-B",str(HERE),"--worker","--source-root",str(root.resolve()),
                  "--case",role,"--expect",expectation,"--fixtures",str(fixtures),"--output",str(target)]
            run=subprocess.run(argv,capture_output=True,timeout=30,check=False)
            (output/(version+"-"+role+".stdout")).write_bytes(run.stdout)
            (output/(version+"-"+role+".stderr")).write_bytes(run.stderr)
            results.append(dict(version=version,case=role,expectation=expectation,argv=argv,
                                returncode=run.returncode,stdout_sha256=sha(run.stdout),stderr_sha256=sha(run.stderr)))
            if run.returncode:
                (output/"failure.json").write_text(json.dumps(results,sort_keys=True,indent=2)+"\n")
                raise RuntimeError(run.stderr.decode())
    for path,row in sources.items():assert identity(path)==row,path
    summary=dict(schema="heptakernel.provenance-v2-io-namespace-campaign.v1",status="PASS",
        independent_cases=len(results),cases=results,source_inputs=sources,
        complete_source_bytes_reread_before_after=True,python=identity(sys.executable),
        tools={k:identity(p) for k,p in tools.items()},fixture_commands=journal,
        fixtures={p.name:identity(p) for p in fixtures.iterdir()},
        original_elf_kinds=["ET_REL64","ET_EXEC64","ET_EXEC32"],
        original_decoder_or_stdlib_disk_source_modified=False,
        negative_controls_modify_isolated_process_memory=True,bootstrap_runs=0,native_fixture_executions=0,guest_executions=0,
        full_27_node_provenance_loaded=False,full_image_differential_qualified=False,
        production_route_integrated=False,source_scope="3 original decoder dependencies plus exact IO/checker implementation",
        prior_lost_evidence_reconstructed=False)
    (output/"summary.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:summary[k] for k in ("status","independent_cases","full_image_differential_qualified")},sort_keys=True))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--worker",action="store_true");p.add_argument("--source-root",type=Path)
    p.add_argument("--case");p.add_argument("--expect",choices=("accept","reject"))
    p.add_argument("--fixtures",type=Path);p.add_argument("--before",type=Path);p.add_argument("--after",type=Path)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    worker(args) if args.worker else campaign(args)
if __name__=="__main__":main()
