#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regression of provider metadata projection using unchanged original CI reports.

This deliberately supplies a metadata-only composition stub. It does not run
the recursive image verifier, a compiler, a native HIA subject or a guest.
The actual original recursive verifier remains mandatory in production.
"""
import argparse, copy, hashlib, importlib.util, io, json, lzma, os, sys, tarfile, time, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIXTURE_SHA256="0707d5d4e05e801aff1b55ba95ea46b50cfb39d572e77f38aabe467f91086a4b"
FIXTURE_BYTES=320560
FIXTURE_FILES={"provider-original.py":{"bytes":6651,"mode":420,"sha256":"af59c00ab124d35991972939a41765176fddbf3268132c4006ffe29e78c5dca3"},"runtime104-report.json":{"bytes":7414419,"mode":420,"sha256":"3745c59307a709afc6b4e54efcc8c9a96b91669bfaaa082987a19df32308a7a8"},"runtime105-report.json":{"bytes":6907194,"mode":420,"sha256":"f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"}}
INDEX_SHA256="0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605"
BUILD="entry/runtime105/report.json"
BASELINE="entry/baseline104/composition/runtime104/report.json"
COMPOSITION_MODULE="build_disk_init_user_entry_runtime_v1"
def digest(raw):return hashlib.sha256(raw).hexdigest()
def file_identity(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=digest(raw))
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture",type=Path,default=ROOT/"tests/fixtures/runtime105-provider-preflight-v1.tar.xz")
    parser.add_argument("--provider",type=Path,default=ROOT/"tools/disk_init_user_entry_runtime_provider_v1.py")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    def deny(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system","os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty","socket.connect","socket.bind"):
            raise AssertionError("Provider metadata regression forbids execution/network: "+event)
    sys.addaudithook(deny)
    started=time.monotonic_ns();output=args.output.resolve()
    assert not os.path.lexists(output);output.mkdir(mode=0o700,parents=True)
    fixture_identity=file_identity(args.fixture)
    fixture_raw=args.fixture.read_bytes()
    assert (len(fixture_raw),digest(fixture_raw))==(FIXTURE_BYTES,FIXTURE_SHA256)
    decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    decoded=decoder.decompress(fixture_raw,max_length=16*1024**2+1)
    assert len(decoded)<=16*1024**2 and decoder.eof and not decoder.unused_data
    originals=output/"fixture-originals";originals.mkdir(mode=0o700)
    original_bytes={}
    with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as archive:
        for member in archive:
            assert member.name in FIXTURE_FILES and member.name not in original_bytes
            row=FIXTURE_FILES[member.name]
            assert member.type==tarfile.REGTYPE and not member.linkname and not member.issparse()
            assert (member.size,member.mode)==(row["bytes"],row["mode"])
            raw=archive.extractfile(member).read()
            assert (len(raw),digest(raw))==(row["bytes"],row["sha256"])
            original_bytes[member.name]=raw
    assert set(original_bytes)==set(FIXTURE_FILES)
    for name,raw in original_bytes.items():
        target=originals/name;target.open("xb").write(raw);target.chmod(FIXTURE_FILES[name]["mode"])
    raw105=original_bytes["runtime105-report.json"];raw104=original_bytes["runtime104-report.json"]
    args.original_provider=originals/"provider-original.py"
    recorded105=json.loads(raw105);recorded104=json.loads(raw104)
    build_path=Path(recorded105["output"])/"report.json"
    build_identity=dict(path=str(build_path),bytes=len(raw105),sha256=digest(raw105))
    baseline_identity=dict(path=str(Path(recorded104["output"])/"report.json"),bytes=len(raw104),sha256=digest(raw104))
    assert recorded105["baseline_report"]==baseline_identity
    assert recorded105["status"]==recorded104["status"]=="BUILT"
    sources={label:file_identity(path) for label,path in
             (("original_provider",args.original_provider),("fixed_provider",args.provider),("regression",Path(__file__)),("original_fixture",args.fixture))}
    original_source=args.original_provider.read_bytes();fixed_source=args.provider.read_bytes()
    before=b'    assert memory["physical_binding"] == paging["physical_binding"] == anonymous["physical_binding"] == physical\n'
    after=b'    assert memory["physical_binding"] == paging["physical_binding"] == physical\n    assert paging["configuration_binding"] == anonymous\n'
    assert original_source.count(before)==1
    exact_fix_inverse=(fixed_source==original_source.replace(before,after,1)
                       and fixed_source.replace(after,before,1)==original_source)
    class UpstreamFailure(Exception):pass
    def invoke(source_path,mutate=None,*,upstream_failure=False,identity_drift=False):
        built,baseline=copy.deepcopy(recorded105),copy.deepcopy(recorded104)
        if mutate:mutate(built,baseline)
        calls=[];source_reads=0
        module=types.ModuleType(COMPOSITION_MODULE)
        module.SCHEMA=recorded105["schema"];module.EXPORT=recorded105["inventory_extension"]["appended_export"]
        module.entry_binding=types.SimpleNamespace(SCHEMA=recorded105["proofs"]["user_entry_binding"]["schema"])
        def identity(path):
            nonlocal source_reads
            path=Path(path).resolve()
            if path==build_path:
                source_reads+=1
                row=dict(build_identity)
                if identity_drift and source_reads>1:row["sha256"]="0"*64
                return row
            assert str(path)==baseline_identity["path"]
            return dict(baseline_identity)
        def verify(path):
            assert Path(path)==build_path;calls.append("composition.verify metadata stub")
            if upstream_failure:raise UpstreamFailure("retained original-verifier failure")
            return built
        def checked(row):
            assert identity(row["path"])==row
            return Path(row["path"])
        def read(path):
            assert str(path)==baseline_identity["path"];return baseline
        module.identity=identity;module.verify=verify;module.checked=checked;module.read=read
        previous=sys.modules.get(COMPOSITION_MODULE);path_before=list(sys.path)
        sys.modules[COMPOSITION_MODULE]=module
        try:
            spec=importlib.util.spec_from_file_location("provider_metadata_under_test",source_path)
            provider=importlib.util.module_from_spec(spec);spec.loader.exec_module(provider)
            try:result=provider.verify(build_path)
            except BaseException as error:return None,error,calls
            return result,None,calls
        finally:
            sys.path[:]=path_before
            if previous is None:sys.modules.pop(COMPOSITION_MODULE,None)
            else:sys.modules[COMPOSITION_MODULE]=previous
    observations=[]
    def record(name,status,**fields):
        row=dict(name=name,status=status,**fields);observations.append(row);print(json.dumps(row,sort_keys=True),flush=True)
    value,error,calls=invoke(args.original_provider)
    assert value is None and type(error) is KeyError and error.args==("physical_binding",)
    assert calls==["composition.verify metadata stub"]
    record("original-source-on-original-reports","OBSERVED_ORIGINAL_KEYERROR",error=repr(error))
    value,error,calls=invoke(args.provider)
    assert error is None and calls==["composition.verify metadata stub"]
    assert value["native_linked_object_count"]==105
    assert value["source_report"]==build_identity and value["retained_baseline_report"]==baseline_identity
    assert value["executable"]==recorded105["executable"]
    assert value["physical_binding"]==recorded105["proofs"]["physical_binding"]
    assert value["guest_executions"]==0 and value["runtime_qualified"] is False
    assert value["full_linux_acceptance"]=="HOLD" and value["original_reports_rewritten"] is False
    assert "physical_binding" not in value["configuration_binding"]
    assert value["paging_configuration_binding"]["configuration_binding"]==value["configuration_binding"]
    record("fixed-source-on-original-reports","METADATA_ACCEPTED",four_stack_report_fields={k:{n:v[n] for n in ("status","native_regions","configured_stack_bytes","required_stack_bytes")} for k,v in value["stack_proofs"].items()})
    controls=[]
    def changed(path,field,value,name):
        def mutate(built,baseline):
            row=built
            for key in path:row=row[key]
            row[field]=value
        controls.append((name,mutate))
    cold=["proofs","retained_memory_and_configuration_binding"]
    for label,path in (("memory",cold),("paging",cold+["paging_configuration_binding"])):
        changed(path,"physical_binding",{},"changed-"+label+"-physical-binding")
    changed(cold+["paging_configuration_binding","configuration_binding"],"initial_header_bytes",255,"changed-nested-anonymous-binding")
    for label,path in (("memory",cold),("paging",cold+["paging_configuration_binding"]),("anonymous",cold+["configuration_binding"])):
        changed(path,"final_elf_images",[],"changed-"+label+"-final-images")
    for bits,index in ((64,0),(32,1)):
        changed(["executable","executable_binding","images",index,"native",0],"object_sha256","0"*64,"changed-elf"+str(bits)+"-native-object")
    for name,capacity in (("boot_stack_proof",65536),("fault_stack_proof",16384),("syscall_exit_stack_proof",262144),("callback_finish_stack_proof",262144)):
        for field,value in (("status","FAIL"),("native_regions",104),("configured_stack_bytes",capacity+1),("required_stack_bytes",capacity+1)):
            changed(["proofs",name],field,value,name+"-"+field)
    changed(cold,"assembly_calls_bound",26,"changed-memory-transport")
    for field,value in (("retained_transport_calls_bound",26),("new_transport_calls_bound",1),("assembly_calls_bound",28)):
        changed(["proofs"],field,value,"changed-"+field)
    changed(["proofs","user_entry_binding"],"total_transport_calls",28,"changed-entry-transport")
    for field,value in (("status","FAIL"),("native_linked_object_count",104),("runtime_qualified",True),("guest_executions",1),("default_runtime_installed",True)):
        changed([],field,value,"changed-build-"+field)
    def baseline_digest(built,baseline):baseline["inventory_extension"]["object_sha256"][0]="0"*64
    controls.append(("changed-baseline-object-prefix",baseline_digest))
    for name,mutate in controls:
        value,error,calls=invoke(args.provider,mutate)
        assert value is None and type(error) is AssertionError,(name,type(error).__name__,repr(error))
        assert calls==["composition.verify metadata stub"],name
        record(name,"EXPECTED_METADATA_REJECTION",exception=type(error).__name__)
    for name,keywords,wanted in (("upstream-verifier-error",dict(upstream_failure=True),UpstreamFailure),("source-report-changed-during-verification",dict(identity_drift=True),AssertionError)):
        value,error,calls=invoke(args.provider,**keywords)
        assert value is None and type(error) is wanted and calls==["composition.verify metadata stub"]
        record(name,"EXPECTED_METADATA_REJECTION",exception=type(error).__name__)
    assert all((originals/name).read_bytes()==raw for name,raw in original_bytes.items())
    assert args.fixture.read_bytes()==fixture_raw and file_identity(args.fixture)==fixture_identity
    assert all(file_identity(row["path"])==row for row in sources.values())
    result=dict(schema="heptakernel.runtime105-provider-metadata-regression.v1",status="METADATA_REGRESSION_PASS",
        scope="Only original provider Python metadata projection; composition verifier explicitly stubbed",
        artifact_id=18319201391,run_id=52919358826,source_commit="3f3b5eccbcb210ed7e6414c212cddbf54201c3e3",
        original_index_sha256=INDEX_SHA256,original_build=build_identity,original_baseline=baseline_identity,
        source_inputs=sources,exact_initial_fix_inverse=exact_fix_inverse,observations=observations,checks=len(observations),
        original_recursive_verifier_executed=False,images_or_stacks_reverified=False,original_reports_rewritten=False,
        new_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0,runtime_qualified=False,
        full_linux_acceptance="HOLD",elapsed_ns=time.monotonic_ns()-started)
    (output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="observations"},sort_keys=True))
if __name__=="__main__":main()
