#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check shared proof relationships using original105 data and 107 source.

Only exact comparison assertions are evaluated. Runtime105 is not relabeled;
the complete runtime107 provider, image verifiers and guests are not executed.
"""
import argparse,ast,copy,hashlib,io,json,lzma,sys,tarfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/"tests/fixtures/runtime105-provider-preflight-v1.tar.xz"
ORIGINAL=ROOT/"tests/fixtures/runtime107-provider-before-schema-fix.py.txt"
OLD='assert memory["physical_binding"] == paging["physical_binding"] == anonymous["physical_binding"] == physical'
NEW=('assert memory["physical_binding"] == paging["physical_binding"] == physical','assert paging["configuration_binding"] == anonymous')
REPORT_SHA="f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def one(rows,label):
    assert len(rows)==1,label
    return rows[0]
def function(tree,name):
    return one([n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name],name)
def assignment(tree,name):
    return one([n.value for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets)],name)
def equal(node,text):
    assert ast.dump(node,include_attributes=False)==ast.dump(ast.parse(text,mode="eval").body,include_attributes=False),(ast.unparse(node),text)
def fields(node):
    calls=[n.value for n in ast.walk(node) if isinstance(n,ast.Return) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=="dict"]
    call=one(calls,"unique dict return")
    assert all(k.arg is not None for k in call.keywords)
    result={k.arg:k.value for k in call.keywords};assert len(result)==len(call.keywords)
    return result
def comparisons(tree,texts):
    nodes=[n for n in function(tree,"verify").body if isinstance(n,ast.Assert)]
    result=[]
    for text in texts:
        expected=ast.dump(ast.parse(text).body[0],include_attributes=False)
        result.append(one([n for n in nodes if ast.dump(n,include_attributes=False)==expected],"exact shared assertion"))
    return result
def evaluate(nodes,data):
    # Each node has matched an exact comparison-only AST in comparisons().
    code=ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
    exec(compile(code,"<shared configuration comparisons>","exec"),{"__builtins__":{}},data)
def audit(provider):
    assert __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    def deny(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","os.system","os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty","socket.connect","socket.bind"):
            raise AssertionError("Shared-schema audit forbids execution/network: "+event)
    sys.addaudithook(deny)
    started=time.monotonic_ns()
    paths={"provider":provider,"original":ORIGINAL,"fixture":FIXTURE,"test":Path(__file__).resolve(),
        "cold":ROOT/"tools/disk_init_uname_runtime107_binding_v1.py",
        "paging":ROOT/"tools/disk_init_paging_config_binding_v1.py",
        "anonymous":ROOT/"tools/disk_init_anon_config_binding_v1.py",
        "builder":ROOT/"tools/build_disk_init_uname_runtime107_v1.py"}
    identities={k:identity(p) for k,p in paths.items()}
    fixture=FIXTURE.read_bytes()
    assert (len(fixture),sha(fixture))==(320560,"0707d5d4e05e801aff1b55ba95ea46b50cfb39d572e77f38aabe467f91086a4b")
    decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
    decoded=decoder.decompress(fixture,max_length=16*1024**2+1)
    assert len(decoded)<=16*1024**2 and decoder.eof and not decoder.unused_data
    with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as archive:
        entries=archive.getmembers()
        assert len(entries)==3 and {e.name for e in entries}=={"runtime105-report.json","runtime104-report.json","provider-original.py"}
        member=one([e for e in entries if e.name=="runtime105-report.json"],"original105 fixture")
        assert member.type==tarfile.REGTYPE and member.size==6907194 and member.mode==0o644 and not member.linkname
        raw=archive.extractfile(member).read()
    assert sha(raw)==REPORT_SHA
    original105=json.loads(raw)
    assert original105["status"]=="BUILT" and original105["native_linked_object_count"]==105
    assert original105["runtime_qualified"] is False and original105["guest_executions"]==0
    trees={k:ast.parse(p.read_bytes(),filename=str(p)) for k,p in paths.items() if k!="fixture"}
    assert identities["original"]["sha256"]=="78a9740a3bfa85325db723d0106d78983c65f56ec18ca1197a8a6d2fc1dbc750"
    physical=original105["proofs"]["physical_binding"]
    memory=original105["proofs"]["retained_memory_and_configuration_binding"]
    data=dict(physical=physical,memory=memory,paging=memory["paging_configuration_binding"],anonymous=memory["configuration_binding"])
    observations=[]
    def record(name,**details):observations.append(dict(name=name,**details))
    retained=fields(function(trees["paging"],"configuration_binding"))
    schema=ast.literal_eval(assignment(trees["paging"],"RETAINED_SCHEMA"))
    assert data["anonymous"]["schema"]==schema and set(data["anonymous"])==set(retained)
    assert "physical_views" in retained and "physical_binding" not in retained
    equal(retained["schema"],"RETAINED_SCHEMA")
    record("actual105-anonymous-fields-match-shared-constructor",fields=len(retained),schema=schema)
    cold=trees["cold"];paging=trees["paging"]
    assert any(isinstance(n,ast.Import) and any(a.name=="disk_init_paging_config_binding_v1" and a.asname=="paging" for a in n.names) for n in cold.body)
    equal(assignment(cold,"configuration_binding"),"paging.configuration_binding")
    equal(assignment(cold,"RETAINED_SCHEMA"),"paging.RETAINED_SCHEMA")
    pins=ast.literal_eval(assignment(cold,"SOURCE_PINS"))
    assert pins["tools/disk_init_paging_config_binding_v1.py"]==identities["paging"]["sha256"]
    pins=ast.literal_eval(assignment(paging,"SOURCE_PINS"))
    assert pins["tools/disk_init_anon_config_binding_v1.py"]==identities["anonymous"]["sha256"]
    record("107-cold-binding-reuses-exact-pinned-anonymous-constructor")
    node=function(cold,"paging_configuration_binding")
    equal(assignment(node,"anonymous"),"configuration_binding(linked, boot, symbols)")
    result=fields(node);equal(result["configuration_binding"],"anonymous");equal(result["physical_binding"],"physical")
    node=function(cold,"binding")
    equal(assignment(node,"paging_proof"),"paging_configuration_binding(linked, boot, symbols)")
    equal(assignment(node,"physical"),'paging_proof["physical_binding"]')
    result=fields(node)
    equal(result["configuration_binding"],'paging_proof["configuration_binding"]')
    equal(result["paging_configuration_binding"],"paging_proof");equal(result["physical_binding"],"physical")
    node=function(trees["builder"],"proofs")
    equal(assignment(node,"cold"),"cold_binding.binding(linked, image, symbols)")
    result=fields(node);equal(result["cold_memory_binding"],"cold");equal(result["physical_binding"],"physical")
    node=function(trees["provider"],"verify")
    for name,expr in (("physical",'proofs["physical_binding"]'),("memory",'proofs["cold_memory_binding"]'),("paging",'memory["paging_configuration_binding"]'),("anonymous",'memory["configuration_binding"]')):
        equal(assignment(node,name),expr)
    record("107-paging-memory-builder-provider-forward-complete-shared-proof")
    old=comparisons(trees["original"],[OLD]);fixed=comparisons(trees["provider"],NEW)
    try:evaluate(old,copy.deepcopy(data))
    except KeyError as error:assert error.args==("physical_binding",)
    else:raise AssertionError("original shared assertion unexpectedly accepted actual105 schema")
    record("original107-shared-assertion-reproduces-KeyError",key="physical_binding")
    evaluate(fixed,copy.deepcopy(data));record("corrected-shared-assertions-accept-original-data")
    for name in ("memory-physical","paging-physical","nested-value","nested-missing","direct-anonymous","invented-anonymous-physical"):
        changed=copy.deepcopy(data)
        if name=="memory-physical":changed["memory"]["physical_binding"]={}
        elif name=="paging-physical":changed["paging"]["physical_binding"]={}
        elif name=="nested-value":changed["paging"]["configuration_binding"]["initial_header_bytes"]=255
        elif name=="nested-missing":del changed["paging"]["configuration_binding"]["native_export"]
        elif name=="direct-anonymous":changed["anonymous"]["initial_header_bytes"]=255
        else:changed["anonymous"]["physical_binding"]={}
        try:evaluate(fixed,changed)
        except AssertionError:pass
        else:raise AssertionError("changed shared relationship admitted: "+name)
        record(name,expected_rejection=True)
    assert all(identity(p)==identities[k] for k,p in paths.items())
    assert sha(raw)==REPORT_SHA and original105==json.loads(raw)
    old_source=ORIGINAL.read_text();new_source=provider.read_text()
    before="    "+OLD+"\n";after="    "+NEW[0]+"\n    "+NEW[1]+"\n"
    inverse=(old_source.count(before)==1 and new_source==old_source.replace(before,after,1))
    return dict(schema="heptakernel.runtime107-shared-configuration-schema-check.v1",status="SHARED_SCHEMA_CHECK_PASS",
        observations=observations,checks=len(observations),source_inputs=identities,exact_initial_fix_inverse=inverse,
        original_runtime105_report_sha256=REPORT_SHA,shared_assertions_only=True,runtime105_report_relabelled=False,
        full_runtime107_provider_executed=False,new_runtime107_builds=0,original_recursive_verifiers_executed=False,
        images_or_stacks_reverified=False,new_compiler_invocations=0,new_native_subject_calls=0,new_guest_executions=0,
        full_linux_acceptance="HOLD",elapsed_ns=time.monotonic_ns()-started)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider",type=Path,default=ROOT/"tools/disk_init_uname_runtime107_provider_v1.py")
    args=parser.parse_args();print(json.dumps(audit(args.provider.resolve()),sort_keys=True))
if __name__=="__main__":main()

