#!/usr/bin/env python3
"""Explicit opt-in ordinary numeric proof entry and offline raw-evidence reviewer."""
import hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
import hia_view_prelink24 as gate24
import hia_view_prelink32 as gate32
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_scalar_pack_v5_compare as compare
LOCK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-entry-v1.json"
PACK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-v5-lock.json"
RUN=ROOT/"tests/linux_ordinary_scalar_pack_v5_run.py"
LIMIT=8*1024*1024
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b))
def read_file(p,root):
    p=Path(p);assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root.resolve()),"file outside verified tree"
    assert p.stat().st_size<=LIMIT,"oversized evidence input"
    return p.read_bytes()
def git(*args):return subprocess.check_output(["git",*args],cwd=ROOT)
def check_identity(d):
    p=ROOT/d["path"];b=read_file(p,ROOT)
    assert ident(b)=={k:d[k] for k in ("bytes","sha256")},"pinned input differs: "+d["path"]
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==d["git_blob"]
    return b
def fixed():
    assert __debug__, "assertions must be enabled"
    lock=json.loads(read_file(LOCK,ROOT));assert lock["whole_linux_acceptance"]=="HOLD" and lock["production_changed"] is False
    assert git("cat-file","-t",lock["prior_verified_tree"]).strip()==b"tree"
    for d in lock["fixed_inputs"]:check_identity(d)
    prior=json.loads(check_identity(lock["prior_receipt"]));assert prior["status"]=="PASS" and prior["full_linux_acceptance"]=="HOLD"
    for d in lock["historical_scope_holds"]:
        v=json.loads(check_identity(d))
        assert all(v["stack"][n]["strict_gate"]=="HOLD" and v["stack"][n]["conservative"]==bound for n,bound in d["holds"].items())
    assert gate24.load_lock()["compiler_sha256"]==gate32.load_lock()["compiler_sha256"]==lock["core_compiler_sha256"]
    pack=json.loads(read_file(PACK,ROOT));assert pack["object_count"]==32 and pack["unique_exports"]==124 and pack["expected_relocations"]==41
    for row in pack["objects"]:
        check_identity(row["source"])
        # Receipt identity may reside only in the immutable Git tree.
        d=row["prior_receipt"];oid=git("rev-parse",pack["anchor_tree"]+":"+d["path"]).decode().strip()
        b=git("cat-file","blob",oid);assert oid==d["git_blob"] and ident(b)=={k:d[k] for k in ("bytes","sha256")}
    return lock,pack,prior
def path_env(name,exists):
    v=os.environ.get(name,"");assert v,name+" required"
    p=Path(v);assert p.is_absolute() and p.resolve()==p, name+" must be absolute canonical path"
    assert p.exists()==exists and not p.is_symlink(), name+" existence differs"
    return p
def preflight(lock):
    out=path_env("OUTPUT",False);assert out.parent.is_dir() and not out.is_relative_to(ROOT),"output must be a fresh directory outside source tree"
    core=path_env("CORE_COMPILER",True);compiler=path_env("DISJOINT_DIR",True)
    assert core.is_file() and sha(read_file(core,core.parent))==lock["core_compiler_sha256"],"wrong fixed core compiler"
    assert compiler.is_dir() and sha(read_file(compiler/"compiler-rebuilt-2",compiler))==lock["disjoint_compiler_sha256"],"wrong fixed disjoint compiler"
    q=disjoint.validate_compiler(compiler);assert q["compiler_sha256"]==lock["disjoint_compiler_sha256"]
    return out,core,compiler
def verify_result(root,lock,pack,prior,override=None):
    assert root.is_dir() and root.resolve()==root and not root.is_relative_to(ROOT),"review output must be canonical outside source tree"
    def read(name):return read_file(root/name,root)
    raw_report=read("report.json");r=json.loads(raw_report) if override is None else override
    assert r["status"]=="PASS" and r["ordinary_scalar_only"] is True and r["full_linux_acceptance"]=="HOLD" and r["production_changed"] is False
    expected=lock["expected"];assert r["source_lock"]==ident(PACK.read_bytes()) and r["compiler"]["sha256"]==lock["disjoint_compiler_sha256"]
    for p,d in r["harnesses"].items():assert ident(read_file(ROOT/p,ROOT))==d
    rows=pack["objects"];all_exports={n:s for row in rows for n,s in row["exports"].items()};names=sorted(all_exports.items())
    assert r["names"]==[[n,s] for n,s in names] and len(names)==expected["exports"]
    raws=[]
    for row in rows:
        module=row["module"];obj=read(module+".o");item=r["object_identities"][module]
        assert ident(obj)==row["prior_object"]==item["object"] and item["source"]==row["source"] and item["prior_receipt"]==row["prior_receipt"]
        assert abi_records(root/(module+".o"))==item["actual_abi"]
        for i in range(2):assert read(module+"-compiler-"+str(i)+".stdout")==obj and not read(module+"-compiler-"+str(i)+".stderr")
        raws.append(obj)
    # Independently regenerate the exact finite model corpus; no machine execution.
    oldnames=sorted((n,len(s["params"])) for row in rows[:12] for n,s in row["exports"].items())
    oldexports={n for row in rows[:24] for n in row["exports"]}
    reconstructed=[];counts={n:0 for n,_ in names}
    for idx,n,args,want in compare.rows(names,oldnames,oldexports):
        reconstructed.append(struct.pack("<8Q",idx,len(args),*args,*([0]*(5-len(args))),want));counts[n]+=1
    corpus=b"".join(reconstructed);assert corpus==read("corpus.bin")
    assert r["comparison"]==dict(rows=expected["rows"],native_calls=expected["rows"]*2,by_export=counts,corpus_sha256=sha(corpus))
    assert len(reconstructed)==expected["rows"] and all(counts.values())
    def graph_raw(dirname,g,ordered=None):
        inp=read(dirname+"/bundle.bin");out=read(dirname+"/gate-output.bin");work=read(dirname+"/gate-workspace.bin")
        assert sha(inp)==g["input_sha256"] and sha(out)==g["output_sha256"] and sha(work)==g["workspace_sha256"]
        assert g["code"]==0 and g["object_capacity"]==expected["objects"] and g["profile"]=="heptakernel.hia-view-prelink32.v1"
        assert len(out)==expected["output_bytes"] and len(work)==65536 and out[:8]==b"HIALVO01"
        assert struct.unpack_from("<3Q",out,8)==(expected["objects"],expected["records"],expected["relocations"])
        order=list(struct.unpack_from("<32Q",out,32));assert order==g["order"] and sorted(order)==list(range(32)) and out[288:]==bytes(32)
        if ordered is not None:assert inp==bundle(ordered) and g["admitted_object_sha256"]==[sha(b) for b in ordered]
        assert g["immutable_link_inputs"] and g["complete_readonly_input_unchanged"]
        private=json.loads(read(dirname+"/graph-private.json"));assert private["prelink"]["input_sha256"]==sha(inp)
        lib=dirname+"/linked/"+names[0][0]+".so";data=read(lib)
        assert private["linked"]["shared_sha256"]==sha(data) and private["linked"]["complete_loaded_text_unchanged"] and private["linked"]["admitted_objects_match_linked_objects"]
        return root/lib
    forward=graph_raw("forward",r["typed_graph"],raws);reverse=graph_raw("reverse",r["reverse_typed_graph"],list(reversed(raws)))
    # Recompute actual linked stack bounds without executing or importing the ELF.
    enc={"cqo":(bytes.fromhex("4899"),""),"idiv":(bytes.fromhex("48f7f9"),"rcx"),"div":(bytes.fromhex("48f7f1"),"rcx"),"movsxd":(bytes.fromhex("4863c0"),"rax,eax"),"setge":(bytes.fromhex("0f9dc0"),"al"),"setle":(bytes.fromhex("0f9ec0"),"al"),"setl":(bytes.fromhex("0f9cc0"),"al")}
    def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
    for side,path in (("forward",forward),("reverse",reverse)):
        e=elf(path.read_bytes());t=e["sections"][".text"];symbols={k:v["value"] for k,v in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        ext=[x for x in ins.values() if x.operation in enc];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f739"),"idiv","QWORD PTR [rcx]")) and not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp")) and not safe(stack.Instruction(0,bytes.fromhex("4863e0"),"movsxd","rsp,eax")) and not safe(stack.Instruction(0,bytes.fromhex("0f9c01"),"setl","BYTE PTR [rcx]"))
        assert r["stack_decoder_extension"][side]["actual_occurrences"]==len(ext)
        stack.ORDINARY=stack.ORDINARY|set(enc)
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],symbols,-1,expected["capacity"])
        computed={}
        for name,_ in names:
            b=an.function(symbols[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=expected["capacity"]
            computed[name]=dict(raw=b["bytes"],conservative=bound,capacity=expected["capacity"],strict_gate="PASS",kernel_deployment_qualified=False)
        assert computed==r["stack"][side] and max(x["conservative"] for x in computed.values())==expected["conservative_max"]
        guard=read("stack-"+side+".stdout");cmd=r["commands"]["stack-"+side]
        assert cmd["exit"]==0 and ident(guard)==cmd["stdout"] and not read("stack-"+side+".stderr")
        assert json.loads(guard)==r["actual_protected_host_threads"][side]==dict(status="PASS",actual_native_calls=expected["rows"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
    codes={"missing-fls":10,"missing-swab":10,"missing-div":10,"missing-wide":10,"missing-hweight":10,"duplicate":9,"capacity-33":2,"corrupt-abi":5}
    assert set(r["gate_refusals"])==set(codes)
    def refusal(name,prefix,d,code,size):
        assert d["code"]==code and d["output_untouched"] is True
        for key in ("bundle","answer","workspace"):assert ident(read(prefix+"/"+name+"."+key))==d[key]
        assert read(prefix+"/"+name+".answer")==b"\xa5"*size
    for name,code in codes.items():refusal(name,"gate-controls",r["gate_refusals"][name],code,320)
    refusal("capacity32","gate24-boundary",r["gate24_rejects_32"],2,256)
    # Verify recorded semantic negatives against immutable earlier observations.
    # Offline review authenticates internal consistency, not external execution.
    wrong={"semantic_wrong_provider_accepted_detected":("wrong-provider-graph","wrong-signed-div"),"semantic_cross_branch_wrong_provider_accepted_detected":("wrong-fls64-provider-graph","wrong-canonical-fls64"),"wrong_wide_product_provider":("wrong-wide-product-graph","wrong-wide-product"),"wrong_hweight_provider":("wrong-hweight-graph","wrong-hweight")}
    for k,(dirname,filename) in wrong.items():
        record=r[k];mutant=read(filename+".o");assert ident(mutant)==record["mutant_object"]==prior[k]["mutant_object"] and record["mismatches"]==prior[k]["mismatches"]
        shas=record["typed_graph"]["admitted_object_sha256"];orig=[sha(b) for b in raws];diff=[i for i,(x,y) in enumerate(zip(shas,orig)) if x!=y];assert len(diff)==1 and len(shas)==32 and shas[diff[0]]==sha(mutant)
        changed=raws[:];changed[diff[0]]=mutant;graph_raw(dirname,record["typed_graph"],changed)
    return dict(status="PASS_ORDINARY_RAW_EVIDENCE_REVIEW",report=ident(raw_report),source_lock=r["source_lock"],objects=32,exports=124,records=151,relocations=41,rows=expected["rows"],conservative_max=expected["conservative_max"],gate_refusals=len(codes)+1,old_scope_holds_unchanged=True,whole_linux_acceptance="HOLD",production_changed=False,proof_scope="local actual prior/new raw evidence consistency and static review; not independent attestation or actual kernel deployment")
def main():
    try:
        lock,pack,prior=fixed()
        if len(sys.argv)!=2 or sys.argv[1] not in ("run","review"):raise ValueError("use run or review")
        if sys.argv[1]=="run":
            out,core,compiler=preflight(lock)
            z=subprocess.run([sys.executable,"-B",str(RUN),"--core-compiler",str(core),"--compiler-dir",str(compiler),"--output",str(out)],cwd=ROOT,timeout=600)
            assert z.returncode==0,"actual pack runner failed"
            v=verify_result(out,lock,pack,prior)
            p=out/"entry-receipt.json";assert not p.exists();p.write_text(json.dumps(v,sort_keys=True,indent=2)+"\n")
        else:
            out=path_env("OUTPUT",True);v=verify_result(out,lock,pack,prior)
            if (out/"entry-receipt.json").exists():assert json.loads(read_file(out/"entry-receipt.json",out))==v
        print(json.dumps(v,sort_keys=True))
    except (AssertionError,ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        print("ordinary pack entry refused:",type(e).__name__,str(e),file=sys.stderr);sys.exit(1)
if __name__=="__main__":main()
