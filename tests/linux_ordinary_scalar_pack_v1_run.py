#!/usr/bin/env python3
"""Actual bounded graph replay of twelve already-qualified ordinary scalar objects."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_scalar_pack_v1_compare as compare
LOCK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-v1-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,ordinary_scalar_only=True);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw)
        (o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr);cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());rows=lock["objects"];anchor=lock["anchor_tree"]
        assert len(rows)==12 and lock["unique_exports"]==43 and lock["imports"]==8
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);r["compiler"]=ident(compiler.read_bytes())
        def compile(n,raw):
            two=[run(n+"-compiler-"+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def anchor_identity(d):
            p=d["path"];oid=run("anchor-"+Path(p).name.replace(".json","")+"-"+d["git_blob"][:8],["git","rev-parse",f"{anchor}:{p}"]).decode().strip();assert oid==d["git_blob"]
            b=subprocess.check_output(["git","cat-file","blob",oid],cwd=ROOT);assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid;return b
        objs=[];raws=[];all_exports={};all_imports=[];r["object_identities"]={}
        for row in rows:
            src=anchor_identity(row["source"]);anchor_identity(row["prior_receipt"]);assert (ROOT/row["source"]["path"]).read_bytes()==src
            raw=compile(row["module"],src);assert ident(raw.read_bytes())==row["prior_object"]
            records=abi_records(raw);exports={x["name"]:len(x["parameters"]) for x in records if x["kind"]==2};imports=[x["name"] for x in records if x["kind"]==1]
            assert exports==row["export_argument_counts"] and sorted(imports)==sorted(row["imports"]) and not (set(exports)&set(all_exports))
            assert all(x["parameters"]==[1]*len(x["parameters"]) and x["result"]==1 and x["effects"]==8 for x in records)
            objs.append(raw);raws.append(src);all_exports.update(exports);all_imports.extend(imports)
            r["object_identities"][row["module"]]=dict(source=row["source"],object=ident(raw.read_bytes()),prior_receipt=row["prior_receipt"],actual_abi=records)
        assert len(all_exports)==43 and len(all_imports)==8 and all(x in all_exports for x in all_imports)
        names=sorted(all_exports.items());r["names"]=names
        def graph(n,inputs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,inputs,exported=names[0][0],expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in inputs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,12,51,8,24)
            path=Path(g["linked"]["path"]);e=elf(path.read_bytes());t=e["sections"][".text"];f=compare.bind(path,names)
            base=C.cast(f[0],C.c_void_p).value-e["symbols"][names[0][0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","order","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        forward,r["typed_graph"]=graph("forward",objs);reverse,r["reverse_typed_graph"]=graph("reverse",list(reversed(objs)))
        r["comparison"]=compare.compare([forward,reverse],names,o/"corpus.bin")
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);parts=[x.read_bytes() for x in objs]
        index={x["module"]:i for i,x in enumerate(rows)};sw=index["linux_scalar_byte_swap_values_v1"];fls=index["linux_bit_scan_v1"]
        mut=bytearray(parts[sw]);mut[elf(parts[sw])["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,pt,want in (("missing-fls",parts[:fls]+parts[fls+1:],10),("missing-swab",parts[:sw]+parts[sw+1:],10),("duplicate",parts+[parts[fls]],9),("corrupt-abi",parts[:sw]+[bytes(mut)]+parts[sw+1:],5)):
            payload=bundle(pt);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        # Same ABI and graph accepted, but wrong source demonstrably breaks
        # both direct scalar swap and its actual linked representation caller.
        src=raws[sw];start=src.index(b"fn native_linux_swab16_value_v1(");end=src.index(b"\nend\n",start)+5;region=src[start:end]
        old=b'{"value":65535}';new=b'{"value":255}';assert region.count(old)==1
        bad=compile("wrong-swab16",src[:start]+region.replace(old,new)+src[end:]);badlib,g=graph("wrong-provider-graph",objs[:sw]+[bad]+objs[sw+1:]);fn=compare.bind(badlib,names)
        mismatch={}
        for idx,name,row,want in compare.cases(names):
            got=fn[idx](*row)
            if got!=want:
                if name not in mismatch:mismatch[name]=dict(count=0,example=list(row),expected=want,observed=got)
                mismatch[name]["count"]+=1
        assert set(mismatch)=={"native_linux_swab16_value_v1","native_linux_copied_byteorder16_value_v1"}
        r["semantic_wrong_provider_accepted_detected"]=dict(mutant_object=ident(bad.read_bytes()),typed_graph=g,mismatches=mismatch)
        r["stack"]={}
        for n,path in (("forward",forward),("reverse",reverse)):
            e=elf(path.read_bytes());t=e["sections"][".text"];sy={k:z["value"] for k,z in e["symbols"].items()}
            an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384)
            r["stack"][n]={}
            for name,_ in names:
                b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][n][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        gen=o/"names.inc";gen.write_text("static const struct entry names[]={"+",".join('{"'+n+'",'+str(a)+'}' for n,a in names)+"};\n")
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread","-I",o,ROOT/"tests/linux_ordinary_scalar_pack_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_host_threads"]={}
        for n,path in (("forward",forward),("reverse",reverse)):
            guard=json.loads(run("stack-"+n,["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,path,o/"corpus.bin"]))
            assert guard==dict(status="PASS",actual_native_calls=r["comparison"]["rows"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);r["actual_protected_host_threads"][n]=guard
        assert disjoint.validate_compiler(comp)==q and all((ROOT/row["source"]["path"]).read_bytes()==src for row,src in zip(rows,raws))
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_ordinary_scalar_pack_v1_stack.c")};r["status"]="PASS" if all(v["strict_gate"]=="PASS" for arm in r["stack"].values() for v in arm.values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],{n:max(v["conservative"] for v in arm.values()) for n,arm in r["stack"].items()})
if __name__=="__main__":main()
