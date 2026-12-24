#!/usr/bin/env python3
"""Actual bounded graph replay of capacity-32 ordinary scalar and finite copied numerical tuples."""
import argparse,ctypes as C,hashlib,json,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
import hia_view_prelink32 as gate32
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_scalar_pack_v5_compare as compare
LOCK=ROOT/"compatibility/native-linux-ordinary-scalar-pack-v5-lock.json"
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
        assert len(rows)==32 and lock["unique_exports"]==124 and lock["imports"]==27 and lock["expected_relocations"]==41
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);r["compiler"]=ident(compiler.read_bytes())
        def compile(n,raw):
            two=[run(n+"-compiler-"+str(i),[compiler],input=raw,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def anchor_identity(d):
            p=d["path"];oid=run("anchor-"+Path(p).name.replace(".json","")+"-"+d["git_blob"][:8],["git","rev-parse",f"{anchor}:{p}"]).decode().strip();assert oid==d["git_blob"]
            b=subprocess.check_output(["git","cat-file","blob",oid],cwd=ROOT);assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid;return b
        anchor_identity(lock["prior_pack_receipt"])
        objs=[];raws=[];all_exports={};all_imports=[];r["object_identities"]={}
        typecodes={"u64":1,"i64":11,"i32":13,"u32":3,"bool":5};oldnames=[]
        for i,row in enumerate(rows):
            src=anchor_identity(row["source"]);anchor_identity(row["prior_receipt"]);assert (ROOT/row["source"]["path"]).read_bytes()==src
            raw=compile(row["module"],src);assert ident(raw.read_bytes())==row["prior_object"]
            records=abi_records(raw);exports={x["name"]:x for x in records if x["kind"]==2};imports={x["name"]:x for x in records if x["kind"]==1}
            assert set(exports)==set(row["exports"]) and set(imports)==set(row["imports"]) and not (set(exports)&set(all_exports))
            for actual,expected in ((exports,row["exports"]),(imports,row["imports"])):
                for n,x in actual.items():
                    sig=expected[n];assert x["parameters"]==[typecodes[t] for t in sig["params"]] and x["result"]==typecodes[sig["result"]] and x["effects"]==sig["effects"]
            objs.append(raw);raws.append(src);all_exports.update(row["exports"]);all_imports.extend(row["imports"])
            if i<12:oldnames.extend((n,len(sig["params"])) for n,sig in row["exports"].items())
            r["object_identities"][row["module"]]=dict(source=row["source"],object=ident(raw.read_bytes()),prior_receipt=row["prior_receipt"],actual_abi=records)
        assert len(all_exports)==124 and len(all_imports)==27 and all(x in all_exports for x in all_imports)
        names=sorted(all_exports.items());oldnames=sorted(oldnames);oldexports={n for row in rows[:24] for n in row["exports"]};r["names"]=names
        def graph(n,inputs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,inputs,exported=names[0][0],expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in inputs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,32,151,41,32)
            assert sum(x["calls"] for obj in inputs for x in abi_records(obj) if x["kind"]==1)==41
            path=Path(g["linked"]["path"]);e=elf(path.read_bytes());t=e["sections"][".text"];f=compare.bind(path,names)
            base=C.cast(f[0],C.c_void_p).value-e["symbols"][names[0][0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
            return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","order","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        forward,r["typed_graph"]=graph("forward",objs);reverse,r["reverse_typed_graph"]=graph("reverse",list(reversed(objs)))
        r["comparison"]=compare.compare([forward,reverse],names,oldnames,oldexports,o/"corpus.bin")
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=gate32.load_gate(ctrl,core);parts=[x.read_bytes() for x in objs]
        index={x["module"]:i for i,x in enumerate(rows)};sw=index["linux_scalar_byte_swap_values_v1"];fls=index["linux_bit_scan_v1"];div=index["linux_math64_div_scalar_v1"];inert=index["linux_bit_reverse_values_v1"];wide=index["linux_wide_product_scalar_v1"];hw=index["linux_hweight_values_v1"]
        mut=bytearray(parts[sw]);mut[elf(parts[sw])["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,pt,want in (("missing-fls",parts[:fls]+parts[fls+1:],10),("missing-swab",parts[:sw]+parts[sw+1:],10),("missing-div",parts[:div]+parts[div+1:],10),("missing-wide",parts[:wide]+parts[wide+1:],10),("missing-hweight",parts[:hw]+parts[hw+1:],10),("duplicate",parts[:inert]+[parts[fls]]+parts[inert+1:],9),("capacity-33",parts+[parts[fls]],2),("corrupt-abi",parts[:sw]+[bytes(mut)]+parts[sw+1:],5)):
            payload=bundle(pt);code,ans,work=gate32.gate_call(gate,payload);assert code==want and ans==b"\xa5"*320
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        # Unchanged gate24 refuses this genuine 32-object envelope; no hard gate bypass.
        small=o/"gate24-boundary";small.mkdir();_,g24,_=load_gate(small,core);payload=bundle(parts);code,ans,work=gate_call(g24,payload);assert code==2 and ans==b"\xa5"*256
        for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(small/("capacity32."+ext)).write_bytes(z)
        r["gate24_rejects_32"]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        # Same ABI wrong signed division provider must affect actual old/new
        # temperature consumers as well as the direct signed scalar division.
        src=raws[div];old=b"  q:i64 = int.div.checked(n,d)\n  ret(q)";new=b"  q:i64 = int.add.wrap(n,d)\n  ret(q)";assert src.count(old)==1
        bad=compile("wrong-signed-div",src.replace(old,new));badlib,g=graph("wrong-provider-graph",objs[:div]+[bad]+objs[div+1:]);fn=compare.bind(badlib,names)
        mismatch={}
        for idx,name,row,want in compare.rows(names,oldnames,oldexports):
            got=fn[idx](*row)&compare.MASK
            if got!=want:
                if name not in mismatch:mismatch[name]=dict(count=0,example=list(row),expected=want,observed=got)
                mismatch[name]["count"]+=1
        assert "native_linux_div64_s64_scalar_v1" in mismatch and "native_linux_fixp_linear_interpolate_value_v1" in mismatch and any("_direct_v2" in n for n in mismatch) and any("_ilp32_v1" in n for n in mismatch)
        assert all(n in ("native_linux_div64_s64_scalar_v1","native_linux_fixp_linear_interpolate_value_v1") or n.startswith("native_linux_temp_") or n.startswith("native_linux_closest_") for n in mismatch)
        r["semantic_wrong_provider_accepted_detected"]=dict(mutant_object=ident(bad.read_bytes()),typed_graph=g,mismatches=mismatch)
        # A second same-ABI mutant proves actual cross-branch canonical
        # FLS dependency propagation rather than only local provider linkage.
        src=raws[fls];start=src.index(b"fn native_linux_fls64_v1(");end=src.index(b"\nend\n",start)+5;region=src[start:end]
        old=b'absent_result:u64 = const() {"value":0}';new=b'absent_result:u64 = const() {"value":1}';assert region.count(old)==1
        bad=compile("wrong-canonical-fls64",src[:start]+region.replace(old,new)+src[end:]);badlib,g=graph("wrong-fls64-provider-graph",objs[:fls]+[bad]+objs[fls+1:]);fn=compare.bind(badlib,names);mismatch={}
        for idx,name,row,want in compare.rows(names,oldnames,oldexports):
            got=fn[idx](*row)&compare.MASK
            if got!=want:
                if name not in mismatch:mismatch[name]=dict(count=0,example=list(row),expected=want,observed=got)
                mismatch[name]["count"]+=1
        assert "native_linux_fls64_v1" in mismatch and "native_linux_count_order64_value_v1" in mismatch and "native_linux_ilog2_u64_fallback_v1" in mismatch
        assert all(n in compare.prior.LOG2 or n in ("native_linux_fls64_v1","native_linux_count_order64_value_v1") for n in mismatch)
        r["semantic_cross_branch_wrong_provider_accepted_detected"]=dict(mutant_object=ident(bad.read_bytes()),typed_graph=g,mismatches=mismatch)
        # Additional wrong same-ABI providers demonstrate actual arithmetic
        # and finite copied-word consumer propagation, without live state.
        def wrong_provider(name,index,mut,expected):
            bad=compile(name,mut);lib,g=graph(name+"-graph",objs[:index]+[bad]+objs[index+1:]);fn=compare.bind(lib,names);mis={}
            for idx,n,row,want in compare.rows(names,oldnames,oldexports):
                got=fn[idx](*row)&compare.MASK
                if got!=want:
                    if n not in mis:mis[n]=dict(count=0,example=list(row),expected=want,observed=got)
                    mis[n]["count"]+=1
            assert expected(mis),mis
            return dict(mutant_object=ident(bad.read_bytes()),typed_graph=g,mismatches=mis)
        src=raws[wide];old=b"block done(dh:u64)\n  ret(dh)";new=b'block done(dh:u64)\n  zero_bad:u64 = const() {"value":0}\n  ret(zero_bad)';assert src.count(old)==1
        r["wrong_wide_product_provider"]=wrong_provider("wrong-wide-product",wide,src.replace(old,new),lambda m:"native_linux_wide_product_high_v1" in m and any(n.startswith("native_linux_check_mul_") for n in m) and all(n=="native_linux_wide_product_high_v1" or n.startswith("native_linux_check_mul_") for n in m))
        src=raws[hw];start=src.index(b"fn native_linux_hweight64_value_v1(");end=src.index(b"\nend\n",start)+5;region=src[start:end]
        old=b'{"value":18446744073709551615}';new=b'{"value":4294967295}';assert region.count(old)==1
        r["wrong_hweight_provider"]=wrong_provider("wrong-hweight",hw,src[:start]+region.replace(old,new)+src[end:],lambda m:"native_linux_hweight64_value_v1" in m and "native_linux_copied_bitmap_weight4_value_v1" in m and any(n.startswith("native_linux_copied_pair_") for n in m) and all(n=="native_linux_hweight64_value_v1" or n.startswith(("native_linux_copied_bitmap_","native_linux_copied_pair_")) for n in m))
        r["stack"]={}
        for n,path in (("forward",forward),("reverse",reverse)):
            e=elf(path.read_bytes());t=e["sections"][".text"];sy={k:z["value"] for k,z in e["symbols"].items()}
            ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
            enc={"cqo":(bytes.fromhex("4899"),""),"idiv":(bytes.fromhex("48f7f9"),"rcx"),"div":(bytes.fromhex("48f7f1"),"rcx"),"movsxd":(bytes.fromhex("4863c0"),"rax,eax"),"setge":(bytes.fromhex("0f9dc0"),"al"),"setle":(bytes.fromhex("0f9ec0"),"al"),"setl":(bytes.fromhex("0f9cc0"),"al")}
            def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
            ext=[x for x in ins.values() if x.operation in enc];assert ext and all(safe(x) for x in ext)
            assert not safe(stack.Instruction(0,bytes.fromhex("48f739"),"idiv","QWORD PTR [rcx]")) and not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp")) and not safe(stack.Instruction(0,bytes.fromhex("4863e0"),"movsxd","rsp,eax")) and not safe(stack.Instruction(0,bytes.fromhex("0f9e01"),"setle","BYTE PTR [rcx]")) and not safe(stack.Instruction(0,bytes.fromhex("0f9c01"),"setl","BYTE PTR [rcx]"))
            r.setdefault("stack_decoder_extension",{})[n]=dict(encodings={k:dict(hex=b.hex(),operands=a) for k,(b,a) in enc.items()},actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
            stack.ORDINARY=stack.ORDINARY|set(enc)
            an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384)
            r["stack"][n]={}
            for name,_ in names:
                b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][n][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        gen=o/"names.inc";gen.write_text("static const struct entry names[]={"+",".join('{"'+n+'",'+str(len(sig["params"]))+'}' for n,sig in names)+"};\n")
        ctypes={"u64":"uint64_t","i64":"int64_t","i32":"int32_t","u32":"uint32_t","bool":"_Bool"};invoke=o/"invoke.inc";lines=[]
        for i,(name,sig) in enumerate(names):
            params=[ctypes[x] for x in sig["params"]];ret=ctypes[sig["result"]];args=",".join("("+t+")"+v for t,v in zip(params,"abcde"));lines.append(f"case {i}:got=(uint64_t)(({ret}(*)({','.join(params)}))functions[idx])({args});break;")
        invoke.write_text("\n".join(lines)+"\n");r["guard_dispatch_identity"]=ident(invoke.read_bytes())
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread","-I",o,ROOT/"tests/linux_ordinary_scalar_pack_v5_stack.c","-o",exe,"-ldl"])
        r["actual_protected_host_threads"]={}
        for n,path in (("forward",forward),("reverse",reverse)):
            guard=json.loads(run("stack-"+n,["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,path,o/"corpus.bin"]))
            assert guard==dict(status="PASS",actual_native_calls=r["comparison"]["rows"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);r["actual_protected_host_threads"][n]=guard
        assert disjoint.validate_compiler(comp)==q and all((ROOT/row["source"]["path"]).read_bytes()==src for row,src in zip(rows,raws))
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_ordinary_scalar_pack_v5_stack.c")};r["status"]="PASS" if all(v["strict_gate"]=="PASS" for arm in r["stack"].values() for v in arm.values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],{n:max(v["conservative"] for v in arm.values()) for n,arm in r["stack"].items()})
if __name__=="__main__":main()
