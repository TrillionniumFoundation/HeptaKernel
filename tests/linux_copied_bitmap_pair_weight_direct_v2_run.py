#!/usr/bin/env python3
"""Direct copied pair numeric arithmetic and prior exact graph replay."""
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
import linux_copied_bitmap_pair_weight_direct_v2_compare as compare
SRC=ROOT/"src/linux_copied_bitmap_pair_weight_direct_v2.hepta";PROVIDER=ROOT/"src/linux_hweight_values_v1.hepta";FIX=ROOT/"tests/fixtures/linux_copied_bitmap_pair_weight_values_v1";OLD_FIX=ROOT/"tests/fixtures/linux_copied_bitmap_weight_values_v1";LOCK=ROOT/"compatibility/native-linux-copied-bitmap-pair-weight-direct-v2-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_bitmap_or_device_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/row.get("local_name",Path(path).name);b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=((FIX/name) if (FIX/name).exists() else (OLD_FIX/name)).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        pb=PROVIDER.read_bytes();pbind=lock["existing_provider"];assert ident(pb)=={k:pbind[k] for k in ("bytes","sha256")} and run("provider-source-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        prefix=ROOT/lock["prefix_provider"]["path"];fb=prefix.read_bytes();fbind=lock["prefix_provider"];assert ident(fb)=={k:fbind[k] for k in ("bytes","sha256")} and run("prefix-source-blob",["git","hash-object",prefix]).decode().strip()==fbind["git_blob"]
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["existing_provider_source"]=pbind;r["prefix_provider_source"]=fbind
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs,exported,expected):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=exported,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==expected
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        baseline=ROOT/lock["baseline_pair"]["path"];bb=baseline.read_bytes();bbind=lock["baseline_pair"];assert ident(bb)=={k:bbind[k] for k in ("bytes","sha256")} and run("baseline-source-blob",["git","hash-object",baseline]).decode().strip()==bbind["git_blob"]
        provider=compile("provider",pb);assert ident(provider.read_bytes())["sha256"]==pbind["object_sha256"]
        fobj=compile("prefix",fb);assert ident(fobj.read_bytes())["sha256"]==fbind["object_sha256"]
        bobj=compile("baseline",bb);assert ident(bobj.read_bytes())["sha256"]==bbind["object_sha256"]
        oldlib,r["baseline_typed_graph"]=graph("baseline-graph",[provider,fobj,bobj],compare.old.NAMES[0],(0,3,9,3,24))
        caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller],compare.NAMES[0],(0,2,7,3,24));fs=compare.native(linked)
        r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("prefix",fb,fobj),("baseline",bb,bobj),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.NAMES[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        r["original_c"]={};libs={};args=[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--baseline",oldlib,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for n,extra in (("slow",[]),("fast",["-DCONFIG_ARCH_HAS_FAST_MULTIPLIER"])):
            so=o/(n+".so");flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined",*extra]
            run(n+"-compile",["gcc",*flags,"-I",OLD_FIX,FIX/"oracle.c","-o",so]);r["original_c"][n]=dict(flags=flags,library=ident(so.read_bytes()));libs[n]=compare.oracle(so);args.extend(["--original-"+n,so])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-hweight",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts=[("wrong-and-first",compare.NAMES[0],b"bit.and(ca,cc)",b"bit.or(ca,cc)"),("wrong-and-second",compare.NAMES[0],b"bit.and(cb,cd)",b"bit.xor(cb,cd)"),("wrong-andnot-first",compare.NAMES[1],b"bit.xor(cc,all)",b"bit.and(cc,all)"),("wrong-andnot-second",compare.NAMES[1],b"bit.xor(cd,all)",b"bit.and(cd,all)"),("wrong-limit",compare.NAMES[0],b"compare.le(bits,max)",b"compare.lt(bits,max)"),("wrong-short-mask","prefix2",b"int.shr.checked(all,shift)",b"int.shl.checked(all,shift)"),("wrong-tail-mask","prefix2",b"int.shr.checked(allm,mshift)",b"int.shl.checked(allm,mshift)"),("wrong-direct-sum","prefix2",b"int.add.wrap(sc,count)",b"int.sub.wrap(sc,count)")]
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for mode,row in compare.cases():
                valid,want=compare.model(mode,row);got=fn[mode](*row)
                if got!=want:
                    assert fs[mode](*row)==want and (not valid or all(v[mode](*row)==want for v in libs.values()))
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),mode=mode,row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,func,old,new in muts:
            a=raw.index(b"fn "+func.encode()+b"(");z=raw.index(b"\nend\n",a)+5;region=raw[a:z];assert region.count(old)==1
            bad=compile(n,raw[:a]+region.replace(old,new)+raw[z:]);badlib,g=graph(n+"-graph",[provider,bad],compare.NAMES[0],(0,2,7,3,24));detect(n,compare.native(badlib),g,bad)
        a=pb.index(b"fn native_linux_hweight64_value_v1(");z=pb.index(b"\nend\n",a)+5;region=pb[a:z];old=b'int.add.wrap(group16,sh32)';new=b'int.sub.wrap(group16,sh32)';assert region.count(old)==1
        bad=compile("wrong-hweight-provider",pb[:a]+region.replace(old,new)+pb[z:]);badlib,g=graph("wrong-hweight-graph",[bad,caller],compare.NAMES[0],(0,2,7,3,24));detect("accepted-wrong-hweight-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in compare.NAMES:
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)

        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_copied_bitmap_pair_weight_direct_v2_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes() and fb==prefix.read_bytes() and bb==baseline.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_copied_bitmap_pair_weight_direct_v2_stack.c",SRC,PROVIDER,prefix,baseline)};r["status"]="PASS" if all(x["strict_gate"]=="PASS" for x in r["stack"].values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
