#!/usr/bin/env python3
"""Copied signed32 unit values and true i386 original arithmetic."""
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
import linux_temperature_units_ilp32_values_v1_compare as compare
SRC=ROOT/"src/linux_temperature_units_ilp32_values_v1.hepta";PROVIDER=ROOT/"src/linux_math64_div_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_temperature_units_ilp32_values_v1";OLD_FIX=ROOT/"tests/fixtures/linux_temperature_units_values_v1";LOCK=ROOT/"compatibility/native-linux-temperature-units-ilp32-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","qemu-i386","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_sensor_or_device_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(OLD_FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        pb=PROVIDER.read_bytes();pbind=lock["existing_provider"];assert ident(pb)=={k:pbind[k] for k in ("bytes","sha256")} and run("provider-source-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["existing_provider_source"]=pbind
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs,exported,expected):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=exported,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==expected
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        qemu=a.qemu_i386.resolve(strict=True);assert ident(qemu.read_bytes())["sha256"]==lock["i386_qemu_sha256"];r["i386_qemu_binary"]=ident(qemu.read_bytes())
        prior=lock["prior_source_lock"];assert ident((ROOT/prior["path"]).read_bytes())=={k:prior[k] for k in ("bytes","sha256")}
        priorlp=lock["prior_lp64_source"];assert ident((ROOT/priorlp["path"]).read_bytes())=={k:priorlp[k] for k in ("bytes","sha256")} and run("prior-lp64-blob",["git","hash-object",ROOT/priorlp["path"]]).decode().strip()==priorlp["git_blob"];r["prior_lp64_source"]=priorlp;r["signed32_domain_bounds"]=lock["signed32_domain_bounds"]
        # Independent model checks every declared domain edge and nearest refusal.
        for op,(lo,hi) in enumerate(lock["signed32_domain_bounds"]):
            for t in (lo-1,lo,lo+1,hi-1,hi,hi+1):
                if op!=6:assert compare.model((op,t&compare.MASK,0))[0]==(lo<=t<=hi)
                else:assert compare.model((op,t&compare.MASK,0))[0]==(lo<=t<=hi)
        provider=compile("provider",pb);assert ident(provider.read_bytes())["sha256"]==pbind["object_sha256"]
        caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller],compare.NAMES[0],(0,2,18,4,24));fs=compare.native(linked)
        r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.NAMES[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        rows=o/"rows.inc";run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--rows",rows,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes());r["i386_rows_source"]=ident(rows.read_bytes())
        r["real_i386_c"]={}
        for n,opt,bad in (("o0","-O0",False),("o2","-O2",False),("wrong","-O2",True)):
            exe=o/(n+".elf");flags=["-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",opt,"-Wall","-Wextra","-Werror",*(["-DWRONG_EXPECT"] if bad else [])]
            run(n+"-compile",["gcc",*flags,"-I",o,FIX/"oracle.c","-o",exe]);hdr=run(n+"-elf",["readelf","-Wh",exe]);assert b"ELF32" in hdr and b"Intel 80386" in hdr
            z=subprocess.run([str(qemu),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
            r["real_i386_c"][n]=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,rows=0 if bad else r["comparison"]["original_defined_rows"])
        # Host UBSan projection only: mechanically replace original long by int32_t.
        # Real i386 executions above include strictly defined rows only.
        import re
        projected=o/"temperature32.inc";projected.write_text(re.sub(r"\blong\b","int32_t",(OLD_FIX/"temperature.inc").read_text()))
        c=o/"projected.c";b=(OLD_FIX/"oracle.c").read_text().replace('sizeof(long)==8','sizeof(int32_t)==4').replace('#include "temperature.inc"','#include "temperature32.inc"');b=re.sub(r"\blong\b","int32_t",b);c.write_text(b)
        ub=o/"projected-ub";run("projected-ub-compile",["gcc","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DUB_CONTROL","-I",OLD_FIX,c,"-o",ub]);r["projected_ub_controls"]=[];r["host_mechanical_projection"]=dict(source=ident(c.read_bytes()),temperature=ident(projected.read_bytes()),scope="not true i386 UB execution")
        for idx,(op,ss,rr) in enumerate(((0,-2**31,0),(1,2**31-1,0),(2,2**31-1,0),(3,2**31-1-273150,0),(4,-2**31,0),(5,2**31-1,0),(6,1,-2**31),(7,-2**31,0),(8,2**31-1-273150,0),(9,-2**31,0),(10,2**31-1,0))):
            assert not compare.model((op,ss&compare.MASK,rr&compare.MASK))[0]
            z=subprocess.run([str(ub),str(op),str(ss),str(rr)],capture_output=True,timeout=10);assert z.returncode!=0 and b"signed integer overflow" in z.stderr
            (o/f"ub-{idx}.stderr").write_bytes(z.stderr);r["projected_ub_controls"].append(dict(row=[op,ss,rr],exit=z.returncode,diagnostic="signed integer overflow",stderr=ident(z.stderr)))
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts=[("wrong-lower",0,b"compare.ge(key,low)",b"compare.gt(key,low)"),("wrong-upper",1,b"compare.le(key,high)",b"compare.lt(key,high)"),("wrong-scale",2,b'int.mul.wrap(vt,a)',b'int.add.wrap(vt,a)'),("wrong-constant-bias",7,b'int.add.wrap(product,b)',b'int.sub.wrap(product,b)'),("wrong-round-sign",3,b"select(add,plus,minus)",b"select(add,minus,plus)"),("wrong-offset-low",6,b"compare.ge(keyo,min32)",b"compare.gt(keyo,min32)"),("wrong-result-high",6,b"compare.le(kr,rhi)",b"compare.lt(kr,rhi)"),("wrong-offset",6,b"int.sub.wrap(product,vo)",b"int.add.wrap(product,vo)")]
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for row in compare.cases():
                op,t,o=row
                if op>=len(fn):continue
                valid,want=compare.model(row);got=(fn[op](t,o,0),fn[op](t,o,1));expect=(int(valid),want)
                if got!=expect:
                    assert (fs[op](t,o,0),fs[op](t,o,1))==expect
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),row=row,expected=expect,observed=got);return
            raise AssertionError(n)
        for n,op,old,new in muts:
            start=raw.index(b"fn "+compare.NAMES[op].encode()+b"(");end=raw.index(b"\nend\n",start)+5;region=raw[start:end];assert region.count(old)==1
            bad=compile(n,raw[:start]+region.replace(old,new)+raw[end:]);badlib,g=graph(n+"-graph",[provider,bad],compare.NAMES[0],(0,2,18,4,24));detect(n,compare.native(badlib),g,bad)
        old=b'  q:i64 = int.div.checked(n,d)\n  ret(q)';new=b'  q:i64 = int.add.wrap(n,d)\n  ret(q)';assert pb.count(old)==1
        bad=compile("wrong-div-provider",pb.replace(old,new));badlib,g=graph("wrong-provider-graph",[bad,caller],compare.NAMES[0],(0,2,18,4,24));detect("accepted-wrong-div-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        # Narrow local proof extension for the actual signed div sequence:
        # CQO sign-extends rax into rdx:rax; IDIV rcx produces rax/rdx only.
        enc={"cqo":(bytes.fromhex("4899"),""),"idiv":(bytes.fromhex("48f7f9"),"rcx")}
        def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
        ext=[x for x in ins.values() if x.operation in enc];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f739"),"idiv","QWORD PTR [rcx]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48f7fc"),"idiv","rsp"))
        assert not safe(stack.Instruction(0,bytes.fromhex("99"),"cqo",""))
        r["stack_decoder_extension"]=dict(encodings={k:dict(hex=b.hex(),operands=a) for k,(b,a) in enc.items()},actual_occurrences=len(ext),negative_memory_sp_wrong_encoding_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|set(enc)
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in compare.NAMES:
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_temperature_units_ilp32_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_temperature_units_ilp32_values_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS" if all(x["strict_gate"]=="PASS" for x in r["stack"].values()) else "PASS_BEHAVIOR_STACK_HOLD"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
