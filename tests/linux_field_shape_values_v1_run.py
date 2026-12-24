#!/usr/bin/env python3
"""Original copied scalar mask-shape arithmetic."""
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
import linux_field_shape_values_v1_compare as compare
SRC=ROOT/"src/linux_field_shape_values_v1.hepta";PROVIDER=ROOT/"src/linux_math64_div_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_field_shape_values_v1";LOCK=ROOT/"compatibility/native-linux-field-shape-values-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_field_or_device_access=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row and any(b in v for v in up.values()),name
        pb=PROVIDER.read_bytes();pbind=lock["existing_provider"];assert ident(pb)=={k:pbind[k] for k in ("bytes","sha256")} and run("provider-source-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"];r["existing_provider_source"]=pbind
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,8,1,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);assert ident(provider.read_bytes())["sha256"]==pbind["object_sha256"];caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller]);fs=compare.native(linked);r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs,C.c_void_p).value-e["symbols"][compare.NAME]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        literal=o/"literal_cases.inc";lines=["uint64_t original(uint64_t mode, uint64_t field){switch(field){","case 0: if(mode==1)return field_multiplier(0);break;"]
        for f in compare.valid_masks():
            typ=next(t for w,t in ((8,"uint8_t"),(16,"uint16_t"),(32,"uint32_t"),(64,"uint64_t")) if f.bit_length()<=w)
            x=f"0x{f:x}ULL";lines.append(f"case {x}: if(mode==1)return field_multiplier({x});if(mode==2)return field_mask({x});if(mode==3)return field_max(({typ}){x});break;")
        lines += ["}abort();}"];literal.write_text("\n".join(lines)+"\n")
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined","-I",str(o)]
        run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags[:-1]+["<generated-literal-directory>"],library=ident(original.read_bytes()),literal_source=ident(literal.read_bytes()))
        r["original_compile_refusals"]=[]
        for x in (5,9,0x8000000000000001,0xAAAAAAAAAAAAAAAA):
            z=subprocess.run(["gcc","-O2","-Wall","-Wextra","-Werror",f"-DBAD_MASK=0x{x:x}ULL","-c",str(FIX/"oracle.c"),"-o",str(o/"bad-mask.o")],capture_output=True,timeout=10)
            assert z.returncode!=0 and b"bad bitfield mask" in z.stderr and not (o/"bad-mask.o").exists()
            (o/f"mask-{x:x}.stderr").write_bytes(z.stderr);r["original_compile_refusals"].append(dict(mask=x,exit=z.returncode,stderr=ident(z.stderr),diagnostic="bad bitfield mask"))
        ub=o/"zero-div";run("zero-div-compile",["gcc","-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined","-DZERO_DIV",FIX/"oracle.c","-o",ub]);z=subprocess.run([str(ub)],capture_output=True,timeout=10);assert z.returncode!=0 and b"division by zero" in z.stderr;(o/"zero-div.stderr").write_bytes(z.stderr);r["zero_div_original_ub"]=dict(exit=z.returncode,stderr=ident(z.stderr))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes());cs=compare.oracle(original)
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-carry":(b"int.add.wrap(merged,one)",b"int.sub.wrap(merged,one)"),"wrong-lowbit":(b"bit.and(mf,neg)",b"bit.or(mf,neg)"),"wrong-nonzero-status":(b'bothval:u64 = const() {"value":3}',b'bothval:u64 = const() {"value":1}'),"wrong-zero-status":(b'oneval:u64 = const() {"value":1}',b'oneval:u64 = const() {"value":3}'),"wrong-normalization":(b"call(nf,nl)",b"call(nl,nf)"),"wrong-mode":(b"compare.eq(cm,two)",b"compare.ne(cm,two)")}
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for mode,f in compare.cases():
                want=compare.model(mode,f);got=fn(mode,f)
                if got!=want:
                    assert fs(mode,f)==want
                    if (f in legal or f==0 and mode==1) and mode in (1,2):assert cs(mode,f)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),mode=mode,mask=f,expected=want,observed=got);return
            raise AssertionError(n)
        legal=set(compare.valid_masks())
        for n,(old,new) in muts.items():
            assert raw.count(old)==1;bad=compile(n,raw.replace(old,new));badlib,g=graph(n+"-graph",[provider,bad]);detect(n,compare.native(badlib),g,bad)
        old=b'  q:u64 = int.div.checked(n,d)\n  ret(q)';new=b'  q:u64 = int.add.wrap(n,d)\n  ret(q)';assert pb.count(old)==1
        bad=compile("wrong-div-provider",pb.replace(old,new));badlib,g=graph("wrong-provider-graph",[bad,caller]);detect("accepted-wrong-div-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        # The fixed unsigned div provider uses register-only DIV rcx.
        # Extend this invocation only after checking every actual encoding.
        def safe(x):return x.operation=="div" and (x.raw,x.operands)==(bytes.fromhex("48f7f1"),"rcx")
        ext=[x for x in ins.values() if x.operation=="div"];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48f731"),"div","QWORD PTR [rcx]"))
        r["stack_decoder_extension"]=dict(encoding="48f7f1",operands="rcx",actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|{"div"}
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_field_shape_values_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_field_shape_values_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
