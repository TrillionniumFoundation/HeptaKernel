#!/usr/bin/env python3
"""Original-shape readbuf adapter and fused stack candidate actual replay."""
import argparse,ctypes as C,hashlib,json,mmap,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_nr_pcp_high_proposal_v1_compare as old
import linux_nr_pcp_high_fused_readbuf_v3_compare as compare
ADAPTER=ROOT/"src/linux_nr_pcp_high_packed_adapter_v2.hepta";FUSED=ROOT/"src/linux_nr_pcp_high_fused_readbuf_v3.hepta"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_pcp_or_zone_access=False,old_abi_provider_unchanged=True);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        z=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=300,**kw);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==0,n;return z.stdout
    try:
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);ar=ADAPTER.read_bytes();fr=FUSED.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        fresh=o/"fresh-packed";run("fresh-complete-packed-and-old",[sys.executable,"-I","-S","-B",ROOT/"tests/linux_nr_pcp_high_packed_v2_run.py","--core-compiler",core,"--compiler-dir",comp,"--upstream-dir",a.upstream_dir.resolve(strict=True),"--output",fresh])
        packed=json.loads((fresh/"report.json").read_bytes());ref=json.loads((ROOT/"docs/evidence/native-linux-nr-pcp-high-packed-v2.json").read_bytes())
        assert packed["status"]=="PASS" and packed["source_object"]==ref["source_object"] and packed["stack"]==ref["stack"] and {k:v for k,v in packed["comparison"].items() if k!="timing"}=={k:v for k,v in ref["comparison"].items() if k!="timing"}
        r["fresh_exact_packed"]={k:packed[k] for k in ("status","source_object","comparison","stack","actual_protected_thread","fresh_exact_old")};provider=fresh/"packed.o"
        oldlib=fresh/"fresh-old/positive/linked/native_linux_nr_pcp_high_proposal_v1.so";oldfresh=fresh/"fresh-old"
        # In the fused variant the exact packed evaluation block is
        # byte-identical; only the validated readbuf decoder differs.
        pr=(ROOT/"src/linux_nr_pcp_high_packed_v2.hepta").read_bytes()
        block=pr[pr.index(b"block evaluate("):pr.index(b"block invalid()")]
        fusedblock=fr[fr.index(b"block evaluate("):fr.index(b"block invalid()")]
        assert block==fusedblock;r["exact_shared_selection_network"]=ident(block)
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs,ex):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=ex,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"];expected=(2,3,1) if len(objs)==2 else (1,1,0)
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,*expected,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        ao=compile("adapter",ar);fo=compile("fused",fr);al,ag=graph("adapter-positive",[provider,ao],compare.EX_ADAPTER);fl,fg=graph("fused-positive",[fo],compare.EX_FUSED);a_fn=compare.bind(al,compare.EX_ADAPTER);f_fn=compare.bind(fl,compare.EX_FUSED)
        r["typed_graph"]={"adapter":ag,"fused":fg};r["typed_abi"]=[abi_records(x) for x in (provider,ao,fo)]
        r["source_objects"]={n:dict(source=ident(s),object=ident(x.read_bytes()),library=ident(lib.read_bytes())) for n,s,x,lib in (("adapter",ar,ao,al),("fused",fr,fo,fl))}
        for fn,lib,name in ((a_fn,al,compare.EX_ADAPTER),(f_fn,fl,compare.EX_FUSED)):
            e=elf(lib.read_bytes());t=e["sections"][".text"];base=C.cast(fn,C.c_void_p).value-e["symbols"][name]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        args=[sys.executable,"-B",Path(compare.__file__),"--old",oldlib,"--adapter",al,"--fused",fl,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]
        for scale in range(7):args.extend(["--scale-"+str(scale),oldfresh/("scale-"+str(scale)+".so")])
        run("compare",args);r["comparison"]=json.loads((o/"comparison.json").read_bytes());assert r["comparison"]["sha256"]==packed["fresh_exact_old"]["comparison"]["sha256"]
        page=mmap.PAGESIZE;assert page==4096;guard=0
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        for place in (addr+page,addr+2*page-88):
            for mode in range(3):
                for free,reclaim,below in ((1,1,1),(0,1,1),(0,0,1),(0,0,0)):
                    row=old.pack(mode,50,10,100,20,65535,75,free,reclaim,below,5)
                    assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,len(row));assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0
                    for fn in (a_fn,f_fn):assert fn(place,len(row))==old.model(row)[1] and C.string_at(place,len(row))==row;guard+=1
        for place in (addr,addr+2*page):
            for size in (0,1,87,89,4096):
                for fn in (a_fn,f_fn):assert fn(place,size)==old.MASK;guard+=1
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close();r["actual_guarded_calls_both"]=guard
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pb=provider.read_bytes();ab=ao.read_bytes();fb=fo.read_bytes();am=bytearray(ab);am[elf(ab)["sections"][".hia.abi"]["offset"]]^=1;fm=bytearray(fb);fm[elf(fb)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("adapter-missing",[ab],10),("adapter-duplicate",[pb,pb,ab],9),("adapter-corrupt",[pb,bytes(am)],5),("fused-duplicate",[fb,fb],9),("fused-corrupt",[bytes(fm)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256,(n,code)
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        amuts={"wrong-field-bound":(b'imax:u64 = const() {"value":2147483647}',b'imax:u64 = const() {"value":2147483646}'),"wrong-high-half":(b's32:u64 = const() {"value":32}',b's32:u64 = const() {"value":31}'),"wrong-control-shift":(b"int.sub.wrap(word__i,five)",b"int.sub.wrap(word__i,four)"),"wrong-freecount-field":(b"bool.or(insert__i5,insert__i6)",b"bool.or(insert__i4,insert__i6)"),"wrong-mode-bound":(b"select(i0,two,imax)",b"select(i0,one,imax)")}
        fmuts={"wrong-freecount-offset":(b'decode__o5:usize = const() {"value":40}',b'decode__o5:usize = const() {"value":32}'),"wrong-flag-pack":(b"int.shl.checked(decode__free_high,decode__two)",b"int.shl.checked(decode__free_high,decode__three)"),"wrong-int-bound":(b'decode__imax:u64 = const() {"value":2147483647}',b'decode__imax:u64 = const() {"value":2147483646}'),"wrong-clamp":(b"compare.lt(evaluate__old,evaluate__min)",b"compare.gt(evaluate__old,evaluate__min)"),"wrong-free-shift":(b"compare.le(fscaled,imax)",b"compare.lt(fscaled,imax)"),"wrong-validity-priority":(b"select(free,fvalid,v2)",b"select(free,v2,fvalid)"),"wrong-reclaim":(b"select(reclaim,rret,t1)",b"select(reclaim,t1,rret)"),"wrong-short-sign":(b"compare.ge(evaluate__f,sign)",b"compare.lt(evaluate__f,sign)"),"wrong-grow-threshold":(b"compare.ge(evaluate__count,h)",b"compare.gt(evaluate__count,h)"),"wrong-zero-priority":(b"select(empty,z,t3)",b"select(empty,t3,z)"),"wrong-output":(b"select(m0,retv,newv)",b"select(m0,newv,retv)")}
        r["semantic_mutants"]={}
        def detect(n,g,fn,basefn,obj):
            for row in old.cases():
                buf=C.create_string_buffer(row);_,want,_=old.model(row);got=fn(buf,len(row))
                if got!=want:
                    assert basefn(buf,len(row))==want;r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),input=ident(row),expected=want,observed=got);return
            raise AssertionError(n)
        for tag,muts,src,ex,basefn in (("adapter",amuts,ar,compare.EX_ADAPTER,a_fn),("fused",fmuts,fr,compare.EX_FUSED,f_fn)):
            for n,(before,after) in muts.items():
                assert src.count(before)==1;n=tag+"-"+n;bad=compile(n,src.replace(before,after));lib,g=graph(n+"-graph",[provider,bad] if tag=="adapter" else [bad],ex);detect(n,g,compare.bind(lib,ex),basefn,bad)
        bad=fresh/"wrong-clamp.o";lib,g=graph("accepted-wrong-packed-provider",[bad,ao],compare.EX_ADAPTER);detect("accepted-wrong-packed-provider",g,compare.bind(lib,compare.EX_ADAPTER),a_fn,bad)
        r["stack"]={};thread={};exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_nr_pcp_high_fused_readbuf_v3_stack.c","-o",exe,"-ldl"])
        for tag,lib,ex in (("adapter",al,compare.EX_ADAPTER),("fused",fl,compare.EX_FUSED)):
            e=elf(lib.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);b=an.function(sy[ex]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][tag]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
            thread[tag]=json.loads(run("stack-"+tag,["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,o/"corpus.bin",ex]));assert thread[tag]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_calls_per_native_arm"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        r["actual_protected_threads"]=thread;assert r["stack"]["fused"]["strict_gate"]=="PASS" and r["stack"]["adapter"]["strict_gate"]=="HOLD"
        assert disjoint.validate_compiler(comp)==q and ar==ADAPTER.read_bytes() and fr==FUSED.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),ROOT/"tests/linux_nr_pcp_high_fused_readbuf_v3_stack.c",ADAPTER,FUSED)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
