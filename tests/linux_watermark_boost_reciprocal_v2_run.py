#!/usr/bin/env python3
"""Real original Linux local proposal + immutable HIA scalar and typed graph."""
import argparse,ctypes as C,hashlib,json,mmap,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import bootstrap_hia_link_disjoint as disjoint
from build_hia_linux_vfs_dispatch import admit_and_link
from hia_view_prelink24 import load_gate
from hia_link_scalar_support import gate_call
from hia_link_views_support import bundle,abi_records
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_watermark_boost_proposal_v1_compare as compare
FIX=ROOT/"tests/fixtures/linux_watermark_boost_proposal_v1";SRC=ROOT/"src/linux_watermark_boost_proposal_reciprocal_v2.hepta";ROUTE=ROOT/"src/linux_watermark_boost_route_compact_v2.hepta";LOCK=ROOT/"compatibility/native-linux-watermark-boost-proposal-v1-source-lock.json";EX="native_linux_watermark_boost_route_compact_v2"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def bind(p):
    f=getattr(C.CDLL(str(p)),EX);f.argtypes=[C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f
def runmain():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert o==a.output and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_zone_or_flag_writes=False);cmds={};r["commands"]=cmds
    def run(n,args,**kw):
        q=subprocess.run(list(map(str,args)),cwd=ROOT,capture_output=True,timeout=180,**kw);(o/(n+".stdout")).write_bytes(q.stdout);(o/(n+".stderr")).write_bytes(q.stderr)
        cmds[n]=dict(exit=q.returncode,stdout=ident(q.stdout),stderr=ident(q.stderr));assert q.returncode==0,n;return q.stdout
    try:
        lock=json.loads(LOCK.read_bytes());up={}
        for path,row in lock["source_files"].items():
            x=a.upstream_dir/Path(path).name;b=x.read_bytes();assert ident(b)=={k:row[k] for k in ("bytes","sha256")}
            assert run("blob-"+x.name,["git","hash-object",x]).decode().strip()==row["git_blob"];up[x.name]=b
        for name,row in lock["exact_excerpts"].items():
            b=(FIX/name).read_bytes();assert ident(b)==row
            assert any(b in value for value in up.values()),name
        r["source_lock"]=ident(LOCK.read_bytes());r["original_source_files"]=lock["source_files"];r["exact_excerpts"]=lock["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();rr=ROUTE.read_bytes()
        r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compile-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compile-"+str(i)]["stderr"]["bytes"]==0 for i in range(2))
            obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def scalar(n,src):
            obj=compile(n,src);assert not run(n+"-undefined",["nm","-u",obj]).strip()
            lib=o/(n+".so");run(n+"-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",lib,obj]);assert text(obj.read_bytes())==text(lib.read_bytes())
            fs=compare.native(lib);e=elf(lib.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.EXPORTS[0]]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
            return obj,lib,fs,dict(source=ident(src),object=ident(obj.read_bytes()),library=ident(lib.read_bytes()),text=ident(t["data"]))
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=EX,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2))
            pre=g["prelink"];assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,5,2,24)
            path=Path(g["linked"]["path"]);return path,{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider,lib,fs,r["scalar"]=scalar("native",raw);caller=compile("route",rr)
        r["typed_abi"]=[abi_records(provider),abi_records(caller)]
        linked,r["typed_graph"]=graph("positive",[provider,caller]);typed=bind(linked)
        original=o/"original.so";run("original-compile",["gcc","-shared","-fPIC","-O2","-Wall","-Wextra","-Werror",FIX/"oracle.c","-o",original]);cs=compare.oracle(original);mark=C.CDLL(str(original)).original_would_mark;mark.argtypes=[C.c_uint64]*6+[C.c_uint];mark.restype=C.c_uint64
        r["original_c_library"]=ident(original.read_bytes())
        run("scalar-compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",lib,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        dig=hashlib.sha256();counts=[0,0,0]
        tests=[]
        for mode,args in compare.cases():
            tests.append((mode,args,0))
            if mode==0:
                for flags in (0,2048,4294967295):tests.append((2,args,flags))
        def expect(mode,args,flags):
            if mode>2 or flags>4294967295 or not compare.valid(args):return compare.MASK
            if mode==2:return int(bool(flags&2048) and compare.model(0,args))
            return compare.model(mode,args)
        tests.extend(((3,(15000,0,9,2048,10000,0),0),(2,(15000,0,9,2048,10000,0),1<<32)))
        for mode,args,flags in tests:
            row=struct.pack("<8Q",mode,*args,flags);b=C.create_string_buffer(row);want=expect(mode,args,flags);assert typed(b,len(row))==want and b.raw[:64]==row
            if mode<=2 and flags<=4294967295 and compare.valid(args):
                assert (mark(*args,flags) if mode==2 else cs[mode](*args))==want;counts[1]+=1
            else:counts[2]+=1
            counts[0]+=1;dig.update(row+struct.pack("<Q",want))
        r["typed_comparison"]=dict(actual_native_route_calls=counts[0],actual_original_c_calls=counts[1],adapter_refusals=counts[2],immutable_all_inputs=True,sha256=dig.hexdigest())
        for length in (0,1,56,63,65,72):
            b=C.create_string_buffer(72);before=b.raw;assert typed(b,length)==compare.MASK and b.raw==before
        r["wrong_length_refusals"]=6
        # Actual protected pages: fit snapshots at either edge of a strictly
        # read-only middle page, with inaccessible pages on both sides.
        page=mmap.PAGESIZE;assert page==4096
        libc=C.CDLL(None,use_errno=True);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
        mapping=mmap.mmap(-1,3*page,prot=mmap.PROT_READ|mmap.PROT_WRITE);addr=C.addressof(C.c_char.from_buffer(mapping));assert libc.mprotect(addr,page,0)==0 and libc.mprotect(addr+2*page,page,0)==0
        guarded=0
        for place in (addr+page,addr+2*page-64):
            for mode in (0,1,2,3):
                args=(15000,0,9,2048,10000,compare.MASK);flags=2048;row=struct.pack("<8Q",mode,*args,flags)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ|mmap.PROT_WRITE)==0;C.memmove(place,row,64)
                assert libc.mprotect(addr+page,page,mmap.PROT_READ)==0;assert typed(place,64)==expect(mode,args,flags) and C.string_at(place,64)==row;guarded+=1
        for place in (addr,addr+2*page):
            assert typed(place,0)==compare.MASK and typed(place,63)==compare.MASK;guarded+=2
        assert libc.mprotect(addr,3*page,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close()
        r["actual_readonly_guarded_route_calls"]=guarded
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pb=provider.read_bytes();cb=caller.read_bytes();mut=bytearray(cb);mut[elf(cb)["sections"][".hia.abi"]["offset"]]^=1
        r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cb],10),("duplicate",[pb,pb,cb],9),("corrupt-abi",[pb,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256,(n,code)
            for ext,x in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(x)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        mutants={"factor-zero":(b"compare.eq(ef,ez)",b"compare.ne(ef,ez)"),"kdump":(b"compare.ne(ek,ez)",b"compare.eq(ek,ez)"),"small-zone":(b"compare.gt(threshold,sm)",b"compare.ge(threshold,sm)"),"wrong-divisor":(b'divisor:u64 = const() {"value":10000}',b'divisor:u64 = const() {"value":10001}'),"zero-frac":(b"compare.eq(boost,fz)",b"compare.ne(boost,fz)"),"omit-floor":(b"select(floor,yp,yb)",b"select(floor,yb,yb)"),"wrong-cap":(b"compare.le(inc,cap)",b"compare.ge(inc,cap)"),"wrong-inc":(b"int.add.wrap(yc,yp)",b"int.sub.wrap(yc,yp)")}
        r["scalar_mutants"]={}
        for n,(old,new) in mutants.items():
            assert old in raw;_,_,mf,binding=scalar(n,raw.replace(old,new,1));assert binding["text"]!=r["scalar"]["text"]
            for mode,args in compare.cases():
                want=compare.model(mode,args);got=mf[mode](*args)
                if got!=want:
                    assert fs[mode](*args)==want and (not compare.valid(args) or cs[mode](*args)==want)
                    r["scalar_mutants"][n]=dict(status="DETECTED",binding=binding,mode=mode,args=args,expected=want,observed=got);break
            else:raise AssertionError(n)
        r["route_mutants"]={}
        for n,old,new in (("wrong-flag",b'kswapd:u64 = const() {"value":2048}',b'kswapd:u64 = const() {"value":1024}'),("ignore-eligibility",b"bool.and(permitted,accepted)",b"bool.or(permitted,accepted)")):
            assert rr.count(old)==1;bad=compile(n,rr.replace(old,new));badlib,g=graph(n+"-graph",[provider,bad]);fn=bind(badlib)
            for mode,args,flags in tests:
                row=struct.pack("<8Q",mode,*args,flags);b=C.create_string_buffer(row);want=expect(mode,args,flags);got=fn(b,64)
                if got!=want:
                    assert typed(b,64)==want;r["route_mutants"][n]=dict(status="DETECTED",typed_graph=g,mode=mode,args=args,flags=flags,expected=want,observed=got);break
            else:raise AssertionError(n)
        def measure(path,names):
            e=elf(path.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);out={}
            for n in names:
                b=an.function(sy[n]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];out[n]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
            return out
        r["scalar_stack"]=measure(provider,compare.EXPORTS);r["typed_stack"]=measure(linked,[EX])
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_watermark_boost_proposal_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,lib,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and rr==ROUTE.read_bytes()
        r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_watermark_boost_proposal_v1_stack.c",SRC,ROUTE)}
        r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["typed_comparison"],r["scalar_stack"],r["typed_stack"])
if __name__=="__main__":runmain()
