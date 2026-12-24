#!/usr/bin/env python3
"""Original copied VM statistic threshold math, existing native fls32."""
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
import linux_vmstat_threshold_proposal_v1_compare as compare
SRC=ROOT/"src/linux_vmstat_threshold_proposal_v1.hepta";PROVIDER=ROOT/"src/linux_bit_scan_v1.hepta";FIX=ROOT/"tests/fixtures/linux_vmstat_threshold_proposal_v1";LOCK=ROOT/"compatibility/native-linux-vmstat-threshold-proposal-v1-source-lock.json"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def text(b):return elf(b)["sections"][".text"]["data"]
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("core-compiler","compiler-dir","upstream-dir","output"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert a.output==o and not o.is_relative_to(ROOT);o.mkdir()
    r=dict(status="FAIL",full_linux_acceptance="HOLD",production_changed=False,live_cpu_zone_stats_or_configuration_access=False);cmds={};r["commands"]=cmds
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
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NORMAL,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,2,8,2,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);caller=compile("route",raw);linked,r["typed_graph"]=graph("positive",[provider,caller]);fs=compare.native(linked);r["typed_abi"]=[abi_records(provider),abi_records(caller)];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller))}
        e=elf(linked.read_bytes());t=e["sections"][".text"];base=C.cast(fs[0],C.c_void_p).value-e["symbols"][compare.NORMAL]["value"];assert C.string_at(base+t["address"],t["size"])==t["data"]
        separate=o/"provider.so";run("provider-link",["ld","-shared","-z","noexecstack","--no-undefined","-o",separate,provider]);assert text(separate.read_bytes())==text(provider.read_bytes())
        original=o/"original.so";flags=["-shared","-fPIC","-O2","-Wall","-Wextra","-Werror","-fsanitize=undefined","-fno-sanitize-recover=undefined"];run("original-compile",["gcc",*flags,FIX/"oracle.c","-o",original]);r["original_c"]=dict(flags=flags,library=ident(original.read_bytes()))
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--provider",separate,"--original",original,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes());cs=compare.oracle(original)
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        for n,parts,want in (("missing-provider",[cr],10),("duplicate",[pr,pr,cr],9),("corrupt-abi",[pr,bytes(mut)],5)):
            payload=bundle(parts);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-memory-shift":(b'c15:u64 = const() {"value":15}',b'c15:u64 = const() {"value":14}'),"wrong-normal-factor":(b'c2:u64 = const() {"value":2}',b'c2:u64 = const() {"value":1}'),"wrong-normal-plus":(b"int.add.wrap(mem_log,c1)",b"int.sub.wrap(mem_log,c1)"),"wrong-normal-cap":(b"compare.le(threshold,c125)",b"compare.ge(threshold,c125)"),"wrong-pressure-diff":(b"int.sub.wrap(lowmark,minmark)",b"int.sub.wrap(minmark,lowmark)"),"wrong-signed-pressure":(b"compare.ge(q,sign)",b"compare.lt(q,sign)"),"wrong-divider":(b"compare.ge(next,sd)",b"compare.gt(next,sd)"),"wrong-pressure-floor":(b"bool.or(neg,small)",b"bool.and(neg,small)"),"wrong-zero-domain":(b"compare.ne(cpus,z)",b"compare.eq(cpus,z)")}
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for mode,row in compare.cases():
                valid,want=compare.model(mode,row);got=fn[mode](*row)
                if got!=want:
                    assert fs[mode](*row)==want and (not valid or cs[mode](*row)==want);r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),mode=mode,row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(old,new) in muts.items():
            assert raw.count(old)>=1;bad=compile(n,raw.replace(old,new,1));badlib,g=graph(n+"-graph",[provider,bad]);detect(n,compare.native(badlib),g,bad)
        old=b'initial_index:u64 = const() {"value":1}';new=b'initial_index:u64 = const() {"value":2}';assert pb.count(old)>=1;bad=compile("wrong-fls-provider",pb.replace(old,new,1));badlib,g=graph("wrong-provider-graph",[bad,caller]);detect("accepted-wrong-fls-provider",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};an=stack.Analyzer(stack.decode(t["data"],t["address"],shutil.which("objdump")),[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NORMAL,compare.PRESSURE):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"] and bound<=16384;r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_vmstat_threshold_proposal_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_vmstat_threshold_proposal_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
