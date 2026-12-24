#!/usr/bin/env python3
"""Complete copied calendar fields; no live time."""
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
import linux_calendar_copied_route_v1_compare as compare
SRC=ROOT/"src/linux_calendar_copied_route_v1.hepta";PROVIDER=ROOT/"src/linux_math64_div_scalar_v1.hepta";FIX=ROOT/"tests/fixtures/linux_calendar_copied_route_v1";LOCK=ROOT/"compatibility/native-linux-calendar-copied-route-v1-source-lock.json"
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
        lock=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes())
        origins=[]
        for i,row in enumerate(lock["source_files"].values()):
            u=a.upstream_dir/row["local_name"];b=u.read_bytes()
            assert ident(b)=={k:row[k] for k in ("bytes","sha256")} and run("original-blob-"+str(i),["git","hash-object",u]).decode().strip()==row["git_blob"]
            origins.append(b)
        for n,row in lock["exact_excerpts"].items():
            b=(FIX/n).read_bytes();assert ident(b)==row and any(b in x for x in origins),n
        pbind=lock["existing_provider"];pb=PROVIDER.read_bytes();assert ident(pb)=={k:pbind[k] for k in ("bytes","sha256")} and run("provider-blob",["git","hash-object",PROVIDER]).decode().strip()==pbind["git_blob"]
        r["existing_provider_source"]=pbind;r["original_sources"]=lock["source_files"];r["original_excerpts"]=lock["exact_excerpts"]
        comp=a.compiler_dir.resolve(strict=True);q=disjoint.validate_compiler(comp);compiler=comp/"compiler-rebuilt-2";core=a.core_compiler.resolve(strict=True);raw=SRC.read_bytes();r["compiler"]=ident(compiler.read_bytes())
        def compile(n,src):
            two=[run(n+"-compiler-"+str(i),[compiler],input=src,env={"PATH":""}) for i in range(2)]
            assert two[0]==two[1] and all(cmds[n+"-compiler-"+str(i)]["stderr"]["bytes"]==0 for i in range(2));obj=o/(n+".o");obj.write_bytes(two[0]);return obj
        def graph(n,objs):
            d=o/n;d.mkdir();g=admit_and_link(core,d,objs,exported=compare.NAME,expected_object_sha256=[ident(x.read_bytes())["sha256"] for x in objs]);(d/"graph-private.json").write_text(json.dumps(g,indent=2));pre=g["prelink"]
            assert (pre["code"],pre["objects"],pre["records"],pre["relocations"],pre["object_capacity"])==(0,5,16,14,24)
            return Path(g["linked"]["path"]),{k:pre[k] for k in ("code","objects","records","relocations","object_capacity","profile","admitted_object_sha256","immutable_link_inputs","complete_readonly_input_unchanged","input_sha256","output_sha256","workspace_sha256")}
        provider=compile("provider",pb);assert ident(provider.read_bytes())["sha256"]==pbind["object_sha256"]
        deps={}
        for n,row in lock["old_objects"].items():
            p=ROOT/row["path"];b=p.read_bytes();assert ident(b)==row["source"] and run(n+"-blob",["git","hash-object",p]).decode().strip()==row["git_blob"]
            obj=compile(n,b);assert ident(obj.read_bytes())==row["object"];deps[n]=(p,b,obj)
        p=ROOT/"src/linux_calendar_day_values_v2.hepta";date2raw=p.read_bytes();date1raw=deps["calendar-day"][1]
        assert date2raw==date1raw.replace(b"native_linux_calendar_day_copied_value_v1",b"native_linux_calendar_day_copied_value_v2").replace(b"106751991167300",b"106751991192155").replace(b"18446637321718384316",b"18446637321718359460")
        date2=compile("date-v2",date2raw);caller=compile("route",raw)
        objs=[provider,deps["calendar-day"][2],deps["calendar-subday"][2],date2,caller]
        linked,r["typed_graph"]=graph("positive",objs);fs=compare.native(linked)
        r["typed_abi"]=[abi_records(x) for x in objs];r["source_objects"]={n:dict(source=ident(s),object=ident(p.read_bytes())) for n,s,p in (("provider",pb,provider),("caller",raw,caller),("date-v2",date2raw,date2),*[ (n,v[1],v[2]) for n,v in deps.items()])}
        r["old_provider_pins"]=lock["old_objects"]
        so=o/"original.so";run("lp64-compile",["gcc","-O2","-fPIC","-shared","-fsanitize=undefined","-fno-sanitize-recover=all","-Wall","-Wextra","-Werror",FIX/"oracle.c","-o",so]);r["lp64_original"]=ident(so.read_bytes())
        run("compare",[sys.executable,"-I","-S","-B",Path(compare.__file__),"--native",linked,"--original",so,"--output",o/"comparison.json","--corpus",o/"corpus.bin"]);r["comparison"]=json.loads((o/"comparison.json").read_bytes())
        ctrl=o/"gate-controls";ctrl.mkdir();_,gate,_=load_gate(ctrl,core);pr=provider.read_bytes();cr=caller.read_bytes();mut=bytearray(cr);mut[elf(cr)["sections"][".hia.abi"]["offset"]]^=1;r["gate_refusals"]={}
        parts=[x.read_bytes() for x in objs]
        for n,parts0,want in (("missing-subday",parts[:2]+parts[3:],10),("missing-date-v2",parts[:3]+parts[4:],10),("duplicate",[pr,*parts],9),("corrupt-abi",parts[:-1]+[bytes(mut)],5)):
            payload=bundle(parts0);code,ans,work=gate_call(gate,payload);assert code==want and ans==b"\xa5"*256
            for ext,z in (("bundle",payload),("answer",ans),("workspace",work)):(ctrl/(n+"."+ext)).write_bytes(z)
            r["gate_refusals"][n]=dict(code=code,output_untouched=True,bundle=ident(payload),answer=ident(ans),workspace=ident(work))
        muts={"wrong-subday-mapping":(b'three:u64 = const() {"value":3}',b'three:u64 = const() {"value":2}'),"wrong-day-selector":(b'one:u64 = const() {"value":1}',b'one:u64 = const() {"value":0}'),"wrong-field-bound":(b'eight:u64 = const() {"value":8}',b'eight:u64 = const() {"value":7}')}
        r["semantic_mutants"]={}
        def detect(n,fn,g,obj):
            for row in compare.cases():
                want=compare.model(*row);got=fn(*row)
                if got!=want:
                    assert fs(*row)==want
                    r["semantic_mutants"][n]=dict(status="DETECTED",typed_graph=g,mutant_object=ident(obj.read_bytes()),row=row,expected=want,observed=got);return
            raise AssertionError(n)
        for n,(old,new) in muts.items():
            assert old in raw;bad=compile(n,raw.replace(old,new,1));badlib,g=graph(n+"-graph",objs[:-1]+[bad]);detect(n,compare.native(badlib),g,bad)
        old=b'106751991192155';new=b'106751991167300'
        assert old in date2raw;bad=compile("wrong-date-domain",date2raw.replace(old,new));badlib,g=graph("wrong-date-domain-graph",objs[:3]+[bad,caller]);detect("accepted-old-positive-bound",compare.native(badlib),g,bad)
        old=b'yearbias:u64 = const() {"value":6313183731941900}';new=b'yearbias:u64 = const() {"value":6313183731941901}';assert date2raw.count(old)==1
        bad=compile("wrong-date-year",date2raw.replace(old,new));badlib,g=graph("wrong-date-year-graph",objs[:3]+[bad,caller]);detect("accepted-wrong-date-year",compare.native(badlib),g,bad)
        e=elf(linked.read_bytes());t=e["sections"][".text"];sy={n:z["value"] for n,z in e["symbols"].items()};ins=stack.decode(t["data"],t["address"],shutil.which("objdump"))
        def safe(x):return (x.operation,x.raw,x.operands) in {("div",bytes.fromhex("48f7f1"),"rcx"),("idiv",bytes.fromhex("48f7f9"),"rcx"),("cqo",bytes.fromhex("4899"),""),("movsxd",bytes.fromhex("4863c0"),"rax,eax"),("setl",bytes.fromhex("0f9cc0"),"al")}
        ext=[x for x in ins.values() if x.operation in {"div","idiv","cqo","movsxd","setl"}];assert ext and all(safe(x) for x in ext)
        assert not safe(stack.Instruction(0,bytes.fromhex("48f7f4"),"div","rsp"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48f731"),"div","QWORD PTR [rcx]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("48632424"),"movsxd","rsp,DWORD PTR [rsp]"))
        assert not safe(stack.Instruction(0,bytes.fromhex("0f9c01"),"setl","BYTE PTR [rcx]"))
        r["stack_decoder_extension"]=dict(encodings=["48f7f1 div rcx","48f7f9 idiv rcx","4899 cqo","4863c0 movsxd rax,eax","0f9cc0 setl al"],actual_occurrences=len(ext),negative_memory_sp_refused=True,shared_analyzer_unchanged=True)
        stack.ORDINARY=stack.ORDINARY|{"div","idiv","cqo","movsxd","setl"}
        an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],sy,-1,16384);r["stack"]={}
        for name in (compare.NAME,"native_linux_calendar_day_copied_value_v2","native_linux_calendar_subday_copied_value_v1"):
            b=an.function(sy[name]);bound=3*(b["bytes"]+8)+4096;assert b["return_sites"];r["stack"][name]=dict(raw=b["bytes"],conservative=bound,capacity=16384,strict_gate="PASS" if bound<=16384 else "HOLD",kernel_deployment_qualified=False)
        exe=o/"stack";run("stack-compile",["gcc","-O2","-std=gnu11","-Wall","-Wextra","-Werror","-pthread",ROOT/"tests/linux_calendar_copied_route_v1_stack.c","-o",exe,"-ldl"])
        r["actual_protected_thread"]=json.loads(run("stack-test",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,linked,o/"corpus.bin"]));assert r["actual_protected_thread"]==dict(status="PASS",actual_native_calls=r["comparison"]["actual_native_route_calls"],actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
        assert disjoint.validate_compiler(comp)==q and raw==SRC.read_bytes() and pb==PROVIDER.read_bytes();r["harnesses"]={x.relative_to(ROOT).as_posix():ident(x.read_bytes()) for x in (Path(__file__).resolve(),Path(compare.__file__),FIX/"oracle.c",ROOT/"tests/linux_calendar_copied_route_v1_stack.c",SRC,PROVIDER)};r["status"]="PASS"
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["comparison"],r["stack"])
if __name__=="__main__":main()
