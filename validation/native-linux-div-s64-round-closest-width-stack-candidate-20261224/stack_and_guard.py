#!/usr/bin/env python3
"""Exact ordinary value candidate typed linkage, bounded stack and actual user guard."""
import argparse,hashlib,json,os,shutil,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
from virtio_blk_legacy_support import elf
import check_disk_init_boot_stack as stack
import linux_ordinary_cross_dso_stack_v1_run as old
NAMES=("native_linux_div_s64_round_closest_width_flags_v1","native_linux_div_s64_round_closest_width_kernel_value_v1")
SHAS={"wide":"ad4cf63b8d9a345449651b9f1c1d15796bd653480d2cf8c9bd27d23105c30f33","overflow":"62eac867a34d259ab327aa68ca88ff11fe9d3230a5dcfd396af7c6e6c28b42b2","normalize":"7c659d818ea188a1ccca8e0d91d5c4c6e8d1deacec549b2afe13dc156a4ced0f","math64":"2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f","candidate":"3d962aa4d5c3b46849495e6f0591076d2ef0e29f2bddc18f4adb667193e44c9f"}
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(__doc__)
    for n in ("original-math-pack","alternate-math-pack","compiler","corpus","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();assert not o.exists() and not o.is_relative_to(ROOT)
    assert ident(a.compiler.read_bytes())["sha256"]=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
    source=(HERE/"candidate.hepta").read_bytes();assert blob(source)=="19d44e5ab92a905c6fb02158352ba3004d3ac628"
    receipt=json.loads((HERE/"receipt.json").read_bytes());corpus=a.corpus.read_bytes();assert ident(corpus)==receipt["caller_corpus"] and len(corpus)==8642*40
    comps={"wide":a.original_math_pack/"objects/86.o","overflow":a.original_math_pack/"objects/19.o","normalize":a.alternate_math_pack/"21.o","math64":a.original_math_pack/"objects/29.o"}
    for n,path in comps.items():assert ident(path.read_bytes())["sha256"]==SHAS[n]
    comp=a.compiler.resolve();b=subprocess.check_output([comp],input=source,env={"PATH":""});assert ident(b)["sha256"]==SHAS["candidate"] and b==subprocess.check_output([comp],input=source,env={"PATH":""})
    enc=dict(old.ENC);enc["setg"]=(bytes.fromhex("0f9fc0"),"al");enc["sar"]=(bytes.fromhex("48d3f8"),"rax,cl")
    def safe(x):return x.operation in enc and (x.raw,x.operands)==enc[x.operation]
    assert not safe(stack.Instruction(0,bytes.fromhex("48d3fc"),"sar","rsp,cl")) and not safe(stack.Instruction(0,bytes.fromhex("48d338"),"sar","QWORD PTR [rax],cl"))
    assert not safe(stack.Instruction(0,bytes.fromhex("0f9f01"),"setg","BYTE PTR [rcx]"))
    stack.ORDINARY|=set(enc)
    s=os.statvfs(o.parent);assert s.f_bavail*s.f_frsize>5*(1<<30)+16*(1<<20) and s.f_favail>71000
    o.mkdir();(o/"candidate.o").write_bytes(b);(o/"corpus.bin").write_bytes(corpus)
    cs=[path.resolve() for path in comps.values()]+[o/"candidate.o"]
    report=dict(status="FAIL",whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False,production_changed=False,source=ident(source),source_blob=blob(source),object_shas=SHAS,corpus=ident(corpus),decoder=ident(Path(stack.__file__).read_bytes()),sides={},commands={})
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=o,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=90);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        report["commands"][n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,(n,z.stderr);return z.stdout
    try:
        ab=o/"candidate.abi";run("abi",["objcopy","--dump-section",".hia.abi="+str(ab),o/"candidate.o",o/"abi-copy.o"])
        ar=ab.read_bytes();assert ar[:8]==b"HIALVW01";ver,n,step=struct.unpack_from("<QQQ",ar,8);assert ver==1 and n==6 and step==320
        records=[]
        for i in range(n):
            off=32+i*step;kind,nlen,argc,ret,effects=struct.unpack_from("<5Q",ar,off);records.append(dict(kind=kind,name=ar[off+168:off+168+nlen].decode(),params=list(struct.unpack_from("<"+"Q"*argc,ar,off+40)),result=ret,effects=effects))
        assert {q["name"] for q in records if q["kind"]==2}==set(NAMES)
        assert all(q["params"]==[1,1,1] and q["result"]==1 and q["effects"]==8 for q in records if q["kind"]==2)
        report["typed_records"]=records
        for side,seq in (("forward",cs),("reverse",cs[::-1])):
            stage=o/side;stage.mkdir();lib=stage/"provider.so";run(side+"-link",["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",lib,*seq])
            e=elf(lib.read_bytes());t=e["sections"][".text"];ins=stack.decode(t["data"],t["address"],shutil.which("objdump"));symbols={n:e["symbols"][n]["value"] for n in NAMES};rows={}
            for n,address in symbols.items():
                an=stack.Analyzer(ins,[(t["address"],t["address"]+t["size"])],symbols,-1,16384);q=an.function(address);assert q["return_sites"]>0 and all(safe(ins[a]) for a in an.decoded_reachable if ins[a].operation in enc)
                assert not any(ins[a].operation in old.FORBIDDEN for a in an.decoded_reachable)
                bound=3*(q["bytes"]+8)+4096;assert bound<=16384;rows[n]=dict(raw=q["bytes"],conservative=bound,capacity=16384,reachable_instructions=len(an.decoded_reachable))
            exe=stage/"consumer";run(side+"-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source",HERE/"guard.c","-L.","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:provider.so","-o",exe],cwd=stage)
            sy=run(side+"-symbols",["readelf","-W","--dyn-syms",exe]);assert {f[-1] for l in sy.decode().splitlines() if len(f:=l.split())>=8 and f[-2]=="UND" and f[-1].startswith("native_linux_")}==set(NAMES)
            z=json.loads(run(side+"-guard",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"corpus.bin"],cwd=stage));assert z==dict(calls=17284,mismatches=0,stack_bytes=16384,caller_reserve_verified=4096,guard_faults=2,read_only_corpus=True)
            report["sides"][side]=dict(library=ident(lib.read_bytes()),consumer=ident(exe.read_bytes()),bounds=rows,observed=z)
        assert report["sides"]["forward"]["bounds"]==report["sides"]["reverse"]["bounds"]
        bad=bytearray(corpus);v=struct.unpack_from("<Q",bad,32)[0];struct.pack_into("<Q",bad,32,v^1);(o/"wrong-corpus.bin").write_bytes(bad)
        z=json.loads(run("wrong-expected",["sh","-c",'ulimit -c 0; exec "$@"',"guard",o/"forward/consumer",o/"wrong-corpus.bin"],cwd=o/"forward",expected=1));assert z["mismatches"]==1 and z["calls"]==17284
        report.update(status="PASS",actual_native_calls=34568,wrong_expected_observed=z,old_conservative_rule="3*(raw+8)+4096",shared_decoder_unchanged=True)
    finally:(o/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report[k] for k in ("status","actual_native_calls","sides")}))
if __name__=="__main__":main()
