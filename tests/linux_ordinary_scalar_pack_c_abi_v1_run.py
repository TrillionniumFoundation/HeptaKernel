#!/usr/bin/env python3
"""Real direct-linked C ABI consumer for all ordinary pack scalar exports."""
import argparse,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"tools"))
import generate_ordinary_scalar_pack_c_abi as gen
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
HEADER=ROOT/"compatibility/ordinary_scalar_pack_v5.h"
CONSUMER=ROOT/"tests/linux_ordinary_scalar_pack_c_abi_v1.c"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("pack-proof","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();proof=a.pack_proof.resolve(strict=True);assert a.output==o and not o.is_relative_to(ROOT) and not o.exists()
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",actual_kernel_caller_qualified=False);cmds={};r["commands"]=cmds
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=ROOT,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    try:
        assert HEADER.read_bytes()==gen.header();rows=gen.names();names={n for n,_ in rows};r["header"]=ident(HEADER.read_bytes());r["typed_lock"]=ident(gen.LOCK.read_bytes())
        dispatch=gen.dispatch();(o/"direct_invoke.inc").write_bytes(dispatch);r["dispatch"]=ident(dispatch)
        pack=json.loads(PACK.read_bytes());r["clean_replay_lock"]=ident(PACK.read_bytes());artifacts={d["path"]:d for d in pack["artifacts"]}
        def checked(k):
            p=proof/k;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(proof)
            b=p.read_bytes();assert ident(b)=={f:artifacts[k][f] for f in ("bytes","sha256")};return b
        corpus=checked("corpus.bin");assert len(corpus)==4991*64;(o/"corpus.bin").write_bytes(corpus)
        r["corpus"]=ident(corpus)
        def libbytes(prefix):
            k=[x for x in artifacts if x.startswith(prefix+"/linked/") and x.endswith(".so")];assert len(k)==1;return checked(k[0])
        def dyn_names(data,defined):
            n=set()
            for line in data.decode().splitlines():
                f=line.split()
                if len(f)>=8 and f[-1].startswith("native_linux_") and (f[-2]!="UND")==defined:n.add(f[-1])
            return n
        r["positive"]={};bins=[]
        for n in ("forward","reverse"):
            stage=o/n;stage.mkdir();lib=stage/"ordinary_scalar_pack.so";lib.write_bytes(libbytes(n))
            sy=run(n+"-lib-dynsym",["readelf","-W","--dyn-syms",lib]);assert dyn_names(sy,True)==names
            exe=stage/"consumer";run(n+"-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,CONSUMER,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_pack.so","-o",exe],cwd=stage)
            dyn=run(n+"-dynamic",["readelf","-Wd",exe]).decode();assert "Shared library: [ordinary_scalar_pack.so]" in dyn and "Library runpath: [$ORIGIN]" in dyn
            assert str(stage) not in dyn
            undef=run(n+"-consumer-dynsym",["readelf","-W","--dyn-syms",exe]);assert dyn_names(undef,False)==names
            reloc=run(n+"-relocations",["readelf","-Wr",exe]);assert sum(1 for line in reloc.decode().splitlines() if "R_X86_64_JUMP_SLOT" in line and "native_linux_" in line)==124
            z=json.loads(run(n+"-execute",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"corpus.bin"],cwd=stage));assert z==dict(status="PASS",mismatches=0,actual_native_calls=4991,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True)
            b=exe.read_bytes();bins.append(b)
            r["positive"][n]=dict(library=ident(lib.read_bytes()),consumer=ident(b),defined_exports=len(names),actual_undefined_exports=len(names),actual_jump_slot_relocations=124,relative_runtime_library="ordinary_scalar_pack.so",runtime_search="$ORIGIN",observed=z)
        r["same_consumer_bytes_both_link_orders"]=bins[0]==bins[1]
        r["canonical_diagnostic_path_prefixes"]=["heptakernel-source","heptakernel-generated"]
        assert bins[0]==bins[1] and str(ROOT).encode() not in bins[0] and str(o).encode() not in bins[0]
        stage=o/"wrong-provider";stage.mkdir();lib=stage/"ordinary_scalar_pack.so";lib.write_bytes(libbytes("wrong-fls64-provider-graph"));exe=stage/"consumer";exe.write_bytes(bins[0]);exe.chmod(0o755)
        z=json.loads(run("wrong-provider",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"corpus.bin"],cwd=stage,expected=1));assert z["mismatches"]>0 and z["actual_native_calls"]==4991;r["wrong_provider"]=dict(library=ident(lib.read_bytes()),observed=z)
        bad=bytearray(corpus);bad[56]^=1;(o/"altered-corpus.bin").write_bytes(bad)
        z=json.loads(run("altered-corpus",["sh","-c",'ulimit -c 0; exec "$@"',"guard",o/"forward/consumer",o/"altered-corpus.bin"],cwd=o/"forward",expected=1));assert z["mismatches"]==1 and z["actual_native_calls"]==4991;r["altered_corpus"]=dict(identity=ident(bad),observed=z)
        p=o/"invalid-caller.c";p.write_text('#include "ordinary_scalar_pack_v5.h"\nint main(void){return native_linux_bitrev16_value_v1();}\n')
        run("invalid-arity-compile",["gcc","-std=c11","-Wall","-Wextra","-Werror","-I",ROOT/"compatibility",p,"-o",o/"invalid-caller"],expected=1)
        assert b"too few arguments" in (o/"invalid-arity-compile.stderr").read_bytes() and not (o/"invalid-caller").exists()
        assert HEADER.read_bytes()==gen.header() and checked("corpus.bin")==corpus
        r.update(status="PASS_DIRECT_C_ABI_ORDINARY_PACK",typed_exports=124,ordinary_graph_rebuilt_in_this_run=False,actual_original_corpus_rows_per_positive=4991,invalid_arity_compile_rejected=True,harnesses={p.relative_to(ROOT).as_posix():ident(p.read_bytes()) for p in (Path(__file__).resolve(),CONSUMER,Path(gen.__file__))})
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["positive"],"wrong",r["wrong_provider"]["observed"]["mismatches"],r["altered_corpus"]["observed"]["mismatches"],"same binaries",r["same_consumer_bytes_both_link_orders"])
if __name__=="__main__":main()
