#!/usr/bin/env python3
"""Independent ordinary external DSO split with exact canonical provider identity."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import generate_ordinary_scalar_pack_c_abi as gen
import hia_view_prelink32 as gate32
from hia_link_views_support import abi_records,bundle
LOCK=ROOT/"compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json"
PACK=ROOT/"compatibility/native-linux-ordinary-clean-remote-replay-v1-lock.json"
CONSUMER=ROOT/"tests/linux_ordinary_cross_dso_convergence_v1.c";HEADER=ROOT/"compatibility/ordinary_scalar_pack_v5.h"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("pack-proof","math-pack","math-closure-receipt","math-source-root","external-fls-source","core-compiler","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();proof=a.pack_proof.resolve(strict=True);math=a.math_pack.resolve(strict=True);assert a.output==o and not o.is_relative_to(ROOT) and not o.exists()
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",new_typed_gate_admission_claimed=False,actual_kernel_caller_qualified=False);cmds={};r["commands"]=cmds
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(n,args,cwd=ROOT,expected=0):
        z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=120);(o/(n+".stdout")).write_bytes(z.stdout);(o/(n+".stderr")).write_bytes(z.stderr)
        cmds[n]=dict(exit=z.returncode,stdout=ident(z.stdout),stderr=ident(z.stderr));assert z.returncode==expected,n;return z.stdout
    def dyn_names(data,defined):
        return {f[-1] for line in data.decode().splitlines() if len(f:=line.split())>=8 and f[-1].startswith("native_linux_") and (f[-2]!="UND")==defined}
    try:
        l=json.loads(LOCK.read_bytes());r["source_lock"]=ident(LOCK.read_bytes());assert ident(PACK.read_bytes())==l["clean_replay_lock"] and ident(gen.LOCK.read_bytes())==l["ordinary_pack_lock"] and HEADER.read_bytes()==gen.header()
        cb=(math/"catalog.json").read_bytes();rb=a.math_closure_receipt.read_bytes()
        for b,d in ((cb,l["math_catalog"]),(rb,l["math_closure_receipt"])):
            assert ident(b)=={k:d[k] for k in ("bytes","sha256")} and blob(b)==d["git_blob"]
        catalog=json.loads(cb);closure=json.loads(rb);assert len(catalog["exports"])==221 and len(closure["sources"])==92
        mathlib=(math/"ordinary_math_v15.so").read_bytes();assert ident(mathlib)==l["math_library"]
        pack=json.loads(PACK.read_bytes());artifacts={d["path"]:d for d in pack["artifacts"]}
        def checked(k):
            p=proof/k;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(proof)
            b=p.read_bytes();assert ident(b)=={f:artifacts[k][f] for f in ("bytes","sha256")};return b
        # Recheck the complete original proof identity, not just the 26-object subset.
        for name in artifacts:checked(name)
        entry=json.loads((proof/"entry-receipt.json").read_bytes());assert all(entry[k]==v for k,v in pack["expected"].items())
        r["original_complete_gate32"]=entry
        mathobjs={}
        for d in l["math_objects"]:
            p=math/"objects"/d["file"];b=p.read_bytes();assert ident(b)==d["object"]
            s=closure["sources"][d["source"]];assert s["blob"]==d["source_blob"] and s["sha256"]==d["source_sha256"] and s["object_sha256"]==d["object"]["sha256"] and s["exports"]==d["exports"]
            mathobjs[d["file"]]=p
        assert len(mathobjs)==92
        shared={};exclusive={};all_names=set();common=set();local=set();r["exact_shared_actual"]=[]
        for category,target in (("exact_shared",shared),("exclusive",exclusive)):
            for d in l[category]:
                name=d["module"];b=checked(name+".o");assert ident(b)==d["object"];target[name]=b
                source=(ROOT/d["source"]["path"]).read_bytes();assert ident(source)=={k:d["source"][k] for k in ("bytes","sha256")} and blob(source)==d["source"]["git_blob"]
                records=abi_records(proof/(name+".o"));exports={x["name"]:x for x in records if x["kind"]==2};assert set(exports)==set(d["exports"])
                assert not all_names&set(exports);all_names.update(exports)
                if category=="exact_shared":
                    p=mathobjs[d["math_object_file"]];assert p.read_bytes()==b
                    s=closure["sources"][d["math_source"]];assert s["blob"]==d["source"]["git_blob"] and s["sha256"]==d["source"]["sha256"] and s["object_sha256"]==d["object"]["sha256"]
                    assert abi_records(p)==records
                    source_path=a.external_fls_source if d["math_source"].startswith("external/pr434/") else a.math_source_root/d["math_source"]
                    actual_math_source=source_path.read_bytes();assert source==actual_math_source and blob(actual_math_source)==s["blob"] and ident(actual_math_source)["sha256"]==s["sha256"]
                    for n,x in d["exports"].items():
                        y=catalog["exports"][n];assert y["source_blob"]==s["blob"] and y["object_sha256"]==d["object"]["sha256"] and y["hia_arguments"]==x["params"] and y["hia_result"]==x["result"] and y["effects"]==(["trap"] if x["effects"]==8 else [])
                    common.update(exports);r["exact_shared_actual"].append(dict(module=name,source=d["source"],object=ident(b),actual_object_bytes_equal=True,actual_source_bytes_equal=True,actual_abi_equal=True,exports=len(exports)))
                else:
                    assert not set(exports)&set(catalog["exports"]);local.update(exports)
        assert len(shared)==6 and len(exclusive)==26 and len(common)==33 and len(local)==91 and len(all_names)==124 and not common&local
        edges=l["remaining_typed_import_edges"];external={n for n,d in edges.items() if d["provider"]=="math_dso"};assert len(external)==8 and sum(edges[n]["calls"] for n in external)==22
        # The original typed gate still rejects the subset alone.
        gdir=o/"gate32-negative";gdir.mkdir();_,g,_=gate32.load_gate(gdir,a.core_compiler.resolve(strict=True))
        payload=bundle(list(exclusive.values()));code,answer,work=gate32.gate_call(g,payload);assert code==10 and answer==b"\xa5"*320
        for n,b in (("bundle",payload),("answer",answer),("workspace",work)):(gdir/(n+".bin")).write_bytes(b)
        r["actual_original_gate32_subset_refusal"]=dict(code=code,untouched_output=True,bundle=ident(payload),answer=ident(answer),workspace=ident(work))
        objs=o/"extension-objects";objs.mkdir()
        for n,b in exclusive.items():(objs/(n+".o")).write_bytes(b)
        dispatch=gen.dispatch();(o/"direct_invoke.inc").write_bytes(dispatch);corpus=checked("corpus.bin");(o/"corpus.bin").write_bytes(corpus)
        r["positive"]={};bins=[]
        for side,order in (("forward",list(exclusive)),("reverse",list(reversed(exclusive)))):
            stage=o/side;stage.mkdir();lib=stage/"ordinary_math_v15.so";lib.write_bytes(mathlib)
            ext=stage/"ordinary_scalar_extension_v1.so"
            run(side+"-extension-link",["ld","-shared","-Bsymbolic","-z","defs","-z","now","-rpath","$ORIGIN","-o",ext,*[objs/(n+".o") for n in order],"-L.","-l:ordinary_math_v15.so"],cwd=stage)
            sy=run(side+"-extension-symbols",["readelf","-W","--dyn-syms",ext]);assert dyn_names(sy,True)==local and dyn_names(sy,False)==external
            dyn=run(side+"-extension-deps",["readelf","-Wd",ext]).decode();assert dyn.count("(NEEDED)")==1 and "Shared library: [ordinary_math_v15.so]" in dyn and "Library runpath: [$ORIGIN]" in dyn
            sy=run(side+"-math-symbols",["readelf","-W","--dyn-syms",lib]);assert dyn_names(sy,True)==set(catalog["exports"])
            reloc=run(side+"-extension-relocations",["readelf","-Wr",ext]);assert sum(1 for line in reloc.decode().splitlines() if "R_X86_64_JUMP_SLOT" in line and "native_linux_" in line)==8
            exe=stage/"consumer";run(side+"-consumer-compile",["gcc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-pthread","-fPIE","-pie","-ffile-prefix-map="+str(ROOT)+"=heptakernel-source","-ffile-prefix-map="+str(o)+"=heptakernel-generated","-I",ROOT/"compatibility","-I",o,CONSUMER,"-L.","-Wl,--no-as-needed","-Wl,-z,now","-Wl,-z,relro","-Wl,-rpath,$ORIGIN","-l:ordinary_scalar_extension_v1.so","-l:ordinary_math_v15.so","-o",exe],cwd=stage)
            sy=run(side+"-consumer-symbols",["readelf","-W","--dyn-syms",exe]);assert dyn_names(sy,False)==all_names
            dyn=run(side+"-consumer-deps",["readelf","-Wd",exe]).decode();assert "Shared library: [ordinary_scalar_extension_v1.so]" in dyn and "Shared library: [ordinary_math_v15.so]" in dyn and "Library runpath: [$ORIGIN]" in dyn
            reloc=run(side+"-consumer-relocations",["readelf","-Wr",exe]);assert sum(1 for line in reloc.decode().splitlines() if "R_X86_64_JUMP_SLOT" in line and "native_linux_" in line)==124
            z=json.loads(run(side+"-execute",["sh","-c",'ulimit -c 0; exec "$@"',"guard",exe,o/"corpus.bin"],cwd=stage));assert z==dict(status="PASS",mismatches=0,actual_native_calls=4991,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True,math_provider_loaded=1,extension_loaded=1,old_full_pack_loaded=0)
            b=exe.read_bytes();bins.append(b);r["positive"][side]=dict(extension=ident(ext.read_bytes()),math_library=ident(lib.read_bytes()),consumer=ident(b),extension_exports=91,external_dynamic_symbols=8,external_typed_call_sites=22,consumer_imports=124,observed=z)
        assert bins[0]==bins[1];r["consumer_bytes_identical"]=True
        # Real missing dependency: deliberately stage neither a second provider nor
        # any substitute. The loader must refuse before the consumer can run.
        missing=o/"missing-math";missing.mkdir()
        for fn in ("consumer","ordinary_scalar_extension_v1.so"):
            p=missing/fn;p.write_bytes((o/"forward"/fn).read_bytes());p.chmod(0o755)
        run("missing-provider",[missing/"consumer",o/"corpus.bin"],cwd=missing,expected=127)
        assert b"ordinary_math_v15.so" in (o/"missing-provider.stderr").read_bytes() and not (o/"missing-provider.stdout").read_bytes()
        # The known same-ABI wrong FLS provider is intentionally substituted
        # only in a fully isolated negative 92-object math DSO.
        bad=o/"wrong-math";bad.mkdir()
        badobj=bad/"wrong-fls.o";badobj.write_bytes(checked("wrong-canonical-fls64.o"))
        goodrow=next(d for d in l["exact_shared"] if d["module"]=="linux_bit_scan_v1");good=mathobjs[goodrow["math_object_file"]]
        assert abi_records(good)==abi_records(badobj) and good.read_bytes()!=badobj.read_bytes()
        wrong=bad/"ordinary_math_v15.so"
        run("wrong-math-link",["ld","-shared","-Bsymbolic","-z","defs","-o",wrong,*[badobj if n==goodrow["math_object_file"] else p for n,p in mathobjs.items()]],cwd=bad)
        sy=run("wrong-math-symbols",["readelf","-W","--dyn-syms",wrong]);assert dyn_names(sy,True)==set(catalog["exports"])
        for fn in ("ordinary_scalar_extension_v1.so","consumer"):
            p=bad/fn;p.write_bytes((o/"forward"/fn).read_bytes());p.chmod(0o755)
        z=json.loads(run("wrong-provider",["sh","-c",'ulimit -c 0; exec "$@"',"guard",bad/"consumer",o/"corpus.bin"],cwd=bad,expected=1));assert z["mismatches"]>0 and z["actual_native_calls"]==4991 and z["math_provider_loaded"]==z["extension_loaded"]==1 and z["old_full_pack_loaded"]==0
        r["wrong_provider"]=dict(library=ident(wrong.read_bytes()),same_221_export_names=True,substituted_original_object=ident(good.read_bytes()),mutant_object=ident(badobj.read_bytes()),same_typed_abi=True,observed=z)
        assert (math/"ordinary_math_v15.so").read_bytes()==mathlib and checked("corpus.bin")==corpus
        r.update(status="PASS_ORDINARY_EXTERNAL_DSO_CONVERGENCE",complete_original_pack_retained=True,math_pack_retained=True,exact_shared_modules=6,exact_shared_exports=33,extension_modules=26,extension_exports=91,math_provider_exports=221,union_exports=312,original_typed_gate_acceptance_unchanged=True,harnesses={p.relative_to(ROOT).as_posix():ident(p.read_bytes()) for p in (Path(__file__).resolve(),CONSUMER)})
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],r["positive"],"wrong provider mismatches",r["wrong_provider"]["observed"]["mismatches"])
if __name__=="__main__":main()
