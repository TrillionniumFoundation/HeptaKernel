#!/usr/bin/env python3
"""Independently relink thirty-two replacement math objects and replay exact 290 caller under original guard."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OLDLOCK=ROOT/"compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json"
OLDHOLD=ROOT/"docs/evidence/native-linux-ordinary-combined-scalar-c-abi-v1-HOLD-20261224.json"
MATH_BUILD_BLOB="4674d3f3eb0b8a7683dbbcc83771ac5ce245d506"
MATH_STATIC_BLOB="6625849474514a6cecd91a349fc4eff075b6caec"
MATH_ALT_COMMIT="640425427c7654bc58d520d16311b21045bce585"
ALT_FORWARD="cf7f740db55b7754e7f133c164d71c5c68675738a51c9ced76d6f6ed3b4fde13"
ALT_REVERSE="a3d4fd2d7329d50c126a9c8f6ab77b1e93bc21b2b45ca5c538cc75db69ad75d8"
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def main():
    assert __debug__
    p=argparse.ArgumentParser(description=__doc__)
    for opt in ("previous-hold-output","original-math-pack","alternate-math-pack","alternate-static-receipt","original-closure","output"):p.add_argument("--"+opt,type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();old=a.previous_hold_output.resolve(strict=True);math=a.alternate_math_pack.resolve(strict=True);original=a.original_math_pack.resolve(strict=True)
    assert a.output==o and not o.exists() and not o.is_relative_to(ROOT)
    l=json.loads(OLDLOCK.read_bytes());hold=json.loads(OLDHOLD.read_bytes());prior=json.loads((old/"report.json").read_bytes())
    assert hold["status"]==prior["status"]=="HOLD_ORDINARY_COMBINED_SCALAR_16K" and hold["positive"]==prior["positive"]
    assert prior["original_16k_failure_orders"]==2
    oldcat=(original/"catalog.json").read_bytes();assert ident(oldcat)=={k:l["math_catalog"][k] for k in ("bytes","sha256")}
    cb=(math/"catalog.json").read_bytes();assert ident(cb)["sha256"]=="b8b7c8b4090f697b48c80b13f502f615f8d14b088fcdddd844fee93ded985ca9"
    rb=(math/"receipt.json").read_bytes();assert blob(rb)==MATH_BUILD_BLOB;build=json.loads(rb)
    sb=a.alternate_static_receipt.read_bytes();assert blob(sb)==MATH_STATIC_BLOB;static=json.loads(sb)
    assert build["exports"]==221 and build["old_exact_reuse"]==60 and len(build["replacements"])==32 and build["source_graph_original_unchanged"] is True
    assert build["old_pack_sha256"]==l["math_library"]["sha256"] and build["catalog_sha256"]==ident(cb)["sha256"]
    ac=json.loads(cb);oc=json.loads(oldcat);assert set(ac["exports"])==set(oc["exports"])
    changes=[]
    for n,x in ac["exports"].items():
        y=oc["exports"][n];assert all(x[k]==y[k] for k in ("hia_arguments","hia_result","effects","c_declaration")),n
        if x["object_sha256"]!=y["object_sha256"]:changes.append(n)
    assert {oc["exports"][n]["object_sha256"] for n in changes}=={d["old_object_sha256"] for d in build["replacements"]}
    assert {ac["exports"][n]["object_sha256"] for n in changes}=={d["candidate_obj_sha256"] for d in build["replacements"]}
    for d in l["exact_shared"]:
        for n in d["exports"]:assert ac["exports"][n]==oc["exports"][n]
    objs=[p for p in math.glob("*.o") if p.is_file()];assert {ident(p.read_bytes())["sha256"] for p in objs}=={d["candidate_obj_sha256"] for d in build["replacements"]}
    candidate={"forward":(math/"ordinary_math_v15.so").read_bytes(),"reverse":(math/"reverse.so").read_bytes()}
    assert ident(candidate["forward"])["sha256"]==ALT_FORWARD==build["library_sha256"] and ident(candidate["reverse"])["sha256"]==ALT_REVERSE==build["reverse_sha256"]
    closure=a.original_closure.resolve(strict=True)
    cr=(closure/"receipt.json").read_bytes();pr=(closure/"paths.txt").read_bytes()
    assert blob(cr)=="61849f43657bfaab738e8995b6a48b46ba0611f7" and blob(pr)=="dc8846b97fc65dd3348f7cb8098e4d1a9e3046f8"
    cc=json.loads(cr);paths=pr.decode().splitlines()+["external/pr434/src/linux_bit_scan_v1.hepta"];assert len(paths)==92
    rep={d["old_path"]:d for d in build["replacements"]};relinked=[];reused=[]
    for i,p in enumerate(paths):
        q=original/"objects"/f"{i:02d}.o";oldsha=ident(q.read_bytes())["sha256"]
        assert oldsha==cc["sources"][p]["object_sha256"]
        if p in rep:
            assert oldsha==rep[p]["old_object_sha256"]
            q=math/f"{i:02d}.o";assert ident(q.read_bytes())["sha256"]==rep[p]["candidate_obj_sha256"]
        else:reused.append(oldsha)
        relinked.append(q)
    assert len(reused)==60 and hashlib.sha256(json.dumps(reused).encode()).hexdigest()==build["old_object_sha_list_digest"]
    for d in l["exact_shared"]:
        assert d["math_source"] not in rep
        i=paths.index(d["math_source"]);assert ident(relinked[i].read_bytes())==d["object"]
    assert len(changes)==78
    oldmath=(original/"ordinary_math_v15.so").read_bytes();assert ident(oldmath)==l["math_library"]
    corpus=(old/"combined-corpus.bin").read_bytes();assert ident(corpus)==prior["corpus"]["identity"]
    st=os.statvfs(o.parent);assert st.f_bavail*st.f_frsize>5*(1<<30)+16*(1<<20) and st.f_favail>71000
    scalar={n for n,x in ac["exports"].items() if x["effects"] in ([],["trap"]) and not any(t in ("readbuf","mutbuf") for t in x["hia_arguments"])}
    assert len(scalar)==199 and all(3*(static["actual_exports"][n]["conservative_call_stack_bytes"]+8)+4096<=16384 for n in scalar)
    o.mkdir();r=dict(status="FAIL",production_changed=False,whole_linux_acceptance="HOLD",old_historical_provider_retained=True,original_acceptance_gate_not_relaxed=True,math_static_receipt=dict(git_blob=blob(sb),**ident(sb)),math_build_receipt=dict(git_blob=blob(rb),remote_commit=MATH_ALT_COMMIT,**ident(rb)),math_alternate_catalog=ident(cb),all_221_typed_abi_declarations_equal=True,exact_33_shared_provider_declarations_equal=True,changed_symbol_count=len(changes),changed_objects=build["replacements"],math_alternate_static_max=static["maximum_conservative_call_stack_bytes"],original_margin_formula="3*(raw+8)+4096",pinned_math_scalar_arithmetic_within=199,whole_math_max_from_including_buffer_worst=static["worst_export"],old_policy_margin_from_new_math_internal_bound=3*(static["maximum_conservative_call_stack_bytes"]+8)+4096,whole_math_including_buffers_conservative_gate="HOLD",full_290_conservative_gate="PENDING_INDEPENDENT_REPROOF",corpus=ident(corpus),positive={},historical_controls={})
    env={k:v for k,v in os.environ.items() if not k.startswith("LD_")};env["LC_ALL"]="C"
    def run(name,source_side,mathlib):
        stage=o/name;stage.mkdir()
        for fn in ("consumer","ordinary_scalar_extension_v1.so"):
            p=old/source_side/fn;b=p.read_bytes();q=stage/fn;q.write_bytes(b);q.chmod(0o755)
            if fn=="consumer":assert ident(b)==prior["positive"][source_side]["consumer"]
        (stage/"ordinary_math_v15.so").write_bytes(mathlib)
        z=subprocess.run(["sh","-c",'ulimit -c 0; exec "$@"',"guard",str(stage/"consumer"),str(old/"combined-corpus.bin")],cwd=stage,env=env,capture_output=True,timeout=30)
        (stage/"stdout").write_bytes(z.stdout);(stage/"stderr").write_bytes(z.stderr)
        observed=json.loads(z.stdout) if z.returncode==0 else None
        if observed:
            assert observed==dict(status="PASS",mismatches=0,actual_native_calls=5238,distinct_native_exports_called=290,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True,math_provider_loaded=1,extension_loaded=1,old_full_pack_loaded=0)
        else:assert z.returncode==-11 and not z.stdout and not z.stderr
        return dict(exit=z.returncode,observed=observed,consumer=ident((stage/"consumer").read_bytes()),extension=ident((stage/"ordinary_scalar_extension_v1.so").read_bytes()),math=ident(mathlib),stdout=ident(z.stdout),stderr=ident(z.stderr))
    try:
        r["independent_relink"]={}
        for side,seq in (("forward",relinked),("reverse",relinked[::-1])):
            dest=o/("relinked-"+side+".so")
            z=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(dest),*map(str,seq)],capture_output=True,timeout=60)
            assert z.returncode==0 and dest.read_bytes()==candidate[side]
            assert not subprocess.check_output(["nm","-u",str(dest)]).strip()
            assert b"NEEDED" not in subprocess.check_output(["readelf","-Wd",str(dest)])
            r["independent_relink"][side]=dict(sha256=ident(dest.read_bytes())["sha256"],old_obj_reuse=60,replaced=32,byte_identical=True)
        r["exact_shared_object_bytes_reverified"]=6
        for e in ("forward","reverse"):
            for m in ("forward","reverse"):
                n=e+"-extension-"+m+"-math";r["positive"][n]=run(n,e,candidate[m])
            n=e+"-extension-old-math";r["historical_controls"][n]=run(n,e,oldmath);assert r["historical_controls"][n]["exit"]==-11
        assert r["old_policy_margin_from_new_math_internal_bound"]==25192>16384
        assert (original/"ordinary_math_v15.so").read_bytes()==oldmath and (math/"ordinary_math_v15.so").read_bytes()==candidate["forward"]
        r.update(status="PASS_ALTERNATE_V14_ACTUAL_16K_SCALAR_STATIC_PENDING" if all(x["exit"]==0 for x in r["positive"].values()) else "HOLD_ALTERNATE_V14_ACTUAL_16K",actual_alternate_native_calls=sum((x["observed"] or {}).get("actual_native_calls",0) for x in r["positive"].values()),original_consumer_unchanged=True,original_extension_unchanged=True,actual_new_host_guard_gate="PASS" if all(x["exit"]==0 for x in r["positive"].values()) else "HOLD",kernel_caller_qualified=False)
    finally:(o/"report.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["status"],[(k,x["exit"]) for k,x in r["positive"].items()],"old",[(k,x["exit"]) for k,x in r["historical_controls"].items()])
if __name__=="__main__":main()
