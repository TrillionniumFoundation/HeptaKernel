#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""173 fixed ordinary value exports: new anonymous integer macro C suite only."""
import argparse
import contextlib
import ctypes as C
import io
import json
import os
from pathlib import Path
import subprocess as S
import sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_abi_values_linked_v17_light_native as bounded
import test_linux_abi_values_linked_v18_light_native as scoped
import test_linux_elf_macro_values_v1_native as new
from author_linux_sysinfo_wire_values_v1 import PROFILES as SMOKE,EXPORTS as SMOKE_NAMES

ROOT=core.ROOT
LOCK=ROOT/"compatibility/linux-abi-values-linked-v29-light-source-lock.json"
iv=lambda p:core.ident(p.read_bytes())


def guard(build):
    bounded.guard(build)
    s=os.statvfs(build)
    core.need(s.f_bavail*s.f_frsize>=5.3*1024**3,"incremental resource floor")


def provider(build,where,compiler,l,reverse):
    where.mkdir()
    objects={}
    order=list(reversed(l["units"])) if reverse else l["units"]
    for u in order:
        name=u["name"];obj=where/(name+".o");src=(ROOT/u["source"]).read_bytes()
        if u.get("one_allowed_import"):
            obj.write_bytes(core.run([compiler],input=src,env={"PATH":""}))
            hdr=core.run(["readelf","-Wh",obj]).decode()
            core.need("REL (Relocatable file)" in hdr and "Advanced Micro Devices X86-64" in hdr,
                      "wrong native object target")
        else:core.compile_obj(compiler,src,obj)
        core.need(iv(obj)==u["object_identity"],"wrong exact compiled object: "+name)
        objects[name]=obj
        guard(build)
    # Independent compile order; physical linkage remains fixed canonical order.
    objects={u["name"]:objects[u["name"]] for u in l["units"]}
    imports=scoped.bind(l,objects);out=where/"provider.so"
    core.link(list(objects.values()),out)
    core.need(scoped.undefined(out)==[] and scoped.symbols(out,True)==l["expected_exports"],
              "final provider unresolved or wrong roster")
    lib=C.CDLL(str(out));func={}
    # Resolve only the explicitly new ordinary anonymous values and prior small
    # approved byte permutation; do not call historical other objects.
    for name in tuple(new.EXPORTS)+tuple(SMOKE_NAMES):
        f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t]
        f.restype=C.c_uint64;func[name]=f
    guard(build)
    return {"file":out,"objects":objects,"functions":func,"library":lib,"exact_imports":imports}


def main():
    p=argparse.ArgumentParser()
    for name in ("compiler","qemu-i386","header","build"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=False)
    guard(build);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
    l=json.loads(LOCK.read_bytes());cursor=l
    for _ in range(28,13,-1):
        core.need(iv(ROOT/cursor["previous_lock"])==cursor["previous_lock_identity"]
                  and iv(ROOT/cursor["previous_receipt"])==cursor["previous_receipt_identity"],
                  "historical lock/receipt identity")
        cursor=json.loads((ROOT/cursor["previous_lock"]).read_bytes())
        for path,i in cursor.get("new_input_identities",{}).items():
            core.need(iv(ROOT/path)==i,"historical new input "+path)
    core.repo_verify(ROOT,cursor)
    prior=json.loads((ROOT/l["previous_receipt"]).read_bytes())
    core.need(prior["provider"]==l["previous_provider_identity"]
              and prior["active_symbols"]==l["previous_exports"],"prior active170 scope")
    for path,i in l["new_input_identities"].items():
        core.need(iv(ROOT/path)==i,"new source identity "+path)
    core.need(len(l["units"])==54 and len(l["expected_exports"])==173
              and len(set(l["expected_exports"]))==173
              and not set(l["retired_old_names"]).intersection(l["expected_exports"]),
              "wrong active roster")
    core.tool(compiler,l["compiler_sha256"]);core.tool(qemu,l["qemu_sha256"])
    ps=[provider(build,build/name,compiler,l,rev)
        for name,rev in (("cold_a",False),("cold_b",True))]
    core.same_provider(*ps);guard(build)
    common=iv(ps[0]["file"]);objects={k:iv(v) for k,v in ps[0]["objects"].items()}
    core.need(ps[0]["exact_imports"]==ps[1]["exact_imports"]==prior["exact_internal_import_bindings"],
              "prior exact imports changed")
    for label,pp in zip(("a","b"),ps):
        out=build/("previous170_"+label+".so")
        core.link([pp["objects"][name] for name in l["previous_units"]],out)
        core.check_roster(out,l["previous_exports"])
        core.need(iv(out)==l["previous_provider_identity"],"prior active170 physical identity")
        core.need({k:iv(pp["objects"][k]) for k in l["previous_units"]}==prior["active_objects"],
                  "prior object identities changed")
        guard(build)
    n=l["new_units"][0];name=n["name"];objs=ps[0]["objects"];negdir=build/"negative_controls"
    negdir.mkdir();neg={}
    missing=negdir/"missing-new.so"
    core.link([v for k,v in objs.items() if k!=name],missing);guard(build)
    neg["missing_new"]={"candidate":iv(missing),"refusal":core.expect_refusal(
        lambda:core.check_roster(missing,l["expected_exports"]),"wrong provider export roster")}
    for label,objects_for_bad,needle in (
        ("duplicate_new",list(objs.values())+[objs[name]],n["exports"][0]),
        *[(u["name"],[v for k,v in objs.items() if k!=u["prior_unit"]],u["one_allowed_import"])
          for u in l["units"] if u.get("one_allowed_import")]):
        try:core.link(objects_for_bad,negdir/(label+".so"))
        except S.CalledProcessError as e:
            core.need(needle.encode() in e.stderr,"unexpected linker refusal")
            neg[label]={"actual_ld_rc":e.returncode,"expected_symbol":needle}
        else:raise AssertionError("link accepted invalid exact object roster")
    guard(build);(negdir/"receipt.json").write_text(json.dumps(neg,sort_keys=True,indent=2)+"\n")
    negarchive=bounded.archive_generated(build,negdir);guard(build)

    # Prior tiny anonymous layout smoke, no query or physical state access.
    smoke=0;smoke_guards=0
    for (_,size,fields),symbol in zip(SMOKE,SMOKE_NAMES):
        for pattern in (bytes(size),bytes(range(size)),bytes([255])*size):
            expected=bytearray(pattern)
            for offset,width in fields:expected[offset:offset+width]=pattern[offset:offset+width][::-1]
            for pp in ps:
                f=pp["functions"][symbol]
                assert new.invoke(f,pattern,size)==(0,bytes(expected))
                assert new.invoke(f,bytes(expected),size)==(0,pattern);smoke+=2
        for pp in ps:
            f=pp["functions"][symbol]
            for il,ol in ((0,size),(size-1,size),(size+1,size),(size,0),(size,size-1),(size,size+1)):
                assert new.invoke(f,bytes(size),size,il,ol)[0]==new.ERROR;smoke_guards+=1

    # Only replace the new suite's two positive standalone native loaders.
    # Exact original C compiles/run, fixture model, input pins, guards and mutant
    # compilation remain unchanged.
    original=new.native;used=[];src=(ROOT/n["source"]).read_bytes();d=build/name
    def positive_loader(where,c,s):
        if where.name in ("cold_a","cold_b"):
            idx=0 if where.name=="cold_a" else 1
            core.need(c==compiler and s==src,"joint new replay input changed")
            used.append(idx);pp=ps[idx]
            funcs={short:pp["functions"][symbol] for (short,_,_),symbol in zip(new.PROFILES,new.EXPORTS)}
            return funcs,iv(pp["objects"][name]),iv(pp["file"])
        out=original(where,c,s);guard(build);return out
    oldargs=sys.argv;new.native=positive_loader
    sys.argv=[new.__file__,"--header",str(a.header.resolve()),"--build",str(d),
              "--compiler",str(compiler),"--qemu-i386",str(qemu)]
    try:
        with contextlib.redirect_stdout(io.StringIO()):new.main()
    finally:new.native=original;sys.argv=oldargs
    core.need(used==[0,1],"new test did not consume both actual joint providers")
    observed=json.loads((d/"receipt.json").read_bytes());baseline=json.loads((ROOT/n["receipt"]).read_bytes())
    core.need(common!=baseline["provider"],"standalone provider accidentally reused")
    baseline["provider"]=common
    core.need(observed==baseline,"new original suite differs beyond joint provider")
    guard(build);newarchive=bounded.archive_generated(build,d);guard(build)
    result={"status":"PASS_173_PHYSICAL_LINK_AND_NEW_ANONYMOUS_VALUES_ONLY",
            "source_lock":iv(LOCK),"provider":common,"active_objects":objects,
            "active_symbols":l["expected_exports"],"exact_internal_import_bindings":ps[0]["exact_imports"],
            "compile_orders":["canonical","reverse"],"link_order":"canonical both",
            "prior_active170_reconstructed_exact_both":l["previous_provider_identity"],
            "prior_active170_receipt":l["previous_receipt_identity"],
            "retired_old_names_remain_excluded":l["retired_old_names"],
            "new_suite":{"actual_joint_indices":used,"receipt":iv(d/"receipt.json"),
                         "normalized_only_provider":True,"cases_each_provider":observed["cases_each_provider"],
                         "guards":observed["guards"],"original_c_outcomes":{k:v["rc"] for k,v in observed["originals"].items()},
                         "new_archive":newarchive},
            "previous_anonymous_layout_smoke":{"calls":smoke,"guards":smoke_guards},
            "old_historical_suites_rerun":False,"historical_full_replayed_exports":79,
            "full_current_173_historical_replay":"HOLD","physical_target_hia":"HOLD",
            "actual_elf_object_operation_or_kernel_api_tested":False,"default_dispatch_changed":False,
            "negative_controls":neg,"negative_archive":negarchive,"artifact_budget_bytes":bounded.BUDGET,
            "observed_max_guarded_build_bytes_before_receipt":bounded.PEAK}
    (build/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");guard(build)
    print(json.dumps({"active_symbols":len(result["active_symbols"]),"active_objects":len(objects),
                      "provider":common,"new_case_counts":observed["cases_each_provider"],
                      "smoke":result["previous_anonymous_layout_smoke"],
                      "peak_before_receipt":result["observed_max_guarded_build_bytes_before_receipt"]}))

if __name__=="__main__":main()
