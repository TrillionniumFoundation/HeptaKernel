#!/usr/bin/env python3
"""Read actual ELF symbol rosters and reconcile existing qualification receipts.
No native tests are executed and no historical receipt is regenerated.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PINNED_LIGHT={"bytes":105567,"git_blob_sha1":"aaba3ec4d5810ad9c5bbf200b25225f55012d4ca","sha256":"f0f19df2f0e464bc2fed6f2f3fcd491f6fb905fe37bde2407e24f9005615f013"}
PINNED_RECEIPT="811532bffabff22f031abaa2e2e6e036d0e66d306b2f5286ad0d834cbf4e7a60"

def identity(path):
    return data_identity(path.read_bytes())

def data_identity(d):
    return dict(bytes=len(d),git_blob_sha1=hashlib.sha1(b"blob "+str(len(d)).encode()+b"\0"+d).hexdigest(),sha256=hashlib.sha256(d).hexdigest())

def require(test, desc):
    if not test: raise ValueError(desc)

def symbols(path, dynamic=False):
    args=["nm","-D" if dynamic else "-g","--defined-only",str(path)]
    rows=subprocess.check_output(args,text=True).splitlines()
    result=[]
    for line in rows:
        m=re.fullmatch(r"[0-9a-fA-F]+\s+([A-Za-z])\s+(\S+)",line.strip())
        require(m is not None, f"unexpected symbol output {line!r}")
        require(m[1]=="T",f"unexpected non-global text symbol {m[2]}")
        result.append(m[2])
    require(len(result)==len(set(result)),"duplicate symbol")
    return sorted(result)

def build(root, a, b):
    def read(p): return json.loads((root/p).read_bytes())
    def pin(p,i):
        require(identity(root/p)==i,"identity mismatch: "+str(p))
    def ledger_path(n, suffix):
        return f"compatibility/linux-abi-values-linked-v{n}"+("" if n==9 else "-light")+f"-{suffix}.json"
    latest=ledger_path(14,"source-lock")
    pin(latest,PINNED_LIGHT)
    l=read(latest)
    require(identity(root/ledger_path(14,"local-receipt"))["sha256"]==PINNED_RECEIPT,"latest receipt identity mismatch")
    for p,i in l["repository_source_identities"].items(): pin(p,i)
    history={}
    for n in range(9,15):
        rp,lp=ledger_path(n,"local-receipt"),ledger_path(n,"source-lock")
        r=read(rp)
        if n<14:
            rk="historical_v9_full_receipt" if n==9 else f"historical_v{n}_light_receipt"
            lk="historical_v9_source_lock" if n==9 else f"historical_v{n}_light_source_lock"
            pin(rp,l[rk]);pin(lp,l[lk])
        pin(lp,r["source_lock"])
        require(r["actual_api_syscalls_executed"] is False and r["default_dispatch_changed"] is False,f"invalid scope v{n}")
        history[n]=r
    latest_r=history[14]
    expected=l["expected_exports"]
    require(len(expected)==len(set(expected))==112 and expected==latest_r["exports"],"expected roster")
    for d in (a,b):
        require(identity(d/"provider.so")==latest_r["provider"],"provider identity mismatch")
        require(symbols(d/"provider.so",True)==expected,"provider symbol mismatch")
        require(sorted(x.stem for x in d.glob("*.o"))==sorted(x["name"] for x in l["units"]),"object roster mismatch")
    units={}; exports={}
    for u in l["units"]:
        name=u["name"]
        obj=u["object_identity"]
        require(obj==latest_r["objects"][name],"object receipt mismatch: "+name)
        for d in (a,b):
            require(identity(d/(name+".o"))==obj,"object identity mismatch: "+name)
            require(symbols(d/(name+".o"))==sorted(u["exports"]),"object symbol mismatch: "+name)
        source=(root/u["source"]).read_text()
        decl=re.findall(r"^exports\(([^\n]+)\)$",source,re.M)
        require(len(decl)==1 and sorted(x.strip() for x in decl[0].split(","))==sorted(u["exports"]),"HIA declared export mismatch: "+name)
        earlier=[n for n,r in history.items() if name in r.get("replayed_units" if n==9 else "new_suites_only",{})]
        require(len(earlier)==1,"not exactly one v9-v14 linked replay scope: "+name)
        v=earlier[0]
        recorded=history[v]["replayed_units" if v==9 else "new_suites_only"][name]
        standalone=identity(root/u["receipt"])
        canonical=standalone
        normalization="none"
        if v==9 and name in ("linux_sysinfo_stages_v1","linux_x86_number_values_v1"):
            # The two composed historical lanes explicitly replaced only the
            # standalone shared object identity with the common v9 provider.
            expected_record=read(u["receipt"])
            require(expected_record["linked_shared_object"]!=history[9]["provider"],"missing historical provider distinction")
            expected_record["linked_shared_object"]=history[9]["provider"]
            canonical=data_identity((json.dumps(expected_record,indent=2,sort_keys=True)+"\n").encode())
            normalization="linked_shared_object replaced by exact v9 provider only"
        require(recorded["receipt"]==canonical,"linked receipt differs: "+name)
        if v==9:
            labels=recorded["used_linked_provider_labels"]
            if name=="linux_cross_statfs_values_v1":
                require(labels==[[0,"alpha_reused"],[0,"s390_new"],[1,"alpha_reused"],[1,"s390_new"]],"cross-statsfs labels")
            elif name=="linux_mips_statfs_values_v1":
                require(labels==[[0,"native"],[1,"native"]],"mips statfs labels")
            else:
                require(labels in (["cold_a","cold_b"],["native_a","native_b"]),"full both-provider replay labels: "+name)
            require(recorded["other_receipt_fields_exact"] is True,"full replay not exact: "+name)
        else:
            require(recorded["linked_provider_indices"]==[0,1] and recorded["original_c_receipt_exact"] is True,"light replay not exact: "+name)
        source_lock=u["receipt"].replace("-local-receipt","-source-lock")
        if name=="linux_sysinfo_stages_v1": source_lock="compatibility/linux-compat-sysinfo-v1-source-lock.json"
        for p in (u["source"],u["test"],u["author"],u["receipt"],source_lock):
            require(p in l["repository_source_identities"],"unbound input "+p)
        units[name]={"source":u["source"],"test":u["test"],"author":u["author"],"source_lock":source_lock,
                     "standalone_receipt":u["receipt"],"receipts_verified_at_unit_level":True,"object_identity":obj,
                     "last_executed_linked_suite":v,"linked_suite_mode":"full v9" if v==9 else "new suite only",
                     "standalone_receipt_sha256":standalone["sha256"],"linked_replay_receipt_sha256":canonical["sha256"],
                     "receipt_normalization":normalization,
                     "qualifying_linked_receipt":ledger_path(v,"local-receipt"),
                     "current_v14_symbols_and_object_identity_verified":True}
        for symbol in u["exports"]:
            require(symbol not in exports,"duplicate export "+symbol)
            decl=re.findall(r"^fn "+re.escape(symbol)+r"\([^\n]+$",source,re.M)
            require(len(decl)==1,"missing unique HIA signature "+symbol)
            exports[symbol]={"unit":name,"hia_signature":decl[0],"original_behavior_evidence":"unit-level, not per-symbol case count"}
    require(sorted(exports)==expected,"incomplete per-export roster")
    full_count=sum(units[x["unit"]]["last_executed_linked_suite"]==9 for x in exports.values())
    require(full_count==79 and len(units)==29,"historical denominator mismatch")
    reused=[]
    for q in l["reuse_suites"]:
        name=q["name"]; unit=q["reused_unit"]
        rec=history[13]["new_suites_only"][name]
        require(rec["receipt"]==identity(root/q["receipt"]) and rec["actual_provider_object"]==unit and rec["new_exports"]==0 and rec["linked_provider_indices"]==[0,1],"linked reuse evidence mismatch "+name)
        require(sorted(q["exports"])==sorted(x for x in exports if exports[x]["unit"]==unit),"reuse symbols mismatch "+name)
        reused.append({"name":name,"unit":unit,"new_hia_exports":0,"receipt":q["receipt"],"receipt_sha256":rec["receipt"]["sha256"],"linked_replay":13})
    for kind,unit,receipt_sha,lock_sha,test_sha in (
       ("statfs","linux_mips64el_compat_statfs_values_v1","64acd4b8579edca803444962f25e4b58ff33edfaa03d1a0cdc1ac3cfe69b7587","eff695286f601dcba0419c18029011de2ce894dd26e60d9f17bac15e9ac92e8c","311d27f91b1c65d7c643f9a105c1e1996a9006fe49780ffd0a72b373b3160c49"),
       ("termio","linux_mips_termio_values_v1","60be6834b5d9a7aafd2a19d89c6e29da379dea7126d71771b9001fa0adeff84b","75888a8cca09a65d1f07f31817d450bb73603f2fd6825d5dea92267c4b2193e9","4a35ffbae178f13314c50848b1cbf0fc3b37ddcbaf710b2e93eb1887b656a180")):
        name=f"linux-mipsn32-{kind}-reuse-v1"
        rp=f"compatibility/{name}-local-receipt.json"
        lp=f"compatibility/{name}-source-lock.json"
        tp=f"tests/test_{name.replace('-','_')}_native.py"
        for path,sha in ((rp,receipt_sha),(lp,lock_sha),(tp,test_sha)):
            require(identity(root/path)["sha256"]==sha,"N32 evidence identity mismatch: "+path)
        rec=read(rp)
        require(rec["new_hia_exports"]==0 and rec["native_reused"]==latest_r["objects"][unit],"N32 object identity mismatch")
        require([rec["originals"][k]["rc"] for k in ("O0","O2","O2_negative")]==[0,0,2],"N32 prior exit evidence mismatch")
        reused.append({"name":name,"unit":unit,"new_hia_exports":0,"receipt":rp,"receipt_sha256":receipt_sha,
                       "additional_original_C_target_profile":"N32 ELF32 ABI2 QEMU-user only","linked_replay":"not included in v14; same existing exact object"})
    external="compatibility/linux-sparc32-rlimit-be-link-v1-local-receipt.json"
    pin(external,l["external_sparc_be_composition_receipt"])
    return {"status":"PASS_READONLY_IDENTITY_LEDGER_NOT_NEW_EXECUTION","exports":exports,"units":units,
            "provider":latest_r["provider"],"actual_object_pairs_verified":len(units),
            "historical_full_linked_export_count":full_count,"incremental_linked_export_count":112-full_count,
            "current_provider_symbol_count":len(expected),"repository_identity_count":len(l["repository_source_identities"]),
            "full_current_112_dynamic_replay":"HOLD; no additional dynamic test run performed",
            "actual_kernel_live_dispatch":False,"cross_target_native_hia":"HOLD; ordinary x86-64 compiled provider only",
            "additional_reuse_suites_not_counted_as_exports":reused,
            "cross_pr_be_composition":"separate historical receipt; not a provider export or current replay"}
def main():
    p=argparse.ArgumentParser()
    for x in ("repo","cold-a","cold-b"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(build(a.repo,a.cold_a,a.cold_b),sort_keys=True,indent=2))
if __name__=="__main__":main()
