#!/usr/bin/env python3
"""Delta-only read-only ledger: exact prior112, joint116, independent119."""
import argparse,importlib.util,json
from pathlib import Path

def module(root):
    spec=importlib.util.spec_from_file_location("ledger_v1",root/"tools/verify_linux_abi_value_export_ledger_v1.py")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod

def build(root,a14,b14,a16,b16,standalone_dirs):
    m=module(root);ident=m.identity;require=m.require;read=lambda p:json.loads((root/p).read_bytes())
    lockfile="compatibility/linux-abi-value-export-ledger-v2-source-lock.json"
    l=read(lockfile)
    for p,i in {**l["pins"],**l["standalone_inputs"]}.items():require(ident(root/p)==i,"ledger2 input mismatch: "+p)
    old=m.build(root,a14,b14)
    recorded=read("compatibility/linux-abi-value-export-ledger-v1.json")
    require(old==recorded,"prior actual 112 ledger mismatch")
    delta={};units={};hist={}
    for version in (15,16):
        lk=read(f"compatibility/linux-abi-values-linked-v{version}-light-source-lock.json")
        rec=read(f"compatibility/linux-abi-values-linked-v{version}-light-local-receipt.json")
        require(rec["source_lock"]==ident(root/f"compatibility/linux-abi-values-linked-v{version}-light-source-lock.json"),"linked source lock mismatch")
        require(rec["status"]=="PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY","not incremental qualification")
        require(rec["actual_api_syscalls_executed"] is False and rec["default_dispatch_changed"] is False,"scope")
        for p,i in lk["new_input_identities"].items():require(ident(root/p)==i,"linked new source identity: "+p)
        for u in lk["new_units"]:
            name=u["name"]
            observed=rec["new_suites_only"][name];baseline=read(u["receipt"])
            if name=="linux_sysinfo_avenrun_ilp32_values_v1":
                baseline["profiles"]["32"]["provider"]=rec["provider"]
                normalization="profiles.32.provider only"
            else:
                baseline["provider"]=rec["provider"]
                normalization="provider only"
            canonical=m.data_identity((json.dumps(baseline,sort_keys=True,indent=2)+"\n").encode())
            require(canonical==observed["actual_joint_receipt"] and observed["exact_original_replay"] is True,"new linked receipt mismatch: "+name)
            require(rec["objects"][name]==u["object_identity"],"linked object identity mismatch")
            units[name]={"source":u["source"],"test":u["test"],"author":u["author"],"source_lock":u["source_lock"],"standalone_receipt":u["receipt"],
                         "standalone_receipt_sha256":ident(root/u["receipt"])["sha256"],"object_identity":u["object_identity"],"linked_replay":version,"linked_replay_receipt":canonical,"normalization":normalization}
            for symbol in u["exports"]:require(symbol not in delta and symbol not in old["exports"],"duplicate export");delta[symbol]={"unit":name,"qualification":"actual prior linked new-suite; present current v16"}
        hist[version]=(lk,rec)
    final,rec=hist[16];roster=rec["exports"]
    require(len(roster)==116 and len(final["units"])==33 and sorted(set(old["exports"])|set(delta))==roster,"116 roster")
    for d in (a16,b16):
        require(ident(d/"provider.so")==rec["provider"],"v16 provider identity mismatch")
        require(m.symbols(d/"provider.so",True)==roster,"v16 symbol roster mismatch")
        require(sorted(x.stem for x in d.glob("*.o"))==sorted(x["name"] for x in final["units"]),"v16 object roster mismatch")
        for u in final["units"]:
            o=d/(u["name"]+".o")
            require(ident(o)==u["object_identity"]==rec["objects"][u["name"]],"v16 object identity mismatch "+u["name"])
            require(m.symbols(o)==sorted(u["exports"]),"v16 object symbols "+u["name"])
    require(len(standalone_dirs)==3,"standalone unit count")
    for u,d in zip(l["standalone_units"],standalone_dirs):
        name=u["name"];r=read(u["receipt"])
        require(r["status"]=="PASS" and r["object"]==u["object_identity"] and r["new_hia_exports"]==1,"standalone receipt scope")
        roster_extra=[]
        if name=="linux_compat_sysinfo_large_values_v1":roster_extra=["native_linux_sysinfo64_scale_large_pages_values_v1"]
        elif name=="linux_compat_sysinfo_remaining_pages_values_v1":roster_extra=["native_linux_sysinfo_remaining_pages_values_v1"]
        for cold in ("cold_a","cold_b"):
            o=d/cold/u["object_file"];p=d/cold/"provider.so"
            # The shared-only standalone test's provider is named shared.so.
            if not p.is_file() and not roster_extra:p=d/cold/"shared.so"
            require(ident(o)==r["object"],"standalone object identity: "+name)
            require(m.symbols(o)==u["exports"],"standalone object symbols: "+name)
            require(ident(p)==r["provider"],"standalone provider identity: "+name)
            require(m.symbols(p,True)==sorted(u["exports"]+roster_extra),"standalone provider symbols: "+name)
        units[name]={"source":u["source"],"test":u["test"],"author":u["author"],"source_lock":u["source_lock"],"standalone_receipt":u["receipt"],"standalone_receipt_sha256":ident(root/u["receipt"])["sha256"],"object_identity":u["object_identity"],"linked_replay":"standalone only; not in v16 shared 116"}
        for symbol in u["exports"]:require(symbol not in delta and symbol not in old["exports"],"duplicate standalone symbol");delta[symbol]={"unit":name,"qualification":"standalone actual provider only; joint current116 HOLD"}
    import re
    for symbol,row in delta.items():
        src=(root/units[row["unit"]]["source"]).read_text()
        decl=re.findall(r"^fn "+re.escape(symbol)+r"\([^\n]+$",src,re.M)
        require(len(decl)==1,"missing delta HIA signature: "+symbol);row["hia_signature"]=decl[0]
    external=[]
    for p in l["independent_cross_target_receipts"]:
        r=read(p);require(r["new_hia_exports"]==0,"zero-export external receipt changed");external.append({"receipt":p,"identity":ident(root/p),"new_hia_exports":0,"current_dynamic_replay":False})
    require(len(delta)==7 and len(units)==7,"delta denominator")
    return {"status":"PASS_READONLY_DELTA_LEDGER_NOT_DYNAMIC_EXECUTION","source_lock":ident(root/lockfile),
            "prior112_ledger":ident(root/"compatibility/linux-abi-value-export-ledger-v1.json"),"delta_exports":delta,"delta_units":units,
            "independent_total":119,"current_joint_symbols":116,"actual_joint_object_pairs":33,"standalone_only_actual_object_pairs":3,
            "joint_provider_identity":rec["provider"],"historical_full_dynamic_exports":79,
            "historical_current_full_dynamic_status":"HOLD","independent_cross_target_zero_export_receipts":external}
def main():
    p=argparse.ArgumentParser()
    for s in ("repo","v14-a","v14-b","v16-a","v16-b","compat-large","remaining-scale","compat-remaining"):p.add_argument("--"+s,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(build(a.repo,a.v14_a,a.v14_b,a.v16_a,a.v16_b,[a.compat_large,a.remaining_scale,a.compat_remaining]),indent=2,sort_keys=True))
if __name__=="__main__":main()
