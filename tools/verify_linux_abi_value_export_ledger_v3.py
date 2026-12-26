#!/usr/bin/env python3
"""Read-only exact provider inventory delta, not a new dynamic replay."""
import argparse,importlib.util,json,re,subprocess
from pathlib import Path

def build(root,old_args,v17_dirs,new_dirs):
    spec=importlib.util.spec_from_file_location("ledger_v2",root/"tools/verify_linux_abi_value_export_ledger_v2.py")
    v2=importlib.util.module_from_spec(spec);spec.loader.exec_module(v2)
    m=v2.module(root);ident=m.identity;req=m.require
    read=lambda p:json.loads((root/p).read_bytes())
    lp="compatibility/linux-abi-value-export-ledger-v3-source-lock.json"
    lock=read(lp)
    for p,i in {**lock["pins"],**lock["new_inputs"]}.items():req(ident(root/p)==i,"input identity: "+p)
    old=v2.build(root,*old_args)
    req(old==read("compatibility/linux-abi-value-export-ledger-v2.json"),"prior ledger")
    lk=read("compatibility/linux-abi-values-linked-v17-light-source-lock.json")
    rec=read("compatibility/linux-abi-values-linked-v17-light-local-receipt.json")
    req(rec["status"]=="PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY" and rec["actual_api_syscalls_executed"] is False and rec["default_dispatch_changed"] is False,"scope")
    req(rec["source_lock"]==ident(root/"compatibility/linux-abi-values-linked-v17-light-source-lock.json"),"v17 lock")
    roster=rec["exports"];req(len(roster)==119 and len(lk["units"])==36,"joint denominator")
    # Prior 112 + seven existing independent exports now all jointly linked.
    prior=read("compatibility/linux-abi-value-export-ledger-v1.json")
    req(roster==sorted(set(prior["exports"])|set(old["delta_exports"])),"joint roster")
    for d in v17_dirs:
        req(ident(d/"provider.so")==rec["provider"],"v17 provider identity")
        req(m.symbols(d/"provider.so",True)==roster,"v17 provider symbols")
        req(sorted(x.stem for x in d.glob("*.o"))==sorted(x["name"] for x in lk["units"]),"v17 object roster")
        for u in lk["units"]:
            o=d/(u["name"]+".o")
            req(ident(o)==u["object_identity"]==rec["objects"][u["name"]],"v17 object identity: "+u["name"])
            req(m.symbols(o)==sorted(u["exports"]),"v17 object symbols")
    moved={}
    for u in lk["new_units"]:
        n=u["name"];base=read(u["receipt"]);base["provider"]=rec["provider"]
        observed=rec["new_suites_only"][n]
        normalized=m.data_identity((json.dumps(base,sort_keys=True,indent=2)+"\n").encode())
        req(normalized==observed["actual_joint_receipt"] and observed["actual_linked_provider_indices"]==[0,1] and observed["exact_original_replay"] is True,"new joint receipt: "+n)
        moved[n]={"exports":u["exports"],"actual_joint_receipt":normalized,"object":u["object_identity"]}
    def und(p):
        return sorted(row.split()[-1] for row in subprocess.check_output(["nm","-u",str(p)],text=True).splitlines() if row.strip())
    def declared(p):
        return sorted(re.search(r"^exports\(([^)]+)\)",p.read_text(),re.M)[1].split(","))
    delta={}
    req(len(new_dirs)==3,"new scope count")
    for u,d,key in zip(lock["new_units"],new_dirs,["prior_mips32_object","prior_s390_object","prior_compat32_object"]):
        r=read(u["receipt"]);s=u["export"];n=u["name"]
        req(r["status"]=="PASS" and r["new_hia_exports"]==1 and r["object"]==u["object_identity"] and r[key]==u["prior_object_identity"],"standalone receipt")
        req(s not in roster and s not in delta,"duplicate new export")
        prior_symbols=declared(root/u["prior_source"])
        req(set(prior_symbols)<=set(roster),"prior provider outside joint roster")
        allowed=[u["one_allowed_import"]] if u["one_allowed_import"] else []
        src=(root/u["source"]).read_text()
        req(re.findall(r"^import (\S+)\(",src,re.M)==allowed,"source imports")
        if allowed:req("import "+allowed[0]+"(readbuf,mutbuf) -> (u64) effects(read,write,trap)" in src and allowed[0] in prior_symbols,"typed import")
        signature=re.findall(r"^fn "+re.escape(s)+r"\([^\n]+$",src,re.M)
        req(len(signature)==1,"source signature")
        for cold in ("cold_a","cold_b"):
            o=d/cold/u["object_file"];p=d/cold/"provider.so";q=d/cold/u["prior_object_file"]
            req(ident(o)==u["object_identity"] and m.symbols(o)==[s],"new object identity: "+n)
            req(ident(q)==u["prior_object_identity"] and m.symbols(q)==prior_symbols and und(q)==[],"prior object identity: "+n)
            req(und(o)==allowed,"object import: "+n)
            req(ident(p)==r["provider"] and m.symbols(p,True)==sorted(prior_symbols+[s]),"standalone provider: "+n)
            req(und(p)==[] and "NEEDED" not in subprocess.check_output(["readelf","-Wd",str(p)],text=True),"unresolved standalone provider")
        delta[s]={"unit":n,"source":u["source"],"signature":signature[0],"object":u["object_identity"],"prior_source":u["prior_source"],"prior_object":u["prior_object_identity"],"exact_object_imports":allowed,"provider":r["provider"],"receipt":u["receipt"],"receipt_identity":ident(root/u["receipt"])}
    zero=[]
    for p in lock["zero_export_target_reuse"]:
        req(read(p)["new_hia_exports"]==0,"zero export target scope")
        zero.append({"receipt":p,"identity":ident(root/p),"new_exports":0})
    return {"status":"PASS_READONLY_DELTA_LEDGER_NOT_DYNAMIC_EXECUTION","source_lock":ident(root/lp),"prior119_ledger":ident(root/"compatibility/linux-abi-value-export-ledger-v2.json"),"joint_provider":rec["provider"],"actual_joint_object_pairs":36,"current_joint_symbols":119,"new_joint_units":moved,"new_independent_exports":delta,"independent_total":122,"new_standalone_object_pairs":3,"zero_export_target_reuse":zero,"historical_full_dynamic_exports":79,"historical_current_full_dynamic_status":"HOLD"}
def main():
    p=argparse.ArgumentParser()
    for s in ("repo","v14-a","v14-b","v16-a","v16-b","v17-a","v17-b","compat-large","remaining-scale","compat-remaining","mips64","sparc64-64","sparc64-32"):p.add_argument("--"+s,type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(build(a.repo,[a.v14_a,a.v14_b,a.v16_a,a.v16_b,[a.compat_large,a.remaining_scale,a.compat_remaining]],[a.v17_a,a.v17_b],[a.mips64,a.sparc64_64,a.sparc64_32]),indent=2,sort_keys=True))
if __name__=="__main__":main()
