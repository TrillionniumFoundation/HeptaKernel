#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconcile exact ordinary post-v8 Unicode and codepage module additions."""
from linux_string_native_v1 import ROOT,sha
from linux_sized_strscpy_native_v1 import locked
import linux_ordinary_post_v8_coverage_v1 as prior
import linux_nls_cp437_native_v1 as cp437
import linux_nls_singlebyte_native_v1 as single
import json,re,argparse
assert __debug__
PREVIOUS=ROOT/"compatibility/native-linux-ordinary-post-v8-coverage-v1.json"
OUT=ROOT/"compatibility/native-linux-ordinary-post-v8-coverage-v2.json"
def generate():
    original=prior.generate();assert json.loads(PREVIOUS.read_text())==original
    base=original["selected_inventory"];selected={r["module"]:r for r in base["modules_and_object_pins"]};assert len(selected)==55
    files=("native-linux-unicode-ordinary-graph-v1.json","native-linux-nls-cp437-values-v1-linux-source-lock.json","native-linux-nls-iso8859-1-values-v1-linux-source-lock.json","native-linux-nls-cp1251-values-v1-linux-source-lock.json")
    sources={}
    for filename in files:
        path=ROOT/"compatibility"/filename;data=json.loads(path.read_text());sources[filename]=sha(path.read_bytes())
        for p in data.get("selected_modules",data.get("native_modules",[])):
            r=dict(module=p["module"],source_sha256=p["source_sha256"],object_sha256=p["object_sha256"],exports=p["exports"],imports=p["imports"],recorded_relocations=p["import_relocations"])
            if r["module"] in selected:assert selected[r["module"]]==r
            else:selected[r["module"]]=r
    symbols={};edges=[]
    for n,r in selected.items():
        text=(ROOT/"src"/(n+".hepta")).read_bytes();assert sha(text)==r["source_sha256"]
        declared=re.search(rb"^exports\((.*?)\)",text,re.M).group(1).decode().split(",");assert set(declared)==set(r["exports"])
        for sym in r["exports"]:assert sym not in symbols;symbols[sym]=n
        for target in r["recorded_relocations"]:edges.append((n,target))
    for n,t in edges:assert t in symbols
    main=set(base["existing_main"]);external=set(base["cross_pr_math_provider_excluded_from_new_count"]);new=set(symbols)-main-external
    assert len(selected)==62 and len(symbols)==208 and len(new)==201 and len(edges)==140
    u=ROOT/"compatibility/native-linux-unicode-ordinary-coverage-v1.json"
    codepages=[]
    raw=locked(cp437.ORIGINAL,cp437.ORIGINAL_SHA,cp437.ORIGINAL_BLOB)
    codepage_inputs=[("cp437",raw,cp437.ORIGINAL_SHA,cp437.ORIGINAL_BLOB)]
    for tag,(p,s,b,_) in sorted(single.PROFILES.items()):codepage_inputs.append((tag,locked(single.BASE/p,s,b),s,b))
    for name,raw,sourcehash,blob in codepage_inputs:
        defs=re.findall(r"^static\s+(?:int|void)\s+(?:__init\s+|__exit\s+)?(\w+)\(",raw,re.M)
        assert len(defs)==4 and defs[:2]==["uni2char","char2uni"]
        candidates={"native_linux_nls_"+name+"_"+op+"_v1" for op in ("uni2char","char2uni","tolower","toupper","strnicmp","nullsize")};assert candidates<=set(symbols)
        codepages.append(dict(profile=name,original_source_sha256=sourcehash,original_git_blob=blob,ordinary_private_candidate_functions=defs[:2],held_init_exit_functions=defs[2:],fixed_header_profiles=sorted(candidates-set("native_linux_nls_"+name+"_"+op+"_v1" for op in defs[:2]))))
    return {"schema":"heptakernel.ordinary-lib-post-v8-inventory.v2","linux_revision":original["linux_revision"],"scope":"static selected ordinary source/object roster; no complete selected aggregate original-C corpus","previous_inventory_sha256":sha(PREVIOUS.read_bytes()),"previous_55_actual_link_smoke_receipt":"validation/native-linux-ordinary-post-v8-link-smoke-v1-20261224/report.json","selected_modules":sorted(selected.values(),key=lambda r:r["module"]),"new_ordinary_this_line":len(new),"existing_main":sorted(main),"cross_pr_math_provider_excluded_from_new_count":sorted(external),"unique_symbols":len(symbols),"modules":len(selected),"recorded_relocations":len(edges),"static_symbol_dependencies_resolve":True,"complete_selected_original_c_corpus":"NOT_RUN","new_source_evidence_sha256":sources,"unicode_coverage_sha256":sha(u.read_bytes()),"fixed_codepage_source_coverage":codepages,"production_symbols_replaced":0,"full_linux_acceptance":"HOLD"}
def main():
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args();text=json.dumps(generate(),indent=2,sort_keys=True)+"\n"
    if a.write:OUT.write_text(text)
    assert OUT.read_text()==text;print(sha(text.encode()))
if __name__=="__main__":main()
