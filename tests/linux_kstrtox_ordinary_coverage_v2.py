#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Enumerate source definitions and evidenced ordinary profiles, not adoption."""
from linux_string_native_v1 import ROOT,sha
from linux_sized_strscpy_native_v1 import locked
from linux_match_token_native_v1 import KSTR,KSTR_SHA,KSTR_BLOB,KSTR_H,KSTR_H_SHA,KSTR_H_BLOB
import json,re,hashlib,argparse
from pathlib import Path
assert __debug__
MANIFEST=ROOT/"compatibility/native-linux-kstrtox-ordinary-coverage-v2.json"
def load(p):return json.loads((ROOT/p).read_text())
def generate():
    original=locked(KSTR,KSTR_SHA,KSTR_BLOB);header=locked(KSTR_H,KSTR_H_SHA,KSTR_H_BLOB)
    old=load("compatibility/native-linux-kstrtox-ordinary-coverage-v1.json")
    # Explicit source definitions, excluding the generated macro's prototype.
    before=original[:original.index("#define kstrto_from_user")]
    defs=list(re.finditer(r"^(?P<static>static )?(?:const char \*|unsigned int |int )(?P<name>\w+)\([^;{}]*?\)\s*\{",before,re.M))
    assert [(m["name"],original.count("\n",0,m.start())+1,bool(m["static"])) for m in defs]==[(r["linux_function"],r["source_line"],r["static"]) for r in old["source_functions"]]
    generated=re.findall(r"^kstrto_from_user\((\w+),",original,re.M);assert generated==old["generated_user_pointer_functions_hold"]
    exported=set(re.findall(r"^EXPORT_SYMBOL\((\w+)\);",before,re.M));assert len(exported)==14
    graph=load("compatibility/native-linux-ordinary-lib-graph-v7.json")
    native={e:r["module"] for r in graph["selected_modules"] for e in r["exports"]}
    helpers=load("compatibility/native-linux-parse-integer-helpers-v1-linux-source-lock.json")
    for r in helpers["native_modules"]:
        for e in r["exports"]:
            if e in native:assert native[e]==r["module"]
            native[e]=r["module"]
    existing={"kstrtoull","kstrtoll","kstrtouint","kstrtoint","kstrtobool"}
    rows=[]
    for prior in old["source_functions"]:
        row=dict(prior,exported_to_linux_modules=prior["linux_function"] in exported);n=row["linux_function"]
        if n in ("_parse_integer_fixup_radix","_parse_integer_limit"):
            row.update(native_candidate="native_linux"+n+"_v1",status="direct ordinary bounded internal global candidate")
        if row["native_candidate"]:
            assert row["native_candidate"] in native,(n,row)
            row.update(provider_module=native[row["native_candidate"]],evidence_origin="existing main" if n in existing else "ordinary native candidate line")
        rows.append(row)
    aliases=old["header_inline_profiles"]
    for r in aliases:
        if r["native_candidate"]:assert r["native_candidate"] in native
    direct=[r for r in rows if r["native_candidate"]]
    macro=["_parse_integer0","_parse_integer1","_parse_integer2","_parse_integer"]
    for n in macro:assert re.search(r"^#define "+n+r"\(",header,re.M)
    assert len(direct)==15 and len(existing)==5 and len([r for r in rows if r["static"]])==2
    assert helpers["profiles"]["native_linux_parse_integer_limit_v1"]
    return {"schema":"heptakernel.generic-kstrtox-ordinary-coverage.v2","linux_revision":old["linux_revision"],"source":"lib/kstrtox.c","source_sha256":KSTR_SHA,"original_git_blob":KSTR_BLOB,"internal_header":{"path":"lib/kstrtox.h","sha256":KSTR_H_SHA,"git_blob":KSTR_H_BLOB,"macro_profiles":macro,"status":"bounded direct native limit profile accepts explicit count<=65536/init; original INT_MAX macro may require a separate unbounded compatibility profile"},"public_header_sha256":old["header_sha256"],"explicit_source_definitions":len(defs),"ordinary_direct_global_candidates":len(direct),"existing_main_direct_candidates":len(existing),"new_direct_global_candidates":len(direct)-len(existing),"ordinary_Linux_EXPORT_SYMBOL_candidates":len(exported)-1,"ordinary_nonmodule_internal_global_candidates":2,"ordinary_private_semantics":2,"ordinary_header_inline_candidates":6,"adapter_only_helpers":[{"name":"native_linux_parse_radix_token_v1","provider":"linux_parse_integer_helpers_v1","status":"ordinary shared packed offset/radix helper, is not Linux original global"}],"explicit_user_pointer_function_hold":old["explicit_user_pointer_function_hold"],"generated_user_pointer_functions_hold":generated,"header_inline_profiles":aliases,"source_functions":rows,"historical_v1_roster_retained":True,"qualified_shared_radix_selected_variant":"linux_simple_number_radix_link_v2","production_symbols_replaced":0,"full_linux_acceptance":"HOLD"}
def main():
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args();expected=json.dumps(generate(),indent=2,sort_keys=True)+"\n"
    if a.write:MANIFEST.write_text(expected)
    assert MANIFEST.read_text()==expected;print(sha(expected.encode()))
if __name__=="__main__":main()
