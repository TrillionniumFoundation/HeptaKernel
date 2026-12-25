#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconcile separately qualified ordinary clusters; not a full linked build."""
from linux_string_native_v1 import ROOT,sha
from linux_sized_strscpy_native_v1 import locked
import linux_seq_buf_append_native_v1 as seq
import argparse,json,re
from pathlib import Path
assert __debug__
OUT=ROOT/"compatibility/native-linux-ordinary-post-v8-coverage-v1.json"
def load(path):return json.loads((ROOT/path).read_text())
def evidence(path,key):
    p=ROOT/path;r=json.loads(p.read_text());return r[key],sha(p.read_bytes())
def generate():
    v8="compatibility/native-linux-ordinary-lib-graph-v8.json"
    base,v8sha=evidence(v8,"selected_modules");selected={r["module"]:r for r in base};assert len(selected)==45
    historical_pairs={}
    sources={v8:v8sha}
    substitutions=(
        ("linux_simple_number_v1","linux_simple_number_radix_link_v2","compatibility/native-linux-simple-number-radix-link-v2.json","selected_modules"),
        ("linux_kstrtodec64_v1","linux_kstrtodec64_pow_link_v2","compatibility/native-linux-kstrtodec64-pow-link-v2.json","modules"))
    for old,new,path,key in substitutions:
        rows,ss=evidence(path,key);sources[path]=ss;r=next(r for r in rows if r["module"]==new)
        assert selected[old]["exports"]==r["exports"];historical_pairs[new]=old;del selected[old];selected[new]=r
    # The other source/ABI candidates are standalone or selected reduced
    # graphs with actual prior receipts; only exact pinned objects may
    # join this static inventory. Never relabel the 45-object v8 image.
    additions=(
        ("compatibility/native-linux-parse-integer-helpers-v1-linux-source-lock.json","native_modules"),
        ("compatibility/native-linux-errname-v1-linux-source-lock.json","native_modules"),
        ("compatibility/native-linux-sort-bsearch-unaligned-link-v2.json","selected_modules"),
        ("compatibility/native-linux-seq-buf-state-v1-linux-source-lock.json","native_modules"),
        ("compatibility/native-linux-seq-buf-memhex-v1-linux-source-lock.json","native_modules"),
        ("compatibility/native-linux-kstrtodec64-pow-link-v2.json","modules"))
    for path,key in additions:
        rows,ss=evidence(path,key);sources[path]=ss
        for r in rows:
            n=r["module"]
            if n in historical_pairs.values():continue
            if n in selected:
                assert (r["source_sha256"],r["object_sha256"],r["exports"])==(selected[n]["source_sha256"],selected[n]["object_sha256"],selected[n]["exports"]),n
            else:selected[n]=r
    for old,new in (("linux_bsearch_fixed64_v1","linux_bsearch_fixed64_unaligned_link_v2"),("linux_sort_fixed64_v1","linux_sort_fixed64_unaligned_link_v2")):
        h=ROOT/"src"/(old+".hepta");old_exports=re.search(r"^exports\((.*?)\)",h.read_text(),re.M).group(1).split(",")
        assert sorted(old_exports)==sorted(selected[new]["exports"]);historical_pairs[new]=old
    symbols={};edges=[]
    for n,r in selected.items():
        text=(ROOT/"src"/(n+".hepta")).read_bytes()
        assert sha(text)==r["source_sha256"],n
        declares=re.search(rb"^exports\((.*?)\)",text,re.M).group(1).decode().split(",")
        assert set(declares)==set(r["exports"]),n
        for sym in r["exports"]:
            assert sym not in symbols,sym
            symbols[sym]=n
        for target in r["import_relocations"]:edges.append((n,target))
    for n,target in edges:assert target in symbols,(n,target)
    main={"native_linux_kstrtoull_v1","native_linux_kstrtoll_v1","native_linux_kstrtouint_v1","native_linux_kstrtoint_v1","native_linux_kstrtobool_v1"}
    external={n for n,m in symbols.items() if m=="linux_int_pow_v1"}
    new=set(symbols)-main-external
    assert len(new)==164 and len(main)==5 and len(external)==2 and main<=set(symbols)
    seq_text=locked(seq.BASE/"lib/seq_buf.c",*seq.LOCK["lib/seq_buf.c"]);seq_head=locked(seq.BASE/"include/linux/seq_buf.h",*seq.LOCK["include/linux/seq_buf.h"])
    defs=list(re.finditer(r"^(?P<static>static )?(?:bool |int |void )(?P<name>seq_buf_\w+)\([^;{}]*?\)\s*\{",seq_text,re.M))
    assert len(defs)==13
    direct={"seq_buf_putmem","seq_buf_puts","seq_buf_putc","seq_buf_putmem_hex"}
    seq_rows=[]
    for m in defs:
        name=m["name"];sym="native_linux_"+name+"_v1" if name in direct else None
        if sym:assert sym in symbols
        seq_rows.append(dict(linux_function=name,source_line=seq_text.count("\n",0,m.start())+1,static=bool(m["static"]),native_candidate=sym,status="ordinary bounded direct candidate" if sym else "private fit semantics" if m["static"] else "HOLD kernel path or nonselected general formatting",production_adopted=False))
    inlines=re.findall(r"^static inline\b[^{};]*?\b(seq_buf_\w+)\s*\(",seq_head,re.M);assert len(inlines)==10 and len(set(inlines))==10
    for n in inlines:assert "native_linux_"+n+"_v1" in symbols
    evidence_rows=[dict(module=n,source_sha256=r["source_sha256"],object_sha256=r["object_sha256"],exports=r["exports"],imports=r["imports"],recorded_relocations=r["import_relocations"]) for n,r in sorted(selected.items())]
    return {"schema":"heptakernel.ordinary-lib-post-v8-inventory.v1","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","scope":"static inventory of independently qualified ordinary source/object profiles and reduced graphs; no all-selected full linked result","historical_actual_v8":{"manifest_sha256":v8sha,"modules":45,"unique_exports":125,"typed_relocations":104,"production_symbols_replaced":0},"selected_inventory":{"modules":len(selected),"unique_symbols":len(symbols),"new_ordinary_this_line":len(new),"existing_main":sorted(main),"cross_pr_math_provider_excluded_from_new_count":sorted(external),"recorded_relocations_in_selected_independently_tested_objects":len(edges),"all_symbol_dependencies_resolve_in_inventory":True,"full_selected_link_and_corpus":"NOT_RUN","modules_and_object_pins":evidence_rows},"mutually_exclusive_new_selected_variants":historical_pairs,"source_and_object_evidence_sha256":sources,"seq_buf_exact_source_coverage":{"source_sha256":seq.LOCK["lib/seq_buf.c"][0],"header_sha256":seq.LOCK["include/linux/seq_buf.h"][0],"explicit_source_definitions":13,"ordinary_direct_candidates":4,"ordinary_private_semantics":1,"held_global_definitions":8,"ordinary_header_inline_profiles":inlines,"source_functions":seq_rows},"production_symbols_replaced":0,"full_linux_acceptance":"HOLD"}
def main():
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args();text=json.dumps(generate(),indent=2,sort_keys=True)+"\n"
    if a.write:OUT.write_text(text)
    assert OUT.read_text()==text;print(sha(text.encode()))
if __name__=="__main__":main()
