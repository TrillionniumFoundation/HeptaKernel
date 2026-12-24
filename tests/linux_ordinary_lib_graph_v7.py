#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary v7 graph, reusing earlier exact independent replay functions."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,Guard,sha,ROOT
from linux_string_write_native_v1 import WriteGuard
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v1 import build_graph
import linux_ordinary_lib_graph_v6 as v6
import linux_kstrtodec64_native_v1 as scaled
import linux_kstrto_narrow_native_v1 as narrow
import linux_kstrto_alias_lp64_native_v1 as alias
import linux_strict_provider_signed64_graph_replay_v1 as direct_signed
import linux_bool_provider_graph_replay_v1 as bool_replay
import argparse,hashlib,json,re,struct,tempfile
from pathlib import Path

v2=v6.v2;strings=v6.strings;conversion=v6.conversion;hexlib=v6.hexlib;uuidlib=v6.uuidlib;bcd=v6.bcd;ctype=v6.ctype
escape=v6.escape;match=v6.match;dump=v6.dump;token=v6.token;unsigned=v6.unsigned;signed=v6.signed;strict=v6.strict
COMPILER_SHA=v6.COMPILER_SHA;V2_PREVIOUS=v6.V2_PREVIOUS
V6=ROOT/"compatibility/native-linux-ordinary-lib-graph-v6.json"
V6_REPORT=ROOT/"validation/native-linux-ordinary-lib-graph-v6-20261224/report.json"
MANIFEST=ROOT/"compatibility/native-linux-ordinary-lib-graph-v7.json"
COVERAGE=ROOT/"compatibility/native-linux-kstrtox-ordinary-coverage-v1.json"
PARSER_BASE=ROOT/"validation/native-linux-parser-v1-20261224"
assert __debug__

def roster():
    result=v6.roster()
    dec=json.loads((ROOT/"validation/native-linux-kstrtodec64-v1-20261224/report.json").read_text())
    nar=json.loads((ROOT/"validation/native-linux-kstrto-narrow-v1-20261224/report.json").read_text())
    ali=json.loads((ROOT/"validation/native-linux-kstrto-alias-lp64-v1-20261224/report.json").read_text())
    si=json.loads((PARSER_BASE/"report-strict-signed64-independent.json").read_text())
    bo=json.loads((PARSER_BASE/"report-bool-provider-independent.json").read_text())
    additions=(
        ("linux_kstrtodec64_v1",scaled.SOURCE,dec["source_sha256"],dec["build"]["caller_object_sha256"]),
        ("linux_kstrto_narrow_v1",narrow.SOURCE,nar["source_sha256"],nar["build"]["object_sha256"]["narrow"]),
        ("linux_kstrto_alias_lp64_v1",alias.SOURCE,ali["source_sha256"],ali["build"]["object_sha256"]["alias"]),
        ("linux_kstrtoll_v1",narrow.S64_SOURCE,si["source_sha256"],si["object_sha256"]),
        ("linux_kstrtobool_v1",bool_replay.SOURCE,bo["source_sha256"],bo["object_sha256"]))
    for name,path,ss,os in additions:
        result.append({"module":name,"source_sha256":ss,"object_sha256":os,"source":path.read_bytes()})
    assert len(result)==40
    return result

def coverage():
    raw=locked(token.KSTR,token.KSTR_SHA,token.KSTR_BLOB)
    header=locked(alias.HEADER,alias.HEADER_SHA,alias.HEADER_BLOB)
    defs=list(re.finditer(r"^(?P<static>static )?(?:int |unsigned int |const char \*)(?P<name>[A-Za-z_]\w*)\([^;{}]*?\)\s*\{",raw,re.M))
    generated=re.findall(r"^kstrto_from_user\((\w+),",raw,re.M)
    assert len(defs)==18 and len(generated)==10
    mapped={"_parse_integer_fixup_radix":"ordinary radix semantics inside existing strict and permissive candidates",
            "_parse_integer_limit":"ordinary saturating digit semantics inside existing and new candidates",
            "_kstrtoull":"ordinary private strict semantics",
            "_kstrtoudec64":"ordinary private scaled decimal semantics"}
    rows=[]
    for m in defs:
        n=m["name"]
        if n.endswith("_from_user"):status="HOLD kernel user pointer";target=None
        elif n in mapped:status=mapped[n];target=None
        else:status="ordinary LP64 native candidate";target="native_linux_"+n+"_v1"
        rows.append({"linux_function":n,"static":bool(m["static"]),"source_line":raw.count("\n",0,m.start())+1,"status":status,
                     "native_candidate":target,"production_adopted":False})
    assert sum(r["native_candidate"] is not None for r in rows)==13
    inlines=re.findall(r"^static inline int __must_check (\w+)\(",header,re.M)
    assert len(inlines)==10
    return {"schema":"heptakernel.generic-kstrtox-ordinary-coverage.v1","linux_revision":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
            "source":"lib/kstrtox.c","original_sha256":token.KSTR_SHA,"original_git_blob":token.KSTR_BLOB,"header_sha256":alias.HEADER_SHA,
            "explicit_source_definitions":18,"ordinary_global_native_candidates":13,"internal_semantics_covered":4,
            "generated_user_pointer_functions_hold":generated,"explicit_user_pointer_function_hold":"kstrtobool_from_user",
            "header_inline_profiles":[{"name":n,"status":"HOLD kernel user pointer" if n.endswith("_from_user") else "ordinary LP64 native profile",
                                        "native_candidate":None if n.endswith("_from_user") else "native_linux_"+n+"_v1"} for n in inlines],
            "source_functions":rows,"production_symbols_replaced":0,"full_linux_acceptance":"HOLD"}

def replay_new(fns,d):
    outcomes=[];name=lambda op:fns["native_linux_"+op+"_v1"]
    sub=d/"scaled";sub.mkdir();refs,_,_=scaled.cbuild(sub);local={op:name(op) for op in scaled.OPS}
    counts={op:0 for op in local};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256()
    for row in scaled.corpus():
        rc,want=scaled.check(local,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==scaled.EINVAL else "ERANGE"]+=1
        stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((ROOT/"validation/native-linux-kstrtodec64-v1-20261224/report.json").read_text())
    assert (counts,codes,stream.hexdigest())==(old["valid_rows_by_export"],old["original_return_counts"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_kstrtodec64_v1","native_calls":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"narrow";sub.mkdir();refs,_,_=narrow.cbuild(sub);local={op:name(op) for op in narrow.OPS}
    counts={op:0 for op in local};codes={"0":0,"EINVAL":0,"ERANGE":0};stream=hashlib.sha256();nr=0
    for row in narrow.corpus():
        rc,want,ww=narrow.check(local,refs,*row);counts[row[0]]+=1;codes["0" if rc==0 else "EINVAL" if rc==narrow.EINVAL else "ERANGE"]+=1
        nr+=int(rc==narrow.ERANGE and ww!=row[4]);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want+ww)
    old=json.loads((ROOT/"validation/native-linux-kstrto-narrow-v1-20261224/report.json").read_text())
    assert (counts,codes,nr,stream.hexdigest())==(old["valid_rows_by_export"],old["original_return_counts"],old["narrow_range_rows_after_successful_64bit_parse"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_kstrto_narrow_v1","native_calls":sum(counts.values()),"original_c_comparisons":sum(counts.values())*len(refs),"result_stream_sha256":stream.hexdigest()})
    sub=d/"aliases";sub.mkdir();refs,_,_=alias.cbuild(sub);local={op:name(op) for op in alias.OPS};counts={op:0 for op in local};c_valid=adapter=0;stream=hashlib.sha256()
    for row in alias.corpus():
        rc,want,cv=alias.check(local,refs,*row);counts[row[0]]+=1;c_valid+=int(cv);adapter+=int(not cv);stream.update(struct.pack("<QQ",rc,len(want)));stream.update(want)
    old=json.loads((ROOT/"validation/native-linux-kstrto-alias-lp64-v1-20261224/report.json").read_text())
    assert (counts,c_valid,adapter,stream.hexdigest())==(old["native_rows_by_export"],old["c_valid_rows"],old["adapter_only_rows"],old["result_stream_sha256"])
    outcomes.append({"module":"linux_kstrto_alias_lp64_v1","native_calls":sum(counts.values()),"original_c_comparisons":c_valid*len(refs),"adapter_only_rows":adapter,"result_stream_sha256":stream.hexdigest()})
    for label,module,op,file in (("signed64",direct_signed,"kstrtoll","report-strict-signed64-independent.json"),("bool",bool_replay,"kstrtobool","report-bool-provider-independent.json")):
        sub=d/label;sub.mkdir();actual=module.replay(name(op),sub);old=json.loads((PARSER_BASE/file).read_text())
        assert actual==old["replay"]
        outcomes.append({"module":"existing_main_"+op,**actual})
    return outcomes

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",required=True,type=Path);ap.add_argument("--report",required=True,type=Path)
    ap.add_argument("--write-manifests",action="store_true");args=ap.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    selected=roster()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);fns,build=build_graph(comp,selected,d,114,87)
        cov=coverage()
        selection={"schema":"heptakernel.ordinary-linux-lib-graph.v7","full_linux_acceptance":"HOLD","production_kernel_dispatch":"HOLD",
                   "prior_selected_v6_manifest_sha256":sha(V6.read_bytes()),"historical_v1_v6_retained":True,
                   "new_ordinary_exports":109,"existing_main_exports":5,"selected_modules":build["modules"],
                   "unique_exports":build["unique_exports"],"native_import_relocations":build["native_import_relocations"],
                   "linked_sha256":build["linked_sha256"],"scope":"ordinary checked semantic candidate graph"}
        if args.write_manifests:
            COVERAGE.write_text(json.dumps(cov,indent=2,sort_keys=True)+"\n")
            MANIFEST.write_text(json.dumps(selection,indent=2,sort_keys=True)+"\n")
        else:assert json.loads(COVERAGE.read_text())==cov and json.loads(MANIFEST.read_text())==selection
        string_names={sym for module in v2.STR["build"]["modules"] for sym in module["exports"]}
        string_fns={k:fns[k] for k in string_names}
        boundary=strings.graph_boundary(string_fns)
        sd=d/"string";sd.mkdir();sr=strings.graph_replay(string_fns,sd)
        assert sum(x["valid_rows"] for x in sr)==v2.STR["valid_rows"]
        assert sum(x["original_c_comparisons"] for x in sr)==v2.STR["original_c_comparisons"]
        name=lambda op:fns["native_linux_"+op+"_v1"]
        conv={op:name(op) for op in ("hex_to_bin","hex2bin","bin2hex","uuid_is_valid","uuid_parse","guid_parse")}
        hd=d/"hex";hd.mkdir();href,_,_=hexlib.cbuild(hd)
        ud=d/"uuid";ud.mkdir();uref,_,_=uuidlib.cbuild(ud)
        hr=conversion.replay_hex(conv,href);ur=conversion.replay_uuid(conv,uref)
        bd=d/"bcd";bd.mkdir();bref,_,_=bcd.cbuild(bd)
        cd=d/"ctype";cd.mkdir();cref,_,_=ctype.cbuild(cd)
        bf={op:name(op) for op in bcd.OPS};cf={op:name(op) for op in ctype.OPS}
        br=v2.bcd_replay(bf,bref);cr=v2.ctype_replay(cf,cref)
        old_calls=sum(x["valid_rows"] for x in sr)+hr["calls"]+ur["calls"]+br["calls"]+cr["calls"]
        old_c=sum(x["original_c_comparisons"] for x in sr)+hr["original_c_comparisons"]+ur["original_c_comparisons"]+br["original_c_comparisons"]+cr["original_c_comparisons"]
        assert old_calls==V2_PREVIOUS["native_calls_or_sequence_steps"] and old_c==V2_PREVIOUS["original_c_comparisons"]
        hd2=d/"helpers";hd2.mkdir();extra=v6.helper_replay(fns,hd2)
        prior=json.loads(V6_REPORT.read_text())
        assert old_calls+sum(x["valid_rows"] for x in extra)==prior["native_calls_or_sequence_steps"]
        assert old_c+sum(x["original_c_comparisons"] for x in extra)==prior["original_c_comparisons"]
        more=d/"new";more.mkdir();latest=replay_new(fns,more)
        # Every newly introduced export receives an additional actual guard
        # boundary call in the linked image; selected prior export groups
        # receive their existing wide scalar/zero guard boundaries.
        g=Guard(b"",True);z=Guard(b"\0",True);w=WriteGuard(b"\0",True)
        cfg=Guard(escape.config(0,None),True);tab=Guard(struct.pack("<Q",0),True)
        try:
            p=g.base
            assert conv["hex_to_bin"](0)==MASK and conv["hex2bin"](p,0,p,0,0)==0 and conv["bin2hex"](p,0,p,0,0)==0
            assert conv["uuid_is_valid"](p,0)==INVALID and conv["uuid_parse"](p,0,p,0)==INVALID and conv["guid_parse"](p,0,p,0)==INVALID
            assert name("skip_spaces")(p,0)==INVALID and name("strim")(p,0)==INVALID
            assert name("sysfs_streq")(p,0,z.pointer,1)==INVALID and name("strreplace")(p,0,1,2)==INVALID
            assert name("memcpy_and_pad")(p,0,p,0,MASK,0)==0
            assert name("string_upper")(p,0,z.pointer,1)==INVALID and name("string_lower")(p,0,z.pointer,1)==INVALID
            assert name("string_is_terminated")(p,0,0)==0
            assert name("string_unescape")(w.pointer,1,z.pointer,1,1,0)==0
            assert name("string_unescape_inplace")(w.pointer,1,1,0)==0;w.check(w.data)
            assert name("string_escape_mem")(p,0,p,0,cfg.pointer,len(cfg.data))==0
            assert name("string_get_size")(p,0,0,0,0)==3
            assert name("hex_dump_to_buffer")(p,0,p,0,dump.shape(16,1),0)==MASK
            assert name("string_unescape_any")(w.pointer,1,z.pointer,1,0)==0
            assert name("string_unescape_any_inplace")(w.pointer,1)==0
            assert name("string_escape_str")(p,0,z.pointer,1,cfg.pointer,len(cfg.data))==0
            assert name("string_escape_mem_any_np")(p,0,p,0,p,0)==0
            assert name("string_escape_str_any_np")(p,0,z.pointer,1,p,0)==0
            assert name("mac_pton")(p,0,p,0)==INVALID
            assert name("base64_encode")(p,0,p,0,1,0)==0 and name("base64_decode")(p,0,p,0,1,0)==0
            assert name("match_wildcard")(z.pointer,1,z.pointer,1)==1 and name("match_strlcpy")(p,0,p,0)==0
            ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);tg=Guard(token.pack_table([(-1,None)]),True);td=WriteGuard(ini,True)
            try:assert name("match_token")(td.pointer,48,z.pointer,1,tg.pointer,len(tg.data))==MASK;td.check(ini)
            finally:tg.close();td.close()
            assert name("simple_number_end")(z.pointer,1,0,0)==0
            value=WriteGuard(b"\x91"*8,True)
            try:assert name("simple_number_value")(z.pointer,1,0,0,value.pointer,8)==0;value.check(b"\0"*8)
            finally:value.close()
            for op in (*unsigned.OPS,*signed.OPS):
                wg=WriteGuard(b"\x91"*32,True)
                try:
                    assert name(op)(p,0,p,0,wg.pointer,32)==(-22)&MASK
                    wg.check(b"\0"+b"\x91"*23+(b"\0"*8 if op in signed.OPS else b"\x91"*8))
                finally:wg.close()
            zero=Guard(b"0\0",True)
            try:
                for op in strict.OPS:
                    width=8 if op=="kstrtoull" else 4;res=WriteGuard(b"\x91"*width,True)
                    try:assert name(op)(zero.pointer,2,10,res.pointer,width)==0;res.check(b"\0"*width)
                    finally:res.close()
            finally:zero.close()
            zero=Guard(b"0\0",True)
            try:
                for op in scaled.OPS:
                    res=WriteGuard(b"\x91"*8,True)
                    try:assert name(op)(zero.pointer,2,0,res.pointer,8)==0;res.check(b"\0"*8)
                    finally:res.close()
                cfg2=Guard(narrow.pack(zero.data,10),True)
                try:
                    for op in narrow.OPS:
                        w2=narrow.WIDTH[op];res=WriteGuard(b"\x91"*w2,True);scr=WriteGuard(b"\x91"*8,True)
                        try:assert name(op)(cfg2.pointer,len(cfg2.data),res.pointer,w2,scr.pointer,8)==0;res.check(b"\0"*w2);scr.check(b"\0"*8)
                        finally:res.close();scr.close()
                finally:cfg2.close()
                for op in (*alias.OPS,"kstrtoll"):
                    w2=alias.WIDTH[op] if op in alias.OPS else 8;res=WriteGuard(b"\x91"*w2,True)
                    try:assert name(op)(zero.pointer,2,10,res.pointer,w2)==0;res.check(b"\0"*w2)
                    finally:res.close()
                res=WriteGuard(b"\x91",True)
                try:assert name("kstrtobool")(zero.pointer,2,res.pointer,1)==0;res.check(b"\0")
                finally:res.close()
            finally:zero.close()
            assert name("match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
            assert name("sysfs_match_string")(tab.pointer,8,p,0,p,0)==match.EINVALID
        finally:g.close();z.close();w.close();cfg.close();tab.close()
        assert bf["bcd2bin"](0x99)==99 and bf["bin2bcd"](99)==0x99 and bf["bcd_is_valid_u8"](0xff)==0
        table=ctype.data_table()
        for op in ctype.OPS:assert cf[op](65)==ctype.model(op,65,table)
        # One common changed provider, unchanged every other selected
        # native object. Mutate both 'A' uppercase/hex and 0xa0 space bits.
        original=next(r["source"] for r in selected if r["module"]=="linux_ctype_v1")
        wrong=original
        for k,mask in ((8,0x41<<8),(20,32)):
            word=int.from_bytes(table[k*8:k*8+8],"little")
            needle=f't{k}_{k+1}_word:u64 = const() {{"value":{word}}}'.encode()
            assert wrong.count(needle)==1
            wrong=wrong.replace(needle,f't{k}_{k+1}_word:u64 = const() {{"value":{word^mask}}}'.encode())
        nd=d/"wrong-ctype";nd.mkdir();mf,mb=build_graph(comp,selected,nd,114,87,{"linux_ctype_v1":wrong})
        expected={r["module"]:r["object_sha256"] for r in build["modules"]}
        changed={r["module"]:r["object_sha256"] for r in mb["modules"]}
        assert [n for n in expected if expected[n]!=changed[n]]==["linux_ctype_v1"]
        a=Guard(b"A\0",True);lower=Guard(b"a\0",True);empty=Guard(b"\0",True)
        uuidg=Guard(b"A1234567-89ab-cdef-0123-456789abcdef",True)
        space=Guard(b"\xa0a\0",True);trim=WriteGuard(b"a\xa0\0",True)
        dst=WriteGuard(b"\x91"*4,True);eg=Guard(b"A",True);ecfg=Guard(escape.config(16|8,None),True);edst=WriteGuard(b"\x91"*4,True);ddst=WriteGuard(b"\x91"*52,True);mg=Guard(b"AA:11:22:33:44:55",True);mout=WriteGuard(b"\x91"*6,True)
        try:
            assert mf["native_linux_strncasecmp_v1"](a.pointer,2,lower.pointer,2,1)==(-32)&MASK
            assert name("strncasecmp")(a.pointer,2,lower.pointer,2,1)==0
            assert mf["native_linux_strcasecmp_v1"](empty.pointer,1,a.pointer,2)==(-65)&MASK
            assert name("strcasecmp")(empty.pointer,1,a.pointer,2)==(-97)&MASK
            assert mf["native_linux_uuid_is_valid_v1"](uuidg.pointer,36)==0 and name("uuid_is_valid")(uuidg.pointer,36)==1
            assert mf["native_linux_skip_spaces_v1"](space.pointer,3)==0 and name("skip_spaces")(space.pointer,3)==1
            assert mf["native_linux_strim_v1"](trim.pointer,3)==0 and C.string_at(trim.pointer,3)==trim.data;trim.check(trim.data)
            assert mf["native_linux_string_lower_v1"](dst.pointer,4,a.pointer,2)==0
            dst.check(b"A\0\x91\x91")
            assert mf["native_linux_string_escape_mem_v1"](edst.pointer,4,eg.pointer,1,ecfg.pointer,len(ecfg.data))==4
            edst.check(b"\\101")
            assert mf["native_linux_hex_dump_to_buffer_v1"](ddst.pointer,52,eg.pointer,1,dump.shape(16,1),1)==50
            ddst.check(b"41"+b" "*47+b".\0\x91")
            assert mf["native_linux_mac_pton_v1"](mg.pointer,17,mout.pointer,6)==0;mout.check(mout.data)
        finally:
            for obj in (a,lower,empty,uuidg,space,trim,dst,eg,ecfg,edst,ddst,mg,mout):obj.close()
        # Same selected whole graph with two source-level mutations in
        # only the shared permissive numeric provider; both consumers
        # detect different original errors and all other modules remain.
        simple_source=signed.SIMPLE.read_bytes()
        minus=b's_skip:bool = bool.and(s_signed,s_neg)';sat=b'a_max:u64 = const() {"value":18446744073709551615}'
        assert simple_source.count(minus)==1 and simple_source.count(sat)==1
        wrongsimple=simple_source.replace(minus,b's_skip:bool = const() {"value":false}').replace(sat,b'a_max:u64 = const() {"value":18446744073709551614}')
        ns=d/"wrong-simple";ns.mkdir();sf,sb=build_graph(comp,selected,ns,114,87,{"linux_simple_number_v1":wrongsimple})
        schanged={r["module"]:r["object_sha256"] for r in sb["modules"]}
        assert [n for n in expected if expected[n]!=schanged[n]]==["linux_simple_number_v1"]
        ini=struct.pack("<6Q",MASK,0,MASK,0,MASK,0);tg=Guard(token.pack_table([(7,b"%d\0"),(-1,None)]),True);sg=Guard(b"-\0",True)
        td=WriteGuard(ini,True)
        try:assert sf["native_linux_match_token_v1"](td.pointer,48,sg.pointer,2,tg.pointer,len(tg.data))==MASK;td.check(struct.pack("<6Q",0,0,MASK,0,MASK,0))
        finally:tg.close();sg.close();td.close()
        sg=Guard(b"18446744073709551616",True);out=WriteGuard(b"\x91"*4,True);ws=WriteGuard(b"\x83"*32,True)
        try:
            assert sf["native_linux_match_int_v1"](sg.pointer,len(sg.data),out.pointer,4,ws.pointer,32)==0
            out.check(b"\xfe\xff\xff\xff");ws.check(sg.data+b"\0"+b"\x83"*3+b"\xfe"+b"\xff"*7)
        finally:sg.close();out.close();ws.close()
        # Change only the existing strict signed64 provider in a
        # disposable linked ordinary image, not the historical source.
        strict_source=narrow.S64_SOURCE.read_bytes()
        limit=b'ng_limit:u64 = const() {"value":9223372036854775808}'
        assert strict_source.count(limit)==1
        wrongstrict=strict_source.replace(limit,b'ng_limit:u64 = const() {"value":0}')
        nw=d/"wrong-strict";nw.mkdir();wf,wb=build_graph(comp,selected,nw,114,87,{"linux_kstrtoll_v1":wrongstrict})
        wchanged={r["module"]:r["object_sha256"] for r in wb["modules"]}
        assert [n for n in expected if expected[n]!=wchanged[n]]==["linux_kstrtoll_v1"]
        sg=Guard(b"-1\0",True);cfg2=Guard(narrow.pack(sg.data,10),True);out=WriteGuard(b"\x91",True);ws=WriteGuard(b"\x83"*8,True);wide=WriteGuard(b"\x91"*8,True)
        try:
            assert wf["native_linux_kstrtos8_v1"](cfg2.pointer,len(cfg2.data),out.pointer,1,ws.pointer,8)==(-34)&MASK
            out.check(out.data);ws.check(ws.data)
            assert wf["native_linux_kstrtos64_v1"](sg.pointer,3,10,wide.pointer,8)==(-34)&MASK;wide.check(wide.data)
        finally:sg.close();cfg2.close();out.close();ws.close();wide.close()
        total=old_calls+sum(x["valid_rows"] for x in extra)+sum(x["native_calls"] for x in latest)
        total_c=old_c+sum(x["original_c_comparisons"] for x in extra)+sum(x["original_c_comparisons"] for x in latest)
        report={"status":"PASS","scope":"ordinary consolidated graph with all ordinary LP64 kstrtox entry profiles","full_linux_acceptance":"HOLD",
                "compiler_sha256":COMPILER_SHA,"manifest_sha256":sha(MANIFEST.read_bytes()),"kstrtox_coverage_sha256":sha(COVERAGE.read_bytes()),
                "build":build,"string_suite_replays":sr,"hex_replay":hr,"uuid_replay":ur,"bcd_replay":br,"ctype_replay":cr,
                "v6_other_replays":extra,"new_numeric_replays":latest,"native_calls_or_sequence_steps":total,"original_c_comparisons":total_c,
                "all_prior_result_streams_identical":True,"boundary_exports":len(boundary)+6+len(bcd.OPS)+len(ctype.OPS)+52,
                "new_ordinary_exports":109,"existing_main_exports":5,"production_symbols_replaced":0,"production_kernel_dispatch":"HOLD",
                "common_wrong_ctype_provider_detected_across_eight_consumer_modules":True,"common_wrong_permissive_numeric_provider_detected_by_two_consumers":True,
                "common_wrong_strict_signed64_provider_detected_by_two_consumers":True,"unchanged_objects_in_each_wrong_provider_graph":39,
                "wrong_ctype_provider_object_sha256":changed["linux_ctype_v1"],"wrong_simple_provider_object_sha256":schanged["linux_simple_number_v1"],
                "wrong_strict_provider_object_sha256":wchanged["linux_kstrtoll_v1"]}
        assert report["boundary_exports"]==114
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(json.dumps({"status":"PASS","modules":len(build["modules"]),"exports":build["unique_exports"],"relocations":build["native_import_relocations"],
                          "native_calls_or_sequence_steps":total,"original_c_comparisons":total_c,"linked_sha256":build["linked_sha256"],
                          "all_prior_result_streams_identical":True},sort_keys=True))
if __name__=="__main__":main()
