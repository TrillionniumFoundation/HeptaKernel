#!/usr/bin/env python3
"""Read-only review of retained ordinary numeric C fixture/native ELF artifacts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

def ident(p):
    data = p.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()}

def elf(p):
    h = subprocess.check_output(["readelf", "-h", str(p)], text=True)
    s = subprocess.check_output(["readelf", "-Ws", str(p)], text=True)
    out = {}
    for l in s.splitlines():
        a = l.split()
        if len(a) == 8 and re.fullmatch(r"\d+:", a[0]) and a[6] != "UND":
            v = dict(type=a[3], binding=a[4], visibility=a[5], section=a[6], bytes=int(a[2]))
            if a[7] in out:
                # Only the actual qualified symbols below need identical dynamic/full entries.
                if a[7].startswith(("native_linux_", "__clz", "__ctz", "__cmpdi2", "__ucmpdi2", "__ash", "__lshrdi3", "__muldi3")):
                    assert out[a[7]] == v, (p, a[7])
            else:
                out[a[7]] = v
    cl = int(re.search(r"Class:\s+ELF(32|64)", h)[1])
    machine = re.search(r"Machine:\s+([^\n]+)", h)[1].strip()
    return cl, machine, out

def inspect(base):
    specs = [
       ("clzctz_work/final2/original1.so","clzctz_work/final2/i386-O2","linux_libgcc_clz_ctz_values_v1",
        "clzctz_work/upstream/clz_ctz.c", [
        ("ctzsi2",["i32"],"i32",["i32"],"i32","WEAK","zero outside original domain; candidate refusal"),
        ("clzsi2",["i32"],"i32",["i32"],"i32","WEAK","zero defined"),
        ("clzdi2",["u64"],"i32",["u64"],"i32","WEAK","zero defined"),
        ("ctzdi2",["u64"],"i32",["u64"],"i32","WEAK","zero outside original domain; candidate refusal")]),
       ("ucmpdi2_work/final2/original1.so","ucmpdi2_work/final2/i386-O2","linux_libgcc_ucmpdi2_values_v1",
        "ucmpdi2_work/upstream/ucmpdi2.c", [
        ("ucmpdi2",["u64","u64"],"word",["u64","u64"],"u64","GLOBAL","0/1/2")]),
       ("libgccshift_build3/original1.so","libgccshift_build3/original32-O2","linux_libgcc_shift_compare_values_v1",
        "remote_crc_gcc_stage/upstream", [
        ("cmpdi2",["i64","i64"],"word",["i64","i64"],"u64","GLOBAL","0/1/2"),
        ("ashldi3",["i64","word"],"i64",["u64","u64"],"u64","GLOBAL","numeric bits, valid counts 0..63"),
        ("ashrdi3",["i64","word"],"i64",["i64","i64"],"i64","GLOBAL","valid counts 0..63"),
        ("lshrdi3",["i64","word"],"i64",["u64","u64"],"u64","GLOBAL","numeric bits, valid counts 0..63")]),
       ("libgccmul_build/original1.so","libgccmul_build/original32_O2","linux_libgcc_muldi3_values_v1",
        "remote_crc_gcc_stage/upstream/muldi3.c", [
        ("muldi3",["i64","i64"],"i64",["u64","u64"],"u64","GLOBAL","low-64 raw product numeric bits")])]
    p = base/"libgccjoint_work/final"
    linked = {}
    for name in ["forward.so","reverse.so"]:
        cl, mach, syms = elf(p/name); assert cl==64 and "X86-64" in mach
        linked[name] = (ident(p/name), syms)
    joint = json.loads((base/"libgccjoint_work/raw.json").read_text())
    entries=[]; artifacts={}
    # Source types use original 'word_type' __attribute__((mode (__word__))),
    # which is signed architecture word. Both original fixture profiles are explicit.
    libgcc_header=base/"remote_crc_gcc_stage/upstream/libgcc.h"
    assert "typedef int word_type __attribute__ ((mode (__word__)));" in libgcc_header.read_text()
    abi_types={"u64":1,"i64":11,"i32":13}
    for c64,c32,module,orig,rows in specs:
        p64,p32=base/c64,base/c32
        cl64,ma64,sy64=elf(p64);cl32,ma32,sy32=elf(p32)
        assert cl64==64 and "X86-64" in ma64 and cl32==32 and "80386" in ma32
        artifacts[module]={"original_lp64":ident(p64),"original_ilp32":ident(p32)}
        src=base/"libgccjoint_work/stage"/(module+".hepta")
        obj=p/"cold0"/(module+".o")
        oc,om,os=elf(obj); assert oc==64 and "X86-64" in om
        rec=next(x for x in joint["machine_objects"] if x["module"]==module)
        assert ident(obj)["sha256"] == rec["object"]["sha256"]
        artifacts[module].update(candidate_source=ident(src),candidate_object=ident(obj))
        for name,op,orr,np,nr,binding,scope in rows:
            original="__"+name; native="native_linux_libgcc_"+name+"_v1"
            origin=Path(orig)
            if not origin.suffix: origin=origin/(name+".c")
            csource=base/origin
            assert original+"(" in csource.read_text()
            for s in [sy64,sy32]:
                assert s[original]["binding"]==binding and s[original]["type"]=="FUNC"
            for s in [os,*[v[1] for v in linked.values()]]:
                assert original not in s
                assert s[native]["binding"]=="GLOBAL" and s[native]["type"]=="FUNC"
            match = re.search(r"^fn "+native+r"\(([^)]*)\) -> \(([^)]*)\)",src.read_text(),re.M)
            assert match and [x.split(":")[1] for x in match[1].split(",")]==np and match[2]==nr
            record=next(x for x in rec["abi"] if x["name"]==native)
            assert record["params"]==[abi_types[x] for x in np] and record["result"]==abi_types[nr]
            def resolve(x,width): return "i"+str(width) if x=="word" else x
            entries.append({"original_symbol":original,"original_source":str(origin),
                 "original_source_identity":ident(csource),
                 "original_lp64":{"params":[resolve(x,64) for x in op],"result":resolve(orr,64),"symbol":sy64[original]},
                 "original_ilp32":{"params":[resolve(x,32) for x in op],"result":resolve(orr,32),"symbol":sy32[original]},
                 "candidate_symbol":native,"candidate_machine":"ELF64 x86-64 only",
                 "candidate_native_abi":{"params":np,"result":nr,"symbol":os[native],"abi_record":record},
                 "scope":scope,"original_symbol_present_in_candidate":False,
                 "actual_original_abi_replacement":False})
    assert len(entries)==10 and sum(x["original_lp64"]["symbol"]["binding"]=="WEAK" for x in entries)==4
    return {"scope":"Static original vs existing native ordinary numeric helper symbol identity only; no toolchain or kernel replacement, no new compile or execution.",
       "original_functions":10,"weak_original":4,"global_original":6,
       "original_same_symbol_callable_candidates":0,"actual_original_abi_replacements":0,
       "actual_linux_replacements":0,"actual_toolchain_replacements":0,
       "prior_original_value_qualifications_unchanged":True,
       "original_data_symbol_gap_separate":"__clz_tab recorded in prior clz-table data ABI gap; not an 11th original function",
       "candidate_auxiliary_symbols_excluded":["native_linux_libgcc_shift_count_valid_v1","native_linux_libgcc_clz_tab_byte_value_v1","five shared FLS/FFS exports"],
       "word_type_header":ident(libgcc_header),"artifacts":artifacts,
       "joint_elf":{k:v[0] for k,v in linked.items()},"joint_historical_raw_receipt":ident(base/"libgccjoint_work/raw.json"),
       "rows":entries,"status":"HOLD_ORIGINAL_SYMBOL_ABI_AND_TARGET_REPLACEMENT"}
if __name__=="__main__":
    a=argparse.ArgumentParser(); a.add_argument("retained_artifact_root",type=Path);args=a.parse_args()
    print(json.dumps(inspect(args.retained_artifact_root), indent=2,sort_keys=True))
