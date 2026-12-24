#!/usr/bin/env python3
"""Direct original-function entries and full prior dispatcher replay."""
import argparse,ctypes as C,hashlib,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_temperature_units_values_v1_compare as old
SLUG=["mk_to_mc","mc_to_mk","k_to_mc","mc_to_k","dk_to_c","c_to_dk","dk_to_mc_offset","dk_to_mc","mc_to_dk","k_to_c","c_to_k"]
NAMES=["native_linux_temp_"+n+"_direct_v2" for n in SLUG]
def native(p):
    lib=C.CDLL(str(p));fs=[]
    for n in NAMES:
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*3;f.restype=C.c_uint64;fs.append(f)
    return fs
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--baseline",required=True,type=Path);p.add_argument("--original",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);b=old.native(a.baseline);c=old.oracle(a.original)
    rows=old_calls=new_calls=orig=unknown=refusal=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for row in old.cases():
            op,t,o=row;valid,want=old.model(row);expected=(int(valid),want)
            assert (b[0](*row),b[1](*row))==expected;old_calls+=2;rows+=1
            if op>=len(n):unknown+=1;assert not valid;continue
            assert (n[op](t,o,0),n[op](t,o,1))==expected,(row,expected);new_calls+=2
            if valid:assert c(op,old.signed(t),old.signed(o))&old.MASK==want;orig+=1
            else:refusal+=1
            raw=struct.pack("<5Q",op,t,o,*expected);out.write(raw);h.update(raw)
    for f in n:
        for mode in (2,old.MASK):assert f(0,0,mode)==0;new_calls+=1
    a.output.write_text(json.dumps(dict(actual_baseline_calls=old_calls,actual_baseline_rows=rows,actual_native_calls=new_calls,actual_original_calls=orig,undefined_direct_rows=refusal,unknown_dispatch_op_rows_not_applicable_to_direct_entries=unknown,invalid_direct_mode_calls=22,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
