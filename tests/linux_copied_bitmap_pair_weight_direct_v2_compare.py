#!/usr/bin/env python3
"""New direct copied-pair numeric entries versus old exact linked consumer."""
import argparse,hashlib,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_copied_bitmap_pair_weight_values_v1_compare as old
NAMES=["native_linux_copied_pair_and_weight2_direct_v2","native_linux_copied_pair_andnot_weight2_direct_v2"]
def native(p):return old.bind(p,NAMES)
def oracle(p):return old.oracle(p)
def model(mode,row):return old.model(mode,row)
def cases():return old.cases()
def main():
    p=argparse.ArgumentParser();p.add_argument("--native",required=True,type=Path);p.add_argument("--baseline",required=True,type=Path);p.add_argument("--original-slow",required=True,type=Path);p.add_argument("--original-fast",required=True,type=Path);p.add_argument("--output",required=True,type=Path);p.add_argument("--corpus",required=True,type=Path);a=p.parse_args()
    n=native(a.native);b=old.native(a.baseline);cs=[oracle(a.original_slow),oracle(a.original_fast)];counts=[0,0];orig=refusal=0;h=hashlib.sha256()
    with a.corpus.open("wb") as out:
        for mode,row in cases():
            valid,want=model(mode,row);assert n[mode](*row)==want==b[mode](*row),(mode,row,want)
            if valid:assert all(c[mode](*row)==want for c in cs);orig+=2
            else:refusal+=1
            counts[mode]+=1;raw=struct.pack("<7Q",mode,*row,want);out.write(raw);h.update(raw)
    a.output.write_text(json.dumps(dict(actual_native_calls=sum(counts),actual_baseline_native_calls=sum(counts),native_by_mode=counts,actual_original_calls=orig,adapter_refusal_rows=refusal,prefix_lengths=129,suffix_complement_pairs=129*24*2,corpus_sha256=h.hexdigest()),indent=2)+"\n")
if __name__=="__main__":main()
