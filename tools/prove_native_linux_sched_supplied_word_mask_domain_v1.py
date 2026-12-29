#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite byte-state induction for anonymous integer masks, no native or C run."""
import argparse,hashlib,json
from pathlib import Path
R=Path(__file__).resolve().parents[1]
L=R/'compatibility/native-linux-sched-supplied-word-zero-masks-v1-lock.json'
P=R/'validation/native-linux-sched-supplied-word-zero-masks-v1-20261224/receipt.json'
Z=R/'validation/native-linux-sched-supplied-zero-bytemask-v1-20261224/receipt.json'
X=R/'validation/native-linux-sched-supplied-word-mask-projection64-v1-20261224/receipt.json'
H='include/asm-generic/word-at-a-time.h'
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def mask(p,n):return sum(128<<(8*i) for i in range(n) if p>>i&1)
def le_step(v,borrow):
    t=v-1-borrow
    mark=((t%256)&(~v)&128)!=0
    out=t<0
    return mark,out
def be_step(v,constant,carry):
    t=v+constant+carry
    mark=((t%256)&(~(v|127))&128)!=0
    out=t>=256
    return mark,out
def be_find(prep,n):
    x=prep;i=0
    if n==8:
        if x>>32:x>>=32
        else:i=4
    if x>>16:x>>=16
    else:i+=2
    return i if x>>8 else i+1
def main():
    p=argparse.ArgumentParser();p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    lock=json.loads(L.read_text());h=(a.source_bundle/H).read_bytes();d=lock['paths'][H];assert (len(h),sha(h),blob(h))==(d['bytes'],d['sha256'],d['blob'])
    for fragment in (b'((a - c->one_bits) & ~a) & c->high_bits',b'(val + c->high_bits) & ~rhs',b'(val & c->low_bits) + c->low_bits',b'~(mask | rhs)',b'(bits - 1) & ~bits',b'mask*0x0001020304050608ul >> 56',b'(0x0ff0001+mask) >> 23',b'(~1ul << __fls(mask))'):
        assert fragment in h
    transitions=0
    # Base: least-significant BE add constant 255, incoming carry 0.
    for v in range(256):
        lm,lb=le_step(v,0);bm,bc=be_step(v,255,0)
        assert lm==lb==(v==0) and bm==lm and bc==not_bool(lb)
        transitions+=1
    # Induction: higher BE constant 254, input carry=1-LE incoming borrow.
    for v in range(256):
        for borrow in (0,1):
            lm,lb=le_step(v,borrow);bm,bc=be_step(v,254,1-borrow)
            expected=v==0 or (v==1 and borrow==1)
            assert lm==lb==expected and bm==lm and bc==not_bool(lb)
            transitions+=1
    prep_checks=0
    for v in range(256):
        t=(v&127)+127;assert t<=254
        pp=(~(t|(v|127)))&255
        assert pp==(128 if v==0 else 0);prep_checks+=1
    rows={};count=0
    for n in (4,8):
        width=8*n;top=(1<<width)-1
        for ptn in range(1,1<<n):
            raw=mask(ptn,n);first=(ptn&-ptn).bit_length()-1;last=ptn.bit_length()-1
            created=((raw-1)&(top^raw))>>7
            assert created==(1<<(8*first))-1
            if n==4:
                t=0xff0001+created;assert t<1<<31;index=(t>>23)&created
            else:index=((created*0x0001020304050608)&top)>>56
            assert index==first
            assert be_find(raw,n)==n-1-last
            be_byte=((top^1)<<(8*last+7))&top
            expected=(1<<(8*(n-1-last)))-1
            assert be_byte==expected<<(8*(last+1))
            # Original 64-bit differing scalar projection uses original raw
            # identity, then low-bit index divided by 8; no actual scanning.
            if n==8:assert (raw&-raw).bit_length()-1==8*first+7
            count+=1
        rows[str(width)]={'nonzero_high_bit_masks':(1<<n)-1,'exhaustive':True}
    result=dict(status='PASS',scope='finite anonymous word-value mathematics only; induction from full byte transitions plus exhaustive high-bit masks; not a machine code proof or any actual text scan',source_sha256=sha(h),source_blob=blob(h),prior_receipts={k:sha(x.read_bytes()) for k,x in [('generic',P),('zero_bytemask',Z),('projection64',X)]},transition_checks=transitions,prep_byte_checks=prep_checks,high_bit_mask_checks=count,domains=rows,logical_word_cover='all 2^32 and 2^64 anonymous mathematical inputs via byte induction, not enumerated native or C executions',new_original_C_rows=0,new_native_rows=0,live_kernel_calls=0,deployment=False)
    a.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))
def not_bool(x):return not x
if __name__=='__main__':main()
