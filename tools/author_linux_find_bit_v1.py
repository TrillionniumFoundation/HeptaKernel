#!/usr/bin/env python3
"""Bounded borrowed-word bitmap scan using Linux next-bit semantics."""
import argparse
import hashlib
import json
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[1]
SPECS=(("bit",1,"set"),("zero_bit",1,"zero"),("and_bit",2,"and"),("andnot_bit",2,"andnot"),("or_bit",2,"or"))
SOURCE=ROOT/"src/linux_find_bit_v1.hepta"
ABI=ROOT/"compatibility/native-linux-find-bit-v1-abi.json"
def name(stem):return "native_linux_find_next_"+stem+"_v1"
def identity(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def const(n,v):return f'  {n}:u64 = const() {{"value":{v}}}'
def emit(spec):
    stem,count,op=spec
    buffers=[f"b{i}" for i in range(count)]
    def args(prefix,extra=()):return ",".join([prefix+x for x in buffers]+list(extra))
    def signature(prefix,extra=()):return ",".join([prefix+x+":readbuf" for x in buffers]+list(extra))
    start=signature("",("size:u64","offset:u64"))
    lines=[f"fn {name(stem)}({start}) -> (u64) effects(read,trap) entry(start)",f"block start({start})",
     const("cap",4096),"  size_valid:bool = compare.le(size,cap)",f"  branch size_valid early({args('',('size','offset'))}) invalid()",
     f"block early({signature('e',('esize:u64','eoffset:u64'))})",
     "  exhausted:bool = compare.le(esize,eoffset)",f"  branch exhausted done(esize) capacity({args('e',('esize','eoffset'))})",
     f"block capacity({signature('c',('csize:u64','coffset:u64'))})",
     const("bias",63),const("logword",6),const("bytesper",8),
     "  rounded:u64 = int.add.wrap(csize,bias)","  words:u64 = int.shr.checked(rounded,logword)","  required:u64 = int.mul.wrap(words,bytesper)"]
    for i,b in enumerate(buffers):
        lines += [f"  len{i}:usize = buffer.len(c{b})",f'  len64_{i}:u64 = int.cast(len{i}) {{"mode":"wrap"}}',f"  enough{i}:bool = compare.le(required,len64_{i})"]
    valid="enough0"
    if count==2:lines+=["  both:bool = bool.and(enough0,enough1)"];valid="both"
    lines+=[f"  branch {valid} init({args('c',('csize','coffset'))}) invalid()",
            f"block init({signature('i',('isize:u64','ioffset:u64'))})",const("i_log",6),const("i_mask",63),
            const("i_full",(1<<64)-1),"  initial_word:u64 = int.shr.checked(ioffset,i_log)","  within:u64 = bit.and(ioffset,i_mask)",
            "  first_mask:u64 = int.shl.checked(i_full,within)",f"  jump scan({args('i',('isize','initial_word','first_mask'))})",
            f"block scan({signature('s',('ssize:u64','sindex:u64','smask:u64'))})",const("s_wordbytes",8),const("s_zero",0),
            "  basebyte:u64 = int.mul.wrap(sindex,s_wordbytes)",
            f"  jump bytes_loop({args('s',('ssize','sindex','smask','basebyte','s_zero','s_zero'))})",
            f"block bytes_loop({signature('l',('lsize:u64','lindex:u64','lmask:u64','lbase:u64','li:u64','lword:u64'))})",
            const("l_limit",8),"  byte_more:bool = compare.lt(li,l_limit)",
            f"  branch byte_more byte_step({args('l',('lsize','lindex','lmask','lbase','li','lword'))}) word_ready({args('l',('lsize','lindex','lmask','lword'))})",
            f"block byte_step({signature('d',('dsize2:u64','dindex2:u64','dmask:u64','dbase:u64','di:u64','dword2:u64'))})",
            "  byte_pos:u64 = int.add.wrap(dbase,di)",'  byte_addr:usize = int.cast(byte_pos) {"mode":"wrap"}']
    for i,b in enumerate(buffers):
        lines += [f"  octet{i}:u8 = buffer.load(d{b},byte_addr)",f'  word{i}:u64 = int.cast(octet{i}) {{"mode":"wrap"}}']
    if op=="set":word="word0"
    elif op=="zero":lines += [const("byte_full_zero",255),"  combined:u64 = bit.xor(word0,byte_full_zero)"];word="combined"
    elif op=="andnot":lines += [const("byte_full_not",255),"  inverted:u64 = bit.xor(word1,byte_full_not)","  combined:u64 = bit.and(word0,inverted)"];word="combined"
    else:lines += [f"  combined:u64 = bit.{op}(word0,word1)"];word="combined"
    lines += [const("byte_bits",8),const("byte_one",1),"  shift:u64 = int.mul.wrap(di,byte_bits)",f"  shifted:u64 = int.shl.checked({word},shift)",
              "  aggregate:u64 = bit.or(dword2,shifted)","  advanced:u64 = int.add.wrap(di,byte_one)",
              f"  jump bytes_loop({args('d',('dsize2','dindex2','dmask','dbase','advanced','aggregate'))})",
              f"block word_ready({signature('r',('rsize:u64','rindex:u64','rmask:u64','rword:u64'))})",
              "  candidates:u64 = bit.and(rword,rmask)",const("scan_zero",0),"  nonzero:bool = compare.gt(candidates,scan_zero)",
              f"  branch nonzero found(rsize,rindex,candidates) next({args('r',('rsize','rindex'))})",
              f"block next({signature('n',('nsize:u64','nindex:u64'))})",const("n_one",1),const("n_width",64),const("n_full",(1<<64)-1),
              "  next_index:u64 = int.add.wrap(nindex,n_one)","  next_bit:u64 = int.mul.wrap(next_index,n_width)",
              "  more:bool = compare.lt(next_bit,nsize)",f"  branch more scan({args('n',('nsize','next_index','n_full'))}) done(nsize)",
              "block found(fsize:u64,findex:u64,fword:u64)",const("f_width",64),const("half",32), "  basebit:u64 = int.mul.wrap(findex,f_width)",
              "  jump ffs(fsize,fword,basebit,half)",
              "block ffs(qsize:u64,qword:u64,qindex:u64,qshift:u64)",const("q_zero",0),"  rounds:bool = compare.gt(qshift,q_zero)",
              "  branch rounds divide(qsize,qword,qindex,qshift) clamp(qsize,qindex)",
              "block divide(dsize:u64,dword:u64,dindex:u64,dshift:u64)",const("d_one",1),const("d_zero",0),
              "  top:u64 = int.shl.checked(d_one,dshift)","  mask:u64 = int.sub.wrap(top,d_one)","  low:u64 = bit.and(dword,mask)",
              "  upper:u64 = int.shr.checked(dword,dshift)","  low_nonzero:bool = compare.gt(low,d_zero)",
              "  upper_index:u64 = int.add.wrap(dindex,dshift)","  reduced:u64 = int.shr.checked(dshift,d_one)",
              "  branch low_nonzero ffs(dsize,dword,dindex,reduced) ffs(dsize,upper,upper_index,reduced)",
              "block clamp(tsize:u64,tindex:u64)","  fits:bool = compare.lt(tindex,tsize)","  result:u64 = select(fits,tindex,tsize)","  ret(result)",
              "block done(result_size:u64)","  ret(result_size)","block invalid()",const("invalid_errno",(1<<64)-22),"  ret(invalid_errno)","end"]
    return "\n".join(lines)
def source_text():return ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+",".join(name(x[0]) for x in SPECS)+")\n"+"\n".join(emit(x) for x in SPECS)+"\n").encode()
def abi_document(raw):
    rows=[{"name":name(stem),"linux_name":"_find_next_"+stem,"parameter_codes":[6]*count+[1,1],
           "parameters":[f"b{i}:readbuf" for i in range(count)]+["size:u64","offset:u64"],"result":"u64","result_code":1,
           "effect_mask":10,"effects":["read","trap"],"scalar_register_words":count*2+2,"metadata_contract":1} for stem,count,_ in SPECS]
    return {"schema":"heptakernel.native-linux-find-bit-v1.abi.v1","profile":"hepta.hia.program.disjoint.v1",
            "source":"src/linux_find_bit_v1.hepta","source_identity":identity(raw),"exports":rows,"export_count":len(rows),"imports":[],"import_count":0,"metadata_contract":1,
            "record_count_expected":len(rows),"metadata_bytes_expected":32+320*len(rows),"relocations_expected":0,
            "source_counts":{"functions":len(rows),"blocks":len(re.findall(rb"^block ",raw,re.M)),"instructions":len(re.findall(rb"^  ",raw,re.M))},
            "linux_reference":{"commit":"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","lock":"compatibility/native-linux-find-bit-v1-linux-source-lock.json"},
            "input_domain":"Little-endian 64-bit bitmap words, 0..4096 bits. Invalid size first; offset>=size returns size without reading; then both roots require at least ceil(size/64)*8 bytes. Invalid capacity returns encoded -EINVAL. Tail clipped to size, read-only.","full_linux_acceptance":"HOLD","default_runtime_integrated":False}
def main():
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");p.add_argument("--native-entry",action="store_true");args,remaining=p.parse_known_args()
    if args.native_entry:
        import sys
        sys.path.insert(0,str(ROOT/"tests"));import linux_find_bit_native
        sys.argv=[sys.argv[0],*remaining];return linux_find_bit_native.main()
    assert args.check and not remaining;raw=source_text()
    assert SOURCE.read_bytes()==raw and json.loads(ABI.read_bytes())==abi_document(raw);print(json.dumps(identity(raw),sort_keys=True))
if __name__=="__main__":main()
