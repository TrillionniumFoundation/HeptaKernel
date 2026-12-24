#!/usr/bin/env python3
"""Exact historical numerical original C and old/new native CORDIC replay."""
import hashlib,pathlib,sys
P=pathlib.Path
original=P(sys.argv.pop(1)).resolve()
candidate=P(sys.argv.pop(1)).resolve()
corpus=P(sys.argv.pop(1)).resolve()
raw=original.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='396c85cac51147ba9b8ab8594d69bf2284a31f5d02c2a109bd2dbc1f0fe3d03c'
s=raw.decode()
def patch(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
patch("ADAPTER=ROOT/'src/linux_cordic_values_v1.hepta'", "ADAPTER=Path("+repr(str(candidate))+")")
patch("assert run(['nm','-u',a]).decode().split()==['U',P]","assert not run(['nm','-u',a]).strip()\n        oa=td/'historical-adapter.o';oldad=(ROOT/'src/linux_cordic_values_v1.hepta').read_bytes();compile_hia(compiler,oldad,oa);assert sha(oa.read_bytes())==OLDOBJ")
patch("OLDOBJ","'e6183d692961c7ef6f694984cf6eab9afef2d011c537d32a6a60ba0ef6f86f05'")
patch("assert rel.count('R_X86_64_PLT32')==1 and rel.count(P)==1","assert rel.count('R_X86_64_PLT32')==0")
patch("assert s.read_bytes()==s2.read_bytes()","assert s.read_bytes()==s2.read_bytes()\n        pairs.append(link(td/'historical.so',p,oa))")
patch("str(a)],capture_output=True)","str(oa)],capture_output=True)")
patch("wrong=ad.replace(","wrong=oldad.replace(")
patch("assert wrong!=ad and","assert wrong!=oldad and")
patch("digest=hashlib.sha256();strict=0;","digest=hashlib.sha256();corpus=open("+repr(str(corpus))+",'xb');strict=0;")
patch("digest.update(struct.pack('<iii',v,*result))","digest.update(struct.pack('<iii',v,*result));corpus.write(struct.pack('<3q',v,*result))")
patch("assert maxerr<16","corpus.close();assert maxerr<16")
patch("_,f=link(td/f'm{j}.so',m,a)","_,f=link(td/f'm{j}.so',m,oa)")
patch("rec={'status':'PASS'", """new_mutations=[
            (b'initial:i64 = const() {"value":39797}',b'initial:i64 = const() {"value":40000}'),
            (b'bound:i64 = const() {"value":18}',b'bound:i64 = const() {"value":17}'),
            (b'positive_dir:bool = compare.lt(xa,xt)',b'positive_dir:bool = compare.le(xa,xt)'),
            (b'p0:u64 = const() {"value":7302147801088}',b'p0:u64 = const() {"value":7302147735552}'),
        ]
        new_witnesses=[]
        for j,(before,after) in enumerate(new_mutations):
            assert ad.count(before)==1
            m=td/f'new-mutant-{j}.o';compile_hia(compiler,ad.replace(before,after),m)
            _,f=link(td/f'new-mutant-{j}.so',p,m)
            witness=next((v for v in range(-180,181) if checked(f,v)!=(0,model(v,table,gen))),None)
            assert witness is not None,j
            new_witnesses.append(witness)
        rec={'new_fused_compiled_mutants_detected':len(new_mutations),'new_fused_mutant_witnesses':new_witnesses,'status':'PASS'""")
patch("'typed_external_relocations':{P:'R_X86_64_PLT32'}","'typed_external_relocations':{},'historical_typed_external_relocations':{P:'R_X86_64_PLT32'}")
sys.path.insert(0,str(original.parent))
exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
