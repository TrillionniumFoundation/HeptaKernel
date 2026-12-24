#!/usr/bin/env python3
"""Exact historical ordinary intlog numerical test, with fixed old/alternate and new arms."""
import hashlib,pathlib,sys,json,re
P=pathlib.Path
original=P(sys.argv.pop(1)).resolve()
candidate=P(sys.argv.pop(1)).resolve()
corpus=P(sys.argv.pop(1)).resolve()
metadata=candidate.parent/'table.json'
meta=json.loads(metadata.read_text());assert len(meta)==16
packed_source=[int(x) for x in re.findall(r'p[0-3]:u64 = const\(\) \{"value":(\d+)\}',candidate.read_text().split('fn log_chunk_0',1)[1].split('fn log_read(',1)[0])]
assert packed_source==[g['packed'] for g in meta]
raw=original.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='590ff9b2226146914063e5fd189ba8fc74a333fb14832b1f27c7ffb1a30e267c'
s=raw.decode()
def patch(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
patch("SRC=ROOT/'src/linux_int_log_v1.hepta'","SRC=Path("+repr(str(candidate))+")")
patch("==SRC.read_bytes()","==(ROOT/'src/linux_int_log_v1.hepta').read_bytes()")
patch("return table","""meta=json.loads(Path(METAPATH).read_text())
    assert len(meta)==16
    for k,r in enumerate(meta):
        q=r['packed'];assert r['base_index']==16*k and q<2**63
        for j in range(16):
            actual=(q&65535)+((q>>16)&511)*j-(((q>>25)&63)*j*(j-1)//64)+((q>>(31+2*j))&3)
            assert actual==table[16*k+j]
    return table""")
patch("METAPATH",repr(str(metadata)))
patch("assert (obj,so)==(obj2,so2)","""assert (obj,so)==(obj2,so2)
        old,op,oq,oo,os=native(compiler,(ROOT/'src/linux_int_log_v1.hepta').read_bytes(),td/'historical.so')
        v2,vp,vq,vo,vs=native(compiler,(ROOT/'validation/native-linux-intlog-stack-v2-20261224/candidate.hepta').read_bytes(),td/'historical-v2.so')
        assert oo==OLDOBJ and vo==V2OBJ""")
patch("OLDOBJ","'82b17af0777e21bad467acb303f782dc293b7c48fa91052918c12740d1f74dcf'");patch("V2OBJ","'e7f91570d5271f0563ee485583682436145f00b4d1600fdbfcfaac2563a0bbf6'")
patch("transcript=hashlib.sha256()","transcript=hashlib.sha256();corpus=open("+repr(str(corpus))+",'xb')")
patch("assert (p(v),q(v))==(p2(v),q2(v))==want[:2],v","assert (p(v),q(v))==(p2(v),q2(v))==(op(v),oq(v))==(vp(v),vq(v))==want[:2],v")
patch("assert checked(n,v,skew=j%8)==checked(n2,v,skew=j%8)==(0,want),v","assert checked(n,v,skew=j%8)==checked(n2,v,skew=j%8)==checked(old,v,skew=j%8)==checked(v2,v,skew=j%8)==(0,want),v")
patch("transcript.update(struct.pack('<4I',v,*want))","transcript.update(struct.pack('<4I',v,*want));corpus.write(struct.pack('<4Q',v,*want))")
patch("refusals=0","corpus.close();refusals=0")
patch("for a in (n,n2):","for a in (n,n2,old,v2):")
patch("packed0=sum(table[j]<<(16*j) for j in range(4))","packed0=3086316676605542400")
assert s.count("packed_0_1:u64")==2
s=s.replace("packed_0_1:u64","p0:u64")
patch('coefficient:u64 = const() {"value":646456993}','coefficient:u64 = const() {"value":646456993}\\n  product:u64 = int.mul.wrap(l2wide,coefficient)')
patch('coefficient:u64 = const() {"value":600000000}','coefficient:u64 = const() {"value":600000000}\\n  product:u64 = int.mul.wrap(l2wide,coefficient)')
patch('two:u64 = const() {"value":2}','empty:bool = compare.eq(value,zero)\\n  two:u64 = const() {"value":2}')
patch('two:u64 = const() {"value":1}','empty:bool = compare.eq(value,zero)\\n  two:u64 = const() {"value":1}')
sys.path.insert(0,str(original.parent))
exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
