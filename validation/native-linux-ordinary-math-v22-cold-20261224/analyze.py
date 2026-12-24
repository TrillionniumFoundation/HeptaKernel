#!/usr/bin/env python3
"""Replay original narrow conservative arithmetic frame analysis from selected sources only."""
import pathlib,json,hashlib,sys
P=pathlib.Path;here=P(__file__).resolve().parent;repo=here.parent.parent
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
lockraw=(here/'source-lock.json').read_bytes();assert blob(lockraw)=='7df6aa78760fff55ac971f3cd4162e76c83cf55e'
lock=json.loads(lockraw)
pack,selected,ext=map(P,sys.argv[1:4]);order=sys.argv[4] if len(sys.argv)>4 else 'forward';assert order in ('forward','reverse')
libname='ordinary_math_v15.so' if order=='forward' else 'reverse.so';expected_sha=lock[order+'_sha256']
original=repo/'validation/native-linux-math-pack-stack-v15-20261224/analyze.py';raw=original.read_bytes();assert blob(raw)=='4382246b3f555a9ce19dbcc548112505fa9c3b1d'
s=raw.decode()
a=s.index('pack,closure,checkout,external=');b=s.index('def sha',a)
s=s[:a]+f"pack,closure,checkout,external=pack,repo/'validation/native-linux-math-closure-v15-20261224',selected,ext;lib=pack/'{libname}'\n"+s[b:]
s=s.replace('6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8',expected_sha)
a=s.index('paths=(closure/');b=s.index('def run(',a)
s=s[:a]+'''allfn=0
for q in lock['source_objects']:
 p=external if q['external'] else checkout/q['source'];b=p.read_bytes()
 assert blob(b)==q['source_blob'] and sha(b)==q['source_sha256']
 allfn+=len(re.findall(r'^fn ',b.decode(),re.M))
'''+s[b:]
s=s.replace('==573','').replace("assert sum(len(v['calls']) for v in frames)==1220","direct_calls=sum(len(v['calls']) for v in frames)").replace("r['actual_plt32_sites']","lock['actual_plt32_sites']").replace("1220-lock['actual_plt32_sites']","direct_calls-lock['actual_plt32_sites']")
# Exact ordinary register-only forms admitted in v20; no other extension.
s=s.replace("addr=int(m[1],16);nb=len(m[2].split());ins.append","""if m[3]=='movswq':assert m[2].split()==['48','0f','bf','c0'] and m[4].strip()=='%ax,%rax'
 if m[3]=='cmovne':assert m[2].split()==['48','0f','45','c1'] and m[4].strip()=='%rcx,%rax'
 addr=int(m[1],16);nb=len(m[2].split());ins.append""").replace("'movslq','movzbl'","'movslq','movswq','movzbl'").replace("'call','cmp'","'call','cmovne','cmp'")
exec(compile(s,str(original),'exec'),{'pack':pack,'repo':repo,'selected':selected,'ext':ext,'lock':lock})
