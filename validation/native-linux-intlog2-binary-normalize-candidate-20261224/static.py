#!/usr/bin/env python3
"""Reuse exact ordinary machine decoder while qualifying only a singleton scalar ELF."""
import pathlib,hashlib,sys,re
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
orig=root/'validation/native-linux-math-pack-stack-v15-20261224/analyze.py'
raw=orig.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='4382246b3f555a9ce19dbcc548112505fa9c3b1d'
s=raw.decode();lib=P(sys.argv[1]);src=here/'candidate.hepta'
rawsrc=src.read_bytes();expected=hashlib.sha256(lib.read_bytes()).hexdigest()
a=s.index('pack,closure,checkout,external=');b=s.index('def sha',a)
s=s[:a]+f"lib=P({str(lib)!r})\n"+s[b:]
a=s.index('assert sha(lib.read_bytes())');b=s.index('def run(',a)
s=s[:a]+f"""assert sha(lib.read_bytes())=={expected!r}
raw=P({str(src)!r}).read_bytes()
allfn=len(re.findall(r'^fn ',raw.decode(),re.M))
r={{'exports':1,'sources':{{'candidate':{{'exports':['native_linux_intlog2_scalar_v1']}}}},'actual_plt32_sites':0}}
expected_calls=len(re.findall(rb' = call\\(',raw))+1
"""+s[b:]
s=s.replace("==573","").replace("assert sum(len(v['calls']) for v in frames)==1220","assert sum(len(v['calls']) for v in frames)==expected_calls").replace('==221 and','==1 and').replace("1220-r['actual_plt32_sites']","expected_calls")
s=s.replace("addr=int(m[1],16);nb=len(m[2].split());ins.append","""if m[3]=='cmovne':assert m[2].split()==['48','0f','45','c1'] and m[4].strip()=='%rcx,%rax'
 addr=int(m[1],16);nb=len(m[2].split());ins.append""").replace("'call','cmp'","'call','cmovne','cmp'")
exec(compile(s,str(orig),'exec'),globals())
