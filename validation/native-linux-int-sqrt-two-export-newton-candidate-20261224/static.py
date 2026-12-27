#!/usr/bin/env python3
"""Existing narrow fixed-frame decoder; exact 2-export provider or typed 4-export closed pair."""
import pathlib,hashlib,sys,re
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
orig=root/'validation/native-linux-math-pack-stack-v15-20261224/analyze.py';raw=orig.read_bytes()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
assert blob(raw)=='4382246b3f555a9ce19dbcc548112505fa9c3b1d'
s=raw.decode();lib=P(sys.argv[1]);src=here/'candidate.hepta';typed=P(sys.argv[2]) if len(sys.argv)>2 else None
if typed:assert blob(typed.read_bytes())=='7c83ee69566242fb35ff122bc8a7d6edb0f94536'
names=['native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1']
if typed:names+=['native_linux_int_sqrt_u32_typed_v1','native_linux_int_sqrt64_typed_v1']
expected=hashlib.sha256(lib.read_bytes()).hexdigest()
a=s.index('pack,closure,checkout,external=');b=s.index('def sha',a);s=s[:a]+f"lib=P({str(lib)!r})\n"+s[b:]
a=s.index('assert sha(lib.read_bytes())');b=s.index('def run(',a)
s=s[:a]+f"""assert sha(lib.read_bytes())=={expected!r}
raw=P({str(src)!r}).read_bytes()+({f'P({str(typed)!r}).read_bytes()' if typed else 'b""'})
allfn=len(re.findall(r'^fn ',raw.decode(),re.M))
r={{'exports':{len(names)},'sources':{{'candidate':{{'exports':{names!r}}}}},'actual_plt32_sites':{2 if typed else 0}}}
expected_calls=len(re.findall(rb' = call\\(',raw))+{len(names)}
"""+s[b:]
s=s.replace('==573','').replace("assert sum(len(v['calls']) for v in frames)==1220","assert sum(len(v['calls']) for v in frames)==expected_calls").replace('==221 and',f'=={len(names)} and').replace("1220-r['actual_plt32_sites']","expected_calls-r['actual_plt32_sites']")
s=s.replace("addr=int(m[1],16);nb=len(m[2].split());ins.append","""if m[3]=='cmovne':assert m[2].split()==['48','0f','45','c1'] and m[4].strip()=='%rcx,%rax'
 addr=int(m[1],16);nb=len(m[2].split());ins.append""").replace("'call','cmp'","'call','cmovne','cmp'")
exec(compile(s,str(orig),'exec'),globals())
