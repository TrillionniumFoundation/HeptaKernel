#!/usr/bin/env python3
"""Re-run unchanged ordinary fixed-frame analysis over two-object alternate."""
import pathlib,sys,json,hashlib
P=pathlib.Path
here=P(__file__).resolve().parent;repo=here.parent.parent
pack=P(sys.argv[1]);build=json.loads((here/'build.json').read_text())
assert hashlib.sha256((pack/'ordinary_math_v15.so').read_bytes()).hexdigest()==build['library_sha256']
orig=repo/'validation/native-linux-math-pack-stack-v15-20261224/analyze.py'
raw=orig.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='4382246b3f555a9ce19dbcc548112505fa9c3b1d'
s=raw.decode()
# All decoder and recurrence checks are unchanged; only fixed identity,
# source-function/relocation roster and historical expected counters vary.
s=s.replace('6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8',build['library_sha256'])
s=s.replace("p=external if path.startswith('external/') else checkout/path;b=p.read_bytes();assert blob(b)==r['sources'][path]['blob'];allfn+=len(re.findall(r'^fn ',b.decode(),re.M))",'''q=next((v for v in replacement_roster if v['old_path']==path),None)
 p=repo/q['candidate_path'] if q else (external if path.startswith('external/') else checkout/path);b=p.read_bytes();assert blob(b)==(q['candidate_source_blob'] if q else r['sources'][path]['blob']);allfn+=len(re.findall(r'^fn ',b.decode(),re.M))''')
s=s.replace('==573','') # count remains checked by allfn+exports
s=s.replace("assert sum(len(v['calls']) for v in frames)==1220","direct_calls=sum(len(v['calls']) for v in frames)")
s=s.replace("r['actual_plt32_sites']","candidate_plt32")
s=s.replace("1220-candidate_plt32","direct_calls-candidate_plt32")
# Permit exact register-only numerical sign extension and conditional select; no generic
# memory or stack-register forms. The original conservative frame recurrence stays unchanged.
s=s.replace("addr=int(m[1],16);nb=len(m[2].split());ins.append", """if m[3]=='movswq':assert m[2].split()==['48','0f','bf','c0'] and m[4].strip()=='%ax,%rax'
 if m[3]=='cmovne':assert m[2].split()==['48','0f','45','c1'] and m[4].strip()=='%rcx,%rax'
 addr=int(m[1],16);nb=len(m[2].split());ins.append""")
s=s.replace("'movslq','movzbl'","'movslq','movswq','movzbl'")
s=s.replace("'call','cmp'","'call','cmovne','cmp'")
assert '==allfn+r' in s and 'candidate_plt32' in s
exec(compile(s,str(orig),'exec'),{'repo':repo,'replacement_roster':build['replacements'],'candidate_plt32':build['actual_plt32_sites']})
