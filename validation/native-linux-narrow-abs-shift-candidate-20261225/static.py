import pathlib,sys,json,tempfile,re
P=pathlib.Path(__file__).resolve().parent;g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,source,pin,sha,run,st,total,cc=[g[n] for n in ('R','H','repo','source','pin','sha','run','st','total','cc')]
base=json.loads((P/'baseline.json').read_text());assert min(r['old_over_C'] for r in base['costs'])>1
begin=source.index(b'fn narrow_abs_signed(');end=source.index(b'\nend\n',begin)+5
new=b'''fn narrow_abs_signed(bits:u64,w:u64) -> (u64) effects(trap) entry(start)
block start(bits:u64,w:u64)
  sixtyfour:u64 = const() {"value":64}
  shift:u64 = int.sub.wrap(sixtyfour,w)
  left:u64 = int.shl.checked(bits,shift)
  signed_left:i64 = int.cast(left) {"mode":"wrap"}
  signed_shift:i64 = int.cast(shift) {"mode":"wrap"}
  sign_extended:i64 = int.shr.checked(signed_left,signed_shift)
  result:u64 = int.cast(sign_extended) {"mode":"wrap"}
  ret(result)
end
'''
candidate=source[:begin]+new+source[end:];assert candidate[:begin]==source[:begin] and candidate[begin+len(new):]==source[end:];(P/'candidate.hepta').write_bytes(candidate)
# All allowed width classes shift by 32/48/56. No discarded bits can affect the low w bits or sign.
proof=[]
for w in (8,16,32):
 vals=list(range(1<<w)) if w==8 else [0,1,2,(1<<(w-1))-1,1<<(w-1),(1<<w)-1]
 for low in vals:
  for high in (0,1<<w,((1<<64)-1)^((1<<w)-1)):
   b=low|high;ss=64-w;left=(b<<ss)&((1<<64)-1);left=left-(1<<64) if left>>63 else left;want=low-(1<<w) if low>>(w-1) else low;assert left>>ss==want
 proof.append({'width':w,'shift':64-w,'basis_checks':len(vals)*3})
out=[];objs=[]
with tempfile.TemporaryDirectory(dir='/tmp') as t:
 d=pathlib.Path(t)
 for i in (1,2):
  o=d/f'new{i}.o';o.write_bytes(run(cc,input=candidate,env={'PATH':''}));objs.append(sha(o.read_bytes()));old=H/f'ordinary_math_v23_independent_cold{i}'/'objects/47.o';assert sha(old.read_bytes())==pin['object_sha256']
  def abi(o):
   p=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(p),o,d/'copy.o');return p.read_bytes()
  assert abi(o)==abi(old) and b'R_X86_64_PLT32' not in run('readelf','-Wr',o)
  lib=P/f'new{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',o,'-o',lib);p=st.analyze(lib,total);out.append({'cold':i,'sha256':sha(lib.read_bytes()),'abi_sha256':sha(abi(o)),'static':p})
 assert objs[0]==objs[1]
 print(json.dumps({'source_sha256':sha(candidate),'object_sha256':objs[0],'width_proof_checks':proof,'strict_all':all(x['static']['engineering_pass']==4 for x in out),'results':out},indent=2))
