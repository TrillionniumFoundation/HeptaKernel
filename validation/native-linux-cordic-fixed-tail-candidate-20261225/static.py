import pathlib,sys,json,hashlib,subprocess,re,tempfile
P=pathlib.Path(__file__).resolve().parent
g={'__file__':str(P/'baseline.py')};exec(compile((P/'baseline.py').read_text().split('\nwith tempfile.TemporaryDirectory(dir=')[0],str(P/'baseline.py'),'exec'),g)
R,H,repo,srcs,pins,idx,sha,run,st,total,table=[g[n] for n in ('R','H','repo','srcs','pins','idx','sha','run','st','total','table')]
baseline=json.loads((P/'baseline.json').read_text());assert min(a['old_over_C'] for a in baseline['costs'])>1
compiler=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2';assert sha(compiler.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
old=srcs[0];i=old.index(b'fn cordic_atan(');prefix=old[:i];h=old[i:];blocks={x.split(b'(')[0].decode():b'block '+x for x in h.split(b'block ')[1:]};assert list(blocks)==['start','t_0_9','t_0_4','t_0_2','t_0_1','t_1_2','t_2_4','t_2_3','t_3_4','t_4_9','t_4_6','t_4_5','t_5_6','t_6_9','t_6_7','t_7_9','t_7_8','t_8_9','unpack']
# Every reachable k >=7 and <18 is exact, not an approximation.
proof=[]
for k in range(7,18):
 value=((3754936>>(k-1))+1)>>1;assert value==table[k];proof.append([k,value,table[k]])
head=b'''fn cordic_atan(iter:i64) -> (i64) effects(trap) entry(start)
block start(iter:i64)
  seven:i64 = const() {"value":7}
  early:bool = compare.lt(iter,seven)
  branch early early_group(iter) tail_range(iter)
block early_group(e:i64)
  four:i64 = const() {"value":4}
  early_low_bool:bool = compare.lt(e,four)
  branch early_low_bool t_0_4(e) t_3_4(e)
'''
# t_0_4 must split <2 and existing next pair; t_2_4 unnecessary.
head=head.replace(b't_0_4(e) t_3_4(e)',b'early_low(e) early_high(e)')
head+=b'''block early_low(el:i64)
  two:i64 = const() {"value":2}
  take0:bool = compare.lt(el,two)
  branch take0 t_0_1(el) t_1_2(el)
block early_high(eh:i64)
  six:i64 = const() {"value":6}
  take4:bool = compare.lt(eh,six)
  branch take4 t_2_3(eh) t_3_4(eh)
block tail_range(tr:i64)
  eighteen:i64 = const() {"value":18}
  valid:bool = compare.lt(tr,eighteen)
  branch valid formula(tr) t_8_9(tr)
block formula(k:i64)
  formula_one:i64 = const() {"value":1}
  previous:i64 = int.sub.wrap(k,formula_one)
  constant:i64 = const() {"value":3754936}
  scaled:i64 = int.shr.checked(constant,previous)
  plus:i64 = int.add.wrap(scaled,formula_one)
  result:i64 = int.shr.checked(plus,formula_one)
  ret(result)
'''
# Early pair constants are byte-identical; fallback k>=18 retains prior unexported helper behavior.
source=prefix+head+b''.join(blocks[k] for k in ('t_0_1','t_1_2','t_2_3','t_3_4','t_8_9','unpack'))
assert source[:i]==old[:i];(P/'candidate.hepta').write_bytes(source)
out=[];objs=[]
with tempfile.TemporaryDirectory(dir='/tmp') as d:
 d=pathlib.Path(d)
 for i in (1,2):
  o=d/f'new{i}.o';o.write_bytes(run(compiler,input=source,env={'PATH':''}));objs.append(sha(o.read_bytes()));oo=[H/f'ordinary_math_v23_independent_cold{i}'/'objects'/f'{k:02d}.o' for k in idx];assert [sha(p.read_bytes()) for p in oo]==[p['object_sha256'] for p in pins]
  def abi(p):
   a=d/'abi';run('objcopy','--dump-section','.hia.abi='+str(a),p,d/'copy.o');return a.read_bytes()
  assert abi(o)==abi(oo[0]);newobjs=[o,oo[1]]
  assert all(b'R_X86_64_PLT32' not in run('readelf','-Wr',x) for x in newobjs)
  lib=P/f'new{i}.so';run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*(newobjs if i==1 else newobjs[::-1]),'-o',lib)
  count=sum(len(re.findall(rb'^fn ',b,re.M)) for b in [source,srcs[1]]);proofst=st.analyze(lib,count);out.append({'cold':i,'sha256':sha(lib.read_bytes()),'abi_sha256':sha(abi(o)),'static':proofst})
assert objs[0]==objs[1]
print(json.dumps({'source_sha256':sha(source),'object_sha256':objs[0],'tail_table_equalities':proof,'strict_all':all(z['static']['engineering_pass']==2 for z in out),'results':out},indent=2))
