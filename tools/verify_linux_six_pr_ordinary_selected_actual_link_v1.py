#!/usr/bin/env python3
"""Actual fixed 180-object ordinary user-space link, not kernel admission or adoption."""
import argparse,collections,ctypes as C,hashlib,json,os,pathlib as P,re,resource,struct,subprocess as S,sys,importlib.util,random
p=argparse.ArgumentParser()
for k in ('compiler','plan','stage','smoke-root','smoke-stage','build'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];compiler=a.compiler.resolve();planroot=a.plan.resolve();stage=a.stage.resolve();build=a.build.resolve()
lock=json.loads((root/'compatibility/native-linux-six-pr-ordinary-selected-actual-link-v1-lock.json').read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,e):assert all(e[k]==v for k,v in ident(b).items()),'exact input identity mismatch';return b
def run(cmd,**kw):
 r=S.run(list(map(str,cmd)),stdout=S.PIPE,stderr=S.PIPE,timeout=60,**kw)
 if r.returncode:raise RuntimeError('ordinary tool failed: '+str(cmd[0])+': '+r.stderr.decode(errors='replace')[:1000])
 return r.stdout
assert sha(compiler.read_bytes())==lock['compiler_sha256']
plock=json.loads(check((planroot/lock['plan_lock']['path']).read_bytes(),lock['plan_lock']))
plan=json.loads(check((planroot/lock['plan_receipt']['path']).read_bytes(),lock['plan_receipt']))
recdir=(planroot/lock['plan_receipt']['path']).parent
parts={n:json.loads(check((recdir/n).read_bytes(),x)) for n,x in plock['shards'].items()}
def rows(prefix):return sum([parts[n] for n in sorted(parts) if n.startswith(prefix+'-')],[])
selected=rows('selected_rows');held=rows('held_rows');declared_edges=rows('source_typed_edges')
assert len(selected)==180 and len(held)==103 and len(declared_edges)==316
assert plan['total_future_disk_budget_bytes']==lock['resource_gate']['budget_cap']
ids={r['object_sha256'] for r in selected};assert not ids&{r['object_sha256'] for r in held} and plan['held_regular_provider'] not in ids
build.mkdir(parents=True,exist_ok=False)
snapshots=[];gate=lock['resource_gate']
def free(label,first=False):
 s=os.statvfs(build);avail=s.f_bavail*s.f_frsize;inodes=s.f_favail
 threshold=gate['start_bytes'] if first else gate['each_stage_bytes']
 assert avail>=threshold and avail>=gate['absolute_floor_bytes'] and inodes>=gate['inode_floor'],f'resource HOLD {label} {avail} {inodes}'
 size=sum(p.stat().st_size for p in build.rglob('*') if p.is_file())
 assert size+plan['actual_selected_source_bytes']<=gate['budget_cap'],f'build disk budget HOLD {label} {size}'
 snapshots.append(dict(phase=label,available_bytes=avail,available_inodes=inodes,build_disk_bytes=size))
free('start',True)
# Input source and actual declaration types, exact frozen staged bytes.
source={};typed_exports={};typed_imports={};owners={}
def signature(ps,rs,es):return (tuple(ps),tuple(rs.split(',') if rs else []),tuple(sorted(es.split(',') if es else [])))
for r in selected:
 h=r['object_sha256'];pin=r['source'];raw=check((stage/str(pin['pr'])/pin['path']).read_bytes(),pin['source_identity']);assert sha(raw)==r['source_sha256']
 source[h]=raw;t=raw.decode();ex=set(re.search(r'^exports\((.*?)\)',t,re.M).group(1).split(','));assert ex==set(r['exports'])
 functions={n:signature([x.split(':')[1] for x in args.split(',') if x],res,eff) for n,args,res,eff in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
 typed_exports[h]={n:functions[n] for n in ex}
 for n in ex:assert n not in owners;owners[n]=(h,functions[n])
 typed_imports[h]={n:signature(args.split(',') if args else [],res,eff) for n,args,res,eff in re.findall(r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)',t,re.M)}
edges=[]
for h,imports in typed_imports.items():
 for n,sig in imports.items():
  ph,ps=owners[n];assert sig==ps
  edges.append(dict(caller_object=h,provider_object=ph,symbol=n,parameters=list(sig[0]),results=list(sig[1]),effects=list(sig[2])))
assert len(owners)==477 and sorted(edges,key=lambda x:(x['caller_object'],x['symbol']))==declared_edges
free('exact_source_and_source_types')
# Independent parser of the actual ordinary ELF .hia.abi records. Does not
# instantiate or extend any existing HIA native graph-admission capacity gate.
TYPE={'u64':1,'u32':3,'u8':4,'bool':5,'readbuf':6,'mutbuf':7,'i64':11,'i32':13}
EFFECT={'read':2,'write':4,'trap':8}
def abi_records(raw):
 assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
 shoff=struct.unpack_from('<Q',raw,40)[0];stride,n,si=struct.unpack_from('<HHH',raw,58);assert stride==64 and 0<si<n and shoff+n*stride<=len(raw)
 sec=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*stride) for i in range(n)]
 def section(q):
  off,sz=q[4:6];assert off+sz<=len(raw);return raw[off:off+sz]
 names=section(sec[si]);found=[q for q in sec if names[q[0]:].split(b'\0',1)[0]==b'.hia.abi'];assert len(found)==1
 d=section(found[0]);assert d[:8]==b'HIALVW01';version,count,width=struct.unpack_from('<3Q',d,8);assert version==1 and width==320 and len(d)==32+320*count
 out={}
 for i in range(count):
  at=32+320*i;k,l,ar,rt,ef=struct.unpack_from('<5Q',d,at);assert k in (1,2) and 0<l<=128 and ar<=16
  ps=struct.unpack_from('<'+'Q'*ar,d,at+40);n=d[at+168:at+168+l].decode();symbol,calls,contract=struct.unpack_from('<3Q',d,at+296)
  assert (k,n) not in out;out[k,n]=(tuple(ps),rt,ef,calls)
 return out
def enc(sig):
 ps,rs,e=sig;assert len(rs)==1;return (tuple(TYPE[x] for x in ps),TYPE[rs[0]],sum(EFFECT[x] for x in e))
def check_machine(h,raw,obj):
 rec=abi_records(raw);expected={(2,n):enc(v) for n,v in typed_exports[h].items()};expected.update({(1,n):enc(v) for n,v in typed_imports[h].items()})
 assert set(rec)==set(expected) and all(rec[k][:3]==v for k,v in expected.items()),'actual machine typed ABI metadata mismatch'
 syms={x.split()[-1] for x in run(['nm','-g','--defined-only',obj]).decode().splitlines() if x.strip()};assert syms==set(typed_exports[h])
 undefined={x.split()[-1] for x in run(['nm','-u',obj]).decode().splitlines() if x.strip()};assert undefined==set(typed_imports[h]),'undefined symbol roster drift'
 rel=run(['readelf','-Wr',obj]).decode();lines=[x for x in rel.splitlines() if re.match(r'^\s*[0-9a-fA-F]{8,}\s+[0-9a-fA-F]{8,}\s+R_',x)]
 counts=collections.Counter()
 for line in lines:
  fields=line.split();assert fields[2]=='R_X86_64_PLT32' and fields[4] in typed_imports[h] and fields[-2:]==['-','4'],('unexpected relocation',line)
  counts[fields[4]]+=1
 for (kind,n),v in rec.items():
  if kind==1:assert counts[n]==v[3],('native ABI calls vs actual relocations',n,counts[n],v[3])
 return counts,rec
sets=[];machine=[];actual_relocations={}
for cold in range(2):
 d=build/f'cold_{cold}';d.mkdir();objs={}
 for i,r in enumerate(selected):
  h=r['object_sha256'];b=run([compiler],input=source[h],env={'PATH':''});expected_size=r['object_actual_bytes']
  if expected_size is not None:assert len(b)==expected_size,('known exact object size mismatch',h,len(b),expected_size)
  else:assert len(b)<=gate['object_unknown_cap'],'unknown object size cap'
  assert sha(b)==h,('exact historical machine object identity mismatch',h,sha(b))
  f=d/(h+'.o');f.write_bytes(b);counts,rec=check_machine(h,b,f);objs[h]=f
  if cold==0:
   machine.append(dict(object_sha256=h,bytes=len(b),actual_abi_record_count=len(rec),actual_export_count=len(typed_exports[h]),actual_import_count=len(typed_imports[h]),actual_plt32_count=sum(counts.values())))
   actual_relocations[h]=dict(counts)
  else:assert f.read_bytes()==sets[0][h].read_bytes()
  if i%20==19:free(f'cold_{cold}_{i+1}')
 sets.append(objs);free(f'cold_{cold}_complete')
# Full link is the ordinary system GNU ld, not a kernel admission operation.
def filecap(n):
 def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(n,n))
 return limit
def link(name,objects,cap=None,check=True):
 f=build/(name+'.so');cmd=['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',f,*objects]
 r=S.run(list(map(str,cmd)),stdout=S.PIPE,stderr=S.PIPE,timeout=60,preexec_fn=filecap(cap or gate['link_cap']))
 if check:assert r.returncode==0 and f.stat().st_size<=(cap or gate['link_cap']),('ordinary link failure',r.stderr.decode(errors='replace')[:2000])
 return f,r
images=[]
for k,seq in enumerate((list(sets[0].values()),list(reversed(sets[1].values())))):
 f,r=link('forward' if k==0 else 'reverse',seq)
 dyn={x.split()[-1] for x in run(['nm','-D','--defined-only',f]).decode().splitlines() if x.strip()}
 assert dyn==set(owners) and not run(['nm','-D','--undefined-only',f]).strip()
 assert '(NEEDED)' not in run(['readelf','-Wd',f]).decode()
 assert 'There are no relocations' in run(['readelf','-Wr',f]).decode()
 stack=next(l for l in run(['readelf','-Wl',f]).decode().splitlines() if 'GNU_STACK' in l);assert 'RWE' not in stack and 'RW' in stack
 images.append(dict(path=f,bytes=f.stat().st_size,sha256=sha(f.read_bytes()),dynamic_exports=len(dyn),undefined=0,dynamic_relocations=0,needed=0,non_executable_stack=True,terminal_exit=r.returncode,stderr_bytes=len(r.stderr)))
 free('linked_'+str(k))
# Old exact small six-lane numeric display recipe is a pure helper. We use its
# checked source/fixture extraction, not its historical link or main routine.
smokeroot=a.smoke_root.resolve();smokestage=a.smoke_stage.resolve()
for f in lock['original_smoke_files']:check((smokeroot/f['path']).read_bytes(),f)
recipe=next(f for f in lock['original_smoke_files'] if f['path'].startswith('tests/'))
spec=importlib.util.spec_from_file_location('fixed_ordinary_numeric_recipe',smokeroot/recipe['path']);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
smoke_lock=json.loads((smokeroot/next(f['path'] for f in lock['original_smoke_files'] if f['path'].startswith('compatibility/'))).read_text())
data={}
for r in smoke_lock['inputs']:
 b=(smokestage/str(r['pr'])/r['path']).read_bytes();assert len(b)==r['bytes'] and sha(b)==r['sha256'] and ident(b)['git_blob_sha1']==r['git_blob']
 data[r['pr'],r['path']]=b
 if r['kind']=='native_source':assert r['object_sha256'] in ids and source[r['object_sha256']]==b
c=s.orig_fixture(data);refs={}
for cfg in (12,14,16):
 refs[cfg]=[]
 for i,flags in enumerate((['-O0'],['-O2'],['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])):
  f=build/f'orig_{cfg}_{i}.c';f.write_bytes(c);so=f.with_suffix('.so')
  run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_PAGE_SHIFT='+str(cfg),*flags,'-fPIC','-shared',f,'-o',so]);refs[cfg].append(C.CDLL(str(so)))
free('original_numeric_fixture_profiles')
libs=[C.CDLL(str(x['path'])) for x in images];Q,I,PTR,Z=C.c_uint64,C.c_uint32,C.c_void_p,C.c_size_t;M=(1<<64)-1;M32=(1<<32)-1
dig=hashlib.sha256();calls=collections.Counter();cref_calls=0
def same(label,got,want):assert got==want,(label,got,want)
def cref(lib,n,row,count,typ=Q):
 i=(Q*len(row))(*row);o=(typ*count)();s.bind(lib,n,[C.POINTER(Q),C.POINTER(typ)],None)(i,o);return tuple(o)
def fmt(lib,n,values):
 i=(Q*len(values))(*values);out=C.create_string_buffer(512);f=s.bind(lib,n,[C.POINTER(Q),PTR],C.c_int);k=f(i,out);return bytes(out)[:k]
rng=random.Random(0x641440)
for i in range(4):
 values=[tuple(rng.randrange(1<<64) for _ in range(10)) for _ in range(i%5)]
 if i==1:values=[(9999999,)*10]*2
 if i==2:values=[(M,)*10]*4
 row=(len(values),)+tuple(v for z in values+[(0,)*10]*(4-len(values)) for v in z)
 sums=tuple(sum(row[1+j*10+k] for j in range(row[0]))&M for k in s.ORDER);ticks=tuple(v//10000000 for v in sums)
 cfg=(12,14,16)[i%3];mem=tuple(rng.randrange(1<<64) for _ in range(10))+(cfg,)
 if i==0:mem=(M,1,0,M,M,1,0,1,1,2,cfg)
 aa,af,ia,iff,rec,unrec,tot,hi,fre,hif,_=mem;kv=tuple((v<<(cfg-10))&M for v in (aa+af,ia+iff,tot-hi,fre-hif,rec+unrec))
 drow=(999999,999999,0,0) if i==0 else tuple(rng.randrange(1<<64) for _ in range(4));dv=tuple((v//1000000)&M32 for v in drow)+((((sum(drow)&M)//1000000)&M32),)
 for cf in refs[cfg]:
  same('original sum',cref(cf,'sum_values',row,10),sums);same('original ticks',tuple(s.bind(cf,'nsec_to_clock_t',[Q],Q)(v) for v in sums),ticks);same('original mem',cref(cf,'mem_values',mem,5),kv)
  for name in ('disk0','disk1'):
   out=(I*5)();s.bind(cf,name,[Q]*4+[C.POINTER(I)],None)(*drow,out);same('original disk',tuple(out),dv)
  same('original full tick',fmt(cf,'full_tick',ticks),s.lines(ticks,216)[1][:s.lines(ticks,216)[0]])
  same('original full mem',fmt(cf,'full_mem',kv),s.lines(kv,216,True)[1][:s.lines(kv,216,True)[0]])
  cref_calls+=16
 for lib in libs:
  same('supplied raw sum',s.word_call(lib,'native_linux_sched_proc_stat_sum_lp64_v1',row,10),sums);calls['439_stat_sum']+=1
  same('supplied tick',tuple(s.word_call(lib,'native_linux_times_nsec_to_clock_t_v1',(v,),1)[0] for v in sums),ticks);calls['441_ticks']+=10
  same('supplied mem',s.word_call(lib,'native_linux_sched_meminfo_numeric_fields_lp64_v1',mem,5),kv);calls['439_mem_using_434']+=1
  for cap in (0,37,216):
   for name,v,memory,label in (('native_linux_sched_stat_tick_line_v1',ticks,False,s.TICK_LABEL),('native_linux_sched_meminfo_decimal_lines_v1',kv,True,s.MEM_LABEL)):
    got=s.native_buf(lib,name,struct.pack('<'+'Q'*len(v),*v)+label,cap,skew=i%4);same('bounded exact supplied numeric display',got,s.lines(v,cap,memory));calls['438_442_format_provider_chain']+=1;dig.update(struct.pack('<Q',got[0])+got[1])
  f=s.bind(lib,'native_linux_blk_diskstat_single_ms_value_v1',[Q],I);g=s.bind(lib,'native_linux_blk_diskstat_total_ms_value_v1',[Q]*4,I);same('supplied disk numeric display',tuple(f(v) for v in drow)+(g(*drow),),dv);calls['440_disk_display']+=5
# Direct bit, byte, and math leaves in each actual union image.
def scalar(lib,n,types,ret,args,expect,label):
 got=s.bind(lib,n,types,ret)(*args);same(label,got,expect);dig.update((int(got)&M).to_bytes(8,'little'));calls[label]+=1
for lib in libs:
 for v in (0,1,2,3,255,1<<31,1<<63,M):
  scalar(lib,'native_linux_fls64_v1',[Q],Q,(v,),v.bit_length(),'434_fls')
  scalar(lib,'native_linux_hweight64_value_v1',[Q],Q,(v,),v.bit_count(),'434_hweight')
  scalar(lib,'native_linux_order_base_2_v1',[Q],C.c_int32,(v,),0 if v<=1 else (v-1).bit_length(),'442_log2_using_434')
 for x in (0,1,9,0x10,0x42,0x99,0xaa,0xff):
  scalar(lib,'native_linux_bcd2bin_v1',[Q],Q,(x,),(x&15)+10*(x>>4),'438_bcd')
  raw=bytes([x])+bytes(range(1,9));buf=C.create_string_buffer(raw)
  scalar(lib,'native_linux_get_unaligned_le64_v1',[PTR,Z,Q],Q,(C.addressof(buf),len(raw),1),int.from_bytes(raw[1:9],'little'),'438_fast_le64')
 for old,src,oc,tc in ((9,100,2,4),(8,70,0,1),(7,1,2,2),(M,M,1,2),(0,9,9,1)):
  ans=old if tc<=oc else ((old*oc+src)&M)//tc
  scalar(lib,'native_linux_blk_stat_mean_scalar_v1',[Q,Q,I,I],Q,(old,src,oc,tc),ans,'440_stat_mean_using_442')
 for load,exp,active,n in ((0,1884,2048,0),(0,1884,2048,1),(4096,2014,0,2),(2048,1884,2048,7),(0,0,4096,3)):
  power=2048;x=exp;count=n
  while count:
   if count&1:power=((power*x+1024)&M)>>11
   count>>=1
   if count:x=((x*x+1024)&M)>>11
  want=((load*power+active*(2048-power)+(2047 if load<=active else 0))&M)>>11
  scalar(lib,'native_linux_sched_calc_load_n_scalar_lp64_v1',[Q,Q,Q,I],Q,(load,exp,active,n),want,'439_calc_load_n')
 for v,dv in ((0,1),(M,1),(M,2),(1<<63,0xffffffff)):
  scalar(lib,'native_linux_div_u64_scalar_v1',[Q,I],Q,(v,dv),v//dv,'442_div_u64')
for lib in libs:
 for name,raw,cap in (('native_linux_sched_proc_stat_sum_lp64_v1',struct.pack('<41Q',5,*([0]*40)),80),('native_linux_sched_meminfo_numeric_fields_lp64_v1',struct.pack('<11Q',*([0]*10),13),40),('native_linux_sched_stat_tick_line_v1',struct.pack('<10Q',*([0]*10))+b'X'+s.TICK_LABEL[1:],216)):
  assert s.native_buf(lib,name,raw,cap)==(s.ERR,None);calls['refusal_no_writes']+=1
free('six_lane_small_real_smoke')
# Actual ordinary missing providers and duplicate selected object refusal.
controls={};objs=sets[0]
for label,n in [('missing_div','native_linux_div_u64_scalar_v1'),('missing_fls','native_linux_fls64_v1'),('missing_decimal','native_linux_num_to_str_at_v1')]:
 h=owners[n][0];f,r=link(label,[v for k,v in objs.items() if k!=h],check=False,cap=2*1024*1024)
 assert r.returncode!=0 and n.encode() in r.stderr,(label,r.returncode,r.stderr[:1000]);controls[label]=dict(exit=r.returncode,stderr_sha256=sha(r.stderr));f.unlink(missing_ok=True)
h=plan['explicit_fast_provider'];f,r=link('duplicate_selected_fast',[*objs.values(),objs[h]],check=False,cap=2*1024*1024)
assert r.returncode!=0 and b'multiple definition' in r.stderr;controls['duplicate_selected_fast']=dict(exit=r.returncode,stderr_sha256=sha(r.stderr));f.unlink(missing_ok=True)
# Wrong ordinary decimal provider is same symbol+ABI, with a single numeric literal changed.
h=owners['native_linux_num_to_str_at_v1'][0];raw=source[h];needle=b'b_ascii:u64 = const() {"value":48}';assert raw.count(needle)==1
w=run([compiler],input=raw.replace(needle,b'b_ascii:u64 = const() {"value":49}'),env={'PATH':''});assert len(w)<=gate['object_unknown_cap'] and sha(w)!=h
wobj=build/'wrong_decimal.o';wobj.write_bytes(w);assert set(abi_records(w))==set(abi_records(objs[h].read_bytes()))
wrong,wr=link('wrong_decimal',[wobj if k==h else v for k,v in objs.items()],cap=3*1024*1024);wl=C.CDLL(str(wrong))
for n,v,lab,memory in [('native_linux_sched_stat_tick_line_v1',(42,)*10,s.TICK_LABEL,False),('native_linux_sched_meminfo_decimal_lines_v1',(42,)*5,s.MEM_LABEL,True)]:
 assert s.native_buf(wl,n,struct.pack('<'+'Q'*len(v),*v)+lab,216)!=s.lines(v,216,memory)
controls['wrong_same_symbol_decimal']=dict(object_sha256=sha(w),actual_two_downstream_disagreements=2,linked_sha256=sha(wrong.read_bytes()))
free('negative_controls_complete')
out=dict(status='PASS_ORDINARY_SELECTED_LINK_ONLY',scope=lock['scope'],plan_head=lock['plan_head'],selected_objects=len(selected),held_objects=len(held),selected_exports=len(owners),source_typed_edges=len(edges),machine_abi_records=sum(x['actual_abi_record_count'] for x in machine),machine_import_records=sum(x['actual_import_count'] for x in machine),machine_actual_plt32=sum(x['actual_plt32_count'] for x in machine),machine_nonzero_import_edges=sum(len(x) for x in actual_relocations.values()),two_cold_machine_objects_identical=True,machine_object_sizes=machine,actual_plt32_by_object=actual_relocations,ordered_link_images=[{k:v for k,v in d.items() if k!='path'} for d in images],actual_original_C_profiles=['O0','O2','O2-fatal-UBSan'],original_C_numeric_calls=cref_calls,positive_smoke_and_refusal_counts=dict(calls),smoke_transcript_sha256=dig.hexdigest(),actual_controls=controls,resource_snapshots=snapshots,actual_max_build_disk_bytes=max(x['build_disk_bytes'] for x in snapshots),selected_source_bytes=plan['actual_selected_source_bytes'],full_kernel_gate='HOLD',native_kernel_admission_gate_changed=False,actual_linux_replacements=0,production_integration=False)
print(json.dumps(out,indent=2,sort_keys=True))
