#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous numeric capacity: strict-first isolated derived arithmetic and original formatting witnesses."""
import argparse,ctypes as C,hashlib,importlib,json,os,random,re,struct,sys
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_numeric_lines_capacity_v1_native import ROOT,N,LINE,LOCK,model,check,LABELS,LABELS4,LABELS5,LITERALS,LITERALS4,LITERALS5,SUFFIX,line_model,line4,line5
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
PRIOR=ROOT/'validation/native-linux-sched-supplied-numeric-lines-capacity-v1-20261224/receipt.json'
OLD=ROOT/'src'/(N+'.hepta')
NEW=Path(__file__).resolve().parents[1]/'src/linux_sched_supplied_numeric_lines_capacity_grouped_v2.hepta'
HOST=Path(__file__).resolve().parent/'fixtures/linux_sched_supplied_numeric_lines_capacity_grouped_v2/guard.c'
def groups():
 rng=random.Random(0x7322);boundary=sorted({0,1,MAX,*[10**i for i in range(1,20)],*[10**i-1 for i in range(1,20)]})
 out=[]
 for labels,literal,ref in ((LABELS4,LITERALS4,line4),(LABELS5,LITERALS5,line5),(LABELS,LITERALS,line_model)):
  n=len(labels);rr=[(0,)*n,(MAX,)*n]+[tuple(v if i==j else 0 for i in range(n)) for j in range(n) for v in boundary]+[tuple(rng.randrange(1<<64) for _ in labels) for _ in range(128)]
  out.append((labels,literal,ref,rr))
 return out
def native(so):
 f=getattr(C.CDLL(str(so)),'native_'+N);f.argtypes=[C.c_void_p,C.c_size_t]*2;f.restype=C.c_uint64;return f
def cap_native(f,raw,il=None,ol=16,skew=0):
 off=19+skew;i=C.create_string_buffer(b'\x81'*off+raw+b'\x61'*40);o=C.create_string_buffer(b'\x71'*off+b'\xa5'*40+b'\x61'*20);i0,o0=bytes(i),bytes(o)
 n=f(C.addressof(i)+off,len(raw) if il is None else il,C.addressof(o)+off,ol);x=bytes(o);assert bytes(i)==i0 and x[:off]==o0[:off] and x[off+16:]==o0[off+16:]
 if n==ERR:assert x==o0;return n,None
 assert n==0;return 0,struct.unpack('<2Q',x[off:off+16])
def static_graph(b,src,objs,tag):
 so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so]);ns,c=names_count(src)
 try:out=analyze(so,c,ns)
 except AssertionError as e:out={'status':'HOLD','reason':str(e)}
 return so,out
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','provider-root','original','decimal-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());co=a.compiler.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN
 check(a);raw=(a.original/'meminfo.c').read_bytes()
 for label in set(LABELS+LABELS4+LABELS5):assert raw.count(b'show_val_kb(m, "'+label+b'"')==1
 prior=json.loads(PRIOR.read_bytes());lock=json.loads(LOCK.read_bytes());assert sha(LOCK.read_bytes())==prior['original_provider_lock_sha256']
 for k in ('receipt','source_lock','oracle_test','append_receipt'):
  q=lock[k];assert blob((a.decimal_root/q['path']).read_bytes())==q['blob']
 sys.path.insert(0,str(a.decimal_root/'tests'));import linux_seq_decimal_values_native_v1 as sd
 old=OLD.read_bytes();new=NEW.read_bytes();assert sha(old)==prior['source_sha256'];assert old.split(b'fn bounded_width(',1)[0]==new.split(b'fn bounded_width(',1)[0] and old[old.index(b'fn mif_read('):]==new[new.index(b'fn mif_read('):]
 sources={'old':old,'new':new,'line':(ROOT/'src'/(LINE+'.hepta')).read_bytes()};imp={'old':{},'new':{},'line':{'native_linux_seq_put_decimal_ull_width_v1':1,'native_linux_seq_write_values_v1':1}}
 for n,v in lock['modules'].items():
  s=(a.decimal_root/'src'/(n+'.hepta')).read_bytes();assert (sha(s),blob(s))==(v['source_sha256'],v['source_blob']);sources[n]=s;imp[n]=v['relocs']
 objs={}
 for n,s in sources.items():
  o=[compile_hia(co,s,b,n+'-'+k,imp[n]) for k in ('a','b')];assert o[0].read_bytes()==o[1].read_bytes();objs[n]=o
  if n in lock['modules']:assert sha(o[0].read_bytes())==lock['modules'][n]['object_sha256']
  elif n=='line':assert sha(o[0].read_bytes())==prior['provider_identities'][LINE]['object']
  elif n=='old':assert sha(o[0].read_bytes())==prior['native_object_sha256']
 standalone={};full={}
 for n in ('old','new'):
  ss=[];ff=[]
  for i,o in enumerate(objs[n]):
   so,st=static_graph(b,[sources[n]],[o],f'{n}-{i}');assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass'];ss.append(dict(order=i,static=st,object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes())))
   keys=[n,'line',*lock['modules']];seq=keys if i==0 else keys[::-1];so,st=static_graph(b,[sources[k] for k in keys],[objs[k][i] for k in seq],f'{n}-complete-{i}');assert st=={'status':'HOLD','reason':"('unknown opcode', ['jae', 'jbe'])"};ff.append(dict(order=seq,static=st,library_sha256=sha(so.read_bytes())))
  standalone[n]=ss;full[n]=ff
 # No actual invocation of the prior complete formatter graph. Standalone
 # old/new derived capacity passed strict; original C formatting is exact.
 oldf=native(b/'old-0.so');newfs=[native(b/f'new-{i}.so') for i in (0,1)];cb=b/'original';cb.mkdir();sd.cbuild(cb);refs=[]
 for i in range(3):
  lib=C.CDLL(str(cb/f'seq{i}.so'));f=lib.seq_put_decimal_ull_width;f.argtypes=[C.POINTER(sd.State),C.c_void_p,C.c_uint64,C.c_uint32];f.restype=None
  g=lib.seq_write;g.argtypes=[C.POINTER(sd.State),C.c_char_p,C.c_size_t];g.restype=C.c_int;refs.append((f,g))
 def orig(f,g,labels,z,cap):
  off=19;buf=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(buf);st=sd.State(C.addressof(buf)+off,cap,0,0)
  for label,v in zip(labels,z):
   d=C.create_string_buffer(label+b'\0');f(C.byref(st),C.addressof(d),v,8);g(C.byref(st),SUFFIX,len(SUFFIX))
  x=bytes(buf);assert x[:off]==old[:off] and x[off+cap:]==old[off+cap:];return st.count,x[off:off+cap]
 count=checks=bad=0;digest=hashlib.sha256();slots=set();guard=[]
 for labels,literal,ref,rr in groups():
  n=len(labels)
  for j,z in enumerate(rr):
   raw=struct.pack('<'+'Q'*n,*z);pair=model(z);assert all(cap_native(f,raw,skew=j%8)==(0,pair) for f in [oldf,*newfs]);L,M=pair;fmt=b''.join(l+b' '*max(0,8-len(str(v)))+str(v).encode()+SUFFIX for l,v in zip(labels,z));assert len(fmt)==L and 28*n<=L<=40*n
   if j<8:guard.append((z,pair,0,8*n,16))
   for i,v in enumerate(z):slots.add((n,i,max(8,len(str(v)))))
   for cap in (L-1,L,M,M+1):
    want=ref(z,cap);assert all(orig(f,g,labels,z,cap)==want for f,g in refs)
    assert (want[0]==L and want[0]<cap and want[1][:L]==fmt)==(cap>=M) and (want[0]==L and want[1][:L]==fmt)==(cap>=M)
    checks+=1;digest.update(want[1])
   count+=1;digest.update(raw+struct.pack('<2Q',*pair))
  z=(0,)*n;raw=struct.pack('<'+'Q'*n,*z)
  for il,ol in ((len(raw)-1,16),(len(raw)+1,16),(len(raw),15),(len(raw),17)):
   assert all(cap_native(f,raw,il,ol)==(ERR,None) for f in newfs);bad+=2;guard.append((z,(0,0),ERR,il,ol))
 assert count==prior['comparison_profile_rows']==1005 and checks==prior['comparison_cases']==4020 and len(slots)==prior['all_width_slot_classes']==195 and digest.hexdigest()==prior['transcript_sha256']
 mutants=[]
 for tag,x,y,z in [('exact_fill',b'cap:u64 = int.add.wrap(ot,one)',b'cap:u64 = int.add.wrap(ot,zero)',(0,)*4),('wrong_decimal_threshold',b'thresh9:u64 = const() {"value":1000000000}',b'thresh9:u64 = const() {"value":100000000}',(100000000,0,0,0))]:
  ms=new.replace(x,y);assert ms!=new;o=compile_hia(co,ms,b,tag,{});so,st=static_graph(b,[ms],[o],tag);assert st['entries']['native_'+N]['old_16KiB_engineering_bound_pass'];assert cap_native(native(so),struct.pack('<4Q',*z))!=(0,model(z));mutants.append(dict(name=tag,object_sha256=sha(o.read_bytes()),static=st['entries']['native_'+N]))
 header=b/'rows.h';header.write_text('static const struct row rows[]={'+','.join('{{'+','.join(str(x)+'ULL' for x in (*z,*([0]*(6-len(z)))))+'},{'+','.join(str(x)+'ULL' for x in pair)+'},'+str(rc)+'ULL,'+str(il)+','+str(ol)+'}' for z,pair,rc,il,ol in guard)+'};\n')
 guards=[]
 for n in ('old','new'):
  for i in (0,1):
   so=b/f'{n}-{i}.so';exe=b/f'guard-{n}-{i}';run(['gcc','-O2','-pthread','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
   g=json.loads(run([exe]));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(guard),'stack_guard_faults':2};guards.append(dict(label=n,order=i,actual_guard=g,consumer_sha256=sha(exe.read_bytes())))
 out=dict(status='PASS_STANDALONE_DERIVED_ONLY',scope='anonymous supplied numeric capacity formula, no actual proc/meminfo/system state',historical_capacity_rows=count,new_native_calls=2*count,old_standalone_native_calls=count,original_formatter_C_cases=checks,original_formatter_C_profile_comparisons=3*checks,original_C_profiles=3,all_width_slot_classes=len(slots),invalid_shape_no_write=bad,full_transcript_sha256=digest.hexdigest(),strict_first=True,standalone_static=standalone,full_existing_formatter_static=full,actual_full_native_formatter_calls=0,full_native_formatter_HOLD=True,prior_receipt_sha256=sha(PRIOR.read_bytes()),original_provider_lock_sha256=sha(LOCK.read_bytes()),source_pins={n:{'source_sha256':sha(s),'object_sha256':sha(objs[n][0].read_bytes())} for n,s in sources.items()},compiled_strict_mutants=mutants,guards=guards,guard_rows_sha256=sha(header.read_bytes()),guard_source_sha256=sha(HOST.read_bytes()),deployed=False)
 (b/'receipt.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'rows':count,'formatter_C_cases':checks,'guards':guards,'static':[x['static']['entries'] for x in standalone['new']]}))
if __name__=='__main__':main()
