#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact existing anonymous numerical 3-object caller, one same-ABI constant leaf rebind."""
import argparse,ctypes as C,hashlib,json,os,random,re,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX,ERR
from test_linux_sched_loadavg_n_three_horizon_lp64_v1_native import ROOT,NAME,SRC,P1,P2,R1,R2,LOCK,FIX,BASE_FIX,M32,model,verified_sources,caller,n_caller,cref
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import export,call
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
PRIOR=ROOT/'validation/native-linux-sched-loadavg-n-three-horizon-v1-20261224/receipt.json'
NEW=ROOT/'src/linux_sched_calc_load_n_scalar_const_frac_v2.hepta'
LEAF=ROOT/'validation/native-linux-sched-calc-load-n-scalar-const-frac-v2-20261224/receipt.json'
HOST=Path(__file__).resolve().parent/'fixtures/linux_sched_loadavg_n_three_horizon_const_frac_rebind_v1/guard.c'
def rows():
 rng=random.Random(0x315f);edge=[0,1,1884,2014,2037,2047,2048,2049,1<<32,1<<63,MAX]
 rr=[(a,b,c,active,n) for a,b,c in [(0,1,2),(MAX,MAX-1,MAX-2),(2047,2048,2049)] for active in edge for n in (0,1,2,3,31,32,1<<31,M32)]
 rr.extend(tuple(rng.randrange(1<<64) for _ in range(4))+(rng.randrange(1<<32),) for _ in range(4096))
 return rr
def original_source():
 # The three exact original mathematical statements run on a private local
 # array of supplied values; no actual global variable or scheduler state.
 return b'#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\ntypedef uint64_t u64;\n_Static_assert(sizeof(long)==8,"LP64 only");\n'+(BASE_FIX/'loadavg.h').read_bytes()+(BASE_FIX/'functions.c').read_bytes()+b'\nvoid oracle(const u64 *in,u64*out){\n unsigned long avenrun[3];for(int i=0;i<3;i++)avenrun[i]=in[i];\n unsigned long active=in[3];long n=(long)in[4];\n'+FIX.read_bytes()+b'\n for(int i=0;i<3;i++)out[i]=avenrun[i];\n}\n'
def graph(b,src,objs,tag):
 so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so]);ns,c=names_count(src);return so,analyze(so,c,ns)
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','original','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN;verified_sources(a.original.resolve())
 prior=json.loads(PRIOR.read_bytes());leaf=json.loads(LEAF.read_bytes());assert leaf['status']=='PASS' and leaf['strict_first']
 c=SRC.read_bytes();p1=(ROOT/'src'/(P1+'.hepta')).read_bytes();p2=(ROOT/'src'/(P2+'.hepta')).read_bytes();new=NEW.read_bytes()
 assert sha(c)==prior['source_sha256'] and sha(p1)==prior['provider_identities']['calc_load']['source'] and sha(p2)==prior['provider_identities']['calc_load_n']['source'] and sha(new)==leaf['new_source_sha256'] and sha(LOCK.read_bytes())==prior['source_lock_sha256']
 data=[('caller',c,lambda x,k:caller(co,x,b,k),prior['native_object_sha256']),('fixed',p1,lambda x,k:compile_hia(co,x,b,k,{}),prior['provider_identities']['calc_load']['object']),('old',p2,lambda x,k:n_caller(co,x,b,k),prior['provider_identities']['calc_load_n']['object']),('new',new,lambda x,k:n_caller(co,x,b,k),leaf['static']['new'][0]['object_sha256'])]
 objs={}
 for label,src,build,pin in data:
  oo=[build(src,label+'-'+v) for v in ('a','b')];assert oo[0].read_bytes()==oo[1].read_bytes() and sha(oo[0].read_bytes())==pin;objs[label]=oo
 static={}
 for label,power in [('old',p2),('new',new)]:
  rec=[]
  for i in (0,1):
   seq=[objs['caller'][i],objs[label][i],objs['fixed'][i]];so,st=graph(b,[c,power,p1],seq if i==0 else seq[::-1],f'{label}-{i}')
   assert st['entries']['native_'+NAME]['old_16KiB_engineering_bound_pass']==(label=='new')
   if label=='new':assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values())
   rec.append(dict(order=i,static=st,library_sha256=sha(so.read_bytes())))
  static[label]=rec
 # Historical graph failed strict, absolutely no old actual graph invocation.
 newfs=[export(C.CDLL(str(b/f'new-{i}.so')),NAME) for i in (0,1)]
 cp=b/'original-local.c';cp.write_bytes(original_source());cs=[];profiles={}
 for label,opt,extra in [('O0','O0',[]),('O2','O2',[]),('UBSan','O1',['-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  so=b/(label+'.so');run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-shared','-fPIC',*extra,cp,'-o',so]);f=C.CDLL(str(so)).oracle;f.argtypes=[C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)];f.restype=None;cs.append(f);profiles[label]=dict(elf_sha256=sha(so.read_bytes()))
 rr=rows();digest=hashlib.sha256()
 for i,row in enumerate(rr):
  want=model(row);assert all(cref(f,row)==want[1] for f in cs) and all(call(f,row,3,skew=i%8)==want for f in newfs);digest.update(struct.pack('<8Q',*row,*want[1]))
 assert len(rr)==prior['comparison_cases']==4360 and digest.hexdigest()==prior['transcript_sha256']
 invalid=[(0,1,2,3,n) for n in (M32+1,1<<63,MAX)];shapes=[(il,ol) for il in (0,1,39,40,41,80) for ol in (0,1,23,24,25,48) if (il,ol)!=(40,24)]
 for f in newfs:
  for r in invalid:assert call(f,r,3)==(ERR,None)
  for il,ol in shapes:assert call(f,rr[0],3,il,ol)==(ERR,None)
 for tag,oo in [(P1,[objs['caller'][0],objs['new'][0]]),(P2,[objs['caller'][0],objs['fixed'][0]])]:
  r=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+tag+'.so')),*map(str,oo)],capture_output=True);assert r.returncode and tag in r.stderr.decode()
 bad=c.replace(b'(u64,u64,u64,u32) -> (u64) effects(trap)',b'(u64,u64,u64,u64) -> (u64) effects(trap)',1);assert subprocess.run([str(co)],input=bad,env={'PATH':''},capture_output=True).returncode
 muts=[]
 swap=c.replace(b'exp5:u64 = const() {"value":2014}',b'exp5:u64 = const() {"value":1884}',1);o=caller(co,swap,b,'mut-exp');so,st=graph(b,[swap,new,p1],[o,objs['new'][0],objs['fixed'][0]],'mut-exp');assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values());f=export(C.CDLL(str(so)),NAME);row=(0,0,0,2048,1);assert call(f,row,3)!=model(row);muts.append(dict(name='wrong_horizon_exponent',object_sha256=sha(o.read_bytes())))
 wp=new.replace(b'init:u64 = const() {"value":2048}',b'init:u64 = const() {"value":1024}',1);o=n_caller(co,wp,b,'mut-provider');so,st=graph(b,[c,wp,p1],[objs['caller'][0],o,objs['fixed'][0]],'mut-provider');assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values());f=export(C.CDLL(str(so)),NAME);row=(0,0,0,1,0);assert call(f,row,3)!=model(row);muts.append(dict(name='wrong_same_name_provider',object_sha256=sha(o.read_bytes())))
 gr=[(r,model(r)[1],0,40,24) for r in rr[:88]]+[(r,(0,0,0),ERR,40,24) for r in invalid]+[(rr[0],(0,0,0),ERR,il,ol) for il,ol in shapes]
 header=b/'rows.h';header.write_text('static const struct row rows[]={'+','.join('{{'+','.join(str(x)+'ULL' for x in r)+'},{'+','.join(str(x)+'ULL' for x in v)+'},'+str(rc)+'ULL,'+str(il)+','+str(ol)+'}' for r,v,rc,il,ol in gr)+'};\n')
 guards=[]
 for i in (0,1):
  so=b/f'new-{i}.so';exe=b/f'guard-{i}';run(['gcc','-O2','-pthread','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+NAME.encode()+rb'$',run(['nm','-D',exe]),re.M)
  g=json.loads(run([exe]));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(gr),'stack_guard_faults':2};guards.append(dict(order=i,consumer_sha256=sha(exe.read_bytes()),actual_guard=g))
 rec=dict(status='PASS',scope='historical exact caller of three supplied anonymous local numerical assignments; no actual system load/scheduler/nohz/clock/global state',strict_first=True,old_graph_HOLD_not_executed=True,static=static,caller_source_sha256=sha(c),caller_object_sha256=sha(objs['caller'][0].read_bytes()),new_leaf_source_sha256=sha(new),new_leaf_object_sha256=sha(objs['new'][0].read_bytes()),fixed_provider_object_sha256=sha(objs['fixed'][0].read_bytes()),prior_receipt_sha256=sha(PRIOR.read_bytes()),leaf_receipt_sha256=sha(LEAF.read_bytes()),typed_relocations=3,transitive_relocations=1,comparison_rows=len(rr),new_actual_calls=2*len(rr),old_actual_calls=0,actual_C_rows=3*len(rr),original_C_profiles=profiles,original_local_c_sha256=sha(cp.read_bytes()),transcript_sha256=digest.hexdigest(),invalid_counts_no_write=2*len(invalid),invalid_shape_no_write=2*len(shapes),provider_refusals=['missing_calc_load','missing_calc_load_n','typed_width_mismatch','wrong_same_name_provider'],compiled_strict_mutants=muts,guard_rows_sha256=sha(header.read_bytes()),guard_source_sha256=sha(HOST.read_bytes()),guards=guards,live_scheduler_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rr),'guards':guards,'old':[x['static']['entries']['native_'+NAME] for x in static['old']],'new':[x['static']['entries']['native_'+NAME] for x in static['new']]}))
if __name__=='__main__':main()
