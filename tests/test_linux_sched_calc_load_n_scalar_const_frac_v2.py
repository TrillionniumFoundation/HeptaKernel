#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first same-ABI anonymous scalar recurrence, fixed fractional arithmetic only."""
import argparse,ctypes,json,os,re,random,struct,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_calc_load_n_scalar_lp64_v1_native import ROOT,NAME,PROVIDER,SRC,PR,LOCK,M32,model,typed,caller
from test_linux_sched_loadavg_values_lp64_v1_native import check,oracle,cref
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
NEW=ROOT/'src/linux_sched_calc_load_n_scalar_const_frac_v2.hepta'
PRIOR=ROOT/'validation/native-linux-sched-calc-load-n-scalar-v1-20261224/receipt.json'
HOST=ROOT/'tests/fixtures/linux_sched_calc_load_n_scalar_const_frac_v2/guard.c'
def rows():
 rng=random.Random(0x10f);edge=[0,1,1023,1024,1884,2014,2037,2047,2048,2049,MAX]
 out=[(l,e,t,n) for l,e,t in [(0,1884,2048),(2048,2014,0),(MAX,MAX,1),(1,2037,MAX),(0,0,0)] for n in (0,1,2,3,31,32,63,64,1<<31,M32-1,M32)]
 out.extend((l,e,t,n) for l in edge for e in edge for t in (0,1,l,MAX) for n in (0,1,31,M32))
 out.extend(tuple(rng.randrange(1<<64) for _ in range(3))+(rng.randrange(1<<32),) for _ in range(4096))
 return out
def strict_graph(b,src,pb,objs,tag):
 so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so]);names,count=names_count([src,pb]);st=analyze(so,count,names);assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values())
 return so,st
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','original','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN;check(a.original.resolve())
 prior=json.loads(PRIOR.read_bytes());pr=json.loads(PR.read_bytes());old=SRC.read_bytes();new=NEW.read_bytes();pb=(ROOT/'src'/(PROVIDER+'.hepta')).read_bytes()
 assert sha(old)==prior['source_sha256'] and sha(pb)==pr['source_sha256'] and sha(LOCK.read_bytes())==prior['source_lock_sha256']
 ps=[compile_hia(co,pb,b,'provider-'+k,{}) for k in ('a','b')];assert ps[0].read_bytes()==ps[1].read_bytes() and sha(ps[0].read_bytes())==pr['native_object_sha256']==prior['provider_identities']['calc_load']['object']
 static={};objects={}
 for label,src in [('old',old),('new',new)]:
  objs=[caller(co,src,b,label+'-'+k) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes()
  if label=='old':assert sha(objs[0].read_bytes())==prior['native_object_sha256']
  objects[label]=objs;records=[]
  for i,o in enumerate(objs):
   so,st=strict_graph(b,src,pb,[o,ps[i]] if i==0 else [ps[i],o],f'{label}-{i}');records.append(dict(order=i,static=st,object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes())))
  static[label]=records
 # No actual candidate invocation before the strict full typed graph gates above.
 oldf=typed(ctypes.CDLL(str(b/'old-0.so')));newfs=[typed(ctypes.CDLL(str(b/f'new-{k}.so'))) for k in (0,1)]
 cs=[oracle(b,'O0'),oracle(b,'O2'),oracle(b,'O1',True)];rr=rows();import hashlib;digest=hashlib.sha256()
 for row in rr:
  want=model(*row);assert all(cref(c,row+(11,))[3]==want for c in cs) and all(f(*row)==want for f in [oldf,*newfs]);digest.update(struct.pack('<5Q',*row,want))
 assert len(rr)==prior['comparison_cases']==6087 and digest.hexdigest()==prior['transcript_sha256']
 missing=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'missing.so'),str(objects['new'][0])],capture_output=True);assert missing.returncode and PROVIDER in missing.stderr.decode()
 bad=new.replace(b'(u64,u64,u64) -> (u64) effects(trap)',b'(u64,u32,u64) -> (u64) effects(trap)',1);assert subprocess.run([str(co)],input=bad,env={'PATH':''},capture_output=True).returncode
 mutations=[]
 for label,before,after,row in [('fixed_fraction_init',b'init:u64 = const() {"value":2048}',b'init:u64 = const() {"value":1024}',(0,0,1,0)),('power_round',b'rounded_s:u64 = int.add.wrap(prod_s,half_s)',b'rounded_s:u64 = int.sub.wrap(prod_s,half_s)',(0,2014,2048,2)),('power_square',b'prod_s:u64 = int.mul.wrap(sx,sx)',b'prod_s:u64 = int.mul.wrap(sr,sx)',(0,1884,2048,2))]:
  assert new.count(before)==1;ms=new.replace(before,after);o=caller(co,ms,b,'mut-'+label);so,st=strict_graph(b,ms,pb,[o,ps[0]],'mut-'+label);f=typed(ctypes.CDLL(str(so)));assert f(*row)!=model(*row);mutations.append(dict(name=label,strict=st['entries']['native_'+NAME],object_sha256=sha(o.read_bytes())))
 wp=pb.replace(b'increasing:bool = compare.le(load,active)',b'increasing:bool = compare.gt(load,active)',1);o=compile_hia(co,wp,b,'wrong-provider',{});so,st=strict_graph(b,new,wp,[objects['new'][0],o],'wrong-provider');f=typed(ctypes.CDLL(str(so)));row=(0,1884,1,1);assert f(*row)!=model(*row);mutations.append(dict(name='same_name_provider_round',strict=st['entries']['native_'+NAME],object_sha256=sha(o.read_bytes())))
 gr=rr[:55];header=b/'rows.h';header.write_text('static const struct row rows[]={'+','.join('{%dULL,%dULL,%dULL,%dU,%dULL}'%(*r,model(*r)) for r in gr)+'};\n')
 guards=[]
 for label in ('old','new'):
  for i in (0,1):
   so=b/f'{label}-{i}.so';exe=b/f'guard-{label}-{i}';run(['gcc','-O2','-pthread','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+NAME.encode()+rb'$',run(['nm','-D',exe]),re.M)
   raw=run([exe]);g=json.loads(raw);assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(gr),'stack_guard_faults':2};guards.append(dict(label=label,order=i,consumer_sha256=sha(exe.read_bytes()),actual_guard=g))
 rec=dict(status='PASS',scope='pure supplied anonymous u64/u32 fixed-point mathematical recurrence, no actual scheduler/load/state',historical_rows=len(rr),native_new_calls=2*len(rr),native_old_calls=len(rr),original_C_rows=3*len(rr),original_C_profiles=['O0','O2','O1-UBSan'],transcript_sha256=digest.hexdigest(),prior_receipt_sha256=sha(PRIOR.read_bytes()),source_lock_sha256=sha(LOCK.read_bytes()),new_source_sha256=sha(new),old_source_sha256=sha(old),fixed_provider_source_sha256=sha(pb),fixed_provider_object_sha256=sha(ps[0].read_bytes()),typed_relocations=1,provider_refusals=['missing_provider_link','typed_width_mismatch_refused','wrong_provider_detected'],strict_first=True,static=static,compiled_mutants=mutations,guard_source_sha256=sha(HOST.read_bytes()),guard_rows_sha256=sha(header.read_bytes()),guards=guards,live_scheduler_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rr),'static':[x['static']['entries'] for x in static['new']],'guards':guards}))
if __name__=='__main__':main()
