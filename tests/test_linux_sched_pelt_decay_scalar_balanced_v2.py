#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first anonymous fixed mathematical coefficient selector, no actual scheduler state."""
import argparse,ctypes as C,hashlib,json,os,random,re,struct
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN,MAX
from test_linux_sched_pelt_decay_scalar_v1_native import ROOT,NAME,SRC,LOCK,typed
from test_linux_sched_pelt_decay_v1_native import verify,oracle,model,COEFF
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
PRIOR=ROOT/'validation/native-linux-sched-pelt-decay-scalar-v1-20261224/receipt.json'
NEW=Path(__file__).resolve().parents[1]/'src/linux_sched_pelt_decay_scalar_balanced_v2.hepta'
HOST=Path(__file__).resolve().parent/'fixtures/linux_sched_pelt_decay_scalar_balanced_v2/guard.c'
def rows():
 values=[0,1,2,47742,0xffff,0xfffffffe,0xffffffff,0x100000000,0x100000001,0x7fffffffffffffff,0x8000000000000000,MAX-1,MAX]
 rr=[(v,n) for n in range(2020) for v in values];rr.extend((v,n) for v in values for n in [1<<32,1<<63,MAX]);rng=random.Random(0x9e117);rr.extend((rng.randrange(1<<64),rng.randrange(2048) if j%2 else rng.randrange(1<<64)) for j in range(4096));return rr
def strict(b,src,obj,tag):
 so=b/(tag+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so]);ns,c=names_count([src]);st=analyze(so,c,ns);assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values());return so,st
def main():
 p=argparse.ArgumentParser()
 for n in ('compiler','original','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN;verify(a.original.resolve())
 prior=json.loads(PRIOR.read_bytes());old=SRC.read_bytes();new=NEW.read_bytes();assert sha(old)==prior['source_sha256'] and sha(LOCK.read_bytes())==prior['source_lock_sha256']
 assert old.split(b'fn decay_factor(',1)[0]==new.split(b'fn decay_factor(',1)[0]
 vals=lambda s:tuple(int(x) for x in re.findall(rb'v\d+:u64 = const\(\) \{"value":(\d+)\}',s))
 assert vals(old)==vals(new)==COEFF
 static={}
 for label,src in [('old',old),('new',new)]:
  oo=[compile_hia(co,src,b,label+'-'+k,{}) for k in ('a','b')];assert oo[0].read_bytes()==oo[1].read_bytes()
  if label=='old':assert sha(oo[0].read_bytes())==prior['native_object_sha256']
  rr=[]
  for i,o in enumerate(oo):
   so,st=strict(b,src,o,f'{label}-{i}');rr.append(dict(order=i,static=st,object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes())))
  static[label]=rr
 # Strict first: the actual native calls start here.
 oldf=typed(C.CDLL(str(b/'old-0.so')));newfs=[typed(C.CDLL(str(b/f'new-{i}.so'))) for i in (0,1)]
 cs=[oracle(b,opt) for opt in ('O0','O2')];ub=b/'ubsan.so';run(['gcc','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',b/'O0.c','-o',ub]);uf=C.CDLL(str(ub)).oracle;uf.argtypes=[C.c_uint64,C.c_uint64];uf.restype=C.c_uint64;cs.append(uf)
 rr=rows();h=hashlib.sha256()
 for r in rr:
  want=model(*r);assert all(c(*r)==want for c in cs) and all(f(*r)==want for f in [oldf,*newfs]);h.update(struct.pack('<3Q',*r,want))
 assert len(rr)==prior['comparison_cases']==30395 and h.hexdigest()==prior['transcript_sha256']
 # Direct table dispatch branch negative and all previous scalar arithmetic negative cases.
 mutants=[]
 for label,prev,repl,r in [('coefficient',b'v0:u64 = const() {"value":4294967295}',b'v0:u64 = const() {"value":4294967294}',(MAX,0)),('period',b'five:u64 = const() {"value":5}',b'five:u64 = const() {"value":4}',(MAX,32)),('high_word',b'prod_hi:u64 = int.mul.wrap(hi,factor)',b'prod_hi:u64 = int.mul.wrap(lo,factor)',(MAX-0xffffffff,0)),('cutoff',b'limit:u64 = const() {"value":2016}',b'limit:u64 = const() {"value":31}',(MAX,32)),('wrong_dispatch',b'branch left0_32 tree0_16(idx0_32) tree16_32(idx0_32)',b'branch left0_32 tree16_32(idx0_32) tree0_16(idx0_32)',(MAX,0))]:
  assert new.count(prev)==1;ms=new.replace(prev,repl);o=compile_hia(co,ms,b,'mut-'+label,{});so,st=strict(b,ms,o,'mut-'+label);f=typed(C.CDLL(str(so)));assert f(*r)!=model(*r);mutants.append(dict(name=label,object_sha256=sha(o.read_bytes()),strict=st['entries']['native_'+NAME]))
 # All 32 selector residues, period and upper-domain boundaries, integer extremes.
 gr=[(MAX,n) for n in range(32)]+[(v,n) for n in (32,63,64,2015,2016,2017,1<<32,MAX) for v in (0,1,MAX)]
 header=b/'rows.h';header.write_text('static const struct row rows[]={'+','.join('{%dULL,%dULL,%dULL}'%(*r,model(*r)) for r in gr)+'};\n')
 guards=[]
 for label in ('old','new'):
  for i in (0,1):
   so=b/f'{label}-{i}.so';exe=b/f'guard-{label}-{i}';run(['gcc','-O2','-pthread','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+NAME.encode()+rb'$',run(['nm','-D',exe]),re.M)
   g=json.loads(run([exe]));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(gr),'stack_guard_faults':2};guards.append(dict(label=label,order=i,actual_guard=g,consumer_sha256=sha(exe.read_bytes())))
 rec=dict(status='PASS',scope='pure anonymous u64 numerical decay formula and fixed coefficient dispatch, no actual scheduler/clock/load/state',historical_rows=len(rr),actual_native_new_calls=2*len(rr),actual_native_old_calls=len(rr),actual_original_C_rows=3*len(rr),original_C_profiles={k:sha((b/n).read_bytes()) for k,n in [('O0','O0.so'),('O2','O2.so'),('UBSan','ubsan.so')]},full_transcript_sha256=h.hexdigest(),prior_receipt_sha256=sha(PRIOR.read_bytes()),source_lock_sha256=sha(LOCK.read_bytes()),old_source_sha256=sha(old),new_source_sha256=sha(new),coefficient_values=32,outer_arithmetic_byte_identical=True,selector_out_of_range_returns_zero=True,strict_first=True,static=static,compiled_mutants=mutants,guards=guards,guard_source_sha256=sha(HOST.read_bytes()),guard_rows_sha256=sha(header.read_bytes()),live_scheduler_calls=0,deployment=False)
 (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':len(rr),'entries':[r['static']['entries'] for r in static['new']],'guards':guards}))
if __name__=='__main__':main()
