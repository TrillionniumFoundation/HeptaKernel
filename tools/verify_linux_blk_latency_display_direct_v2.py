#!/usr/bin/env python3
"""Independent ordinary supplied scalar fixed unit expressions; no real clock, state or device."""
import argparse,ctypes as C,hashlib as H,importlib.util,json,random,re,statistics,struct,subprocess as S
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/'tests/fixtures/linux_blk_latency_display_direct_v2';NEW=R/'src/linux_blk_latency_display_direct_v2.hepta'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
NAMES=['native_linux_blk_latency_min_us_value_v1','native_linux_blk_latency_avg_us_value_v1','native_linux_blk_latency_win_ms_value_v1']
U64=(1<<64)-1
def sha(x):return H.sha256(x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x),git_blob_sha1=H.sha1(f'blob {len(x)}\0'.encode()+x).hexdigest())
def run(*a,**kw):
 q=S.run([str(x) for x in a],capture_output=True,**kw);assert q.returncode==0,(a,q.returncode,q.stderr);return q.stdout
def load(name,p):
 s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser()
 for x in ('compiler','analyzer','prior','upstream','div-provider','div64-provider','build'):p.add_argument('--'+x,type=Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False)
 assert sha(a.compiler.read_bytes())==COMP and sha(a.analyzer.read_bytes())==DEC
 pt=a.prior/'tests/test_linux_blk_latency_display_units_v1_native.py';assert sha(pt.read_bytes())=='f34eac13698fc68d293dd9098fdc18f87adde5d17d88010c394737e24cb4c0d3';orig=load('prior',pt)
 pr=a.prior/'validation/native-linux-blk-latency-display-units-v1-20261224/receipt.json';assert sha(pr.read_bytes())=='6c7033dfdb374c832fb76195da950811d07f67435b9edce77dafb5bfb9173450'
 old=(a.prior/'src/linux_blk_latency_display_units_v1.hepta').read_bytes();new=NEW.read_bytes();assert sha(old)=='10adc78df31997ffc830d4839fd5d58b4077c7fc33dbdca429b24049ba54b705' and sha(new)=='1910abfc883afd24120023af0dc05ff15d583f04572e2e1d0b4e3727cfbd82d4'
 tail=b'fn native_linux_blk_latency_win_ms';assert old[old.index(tail):]==new[new.index(tail):]
 providers=[a.div_provider.read_bytes(),a.div64_provider.read_bytes()]
 for x,pin in zip(providers,orig.PINS):assert ident(x)['git_blob_sha1']==pin[1] and sha(x)==pin[2]
 dec=load('strict',a.analyzer);dec.NAMES=set()
 for raw in [old,*providers]:dec.NAMES.update(re.search(rb'^exports\(([^)]*)\)',raw,re.M).group(1).decode().split(','))
 assert len(dec.NAMES)==11
 def build(tag,source,objpins,reverse=False):
  objs=[]
  for i,raw in enumerate(source):
   o=d/(tag+str(i)+'.o');o.write_bytes(run(a.compiler.resolve(),input=raw,env={'PATH':''}));objs.append(o)
   if objpins[i]:assert sha(o.read_bytes())==objpins[i]
  assert len(objs)==3
  so=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(objs[::-1] if reverse else objs));assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  st=dec.analyze(so,11);assert st['engineering_pass']==11 and st['engineering_hold']==0
  return so,objs,dict(objects=[ident(o.read_bytes()) for o in objs],library=ident(so.read_bytes()),strict=st,caller_plt32=run('readelf','-Wr',objs[0]).count(b'R_X86_64_PLT32'))
 allsets={};metas={};paths=[]
 for tag,raw,pin,rels in [('old',old,'ff31a48cd226e79511fa15f826fe148be414dff1326a1d17303c1097215a3a51',3),('direct',new,'80f2fb400dfe3d5f56239c0abf7813bff5579aa6f24d5e8e6a30d05828c0e50e',1)]:
  builds=[]
  for i in range(2):
   so,objs,meta=build(tag+str(i),[raw,*providers],[pin,orig.PINS[0][3],orig.PINS[1][3]],bool(i));assert meta['caller_plt32']==rels;builds.append((so,objs,meta));paths.append(so)
  assert builds[0][2]['objects']==builds[1][2]['objects'];allsets[tag]=builds;metas[tag]=[x[2] for x in builds]
 guard=d/'guard';run('cc','-O2','-pthread',F/'guard.c','-ldl','-o',guard);gs=[];funcs=[]
 for so in paths:
  g=json.loads(run(guard,so));assert g==dict(status='PASS',calls=110,actual_guard_faults=2,stack_bytes=16384,reserve_bytes=4096);gs.append(dict(variant=so.stem,**g));funcs.append(orig.getfuncs(C.CDLL(str(so)),NAMES))
 # Exact locked original source extracts, original three C profiles, original full ordered corpus.
 parts=orig.validate(a.upstream);cs=[orig.oracle(d,parts,fl,tag) for fl,tag in [(['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan')]]
 rng=random.Random(0x1A7)
 vals=sorted({0,1,999,1000,1001,999999,1000000,1000001,U64,*[v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1)],*[v for divisor in (1000,1000000) for q in (0,1,2,3,1<<32,U64//divisor) for j in (-1,0,1) if 0<=(v:=q*divisor+j)<=U64]})
 vals.extend(rng.randrange(1<<64) for _ in range(24000));h=H.sha256();rem=[0,0,0];exact=[0,0,0]
 for value in vals:
  expected=(value//1000,value//1000,value//1000000)
  for f in funcs+cs:assert tuple(g(value) for g in f)==expected
  for i,div in enumerate((1000,1000,1000000)):rem[i]+=bool(value%div);exact[i]+=not value%div
  h.update(struct.pack('<4Q',value,*expected))
 oldr=json.loads(pr.read_text());assert len(vals)==oldr['input_rows']==24220 and h.hexdigest()==oldr['transcript_sha256'] and exact==oldr['exact_multiple_counts'] and rem==oldr['floor_remainder_counts']
 # Preserve both original missing-provider and typed-mismatch refusals.
 missing=[]
 for variant,ix in [('old',1),('old',2),('direct',2)]:
  objs=allsets[variant][0][1];symbol=['','native_linux_div_u64_scalar_v1','native_linux_div64_u64_scalar_v1'][ix];q=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(d/f'missing-{variant}-{ix}.so'),*[str(v) for j,v in enumerate(objs) if j!=ix]],capture_output=True);assert q.returncode and symbol.encode() in q.stderr;missing.append(dict(variant=variant,missing=symbol,status=q.returncode))
 wt=old.replace(b'(u64,u32) -> (u64)',b'(u64,u32) -> (u32)',1);q=S.run([str(a.compiler.resolve())],input=wt,env={'PATH':''},capture_output=True);assert q.returncode and not q.stdout
 expected=(1000,1000,1);mut=[]
 for i,needle,replacement in [(1,b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)'),(2,b'q:u64 = int.div.checked(n,d)',b'q:u64 = int.add.wrap(n,d)')]:
  ps=providers[:];assert needle in ps[i-1];ps[i-1]=ps[i-1].replace(needle,replacement,1)
  for variant,raw in [('old',old),('direct',new)]:
   so,objs,meta=build(f'mut-{variant}-{i}',[raw,*ps],[None,None,None]);got=tuple(f(1000001) for f in orig.getfuncs(C.CDLL(str(so)),NAMES))
   altered=tuple(x!=y for x,y in zip(got,expected));want={(1,'old'):(True,False,False),(2,'old'):(False,True,True),(1,'direct'):(False,False,False),(2,'direct'):(False,False,True)}[(i,variant)];assert altered==want;mut.append(dict(variant=variant,provider=i,got=got,expected=expected,meta=meta))
 # Unit mistakes are independently distinguished while unchanged third export and other direct wrapper stay exact.
 for i in (0,1):
  needle=b'divisor:u64 = const() {"value":1000}';a0=new.index(needle);a1=new.index(needle,a0+1);off=(a0,a1)[i];wrong=new[:off]+new[off:].replace(needle,b'divisor:u64 = const() {"value":1001}',1)
  so,objs,meta=build(f'unit-{i}',[wrong,*providers],[None,*[p[3] for p in orig.PINS]]);got=tuple(f(1000) for f in orig.getfuncs(C.CDLL(str(so)),NAMES));assert got==((0,1,0) if i==0 else (1,0,0));mut.append(dict(unit=i,got=got,expected=(1,1,0),meta=meta))
 q=S.run(['ld','-shared','--no-undefined','-o',str(d/'duplicate.so'),str(allsets['old'][0][1][0]),str(allsets['direct'][0][1][0]),str(allsets['old'][0][1][1]),str(allsets['old'][0][1][2])],capture_output=True);assert q.returncode and b'multiple definition' in q.stderr
 report=dict(status='PASS_ANONYMOUS_SUPPLIED_UNIT_SCALAR_ONLY',old_source=ident(old),new_source=ident(new),prior_receipt=ident(pr.read_bytes()),compiler_sha256=COMP,analyzer_sha256=DEC,original_rows=len(vals),original_transcript_sha256=h.hexdigest(),exact_multiple=exact,nonexact=rem,actual_hia_scalar_calls=4*3*len(vals),actual_c_scalar_calls=3*3*len(vals),original_c_objects=[ident((d/(s+'.so')).read_bytes()) for s in ('O0','O2','ubsan')],full_graph=metas,guard=gs,missing=missing,typed_mismatch_refused=True,mutants=mut,duplicate_refusal=q.returncode,third_projection_source_unchanged=True,provider_sources=[ident(x) for x in providers],actual_linux_replacements=0,old_default_unchanged=True)
 print(json.dumps(report,sort_keys=True,indent=2))
 bench=d/'bench';run('cc','-O2',F/'bench.c','-ldl','-o',bench);obs=[];rat=[]
 for entry in range(2):
  for order in (0,1):
   for line in run(bench,allsets['old'][0][0],allsets['direct'][0][0],d/'O2.so',order,entry).decode().splitlines():
    r,p,i,k,ns,cs0=map(int,line.split());obs.append(dict(entry=entry,process=order,round=r,permutation=p,slot=i,provider=('old','direct','original_c')[k],elapsed_ns=ns,checksum=cs0))
   xx=[x for x in obs if x['entry']==entry and x['process']==order];assert len(xx)==72 and len({x['checksum'] for x in xx})==1
   rat.append(dict(entry=entry,process=order,**{k:statistics.median(x['elapsed_ns'] for x in xx if x['provider']=='direct')/statistics.median(x['elapsed_ns'] for x in xx if x['provider']==k) for k in ('old','original_c')}))
 (d/'performance.json').write_text(json.dumps(dict(scope='Anonymously supplied ordinary fixed unit scalar host cost only',ratios=rat,samples=obs,calls_per_sample=65536),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
