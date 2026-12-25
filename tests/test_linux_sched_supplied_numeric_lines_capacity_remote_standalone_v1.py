#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Remote-only isolated anonymous capacity replay. The historical full native graph is NOT built."""
import argparse,ast,ctypes as C,hashlib,importlib.util,json,os,random,re,struct,subprocess,types
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):
 p=subprocess.run([str(x) for x in a],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr[-4000:]))
 return p.stdout
MAX=(1<<64)-1;ERR=MAX-21;N='linux_sched_supplied_numeric_lines_capacity_v1'
def extract_exact(path,names,ns):
 # Only the named pinned assignments/functions/classes. No module top-level
 # imports, test main, provider graph builder or HIA formatter construction.
 t=ast.parse(path.read_bytes(),filename=str(path));selected=[];found=[]
 for x in t.body:
  if isinstance(x,(ast.FunctionDef,ast.ClassDef)) and x.name in names:
   selected.append(x);found.append(x.name)
  elif isinstance(x,ast.Assign) and len(x.targets)==1 and isinstance(x.targets[0],ast.Name) and x.targets[0].id in names:
   selected.append(x);found.append(x.targets[0].id)
 assert sorted(found)==sorted(names),(path,found,names)
 exec(compile(ast.Module(body=selected,type_ignores=[]),str(path),'exec'),ns);return ns
def main():
 p=argparse.ArgumentParser()
 for n in ('bundle','compiler','resource-root','build'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 fs=os.statvfs(a.resource_root.resolve());assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 hk=r/'hk';up=r/'upstream';ot=r/'oracle/tests';tt=hk/'tests'
 hist=json.loads((hk/'validation/native-linux-sched-supplied-numeric-lines-capacity-grouped-v2-20261225/receipt.json').read_bytes());prior=json.loads((hk/'validation/native-linux-sched-supplied-numeric-lines-capacity-v1-20261224/receipt.json').read_bytes());assert hist['status']=='PASS_STANDALONE_DERIVED_ONLY' and hist['full_native_formatter_HOLD']
 lock=(hk/'compatibility/native-linux-sched-stat-tick-line-v1-provider-lock.json').read_bytes();assert sha(lock)==prior['original_provider_lock_sha256'];assert blob((ot/'linux_seq_decimal_values_native_v1.py').read_bytes())==json.loads(lock)['oracle_test']['blob']
 ol=json.loads((hk/'compatibility/native-linux-sched-meminfo-numeric-fields-v1-source-lock.json').read_bytes())
 for n,z in ol['originals'].items():
  x=(up/n).read_bytes();assert (len(x),sha(x),blob(x))==(z['bytes'],z['sha256'],z['blob'])
 # Exact original historical supplied labels/model/corpus/adapter helpers.
 chain=extract_exact(tt/'test_linux_sched_meminfo_decimal_chain_v1_native.py',['LABELS','SUFFIX','line_model'],{})
 lines=extract_exact(tt/'test_linux_sched_meminfo_decimal_lines_v2_native.py',['LABELS4','LITERALS','LITERALS4','line4'],{'LABELS':chain['LABELS'],'SUFFIX':chain['SUFFIX']})
 category=extract_exact(tt/'test_linux_sched_meminfo_category_summary_v2_native.py',['LABELS','LITERALS','line_model'],{'LABELS5':chain['LABELS'],'LABELS4':lines['LABELS4'],'SUFFIX':chain['SUFFIX']})
 ns=dict(LABELS=category['LABELS'],LABELS4=lines['LABELS4'],LABELS5=chain['LABELS'],LITERALS=category['LITERALS'],LITERALS4=lines['LITERALS4'],LITERALS5=lines['LITERALS'],SUFFIX=chain['SUFFIX'],line_model=category['line_model'],line4=lines['line4'],line5=chain['line_model'],random=random,MAX=MAX,ERR=ERR,N=N,C=C,struct=struct)
 extract_exact(tt/'test_linux_sched_supplied_numeric_lines_capacity_grouped_v2.py',['groups','native','cap_native'],ns);model=extract_exact(tt/'test_linux_sched_supplied_numeric_lines_capacity_v1_native.py',['model'],{})['model'];groups=ns['groups'];native=ns['native'];call=ns['cap_native']
 for label in set(ns['LABELS']+ns['LABELS4']+ns['LABELS5']):assert (up/'fs/proc/meminfo.c').read_bytes().count(b'show_val_kb(m, "'+label+b'"')==1
 # Only original C extraction builders; no native seven-object formatter inputs.
 strns=extract_exact(ot/'linux_string_native_v1.py',['ORIGINAL_SHA','ORIGINAL_BLOB','sha','run','extract'],{'re':re,'hashlib':hashlib,'subprocess':subprocess})
 lockfn=extract_exact(ot/'linux_sized_strscpy_native_v1.py',['locked'],{'sha':strns['sha'],'hashlib':hashlib})['locked']
 vprint=extract_exact(ot/'linux_match_token_native_v1.py',['VSPRINTF_SHA','VSPRINTF_BLOB'],{})
 dec=dict(VSPRINTF=up/'lib/vsprintf.c',VSPRINTF_SHA=vprint['VSPRINTF_SHA'],VSPRINTF_BLOB=vprint['VSPRINTF_BLOB'],DIV=up/'include/asm-generic/div64.h',locked=lockfn,run=strns['run'],sha=strns['sha'],C=C,P=C.c_void_p,U=C.c_uint64)
 extract_exact(ot/'linux_num_to_str_native_v1.py',['DIV_SHA','DIV_BLOB','cbuild'],dec)
 seq=dict(BASE=up,decimal=types.SimpleNamespace(cbuild=dec['cbuild']),strings=types.SimpleNamespace(ORIGINAL=up/'lib/string.c',ORIGINAL_SHA=strns['ORIGINAL_SHA'],ORIGINAL_BLOB=strns['ORIGINAL_BLOB']),locked=lockfn,run=strns['run'],sha=strns['sha'],extract=strns['extract'],C=C,P=C.c_void_p,U=C.c_uint64)
 extract_exact(ot/'linux_seq_decimal_values_native_v1.py',['LOCK','OPS','State','cbuild'],seq)
 # Existing exact unmodified strict decoder from independently fetched root.
 sp=importlib.util.spec_from_file_location('strict_remote',tt/'linux_sched_supplied_xxh64_stack_decoder_v1.py');sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
 old=(hk/'src'/(N+'.hepta')).read_bytes();new=(hk/'src/linux_sched_supplied_numeric_lines_capacity_grouped_v2.hepta').read_bytes()
 def cold(src,tag):
  o=b/(tag+'.o');o.write_bytes(run(co,input=src,env={'PATH':''}));assert not run('nm','-u',o).strip() and b'There are no relocations' in run('readelf','-Wr',o)
  so=b/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o)
  names=set(re.search(rb'^exports\((.*)\)$',src,re.M)[1].decode().split(','));count=len(re.findall(rb'^fn ',src,re.M));st=sm.analyze(so,count,names);assert all(x['old_16KiB_engineering_bound_pass'] for x in st['entries'].values());return o,so,st
 static={}
 for n,s in [('old',old),('new',new)]:
  assert sha(s)==hist['source_pins'][n]['source_sha256'];rr=[]
  for i in (0,1):
   o,so,st=cold(s,f'{n}-{i}');assert sha(o.read_bytes())==hist['source_pins'][n]['object_sha256'];rr.append(dict(order=i,static=st,object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes())))
  assert rr==hist['standalone_static'][n] and (b/f'{n}-0.o').read_bytes()==(b/f'{n}-1.o').read_bytes();static[n]=rr
 # HOLD full native formatter is neither fetched nor built nor invoked.
 oldf=native(b/'old-0.so');newfs=[native(b/f'new-{i}.so') for i in (0,1)];cb=b/'c';cb.mkdir();_,cref,csha=seq['cbuild'](cb);refs=[]
 for i in range(3):
  lib=C.CDLL(str(cb/f'seq{i}.so'));f=lib.seq_put_decimal_ull_width;f.argtypes=[C.POINTER(seq['State']),C.c_void_p,C.c_uint64,C.c_uint32];f.restype=None;g=lib.seq_write;g.argtypes=[C.POINTER(seq['State']),C.c_char_p,C.c_size_t];g.restype=C.c_int;refs.append((f,g))
 def orig(f,g,labels,z,cap):
  off=19;buf=C.create_string_buffer(b'\x81'*off+b'\x91'*cap+b'\x61'*20);old=bytes(buf);st=seq['State'](C.addressof(buf)+off,cap,0,0)
  for label,v in zip(labels,z):d=C.create_string_buffer(label+b'\0');f(C.byref(st),C.addressof(d),v,8);g(C.byref(st),ns['SUFFIX'],len(ns['SUFFIX']))
  x=bytes(buf);assert x[:off]==old[:off] and x[off+cap:]==old[off+cap:];return st.count,x[off:off+cap]
 count=checks=invalid=0;digest=hashlib.sha256();slots=set();guard=[]
 for labels,literal,ref,rr in groups():
  n=len(labels)
  for j,z in enumerate(rr):
   raw=struct.pack('<'+'Q'*n,*z);pair=model(z);assert all(call(f,raw,skew=j%8)==(0,pair) for f in [oldf,*newfs]);L,M=pair;fmt=b''.join(l+b' '*max(0,8-len(str(v)))+str(v).encode()+ns['SUFFIX'] for l,v in zip(labels,z));assert len(fmt)==L and 28*n<=L<=40*n
   if j<8:guard.append((z,pair,0,8*n,16))
   for i,v in enumerate(z):slots.add((n,i,max(8,len(str(v)))))
   for cap in (L-1,L,M,M+1):
    want=ref(z,cap);assert all(orig(f,g,labels,z,cap)==want for f,g in refs);assert (want[0]==L and want[0]<cap and want[1][:L]==fmt)==(cap>=M) and (want[0]==L and want[1][:L]==fmt)==(cap>=M);checks+=1;digest.update(want[1])
   count+=1;digest.update(raw+struct.pack('<2Q',*pair))
  z=(0,)*n;raw=struct.pack('<'+'Q'*n,*z)
  for il,ol in ((len(raw)-1,16),(len(raw)+1,16),(len(raw),15),(len(raw),17)):
   assert all(call(f,raw,il,ol)==(ERR,None) for f in newfs);invalid+=2;guard.append((z,(0,0),ERR,il,ol))
 assert count==hist['historical_capacity_rows']==1005 and checks==hist['original_formatter_C_cases']==4020 and len(slots)==hist['all_width_slot_classes']==195 and digest.hexdigest()==hist['full_transcript_sha256']==prior['transcript_sha256']
 muts=[]
 for tag,x,y,z in [('exact_fill',b'cap:u64 = int.add.wrap(ot,one)',b'cap:u64 = int.add.wrap(ot,zero)',(0,)*4),('wrong_decimal_threshold',b'thresh9:u64 = const() {"value":1000000000}',b'thresh9:u64 = const() {"value":100000000}',(100000000,0,0,0))]:
  ss=new.replace(x,y);assert ss!=new;o,so,st=cold(ss,tag);assert call(native(so),struct.pack('<4Q',*z))!=(0,model(z));muts.append(dict(name=tag,object_sha256=sha(o.read_bytes()),static=st['entries']['native_'+N]))
 assert muts==hist['compiled_strict_mutants']
 header=b/'rows.h';header.write_text('static const struct row rows[]={'+','.join('{{'+','.join(str(x)+'ULL' for x in (*z,*([0]*(6-len(z)))))+'},{'+','.join(str(x)+'ULL' for x in pair)+'},'+str(rc)+'ULL,'+str(il)+','+str(ol)+'}' for z,pair,rc,il,ol in guard)+'};\n');assert sha(header.read_bytes())==hist['guard_rows_sha256']
 host=tt/'fixtures/linux_sched_supplied_numeric_lines_capacity_grouped_v2/guard.c';assert sha(host.read_bytes())==hist['guard_source_sha256'];guards=[]
 for n in ('old','new'):
  for i in (0,1):
   so=b/f'{n}-{i}.so';exe=b/f'guard-{n}-{i}';run('gcc','-O2','-pthread','-I'+str(b),host,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe);assert re.search(rb'\bU native_'+N.encode()+rb'$',run('nm','-D',exe),re.M)
   g=json.loads(run(exe));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(guard),'stack_guard_faults':2};guards.append(dict(label=n,order=i,actual_guard=g,consumer_sha256=sha(exe.read_bytes())))
 assert [{k:x[k] for k in ('label','order','actual_guard')} for x in guards]==[{k:x[k] for k in ('label','order','actual_guard')} for x in hist['guards']]
 rec=dict(status='PASS_REMOTE_STANDALONE_ONLY',scope='anonymous derived numeric capacity and pure original C formatting witness only',standalone_static=static,historical_rows=count,new_native_calls=2*count,old_native_calls=count,original_formatter_C_cases=checks,original_formatter_C_comparisons=3*checks,original_formatter_C_source_sha256=csha,original_formatter_C_profiles=cref,full_transcript_sha256=digest.hexdigest(),invalid_shape_no_write=invalid,mutants=muts,guards=guards,source_pins={n:hist['source_pins'][n] for n in ('old','new')},original_HOLD_formatter_native_source_files_materialized=0,original_HOLD_formatter_native_objects_built=0,original_HOLD_formatter_native_calls=0,cost_measured=False,resource_gate_actual_free_bytes=fs.f_bavail*fs.f_frsize,resource_gate_actual_free_inodes=fs.f_favail,deployment=False)
 (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'rows':count,'formatter_C_cases':checks,'native_formatter_objects_built':0,'guards':guards}))
if __name__=='__main__':main()
