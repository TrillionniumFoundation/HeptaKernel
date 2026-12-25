#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Known ordinary copied-value packing: fixed original bodies and defined corpus, common caller."""
import argparse,ast,hashlib,json,random,struct,subprocess,tempfile,importlib.util,statistics,os
from pathlib import Path
R=Path(__file__).resolve().parents[1]; BASE=R/'tests/linux_reference/packing_values_locked'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**k):
 p=subprocess.run([str(v) for v in a],capture_output=True,**k)
 if p.returncode:raise RuntimeError((a,p.returncode,p.stderr[-4000:]))
 return p.stdout
def mod(n):
 p=R/'tests'/n;s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def prelude(n):
 t=ast.parse((R/'tests'/n).read_bytes())
 return next(ast.literal_eval(x.value) for x in ast.walk(t) if isinstance(x,ast.Assign) and any(isinstance(y,ast.Name) and y.id=='prelude' for y in x.targets))
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--report',type=Path,required=True);a=ap.parse_args();comp=a.compiler.resolve();affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
 L=mod('linux_packing_fields_stack_alt_v1.py');N=mod('linux_packing_u64_byte_segments_v1.py');M=mod('linux_packing_u64_byte_segments_mul_v2.py');Q=mod('linux_packing_u64_byte_segments_branch_v3.py');P=mod('linux_packing_u64_values_native_v1.py');F=mod('linux_packed_fields_values_native_v1.py')
 assert sha(comp.read_bytes())==L.COMPILER_SHA
 raw=L.LOCK.read_bytes();assert sha(raw)==L.LOCK_SHA;lock=json.loads(raw)
 for x in lock['inputs']:assert sha((R/x['path']).read_bytes())==x['sha256']
 refp=json.loads((R/'validation/native-linux-packing-u64-values-v1-20261224/report.json').read_bytes());reff=json.loads((R/'validation/native-linux-packed-fields-values-v1-20261224/report.json').read_bytes());oldstack=(R/'validation/native-linux-packing-fields-stack-alt-v1-20261224/report.json').read_bytes()
 original,header,test=[P.orig(k) for k in ('impl','header','test')]
 defs=[]
 for marker in (b"static size_t calculate_box_addr(",b"static void __pack(",b"int pack(",b"static void __unpack(",b"int unpack(",b"static u64 ustruct_field_to_u64(",b"static void u64_to_ustruct_field(",b"void pack_fields_u8(",b"void pack_fields_u16(",b"void unpack_fields_u8(",b"void unpack_fields_u16("):
  i=original.index(marker);j=original.index(b'\n}',i)+2;defs.append(original[i:j])
 extractp=b'\n'.join(defs[:5])+b'\n';assert sha(extractp)==refp['original_C_exact_extracted_functions_sha256']
 mac=original[original.index(b'#define __pack_fields('):original.index(b'/**\n * calculate_box_addr')]
 extractf=mac+b'\n'.join(defs)+b'\n';assert sha(extractf)==reff['original_extracted_field_and_pack_functions_sha256']
 flags=b'#define BIT(n) (1UL<<(n))\n'+b'\n'.join(l for l in header.splitlines() if l.startswith(b'#define QUIRK_'))+b'\n'
 fields=header[header.index(b'#define GEN_PACKED_FIELD_STRUCT'):header.index(b'#define CHECK_PACKED_FIELD_OVERLAP')]
 def row(n,s,e,q,v,initial,want,values,ui,uw,tab):
  assert len(initial)==len(want)==n and len(values)==len(ui)==len(uw)<=128 and len(tab)<=520
  return struct.pack('<7Q4096s4096s128s128s128s520s',n,s,e,q,v,len(ui),len(tab),initial,want,values,ui,uw,tab)
 rng=random.Random(20261224);rows=[];corpus=[[],[]];stream=hashlib.sha256();bad=0
 for n in range(1,65):
  for q in range(8):
   for edge in (0,n*8-1):rows.append((n,edge,max(0,edge-63),q))
 for i in range(2048):
  n=rng.randrange(1,65);e=rng.randrange(n*8);s=min(n*8-1,e+rng.randrange(64));rows.append((n,s,e,i%8))
 for q in range(8):rows.append((4096,32767,32704,q))
 for n,s,e,q in rows:
  initial=rng.randbytes(n);v=rng.getrandbits(64)
  if not all(P.bit_addr(i,n,q)[0]<n for i in range(e,s+1)):bad+=1;continue
  want=P.model_pack(initial,v,s,e,q);uw=struct.pack('<Q',P.model_unpack(want,s,e,q))+b'\x91'*4
  stream.update(struct.pack('<5Q',n,s,e,q,v)+initial+want+uw);corpus[0].append(row(n,s,e,q,v,initial,want,bytes(12),b'\x91'*12,uw,b''))
 assert len(corpus[0])==refp['defined_differential_rows'] and bad==refp['out_of_view_original_mapping_candidate_no_write_rows'] and stream.hexdigest()==refp['full_transcript_sha256']
 rng=random.Random(20261224);stream=hashlib.sha256()
 for i in range(512):
  n=(rng.randrange(16)+1)*4;bit=rng.randrange(4);off=0;fs=[]
  for j in range(rng.randrange(1,9)):
   if bit>=n*8:break
   width=min(rng.randrange(1,65),n*8-bit);sz=next(z for z in (1,2,4,8) if z*8>=width);off=(off+sz-1)&~(sz-1);fs.append((bit+width-1,bit,off,sz));bit+=width+rng.randrange(4);off+=sz+rng.randrange(3)
  if i%2:fs.reverse()
  vals=rng.randbytes(off+8);initial=rng.randbytes(n);q=i%8;tab=F.descriptor(q,fs);want=F.pack_model(initial,vals,fs,q);ui=rng.randbytes(len(vals));uw=F.unpack_model(want,ui,fs,q)
  stream.update(tab+initial+vals+want+ui+uw);corpus[1].append(row(n,0,0,q,0,initial,want,vals,ui,uw,tab))
 assert len(corpus[1])==reff['additional_defined_rows'] and stream.hexdigest()==reff['extra_transcript_sha256']
 corp=[b''.join(x) for x in corpus]
 with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
  d=Path(tmp);(d/'fields_compat.inc').write_bytes(flags+fields)
  # Same exact originally locked C bodies, with explicit synthetic local descriptor conversion.
  pre=prelude('linux_packed_fields_values_native_v1.py')
  shim=b'''
#include <string.h>
uint64_t native_linux_pack_u64_values_v1(void*p,uint64_t n,uint64_t v,uint64_t s,uint64_t e,uint64_t q){return pack(p,v,s,e,n,q);}
uint64_t native_linux_unpack_u64_values_v1(void*p,uint64_t n,void*v,uint64_t vn,uint64_t range,uint64_t q){u64 x;int r=unpack(p,&x,range>>32,(uint32_t)range,n,q);if(!r)memcpy(v,&x,8);return r;}
static void decode(const void*d,struct packed_field_u16*f,u16*c,u8*q){const uint8_t*b=d;memcpy(c,b,2);*q=b[2];memcpy(f,b+8,*c*8);}
uint64_t native_linux_pack_fields_values_v1(void*p,uint64_t n,void*v,uint64_t vn,void*d,uint64_t dn){struct packed_field_u16 f[64];u16 c;u8 q;decode(d,f,&c,&q);pack_fields_u16(p,n,v,f,c,q);return 0;}
uint64_t native_linux_unpack_fields_values_v1(void*p,uint64_t n,void*v,uint64_t vn,void*d,uint64_t dn){struct packed_field_u16 f[64];u16 c;u8 q;decode(d,f,&c,&q);unpack_fields_u16(p,n,v,f,c,q);return 0;}
'''
  (d/'original.c').write_bytes(pre+extractf+shim)
  base=['cc','-std=gnu11','-fno-builtin','-fno-strict-aliasing','-I.','-ffile-prefix-map='+str(d)+'=.']
  profiles={}
  for n,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   run(*base,*opts,'-shared','-fPIC','original.c','-o','C'+n+'.so',cwd=d)
   profiles['C'+n]=sha((d/('C'+n+'.so')).read_bytes())
  for label,items in [('old',[('linux_packing_u64_values_v1',L.OLD_P),('linux_packed_fields_values_v1',L.OLD_F)]),('alt',[('linux_packing_u64_stack_alt_v1',L.NEW_P),('linux_packed_fields_stack_alt_v1',L.NEW_F)]),('segments',[('linux_packing_u64_byte_segments_v1',N.NEW_P),('linux_packed_fields_stack_alt_v1',L.NEW_F)]),('mul',[('linux_packing_u64_byte_segments_mul_v2',M.NEW_P),('linux_packed_fields_stack_alt_v1',L.NEW_F)]),('branch',[('linux_packing_u64_byte_segments_branch_v3',Q.NEW_P),('linux_packed_fields_stack_alt_v1',L.NEW_F)])]:
   obj=[]
   for n,pins in items:
    src=(R/'src'/(n+'.hepta')).read_bytes();assert sha(src)==pins[0];b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==pins[1];o=d/(n+'.o');o.write_bytes(b);obj.append(o)
   run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*obj,'-o',d/(label+'.so'));profiles[label]=sha((d/(label+'.so')).read_bytes())
  bench=R/'tests/fixtures/linux_packing_fields_existing_alt_performance_v1/bench.c';run('cc','-O2','-std=gnu11',bench,'-ldl','-o',d/'bench')
  def measure(label,kind,rounds):
   return json.loads(run(d/'bench',d/(label+'.so'),kind,len(corpus[kind]),rounds,input=corp[kind]))
  correct={};timings=[]
  for k in range(1):
   checks={n:measure(n,k,1) for n in profiles};assert len({x['checksum'] for x in checks.values()})==1;correct[str(k)]=checks
   for A,B in [('CO2','segments'),('CO2','mul'),('CO2','branch'),('segments','mul'),('segments','branch'),('mul','branch')]:
    seq=[A,B,B,A,B,A,A,B,A,B,B,A,B,A,A,B];rr=[dict(label=n,**measure(n,k,5)) for n in seq];assert len({x['checksum'] for x in rr})==1
    sums={n:{metric:statistics.median(z[metric]/(len(corpus[k])*2*(5 if metric=='hot_ns' else 1)) for z in rr if z['label']==n) for metric in ('first_ns','hot_ns')} for n in (A,B)}
    timings.append(dict(kind=k,pair=[A,B],runs=rr,ns_per_checked_call=sums))
  out=dict(schema='ordinary-packing-byte-segments-affined-cost-v4',cpu_affinity=affinity,status='PERFORMANCE_MEASURED_NO_ADOPTION',input_lock_sha256=L.LOCK_SHA,prior_stack_report_sha256=sha(oldstack),branch_stack_report_sha256=sha((R/'validation/native-linux-packing-byte-segments-branch-v3-20261225/report.json').read_bytes()),mul_stack_report_sha256=sha((R/'validation/native-linux-packing-byte-segments-mul-v2-20261225/report.json').read_bytes()),segments_stack_report_sha256=sha((R/'validation/native-linux-packing-byte-segments-v1-20261225/report.json').read_bytes()),source_object_pins={'old':[L.OLD_P,L.OLD_F],'alt':[L.NEW_P,L.NEW_F],'segments':[N.NEW_P,L.NEW_F],'mul':[M.NEW_P,L.NEW_F],'branch':[Q.NEW_P,L.NEW_F]},original_c_bodies=[sha(extractp),sha(extractf)],synthetic_c_adapter_sha256=sha(shim),original_profiles=profiles,caller_sha256=sha(bench.read_bytes()),caller_exe_sha256=sha((d/'bench').read_bytes()),defined_rows=[len(corpus[0])],corpus_sha256=[sha(corp[0])],historical_transcripts=[refp['full_transcript_sha256'],reff['extra_transcript_sha256']],excluded_out_of_view=bad,correctness=correct,timings=timings,scope='Exact ordinary defined numeric byte arrays only; direct original C assumes valid domain, fields shim copies known valid descriptors and uses original C U16 functions; HIA retains complete preflight. Common caller copies and checks each pair, times include caller copying/checks, cold means first pass fresh process, not cache flush. Scalar timing only; the unchanged field alternative is linked but not timed. Original strict HOLD and existing alt strict PASS unchanged; original KUnit and refusal results historical not rerun in this benchmark. No actual system or hardware use.')
  a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
