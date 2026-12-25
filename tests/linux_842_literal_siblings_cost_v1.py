#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual matched ordinary anonymous literal projection cost; no decoder."""
import argparse,hashlib,json,random,statistics,struct,tempfile
from pathlib import Path
import linux_842_literal_data_supplied_compact_native_v1 as base
import linux_842_next_bits_supplied_native_v1 as nxt
R=base.R;run=base.run;sha=base.sha;F=R/'tests/fixtures/linux_842_literal_siblings_cost_v1'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 prior=R/'validation/native-linux-842-literal-data-compact-v1-20261224/receipt.json';sem=R/'validation/native-linux-842-literal-data-siblings-v2-20261225/a.json';assert sha(prior.read_bytes())=='9baed0bdb78587552c29d3438dcc5c60e463ae1838bcfba56127e0682881ec97' and sha(sem.read_bytes())=='aa39927b939ee402b93ff44414a4646127309dfc85d9a174445af2481990aeba';pr=json.loads(prior.read_bytes());sr=json.loads(sem.read_bytes());assert sr['status']=='PASS_VALUE_SCOPE' and all(x['static_stack']['engineering_pass']==2 for x in sr['native_profiles'])
 m,b,k,c=(base.orig(p) for p in base.PINS)
 def macro(f,token):
  i=f.index(token);end=f.index(b'\n',i)
  while f[end-1:end]==b'\\':end=f.index(b'\n',end+1)
  return f[i:end]
 macros=b'\n'.join(macro(f,name) for f,name in [(m,b'#define __round_mask('),(m,b'#define round_up('),(k,b'#define __KERNEL_DIV_ROUND_UP('),(m,b'#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP'),(b,b'#define GENMASK_TYPE('),(b,b'#define GENMASK_ULL(')]);start=c.index(b'static int next_bits(');end=c.index(b'\nstatic int __do_index(',start);code=macros+b'\n'+c[start:end];assert sha(code)==pr['exact_original_excerpts_sha256'];fixture=R/'tests/fixtures/linux_842_bit_values_v1/literal_target.c';assert sha(fixture.read_bytes())=='aec2199a549763c16967b185b3f2689249fe53a95bb5086f940bf904dc695efa';prefix=fixture.read_bytes().split(b'extern const U8 rows_begin[],rows_end[];')[0]
 rng=random.Random(20261224);rows=[]
 for bit in range(8):
  for ilen in range(9):
   for olen in range(9):
    for n in list(range(1,11))+[127,255]:rows.append((n,bit,ilen,olen,rng.randbytes(16),rng.randbytes(8)))
 for n in range(1,256):
  for bit,ilen,olen in [(0,0,0),(7,8,8)]:rows.append((n,bit,ilen,olen,rng.randbytes(16),rng.randbytes(8)))
 original=bytearray();records=bytearray();counts={}
 for n,bit,ilen,olen,data,initial in rows:
  want,output,scratch,cls,_=base.expected(data,n,bit,ilen,olen,initial);counts[cls]=counts.get(cls,0)+1;meta=n|(bit<<8)|(ilen<<16)|(olen<<24);r=struct.pack('<I16s8sQ8s',meta,data,initial,want,output);original+=r;records+=r+scratch
 assert sha(original)==pr['input_transcript_sha256']==sr['input_transcript_sha256'] and counts==pr['result_classes']==sr['result_classes']
 old=(R/'src/linux_842_literal_data_supplied_v1.hepta').read_bytes();compact=(R/'src/linux_842_literal_data_supplied_compact_v1.hepta').read_bytes();new=(R/'src/linux_842_literal_data_siblings_v2.hepta').read_bytes();prov=(R/'src/linux_842_next_bits_supplied_v1.hepta').read_bytes();assert sha(old)=='2d762032ddda3509a7882c9b1c216632d6371ad4c23b088ce1c99d7b4a7d4e52' and sha(compact)==base.SOURCE and sha(new)==sr['source_sha256'] and sha(prov)==nxt.SOURCE
 profiles=[];timings=[];correctness=[]
 with tempfile.TemporaryDirectory() as td:
  d=Path(td);(d/'rows.bin').write_bytes(records);libs={}
  for cold in ('a','b'):
   q=d/cold;q.mkdir();(q/'parts.inc').write_bytes(code+b'\n');(q/'reference.c').write_bytes(prefix+(F/'reference_wrapper.c').read_bytes());
   for label,flags in [('C_O0',['-O0']),('C_O2',['-O2']),('C_UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
    so=q/(label+'.so');run('cc','-std=gnu11','-shared','-fPIC','-fno-builtin','-DTARGET_WIDTH=64','-Wl,-Bsymbolic','-ffile-prefix-map='+str(q)+'=.',*flags,'reference.c','-o',so.name,cwd=q);libs[cold,label]=so;profiles.append({'cold':cold,'arm':label,'elf_sha256':sha(so.read_bytes())})
   def obj(name,src,os):
    b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==os;o=q/(name+'.o');o.write_bytes(b);return o
   oo=obj('old',old,'c140dbdfee8d98cbc92615f2bb125db2a354585e50cb1e35b2cf244596707fbe');co=obj('compact',compact,base.OBJ);no=obj('siblings',new,sr['object_sha256']);po=obj('provider',prov,nxt.OBJ)
   for label,objs in [('old',[oo,po]),('compact',[co]),('siblings',[no])]:
    so=q/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);libs[cold,label]=so;profiles.append({'cold':cold,'arm':label,'elf_sha256':sha(so.read_bytes())})
  assert all(libs['a',x].read_bytes()==libs['b',x].read_bytes() for x in ('C_O0','C_O2','C_UBSan','old','compact','siblings'))
  exe=d/'bench';run('cc','-std=gnu11','-O2',F/'bench.c','-ldl','-o',exe)
  def measure(cold,x,y,seq):
   rr=[json.loads(z) for z in run(exe,d/'rows.bin',libs[cold,x],libs[cold,y],seq,int(x.startswith('C')),int(y.startswith('C'))).splitlines()];assert len(rr)==4 and [r['arm'] for r in rr]==list(seq) and all(r['calls']==len(rows) for r in rr) and len({r['checksum'] for r in rr})==1;return rr
  for label in ('C_O0','C_O2','C_UBSan'):
   r=measure('a',label,'siblings','ABBA');correctness.append({'profile':label,'checked_calls':sum(x['calls'] for x in r)})
  pairs=[('old','siblings'),('compact','siblings'),('C_O2','siblings')]
  for x,y in pairs:
   for i in range(4):
    cold='a' if i<2 else 'b';seq='ABBA' if i%2==0 else 'BAAB';timings.append({'comparison':y+'_over_'+x,'cold':cold,'sequence':seq,'raw':measure(cold,x,y,seq)})
 summary=[]
 for x,y in pairs:
  name=y+'_over_'+x;ratios=[]
  for t in timings:
   if t['comparison']!=name:continue
   v={a:[z['ns'] for z in t['raw'] if z['arm']==a] for a in ('A','B')};ratios.append(statistics.mean(v['B'])/statistics.mean(v['A']))
  summary.append({'comparison':name,'paired_candidate_over_reference_median':statistics.median(ratios),'paired_range':[min(ratios),max(ratios)],'all_pairs':ratios})
 report={'schema':'ordinary-842-literal-siblings-cost-v1','status':'REAL_MATCHED_ANONYMOUS_LITERAL_VALUE_COST','compiler_sha256':base.COMP,'prior_compact_receipt_sha256':sha(prior.read_bytes()),'candidate_semantics_sha256':sha(sem.read_bytes()),'original_excerpts_sha256':sha(code),'prior_input_transcript_sha256':sha(original),'additional_scratch_oracle_sha256':sha(records),'original_result_classes':counts,'rows':len(rows),'two_root_elf_equal':True,'fixture_sha256':{k:sha((F/k).read_bytes()) for k in ('bench.c','reference_wrapper.c')},'actual_reference_correctness':correctness,'build_profiles':profiles,'actual_timed_calls':sum(x['calls'] for t in timings for x in t['raw']),'raw_timing':timings,'summary':summary,'scope':'Ordinary anonymous supplied 16-byte input, 8-byte output and separate local scratch only, exact original isolated C value projection and original defined-domain 8286 rows. Original C has no external scratch result and leaves input parameter bytes unchanged; HIA scratch exact oracle checked on each call. Common timer includes reset, full outputs and guards, C and HIA distinct observable scratch contracts named. Original zero width C UB exclusion stays. Old and compact normal host costs, not strict-stack change or adopted provider. No actual decoder/compressor/index/dictionary, allocation, filesystem, device, system/kernel or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'calls':report['actual_timed_calls'],'summary':summary}))
if __name__=='__main__':main()
