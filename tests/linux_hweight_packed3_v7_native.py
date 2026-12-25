#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first exact scalar hamming weights; no actual bitmap or memory."""
import argparse,hashlib,json,os,random,re,statistics,struct,subprocess,sys
from pathlib import Path
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
DEC='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
Q='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
V4='a2e6d70a951452c4a7458de577bb88b577e30c195527f933984abff7990c1eed'
V5='5af2a09c3f12a7ec8e5c303173640435d70d8a2790ec7e672520cff282ab816f'
PINS={
 'canonical':('linux_hweight_values_v1','90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614','9d27b4a270e5405255f41ab41a9b792fa713bc57c14b40a4bcd019b926cec7cc'),
 'v4':('linux_hweight_nibble8_v4',V4,'c1955d947a042054b912ffa96cf10ae9a2beec7f4b267cb3bb40915c0e228dbe'),
 'v6':('linux_hweight_final_mask_elided_v6','7a6768d67512a4faf3abe91bfe4bf16f7b83bace34e62defc420688fa553e4a6','29a8e4736cfb7df8eb52faa50f823ea3aecc8920ac58f589a4cad9fe28b0aad7'),
 'v7':('linux_hweight_packed3_v7','b838749cd143db77b084bb54983285029fcd7cd28ae0ffeca1fefac2fa8eee84','fa24f8e4e6baba4cd1a86821bff45cce7417aab5dbfe7cf8429f54c6269d25f5')}
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def ident(x):return dict(bytes=len(x),sha256=sha(x))
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,capture_output=True,timeout=180,**kw).stdout
def transform(s):
 def edit(m):
  w=int(m[1]);body=m[0];a=f'  mask:u64 = const() {{"value":{(1<<w)-1}}}\n'.encode()
  assert body.count(a)==body.count(b'  word:u64 = bit.and(x,mask)\n')==body.count(b'int.shr.checked(word,c1)')==body.count(b'int.sub.wrap(word,paired)')==1
  return body.replace(a,b'').replace(b'  word:u64 = bit.and(x,mask)\n',b'').replace(b'int.shr.checked(word,c1)',b'int.shr.checked(x,c1)').replace(b'int.sub.wrap(word,paired)',b'int.sub.wrap(x,paired)')
 new,n=re.subn(rb'fn native_linux_hweight(16|32|64)_value_v1\([^\n]*\n[\s\S]*?\nend\n',edit,s);assert n==3 and s.split(b'fn native_linux_hweight16')[0]==new.split(b'fn native_linux_hweight16')[0];return new
def mathematical():
 M=(1<<64)-1;counts={}
 for w in (16,32,64):
  mask=(1<<w)-1;m55=mask//3;m33=mask//5
  assert ((m55<<1)&~mask)==0 and ((m33<<2)&~mask)==0
  def both(x):
   z=x&mask;pair=(x>>1)&m55;assert pair==(z>>1)&m55
   a=(x-pair)&M;b=(z-pair)&M;assert (a&mask)==(b&mask)
   p0,p1=a&m33,(a>>2)&m33;q0,q1=b&m33,(b>>2)&m33;assert (p0,p1)==(q0,q1)
   assert (p0+p1)==(q0+q1)
  n=0;rng=random.Random(0x2705+w)
  if w==16:
   for x in range(65536):
    for h in (0,M^mask,0xaaaaaaaaaaaaaaaa&~mask,0x5555555555555555&~mask):both(x|h);n+=1
  else:
   for x in [0,M,*[1<<j for j in range(64)],*[M^(1<<j) for j in range(64)],*[rng.getrandbits(64) for _ in range(16384)]]:both(x);n+=1
  counts[str(w)]=n
 return dict(exact_proof='For width W∈{16,32,64}, m55<<1 and m33<<2 use only low W bits. Thus both paired subtrahends identical; modular u64 subtraction has identical low W bits by congruence mod 2^W. Both masked terms of counts4 are individually equal, hence original integer SUM exact. All remaining operations identical. W=64 mask all ones. W=8 body byte identical.',supplementary_value_checks=counts,all_u64_argument_domain=True)
def main():
 p=argparse.ArgumentParser()
 for n in ('input-root','candidate','prior-v6','prior-v6-report','compiler','qemu-i386','resource-root','build'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();base=a.input_root.resolve();R=base/'original';U=base/'upstream';b=a.build.resolve();co=a.compiler.resolve();q=a.qemu_i386.resolve();fs=os.statvfs(a.resource_root);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 assert sha(co.read_bytes())==COMP and sha(q.read_bytes())==Q
 for e in json.loads((base/'inputs.json').read_bytes()):
  x=(base/e['folder']/e['dest']).read_bytes();assert (len(x),sha(x),blob(x))==(e['bytes'],e['sha256'],e['blob'])
 sys.path.insert(0,str(R/'tests'));import linux_priority_arrays_stack_v1 as stack;import linux_hweight_values_v1_compare as cmp;import linux_hweight_ilp32_values_v1_compare as ci
 assert sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC;stack.NAMES=set(cmp.NAMES);assert list(cmp.NAMES)==list(ci.NAMES)
 b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
 lp=(R/'docs/evidence/native-linux-hweight-values-v1.json').read_bytes();il=(R/'docs/evidence/native-linux-hweight-ilp32-values-v1.json').read_bytes();v4r=(R/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes()
 assert sha(lp)=='52b3ec277b947eb05a39056bb88ad34eddd001325c4e33b0fc3eb4bc8145afab' and sha(il)=='4e5f5996a28fbd74c50aeba99846025fb794f14a95466cfc90409b3ca838e0cd' and sha(v4r)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
 pl,pi,rv4=map(json.loads,(lp,il,v4r));fix=R/'tests/fixtures/linux_hweight_values_v1';ifix=R/'tests/fixtures/linux_hweight_ilp32_values_v1'
 lockraw=(R/'compatibility/native-linux-hweight-values-v1-source-lock.json').read_bytes();assert sha(lockraw)==pl['source_lock']['sha256'];lock=json.loads(lockraw);up=[]
 for path,e in lock['source_files'].items():
  x=(U/Path(path).name).read_bytes();assert (len(x),sha(x),blob(x))==(e['bytes'],e['sha256'],e['git_blob']);up.append(x)
 for n,e in lock['exact_excerpts'].items():x=(fix/n).read_bytes();assert ident(x)==e and any(x in z for z in up)
 ilockraw=(R/'compatibility/native-linux-hweight-ilp32-values-v1-source-lock.json').read_bytes();assert ident(ilockraw)==pi['source_lock'];ilock=json.loads(ilockraw);assert ident(lockraw)=={k:ilock['prior_source_lock'][k] for k in ('bytes','sha256')}
 for path,e in ilock['original_excerpts'].items():x=(R/path).read_bytes();assert ident(x)==e and any(x in z for z in up)
 extra=ilock['extra_bitops'];x=(U/'bitops.h').read_bytes();assert ident(x)=={k:extra[k] for k in ('bytes','sha256')} and blob(x)==extra['git_blob'];ex=(ifix/'hweight_long.inc').read_bytes();assert ident(ex)==ilock['extra_excerpt'] and ex in x
 sources={k:(R/'src'/(v[0]+'.hepta')).read_bytes() for k,v in PINS.items() if k not in ('v6','v7')};sources['v6']=a.prior_v6.read_bytes();sources['v7']=a.candidate.read_bytes()
 assert all(sha(sources[k])==v[1] for k,v in PINS.items());proof=mathematical()
 run(sys.executable,Path(__file__).resolve().parents[1]/'tools/author_linux_hweight_packed3_v7.py','--prior',a.prior_v6,'--output',a.candidate,'--check')
 oldv6=a.prior_v6_report.read_bytes();assert sha(oldv6)=='c8cc7053e0b427345da65f03f1316969d2cc6144d0b4a96253b730881d827bde';p6=json.loads(oldv6)
 table=sum(n.bit_count()<<(3*n) for n in range(16));assert table==155746543670344
 oldtable=4841987667533046032
 assert sources['v6'].split(b'fn native_linux_hweight16')[1]==sources['v7'].split(b'fn native_linux_hweight16')[1]
 for x in range(256):
  n0=x&15;n1=(x>>4)&15
  assert (((table>>(3*n0))&7)+((table>>(3*n1))&7))==(((oldtable>>(4*n0))&7)+((oldtable>>(4*n1))&7))==x.bit_count()
 proof['packed3_table_identity']={'constant':table,'nibbles':16,'all_bytes':256,'max_offset':45,'max_slot_value':4,'all_u64_domain_by_nibble_mask':True}
 def build(tag,src,pin=None):
  raw=run(co,input=src,env={'PATH':''});assert raw==run(co,input=src,env={'PATH':''}) and (pin is None or sha(raw)==pin)
  obj=b/(tag+'.o');obj.write_bytes(raw);so=b/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
  assert b'There are no relocations' in run('readelf','-Wr',obj) and b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
  st=stack.analyze(so,4);gate=st['engineering_pass']==4 and st['engineering_hold']==0
  ab=b/(tag+'.abi');run('objcopy','--dump-section','.hia.abi='+str(ab),obj,b/(tag+'-copy.o'));assert obj.read_bytes()==raw
  return so,st,ab.read_bytes(),dict(object_sha256=sha(raw),library_sha256=sha(so.read_bytes()),strict=st,strict_pass=gate)
 parts={k:build(k,s,PINS[k][2]) for k,s in sources.items()};assert len({x[2] for x in parts.values()})==1 and sha(parts['v6'][2])==rv4['exact_abi_sha256']
 # Historical ordinary source controls. Raw admission controls are not
 # rerun. Candidate analogous width-loss explicitly inserts BAD projection
 # only in deliberate source mutant, not in genuine candidate.
 common=[('wrong-16-nibble',1,b'int.add.wrap(counts4,sh4)',b'int.sub.wrap(counts4,sh4)'),('wrong-32-mask',2,b'  m33:u64 = const() {"value":858993459}',b'  m33:u64 = const() {"value":858993458}')]
 canonical=[('wrong-8-pair',0,b'int.sub.wrap(word,paired)',b'int.add.wrap(word,paired)'),('wrong-8-mask',0,b'  m55:u64 = const() {"value":85}',b'  m55:u64 = const() {"value":84}'),('wrong-16-input',1,b'  mask:u64 = const() {"value":65535}',b'  mask:u64 = const() {"value":255}'),*common,('wrong-32-aggregation',2,b'int.add.wrap(group8,sh16)',b'int.sub.wrap(group8,sh16)'),('wrong-64-upper',3,b'int.add.wrap(group16,sh32)',b'int.sub.wrap(group16,sh32)'),('wrong-64-result',3,b'bit.and(group32,lowbyte)',b'bit.xor(group32,group32)'),('wrong-64-width',3,b'{"value":18446744073709551615}',b'{"value":4294967295}')]
 nibble=[('wrong-8-table',0,b'{"value":4841987667533046032}',b'{"value":4841987667533046033}'),('wrong-8-nibble',0,b'  nibble:u64 = const() {"value":15}',b'  nibble:u64 = const() {"value":14}'),*common,('wrong-32-aggregation',2,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)'),('wrong-64-upper',3,b'  byte_sum_factor:u64 = const() {"value":72340172838076673}',b'  byte_sum_factor:u64 = const() {"value":72340172838076672}'),('wrong-64-result',3,b'bit.and(sum_shifted,lowbyte)',b'bit.xor(sum_shifted,sum_shifted)')]
 old4=[*nibble,('wrong-16-input',1,b'  mask:u64 = const() {"value":65535}',b'  mask:u64 = const() {"value":255}'),('wrong-64-width',3,b'{"value":18446744073709551615}',b'{"value":4294967295}'),('wrong-64-aggregation-analogue',3,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)')]
 controls=[]
 def mutate(src,mode,left,right):
  i=src.index(b'fn '+cmp.NAMES[mode].encode()+b'(');j=src.index(b'\nend\n',i)+5;s=src[i:j];assert s.count(left)==1;return src[:i]+s.replace(left,right)+src[j:]
 for tag,vs in [('canonical',canonical),('v4',old4),('v6',nibble+[('wrong-64-aggregation-analogue',3,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)')]),('v7',nibble+[('wrong-64-aggregation-analogue',3,b'int.mul.wrap(counts8,byte_sum_factor)',b'int.add.wrap(counts8,byte_sum_factor)')])]:
  for label,mode,left,right in vs:
   if tag in ('v6','v7') and label=='wrong-64-result':left,right=b'  ret(sum_shifted)',b'  result:u64 = bit.xor(sum_shifted,sum_shifted)\n  ret(result)'
   if tag=='v7' and label=='wrong-8-table':left,right=b'{"value":155746543670344}',b'{"value":155746543670345}'
   ms=mutate(sources[tag],mode,left,right);p=build(tag+'-'+label,ms);assert p[2]==parts[tag][2];controls.append((tag,label,mode,p))
 for tag in ('v6','v7'):
  for mode,w in [(1,16),(2,32),(3,64)]:
   src=sources[tag];i=src.index(b'fn '+cmp.NAMES[mode].encode()+b'(');j=src.index(b'\nend\n',i)+5;s=src[i:j]
   prepend=f'  bad_mask:u64 = const() {{"value":{(1<<(w//2))-1}}}\n  bad_word:u64 = bit.and(x,bad_mask)\n'.encode()
   s=s.replace(b'  sh1:u64 = int.shr.checked(x,c1)',prepend+b'  sh1:u64 = int.shr.checked(bad_word,c1)').replace(b'int.sub.wrap(x,paired)',b'int.sub.wrap(bad_word,paired)')
   ms=src[:i]+s+src[j:];label='wrong-'+str(w)+'-initial-width-analogue';p=build(tag+'-'+label,ms);assert p[2]==parts[tag][2];controls.append((tag,label,mode,p))
 ms=mutate(sources['v7'],0,b'  three:u64 = const() {"value":3}',b'  three:u64 = const() {"value":4}');p=build('v7-wrong-8-offset',ms);assert p[2]==parts['v7'][2];controls.append(('v7','wrong-8-offset',0,p))
 strict=all(x[3]['strict_pass'] for x in list(parts.values())+[t[3] for t in controls]);pre=dict(status='PASS' if strict else 'HOLD',strict_first=True,graphs={k:v[3] for k,v in parts.items()},controls=[dict(tag=t,label=l,mode=m,**p[3]) for t,l,m,p in controls],actual_invocations=0)
 (b/'static.json').write_text(json.dumps(pre,sort_keys=True,indent=2)+'\n')
 if not strict:print('HOLD');raise SystemExit(2)
 # All original, new and mutant full four-export graphs strictly qualified
 # before this first actual invocation.
 refs={}
 for bits in (32,64):
  for fast in (0,1):
   tag=f'{bits}-{fast}';so=b/('C-'+tag+'.so');flags=['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'] if fast else []
   run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',f'-DBITS_PER_LONG={bits}',*flags,fix/'oracle.c','-o',so);refs[tag]=so
 guard=b/'guard';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',R/'tests/linux_hweight_values_v1_stack.c','-o',guard,'-ldl')
 results={}
 for tag,(so,st,ab,rec) in parts.items():
  lpout=b/(tag+'-lp.json');lpc=b/(tag+'-lp.bin');args=[]
  for k,v in refs.items():args.extend(['--original-'+k,v])
  run(sys.executable,'-I','-S','-B',cmp.__file__,'--native',so,*args,'--output',lpout,'--corpus',lpc);lpr=json.loads(lpout.read_bytes());assert lpr==pl['comparison']
  lpguard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,lpc));assert lpguard==pl['actual_protected_thread']
  ilout=b/(tag+'-il.json');ilc=b/(tag+'-il.bin');rows=b/(tag+'-rows.inc');run(sys.executable,'-I','-S','-B',ci.__file__,'--native',so,'--rows',rows,'--output',ilout,'--corpus',ilc);ilr=json.loads(ilout.read_bytes());assert ilr==pi['comparison'] and ident(rows.read_bytes())==pi['i386_rows_source']
  ilguard=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',guard,so,ilc));assert ilguard==pi['actual_protected_thread']
  results[tag]=dict(**rec,LP64_original_host_comparison=lpr,LP64_guard=lpguard,ILP32_original_corpus=ilr,ILP32_guard=ilguard)
 for k in parts:
  assert (b/(k+'-lp.bin')).read_bytes()==(b/'canonical-lp.bin').read_bytes() and (b/(k+'-il.bin')).read_bytes()==(b/'canonical-il.bin').read_bytes() and (b/(k+'-rows.inc')).read_bytes()==(b/'canonical-rows.inc').read_bytes()
 (b/'rows.inc').write_bytes((b/'canonical-rows.inc').read_bytes());i386={}
 for name,opt,extra,bad in [('slow-o2','-O2',[],False),('fast-o2','-O2',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('slow-o0','-O0',[],False),('fast-o0','-O0',['-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('wrong-slow','-O2',[],True)]:
  exe=b/(name+'.elf');flags=['-m32','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start',opt,'-Wall','-Wextra','-Werror',*extra,*(['-DWRONG_EXPECT'] if bad else [])]
  run('gcc',*flags,'-I',b,ifix/'oracle.c','-o',exe);hdr=run('readelf','-Wh',exe);assert b'ELF32' in hdr and b'Intel 80386' in hdr;z=subprocess.run([str(q),str(exe)],capture_output=True,timeout=30);assert z.returncode==(1 if bad else 0) and not z.stdout and not z.stderr
  x=dict(elf=ident(exe.read_bytes()),header=ident(hdr),flags=flags,exit=z.returncode,expected_wrong=bad,calls=0 if bad else pi['comparison']['actual_original_calls_per_successful_i386_build']);assert x==pi['real_i386_c'][name];i386[name]=x
 fs={k:cmp.native(v[0]) for k,v in parts.items()};oref=[cmp.oracle(x) for x in refs.values()];bad={}
 for tag,label,mode,p in controls:
  f=cmp.native(p[0]);witness=None
  for m,x in cmp.cases():
   want=cmp.model(m,x);got=f[m](x)
   if got!=want:
    assert m==mode and all(z[m](x)==want for z in fs.values()) and all(z['const'][m](x)==want for z in oref)
    witness=dict(mode=m,value=x,expected=want,observed=got);break
  assert witness is not None
  if tag=='canonical':
   prior=pi['semantic_mutants'][label] if label=='wrong-64-width' else pl['semantic_mutants'][label]
   assert all(witness[k]==prior[k] for k in witness)
  if tag=='v4' and label in rv4['actual_compiled_controls']:
   assert all(witness[k]==rv4['actual_compiled_controls'][label][k] for k in witness)
  if tag in ('v6','v7') and label!='wrong-8-offset':assert witness==p6['compiled_source_controls']['v6-'+label]['witness']
  bad[tag+'-'+label]=dict(witness=witness,strict=p[3]['strict'],object_sha256=p[3]['object_sha256'])
 dupe=subprocess.run(['ld','-shared','--no-undefined','-o',str(b/'duplicate.so'),str(b/'v6.o'),str(b/'v7.o')],capture_output=True);assert dupe.returncode and b'multiple definition' in dupe.stderr
 semantic=dict(status='PASS_ORDINARY_HWEIGHT_PACKED3_V7',strict_first=True,source_pins=PINS,compiler_sha256=COMP,decoder_sha256=DEC,qemu_sha256=Q,exact_abi_sha256=sha(parts['v6'][2]),source_lock_sha256=sha(lockraw),ilp32_source_lock_sha256=sha(ilockraw),prior_lp64_receipt_sha256=sha(lp),prior_i386_receipt_sha256=sha(il),prior_v4_receipt_sha256=sha(v4r),prior_v6_receipt_sha256=sha(oldv6),mathematical=proof,results=results,real_original_i386_C=i386,compiled_source_controls=bad,duplicate_alternatives_refused=dupe.returncode,scope='Anonymous supplied scalar integers only, no actual bitmap/memory/device/system/kernel behavior, no default change',full_linux='HOLD')
 (b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\n')
 # Common original benchmark fixture; exact values all widths, grouped
 # only for caller layout. Fresh process counterbalanced ABBA/BAAB.
 rows=[[] for _ in range(4)];orig=[]
 for m,x in cmp.cases():row=struct.pack('<3Q',m,x,cmp.model(m,x));rows[m].append(row);orig.append(row)
 counts=list(map(len,rows));assert counts==pl['comparison']['native_by_mode'] and sha(b''.join(orig))==pl['comparison']['corpus_sha256']
 payload=b''.join(map(b''.join,rows));bench=b/'bench';fixture=R/'tests/fixtures/linux_hweight_sum_product_cost_v2/bench.c';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',bench)
 cso=b/'C-cost.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-DBITS_PER_LONG=64','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER',fix/'oracle.c','-o',cso)
 arms={k:(parts[k][0],'native') for k in ('canonical','v4','v6','v7')};arms['C']=(cso,'const');groups={};trials=[];rounds=5
 for baseline in ('canonical','v4','v6','C'):
  seq=[baseline,'v7','v7',baseline,'v7',baseline,baseline,'v7'];tt=[]
  for i,label in enumerate(seq):
   so,mode=arms[label];t=json.loads(run(bench,so,sum(counts),rounds,mode,input=payload));assert t['rows']==counts and t['checked_calls']==(rounds+1)*sum(counts)
   tt.append(dict(pair=baseline,position=i,label=label,**t))
  assert len({tuple(t['checksums']) for t in tt})==1;trials+=tt
  groups[baseline]={}
  for m in range(4):
   first=[statistics.median([r['first_ns'][m]/counts[m] for r in tt if r['label']==k]) for k in (baseline,'v7')]
   hot=[statistics.median([r['hot_ns'][m]/(rounds*counts[m]) for r in tt if r['label']==k]) for k in (baseline,'v7')]
   groups[baseline][str((8,16,32,64)[m])]=dict(first_baseline_new_ns=first,hot_baseline_new_ns=hot,hot_baseline_over_new=hot[0]/hot[1])
 cost=dict(status='MATCHED_ORDINARY_COST_NO_ADOPTION',semantic_sha256=sha((b/'semantic.json').read_bytes()),fixture_sha256=sha(fixture.read_bytes()),caller_sha256=sha(bench.read_bytes()),payload_sha256=sha(payload),original_corpus_sha256=pl['comparison']['corpus_sha256'],counts=counts,rounds=rounds,checked_calls=sum(t['checked_calls'] for t in trials),groups=groups,trials=trials,scope='Fresh process first sweep after library and corpus load, not hardware cold flush. Original fast LP64 exact C const path, canonical/v4/v6/v7 same checked caller. Width16/32/64 unchanged v6-v7 controls. No production or default change.')
 (b/'cost.json').write_text(json.dumps(cost,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':semantic['status'],'mutants':len(bad),'groups':groups,'calls':cost['checked_calls']}))
if __name__=='__main__':main()
