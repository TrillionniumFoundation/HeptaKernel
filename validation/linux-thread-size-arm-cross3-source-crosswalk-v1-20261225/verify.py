#!/usr/bin/env python3
"""Read-only nominal THREAD_SIZE source crosswalk for seven fixed evaluated config architectures.
No preprocessing/compiler/boot, no runtime stack or allocation observation; only allowlisted config
values and size definitions are emitted. Input headers/summary raw bytes are never emitted.
"""
import argparse,hashlib,json,os,re,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
TREE='d07c331ebf5acbde9ebf9caea9eac6e33b07ad77'
SNAP='3615829ba05c6e4ee717e147766ed9ff97ec1c88'
KEYS=('CONFIG_PAGE_SHIFT','CONFIG_KASAN','CONFIG_4KSTACKS','CONFIG_IRQSTACKS','CONFIG_64BIT','CONFIG_16KSTACKS')
ARCHES=('arm','alpha','sparc64','m68k','parisc','sh','arc')
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b),git_blob=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def parse_values(data):
 out={}
 for key in KEYS:
  matches=re.findall(rb'^'+key.encode()+rb'=([^\r\n]+)$',data,re.M);assert len(matches)<=1
  if matches:out[key]=matches[0].decode()
  else:out[key]=None
 return out
def macro(s):
 # Remove explanatory comments; never leak other header contents.
 return re.sub(r'\s+',' ',s.split('/*',1)[0].strip())
def defs(headers,path,expected):
 lines=headers[path].decode().splitlines();found=[]
 for n,want in expected:
  assert macro(lines[n-1])==want,(path,n)
  found.append(dict(line=n,definition=want))
 return dict(path=path,definitions=found)
def main():
 ap=argparse.ArgumentParser()
 for x in ('input-root','eval-root','linux-git-tree','output'):ap.add_argument('--'+x,type=Path,required=True)
 a=ap.parse_args();m=json.loads((HERE/'input-identities.json').read_text());assert (m['linux_commit'],m['linux_tree'],m['heptakernel_snapshot'])==(ROOT,TREE,SNAP)
 env=dict(os.environ,GIT_NO_LAZY_FETCH='1')
 def git(*cmd):return subprocess.run(['git','-C',str(a.linux_git_tree),'-c','protocol.allow=never',*cmd],env=env,check=True,capture_output=True).stdout
 assert git('rev-parse',ROOT+'^{tree}').decode().strip()==TREE
 headers={};summaries={};verified=[]
 for rec in m['remote_exact_inputs']:
  b=(a.input_root/rec['dir']/rec['path']).read_bytes();d=ident(b);assert d==dict(bytes=rec['bytes'],sha256=rec['sha256'],git_blob=rec['blob']) and rec['actual']==rec['blob']
  if rec['dir']=='headers':
   line=git('ls-tree',ROOT,'--',rec['path']).decode().strip();assert line=='100644 blob '+rec['blob']+'\t'+rec['path'];headers[rec['path']]=b
  else:
   local=a.eval_root/'candidate/validation'/Path(rec['path']).stem/'summary.json';assert local.read_bytes()==b;summaries[Path(rec['path']).stem]=json.loads(b)
  verified.append(dict(kind=rec['dir'],path=rec['path'],**d))
 assert len(headers)==19 and len(summaries)==2
 # Explicit whitelisted original dimension definitions only, no addresses/registers.
 mm=[]
 mm.append(defs(headers,'include/vdso/page.h',[(13,'#define PAGE_SHIFT CONFIG_PAGE_SHIFT'),(15,'#define PAGE_SIZE (_AC(1,UL) << CONFIG_PAGE_SHIFT)')]))
 mm.append(defs(headers,'arch/arm/include/asm/thread_info.h',[(21,'#define THREAD_SIZE_ORDER 2'),(23,'#define THREAD_SIZE_ORDER 1'),(25,'#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')]))
 mm.append(defs(headers,'arch/alpha/include/asm/thread_info.h',[(50,'#define THREAD_SIZE_ORDER 1'),(51,'#define THREAD_SIZE (2*PAGE_SIZE)')]))
 mm.append(defs(headers,'arch/sparc/include/asm/thread_info_64.h',[(103,'#define THREAD_SIZE (2*PAGE_SIZE)'),(106,'#define THREAD_SIZE PAGE_SIZE'),(132,'#define THREAD_SIZE_ORDER 1'),(134,'#define THREAD_SIZE_ORDER 0')]))
 mm.append(defs(headers,'arch/m68k/include/asm/thread_info.h',[(15,'#define THREAD_SIZE_ORDER 0'),(17,'#define THREAD_SIZE_ORDER 1'),(20,'#define THREAD_SIZE_ORDER 0'),(23,'#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')]))
 mm.append(defs(headers,'arch/parisc/include/asm/thread_info.h',[(28,'#define THREAD_SIZE_ORDER 2'),(30,'#define THREAD_SIZE_ORDER 3'),(35,'#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')]))
 mm.append(defs(headers,'arch/sh/include/asm/thread_info.h',[(41,'#define THREAD_SHIFT 12'),(43,'#define THREAD_SHIFT 13'),(46,'#define THREAD_SIZE (1 << THREAD_SHIFT)'),(85,'#define THREAD_SIZE_ORDER (THREAD_SHIFT - PAGE_SHIFT)')]))
 mm.append(defs(headers,'arch/arc/include/asm/thread_info.h',[(19,'#define THREAD_SIZE_ORDER 1'),(21,'#define THREAD_SIZE_ORDER 0'),(24,'#define THREAD_SIZE (PAGE_SIZE << THREAD_SIZE_ORDER)')]))
 # Affirm wrappers and control clauses by exact fixed source content, not a guessed profile.
 for file in ('arch/arm/include/asm/page.h','arch/alpha/include/asm/page.h','arch/sparc/include/asm/page_64.h','arch/m68k/include/asm/page.h','arch/parisc/include/asm/page.h','arch/sh/include/asm/page.h'):
  assert b'#include <vdso/page.h>' in headers[file]
 assert b'#include <uapi/asm/page.h>' in headers['arch/arc/include/asm/page.h']
 assert b'#ifdef __KERNEL__\n#include <vdso/page.h>\n#else' in headers['arch/arc/include/uapi/asm/page.h']
 assert b'#if defined(__sparc__) && defined(__arch64__)\n#include <asm/page_64.h>' in headers['arch/sparc/include/asm/page.h']
 assert b'#if defined(__sparc__) && defined(__arch64__)\n#include <asm/thread_info_64.h>' in headers['arch/sparc/include/asm/thread_info.h']
 # Keep exact preprocessor branching for size only with no unrelated output.
 clauses={
  'arm':('arch/arm/include/asm/thread_info.h',[b'#ifdef CONFIG_KASAN',b'#define THREAD_SIZE_ORDER\t2',b'#else',b'#define THREAD_SIZE_ORDER\t1']),
  'sparc64':('arch/sparc/include/asm/thread_info_64.h',[b'#if PAGE_SHIFT == 13',b'#define THREAD_SIZE (2*PAGE_SIZE)',b'#else',b'#define THREAD_SIZE PAGE_SIZE']),
  'm68k':('arch/m68k/include/asm/thread_info.h',[b'#if PAGE_SHIFT < 13',b'#ifdef CONFIG_4KSTACKS',b'#define THREAD_SIZE_ORDER\t0',b'#else',b'#define THREAD_SIZE_ORDER\t1',b'#else',b'#define THREAD_SIZE_ORDER\t0']),
  'parisc':('arch/parisc/include/asm/thread_info.h',[b'#if defined(CONFIG_IRQSTACKS) && !defined(CONFIG_64BIT)',b'#define THREAD_SIZE_ORDER\t2',b'#else',b'#define THREAD_SIZE_ORDER\t3']),
  'sh':('arch/sh/include/asm/thread_info.h',[b'#if defined(CONFIG_4KSTACKS)',b'#define THREAD_SHIFT\t12',b'#else',b'#define THREAD_SHIFT\t13']),
  'arc':('arch/arc/include/asm/thread_info.h',[b'#ifdef CONFIG_16KSTACKS',b'#define THREAD_SIZE_ORDER 1',b'#else',b'#define THREAD_SIZE_ORDER 0']),
 }
 for name,(path,seq) in clauses.items():
  pos=0
  for token in seq:pos=headers[path].index(token,pos)+len(token)
 results=[];arch_reports=[]
 for arch in ARCHES:
  summary=summaries['linux-kconfig-evaluated-arm-20261224' if arch=='arm' else 'linux-kconfig-evaluated-cross3-20261224'];assert summary['linux_commit']==ROOT and summary['linux_root_tree']==TREE
  dirname='cross_r2_arm' if arch=='arm' else 'cross3_r1_'+arch
  rr=(a.eval_root/dirname/'report.json').read_bytes();assert sha(rr)==summary['arch_report_sha256'][arch]
  rep=json.loads(rr);assert rep['requested_arch']==arch and rep['linux_commit']==ROOT and rep['linux_root_tree']==TREE
  arch_reports.append(dict(arch=arch,original_report_sha256=sha(rr)))
  for row in rep['results']:
   profile=row['profile'];sr,=[x for x in summary['profiles'] if x['arch']==arch and x['profile']==profile]
   for key in ('config_sha256','auto_conf_sha256','resolved_bits','resolved_endian','cold_raw_outputs_equal'):assert row[key]==sr[key]
   assert row['cold_raw_outputs_equal'] is True
   base=a.eval_root/dirname/arch/profile
   raws=[(base/phase/f).read_bytes() for phase in ('initial','cold') for f in ('.config','include/config/auto.conf')]
   c0,a0,c1,a1=raws;dig=list(map(sha,raws));assert dig==[row[k] for k in ('config_sha256','auto_conf_sha256','cold_config_sha256','cold_auto_conf_sha256')] and c0==c1 and a0==a1
   cfg=parse_values(c0);assert all(parse_values(b)==cfg for b in raws)
   # Only defined/undefined y-valued booleans participate in the sizes.
   assert all(cfg[k] in (None,'y') for k in KEYS[1:])
   sy=cfg['CONFIG_PAGE_SHIFT'];ps=int(sy) if sy is not None and sy.isdecimal() else None
   bits=sr['resolved_bits'];probe=sr['actual_target_elf_probe'];assert probe['bits']==bits and probe['architecture']==arch
   if arch=='sparc64':assert bits==64 and cfg['CONFIG_64BIT']=='y' and probe['elf_machine']==43
   else:assert (bits==64)==(cfg['CONFIG_64BIT']=='y')
   page=None if ps is None else 1<<ps
   order=None;size=None;rule=''
   if arch=='arm':
    order=2 if cfg['CONFIG_KASAN']=='y' else 1;rule='PAGE_SIZE << THREAD_SIZE_ORDER; KASAN ? 2 : 1'
   elif arch=='alpha':
    order=1;rule='2*PAGE_SIZE'
   elif arch=='sparc64':
    order=None if ps is None else int(ps==13);rule='64-bit SPARC header: PAGE_SHIFT==13 ? 2*PAGE_SIZE : PAGE_SIZE'
   elif arch=='m68k':
    order=None if ps is None else int(ps<13 and cfg['CONFIG_4KSTACKS']!='y');rule='PAGE_SHIFT<13 ? (4KSTACKS ? 0 : 1) : 0; PAGE_SIZE << order'
   elif arch=='parisc':
    order=2 if cfg['CONFIG_IRQSTACKS']=='y' and cfg['CONFIG_64BIT'] is None else 3;rule='IRQSTACKS && !64BIT ? 2 : 3; PAGE_SIZE << order'
   elif arch=='sh':
    shift=12 if cfg['CONFIG_4KSTACKS']=='y' else 13;size=1<<shift;order=None if ps is None else shift-ps;rule='THREAD_SHIFT=4KSTACKS ? 12 : 13; THREAD_SIZE=1<<THREAD_SHIFT; order=THREAD_SHIFT-PAGE_SHIFT'
   elif arch=='arc':
    order=1 if cfg['CONFIG_16KSTACKS']=='y' else 0;rule='16KSTACKS ? 1 : 0; PAGE_SIZE << order (kernel page header)'
   if size is None and page is not None and order is not None:size=page<<order
   results.append(dict(arch=arch,profile=profile,resolved_bits=bits,resolved_endian=sr['resolved_endian'],original_config_sha256=dig[0],original_auto_conf_sha256=dig[1],cold_config_sha256=dig[2],cold_auto_conf_sha256=dig[3],cold_raw_files_byte_equal=True,selected_config_and_auto_conf_values=cfg,nominal_page_size_bytes=page,nominal_thread_size_order_expression=order,nominal_thread_size_bytes=size,formula=rule,nominal_size_below_page=bool(size and page and size<page),actual_usable_kernel_stack_bytes=None,actual_stack_allocation_bytes=None,actual_boot_or_kernel_execution=False))
 assert len(results)==21 and len({(x['arch'],x['profile']) for x in results})==21
 report=dict(status='READ_ONLY_SOURCE_PROFILE_CROSSWALK_ONLY',heptakernel_fixed_snapshot=SNAP,linux_commit=ROOT,linux_tree=TREE,scope='21 existing evaluated original Kconfig profiles; fixed connector source and summary + local exact initial/cold config/auto.conf bytes. Nominal THREAD_SIZE headers only; no build/preprocess/boot, no physical/runtime allocation, no HIA qualification or gate changes.',verified_input_files=verified,arch_reports=arch_reports,allowlisted_size_macro_lines=mm,profiles=results,verified_profile_files=84,computed_nominal_sizes=sum(x['nominal_thread_size_bytes'] is not None for x in results),actual_kernel_or_usable_stack_known=0,compile_executions=0,boot_executions=0)
 a.output.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
