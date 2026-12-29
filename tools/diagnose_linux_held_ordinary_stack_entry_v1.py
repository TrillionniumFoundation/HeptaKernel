#!/usr/bin/env python3
"""Local ordinary isolated per-entry 16KiB stack observations only."""
import argparse,collections,hashlib,json,os,pathlib as P,re,subprocess as S
p=argparse.ArgumentParser()
for k in ('stack-root','graph-root','original-build','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-held-ordinary-stack-entry-diagnostic-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,p):assert all(p[k]==v for k,v in ident(b).items());return b
def load(root,p):f=root/p['path'];return f,json.loads(check(f.read_bytes(),p))
def resource():
 s=os.statvfs(a.original_build);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource();a.build.mkdir(parents=True,exist_ok=True);assert not any(a.build.iterdir());b=a.build.resolve()
sf,st=load(a.stack_root,lock['stack_receipt']);stack_results=[x for n,v in sorted(st['shards'].items()) if n.startswith('results-') for x in json.loads(check((sf.parent/n).read_bytes(),v))]
assert len(stack_results)==2 and all(x['actual_guard']['returncode']==-11 and x['static_analysis']['engineering_hold']==45 for x in stack_results)
_,g=load(a.graph_root,lock['graph']);graph=g['terminal_summary'];assert graph['independent_exports']==75
raw=check((a.stack_root/lock['consumer']['path']).read_bytes(),lock['consumer']);s=raw.decode()
def replace(old,new):
 global s;assert s.count(old)==1;s=s.replace(old,new)
replace('static unsigned calls;','static unsigned calls,ordinal,selected;')
replace('#define CHECK(c) do{if(!(c))return(void*)(uintptr_t)(__LINE__);calls++;}while(0)','#define CHECK(c) do{if(ordinal++==selected){if(!(c))return(void*)(uintptr_t)(__LINE__);calls++;}}while(0)')
replace('int main(void){','int main(int argc,char **argv){\n if(argc!=2)return 13;char *end;unsigned long idx=strtoul(argv[1],&end,10);if(*end||idx>=75)return 13;selected=(unsigned)idx;')
replace('if(calls!=75||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 10;','if(calls!=1||ordinal!=75||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 10;')
replace('printf("{\\"status\\":\\"PASS\\",\\"stack_bytes\\":16384,\\"caller_reserve_bytes\\":4096,\\"actual_calls\\":75,\\"guard_faults\\":2}\\n");','printf("{\\"status\\":\\"PASS\\",\\"stack_bytes\\":16384,\\"caller_reserve_bytes\\":4096,\\"actual_calls\\":1,\\"guard_faults\\":2,\\"ordinal\\":%u}\\n",selected);')
src=b/'single_entry_consumer.c';src.write_text(s)
names=['native_linux_nls_'+t+'_'+op+'_v1' for t in ('cp737','cp775','cp852','cp855','cp857','cp860','cp874','iso8859_6','cp1255') for op in ('uni2char','char2uni','tolower','toupper','strnicmp','nullsize')]
names+=['native_linux_errname_v1']
names += [f'native_linux_{fun}_unaligned_{o}{w}_v1' for o,w in (('le',16),('le',24),('le',32),('le',64),('be',16),('be',24),('be',32),('be',48),('be',64)) for fun in ('get','put')]
names+=['native_linux_get_unaligned_le64_checked_v1','native_linux_get_unaligned_be64_checked_v1'];assert len(names)==75 and len(set(names))==75
results=[];binaries=[]
for order in ('forward','reverse'):
 prior=next(x for x in stack_results if x['order']==order);lib=(a.original_build/(order+'.so')).resolve();assert hashlib.sha256(lib.read_bytes()).hexdigest()==prior['elf_sha256']
 exe=b/('single-'+order);S.check_call(['cc','-std=gnu11','-O2','-pthread',str(src),'-L'+str(lib.parent),'-Wl,--no-undefined','-l:'+lib.name,'-o',str(exe)])
 dyn=S.check_output(['nm','-D',str(exe)],text=True);assert all(re.search(r'\bU '+n+r'$',dyn,re.M) for n in names)
 assert 'BIND_NOW' not in S.check_output(['readelf','-Wd',str(exe)],text=True)
 binaries.append(dict(order=order,elf_sha256=prior['elf_sha256'],consumer_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),consumer_linked_without_bind_now=True))
 for mode in ('lazy','pre_resolved_ld_bind_now'):
  env=dict(os.environ,LD_LIBRARY_PATH=str(lib.parent));env.pop('LD_BIND_NOW',None)
  if mode!='lazy':env['LD_BIND_NOW']='1'
  for i,n in enumerate(names):
   proc=S.run([str(exe),str(i)],env=env,stdout=S.PIPE,stderr=S.PIPE,timeout=15)
   if proc.returncode==0:
    obs=json.loads(proc.stdout);assert obs==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=1,guard_faults=2,ordinal=i)
   else:obs=dict(status='HOLD',returncode=proc.returncode,stdout=proc.stdout.decode(errors='replace')[:200],stderr=proc.stderr.decode(errors='replace')[:200])
   entry=prior['static_analysis']['entries'][n];results.append(dict(order=order,mode=mode,export=n,ordinal=i,engineering_unchanged_pass=entry['old_16KiB_engineering_bound_pass'],engineering_bytes=entry['old_engineering_formula_bytes'],raw_native_bound_bytes=entry['native_SP_excursion_bound'],observation=obs))
  resource()
counts=collections.Counter((x['order'],x['mode'],x['observation']['status'],x['observation'].get('returncode',0)) for x in results);assert len(results)==300
paired=[]
for order in ('forward','reverse'):
 for n in names:
  l=next(x for x in results if x['order']==order and x['export']==n and x['mode']=='lazy')
  r=next(x for x in results if x['order']==order and x['export']==n and x['mode']!='lazy')
  if l['observation']['status']!=r['observation']['status']:paired.append(dict(order=order,export=n,lazy=l['observation']['status'],pre_resolved=r['observation']['status']))
end=resource();print(json.dumps(dict(scope=lock['scope'],old_full_guard_failures_preserved=2,old_engineering_pass_per_image=30,old_engineering_hold_per_image=45,source_transform=ident(src.read_bytes()),consumer_binaries=binaries,diagnostic_processes=300,counts=[dict(order=o,mode=m,status=s,returncode=rc,count=v) for (o,m,s,rc),v in sorted(counts.items())],changed_status_between_binding_modes=paired,static_hold_not_overridden=True,actual_kernel_replacements=0,whole_linux='HOLD',rows=results,resource_before=start,resource_after=end),sort_keys=True,indent=2))
