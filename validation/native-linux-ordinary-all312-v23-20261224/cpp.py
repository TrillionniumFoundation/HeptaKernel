#!/usr/bin/env python3
"""Independent C++17 ABI caller for exact ordinary 312-entry external C convergence."""
import argparse,hashlib,json,os,re,shutil,subprocess,sys
from pathlib import Path
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def exact(p,d):b=p.read_bytes();assert ident(b)==d,p.name;return b
def main():
 assert __debug__
 p=argparse.ArgumentParser()
 for n in ('repo','prepared','actual-c-output','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();root=a.repo.resolve();prep=a.prepared.resolve();c_output=a.actual_c_output.resolve();out=a.output.resolve();assert not out.exists() and not out.is_relative_to(root)
 sys.path.insert(0,str(root/'tools'));import generate_ordinary_admitted_scalar_c_abi_v14 as gen
 r0=json.loads((c_output/'report.json').read_bytes());assert ident((c_output/'report.json').read_bytes())=={'bytes':200759,'sha256':'d25503f98e9bec24ce63f2ecc1d5a024f9f2d8f8c78ebb371dada6c9c49a1519'}
 assert r0['status']=='PASS_ALL_312_ORDINARY_NUMERIC_EXTERNAL_C_ABI_16K' and r0['actual_native_calls']==21128 and not r0['actual_kernel_caller_qualified']
 prepared=json.loads((prep/'prepared.json').read_bytes())
 for n,d in prepared['generated'].items():exact(prep/n,d)
 assert set(prepared['scalar_symbols'])=={n for n,d in gen.rows()} and len(prepared['buffer_symbols'])==22
 names=set(prepared['scalar_symbols'])|set(prepared['buffer_symbols']);assert len(names)==312
 src=(prep/'consumer.c').read_text()
 changes=[("#define _GNU_SOURCE\n","#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n"),("_Static_assert(","static_assert("),("corpus=mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0);","corpus=static_cast<const unsigned char *>(mmap(NULL,bytes,PROT_READ,MAP_PRIVATE,fd,0));"),("unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);","unsigned char *mapping=static_cast<unsigned char *>(mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));")]
 for x,y in changes:assert src.count(x)==1;src=src.replace(x,y)
 src,n=re.subn(r'"PRIu64"',r'" PRIu64 "',src);assert n==3,n
 types=['#include <type_traits>']
 for n,d in gen.rows():
  args=', '.join(gen.T[t] for t in d['params']);result=gen.T[d['result']];types.append(f'static_assert(std::is_same_v<decltype(&{n}), {result}(*)({args})>);')
 for n in prepared['buffer_symbols']:types.append(f'static_assert(std::is_same_v<decltype(&{n}), uint64_t(*)(const void *,size_t,void *,size_t)>);')
 assert len(types)==313
 src=src.replace('#include "ordinary_buffer_declarations.h"','#include "ordinary_buffer_declarations.h"\n'+'\n'.join(types))
 st=os.statvfs(out.parent);assert st.f_bavail*st.f_frsize>5.3*(1<<30) and st.f_favail>70000
 out.mkdir();(out/'consumer.cpp').write_text(src)
 report={'status':'FAIL','scope':'ordinary external 312 C++17 numeric ABI, no actual kernel','actual_kernel_caller_qualified':False,'whole_linux_acceptance':'HOLD','production_changed':False,'old_C_receipt':ident((c_output/'report.json').read_bytes()),'source_cpp':ident(src.encode()),'compile_time_type_assertions':312,'positive':{},'commands':{}}
 env={k:v for k,v in os.environ.items() if not k.startswith('LD_')};env.update(LC_ALL='C',PYTHONDONTWRITEBYTECODE='1')
 def run(name,args,cwd=out,expected=0):
  z=subprocess.run(list(map(str,args)),cwd=cwd,env=env,capture_output=True,timeout=90);(out/(name+'.stdout')).write_bytes(z.stdout);(out/(name+'.stderr')).write_bytes(z.stderr)
  report['commands'][name]={'exit':z.returncode,'stdout':ident(z.stdout),'stderr':ident(z.stderr)};assert z.returncode==expected,(name,z.returncode,z.stderr[-400:]);return z.stdout
 try:
  for name,d in r0['combos'].items():
   stage=out/name;stage.mkdir()
   for fn,k in [('ordinary_math_v15.so','math'),('ordinary_scalar_extension_v1.so','extension')]:
    b=exact(c_output/name/fn,d['static_original_124'][k]);(stage/fn).write_bytes(b)
   exe=stage/'consumer'
   run(name+'-compile',['g++','-std=c++17','-O2','-Wall','-Wextra','-Werror','-pthread','-fPIE','-pie','-ffile-prefix-map='+str(prep)+'=heptakernel-generated','-ffile-prefix-map='+str(out)+'=heptakernel-generated','-I',prep,out/'consumer.cpp','-L.','-Wl,--no-as-needed','-Wl,-z,now','-Wl,-z,relro','-Wl,-rpath,$ORIGIN','-l:ordinary_scalar_extension_v1.so','-l:ordinary_math_v15.so','-o',exe],cwd=stage)
   sy=run(name+'-symbols',['readelf','-W','--dyn-syms',exe]);undefined={f[-1] for l in sy.decode().splitlines() if len(f:=l.split())>=8 and f[-2]=='UND' and 'native_linux_' in f[-1]};assert undefined==names
   rel=run(name+'-reloc',['readelf','-Wr',exe]);assert sum(b'R_X86_64_JUMP_SLOT' in l and b'native_linux_' in l for l in rel.splitlines())==312
   z=json.loads(run(name+'-execute',['sh','-c','ulimit -c 0; exec "$@"','guard',exe,prep/'admitted-corpus.bin'],cwd=stage));assert z==d['observed']
   report['positive'][name]={'consumer':ident(exe.read_bytes()),'actual_unmangled_symbols':312,'actual_jump_slots':312,'observed':z}
  assert len({d['consumer']['sha256'] for d in report['positive'].values()})==1
  bad=out/'bad';bad.mkdir();h=(prep/'ordinary_buffer_declarations.h').read_text()
  assert h.count('extern "C" {')==1 and h.count('#ifdef __cplusplus\n}\n#endif')==1
  h=h.replace('extern "C" {','').replace('#ifdef __cplusplus\n}\n#endif','');(bad/'ordinary_buffer_declarations.h').write_text(h)
  stage=out/next(iter(report['positive']));exe=out/'bad-consumer'
  run('missing-buffer-C-linkage',['g++','-std=c++17','-O2','-pthread','-I',bad,'-I',prep,out/'consumer.cpp','-L',stage,'-l:ordinary_scalar_extension_v1.so','-l:ordinary_math_v15.so','-o',exe],expected=1)
  err=(out/'missing-buffer-C-linkage.stderr').read_bytes();assert not exe.exists() and b'undefined reference' in err and b'native_linux_' in err
  report.update(status='PASS_ALL_312_ORDINARY_NUMERIC_EXTERNAL_CPP17_ABI_16K',actual_native_calls=4*5282,actual_distinct_exports=312,consumer_bytes_identical=True,missing_buffer_C_linkage_link_refused=True)
 finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(report['status'],report['actual_native_calls'])
if __name__=='__main__':main()
