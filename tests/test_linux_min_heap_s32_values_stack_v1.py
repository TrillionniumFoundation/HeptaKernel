#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict fixed-stack assessment of unchanged anonymous supplied numeric min/max array."""
import argparse,hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(x):return hashlib.sha256(x).hexdigest()
def blob(x):return hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
def run(args,**kw):return subprocess.run(list(map(str,args)),capture_output=True,check=True,**kw).stdout
def compile_hia(co,src,b,k,imports):
 assert not imports
 o=b/(k+'.o');o.write_bytes(run([co],input=src,env={'PATH':''}))
 assert not run(['nm','-u',o]).strip() and b'R_X86_64_PLT32' not in run(['readelf','-Wr',o])
 return o
def names_count(sources):
 names=set();n=0
 for s in sources:
  names.update(re.search(rb'^exports\((.*)\)$',s,re.M)[1].decode().split(','));n+=len(re.findall(rb'^fn ',s,re.M))
 return names,n
def decoder(root):
 path=root/'tests/linux_priority_arrays_stack_v1.py'
 assert (blob(path.read_bytes()),sha(path.read_bytes()))==('808ff8b06264988f33cda94d2b91eee198dccc40','5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf')
 sp=importlib.util.spec_from_file_location('fixed_stack_decoder',path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 return m
ROOT=Path(__file__).resolve().parents[1]
REF_COMMIT='b42e286a644289af2c50481bd2480c10586fb359'
REFS={
'src/linux_min_heap_s32_values_v1.hepta':('365f98d382f81d266aa1274aafd6138058f88ab1','4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3'),
'tests/linux_min_heap_s32_values_native_v1.py':('079772f2f01b02026e02b6e3a7626e0269d21780','d49a798cf0574eb69690ef43e92ae29b98b61f2cd4e9a6f7d2171c5000963224'),
'validation/native-linux-min-heap-s32-values-v1-20261224/report.json':('8fed5fb413764c37f4f5d6ec1b84bbf7b0fa25fc','1b6d5a6041d3f091f0b3a25770c5a1eb279df90d83d5265fe66fd436a3ce75a2'),
'tests/fixtures/linux_min_heap_s32_values_v1/oracle.c':('490c36a8ceda5acd0e4b605a2b7ee762256e83fc','78f9005cf7628f568b6a8392eef7313ee6358cb9449136fb8e5cccd2ee5e96a1'),
'tests/linux_reference/min_heap_s32_values_locked/include/linux/min_heap.h':('79ddc0adbf2bf1d9ed675da4da60fdfdb798553c','c2dffd63e388532574cac4e9706b97d80ccc275b28a6446c97b498a16cb231c5'),
'tests/linux_reference/min_heap_s32_values_locked/lib/tests/min_heap_kunit.c':('9c11226616986c030c37904ff8bbe1d77e1780fa','fbc7e084bbae73a28cb78c02354c0a10e942e3fe0e0037475fbf91742ffe20fb')}
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--reference-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();root=a.reference_root.resolve();co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
 for n,(bl,sh) in REFS.items():
  x=(root/n).read_bytes();assert (blob(x),sha(x))==(bl,sh)
 old=json.loads((root/list(REFS)[2]).read_bytes());src=(root/list(REFS)[0]).read_bytes();assert old['status']=='PASS' and old['source_sha256']==sha(src)
 names,nfn=names_count([src]);dec=decoder(root);dec.NAMES=names;fn_names=[n.decode() for n in re.findall(rb'^fn (\w+)\(',src,re.M)];host=ROOT/'tests/fixtures/linux_min_heap_s32_values_stack_v1/guard.c'
 with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
  b=Path(tmp);sh=b/'linux';sh.mkdir();(sh/'min_heap.h').write_bytes((root/list(REFS)[4]).read_bytes())
  (sh/'types.h').write_text('''#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
typedef uint32_t u32;typedef uint64_t u64;
#define __attribute_const__ __attribute__((const))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define __always_unused __attribute__((unused))
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-offsetof(type,member)))
''')
  (sh/'bug.h').write_text('#define WARN_ONCE(cond,...) (!!(cond))\n');(sh/'string.h').write_text('#include <string.h>\n')
  run(['gcc','-O2','-std=gnu11','-fno-builtin','-fno-strict-aliasing','-DCONFIG_64BIT=1','-I'+str(b),'-c',root/list(REFS)[3],'-o',b/'oracle.o'])
  objs=[compile_hia(co,src,b,k,{}) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==old['native']['object_sha256']
  res=[]
  for i,o in enumerate(objs):
   so=b/f'native-{i}.so';run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so]);st=dec.analyze(so,nfn)
   # Scalar prologue allocations are drawn from this exact decoded ELF; the
   # full fixed-frame decoder has already checked all frame allocation forms.
   lines=run(['objdump','-d','-w',so]).decode().splitlines();frames=[];active=False
   for line in lines:
    if re.search(r'\bpush\s+%rbp',line):frames.append(0);active=True
    elif active and re.search(r'\bsub\s+\$0x[0-9a-f]+,%rsp',line):frames[-1]+=int(re.search(r'\$0x([0-9a-f]+),%rsp',line)[1],16)
   assert len(frames)==len(fn_names)+len(names)
   frame_names=fn_names+['export wrapper '+n for n in fn_names[:5]]
   # Native exports are in source export order as checked by actual symbol addresses.
   exported=[line.split()[2] for line in run(['nm','-n',so]).decode().splitlines() if len(line.split())==3 and line.split()[1]=='T'];assert exported==fn_names[:5]
   location={n:[dict(frame=frame_names[k],allocation_bytes=frames[k],fixed_frame_overhead=16) for k in v['max_byte_path_frames']] for n,v in st['entries'].items()}
   for n,v in location.items():assert sum(x['allocation_bytes']+16 for x in v)==st['entries'][n]['native_SP_excursion_bound']
   gx=b/f'guard-{i}';run(['gcc','-O2','-std=gnu11','-pthread',host,b/'oracle.o','-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx])
   proc=subprocess.run([gx],capture_output=True,timeout=30);g=json.loads(proc.stdout) if proc.returncode==0 else {'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr_sha256':sha(proc.stderr)}
   if g['status']=='PASS':assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':25,'guard_faults':2}
   res.append(dict(static=st,guard=g,frame_cost_paths=location,library_sha256=sha(so.read_bytes())))
 out=dict(status='HOLD' if any(x['static']['engineering_hold'] or x['guard']['status']!='PASS' for x in res) else 'PASS',scope='unchanged anonymous supplied numerical arrays only; no actual kernel/scheduler/production',root_reference_commit=REF_COMMIT,root_reference_files=REFS,source_sha256=sha(src),object_sha256=old['native']['object_sha256'],guard_source_sha256=sha(host.read_bytes()),results=res,live_kernel_calls=0,new_original_kernel_rows=0,guard_original_C_calls=40,production=False)
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':out['status'],'paths':res[0]['frame_cost_paths'],'guards':[x['guard'] for x in res]}))
if __name__=='__main__':main()
