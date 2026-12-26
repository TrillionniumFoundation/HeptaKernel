#!/usr/bin/env python3
"""Cold ordinary numerical library without any prebuilt pack, old object, or catalog."""
import argparse,hashlib,json,os,pathlib,re,subprocess,tempfile,shutil
P=pathlib.Path;here=P(__file__).resolve().parent
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*args):return subprocess.check_output([str(x) for x in args],text=True)
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--source-dir',required=True,type=P);ap.add_argument('--external-source',required=True,type=P);ap.add_argument('--compiler',required=True,type=P);ap.add_argument('--out',required=True,type=P)
 a=ap.parse_args();root=a.source_dir.resolve();external=a.external_source.resolve();cc=a.compiler.resolve();out=a.out.resolve()
 rawlock=(here/'source-lock.json').read_bytes()
 assert blob(rawlock)=='952fe3b41e474d7c61f62cdc743bd88a80e51f42','source lock identity'
 lock=json.loads(rawlock);assert sha(cc.read_bytes())==lock['compiler_sha256'],'compiler pin mismatch'
 assert not out.exists() and out.parent.is_dir(),'explicit new output required'
 rows=lock['source_objects'];assert len(rows)==len({x['source'] for x in rows})==92
 fn=r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)'
 imp=r'^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)'
 exports={};imports={};sources={}
 for q in rows:
  p=q['source'];raw=(external if q['external'] else root/p).read_bytes()
  assert blob(raw)==q['source_blob'] and sha(raw)==q['source_sha256'],('source pin mismatch',p)
  sources[p]=raw;s=raw.decode();names=re.search(r'^exports\((.*?)\)',s,re.M).group(1).split(',');assert names==q['exports']
  funcs={n:([x.split(':')[1] for x in a.split(',') if x],r,e.split(',') if e else []) for n,a,r,e in re.findall(fn,s,re.M)}
  for n in names:assert n not in exports;exports[n]=(q,funcs[n])
  imports[p]={n:([x for x in a.split(',') if x],r,e.split(',') if e else []) for n,a,r,e in re.findall(imp,s,re.M)}
 edges=[]
 for p,ds in imports.items():
  for n,sig in ds.items():
   owner,definition=exports[n];assert owner['source']!=p and sig==definition
   edges.append({'caller':p,'symbol':n,'provider':owner['source'],'signature':[','.join(sig[0]),sig[1],','.join(sig[2])]})
 assert len(exports)==lock['exports']==221 and len(edges)==lock['typed_edges']==217
 ctype={'u64':'uint64_t','i64':'int64_t','u32':'uint32_t','i32':'int32_t','u8':'uint8_t','bool':'bool'}
 cat=dict(lock['catalog_metadata']);cat.update(exports={},typed_edges=sorted(edges,key=lambda x:(x['caller'],x['symbol'])))
 header=['/* Generated from exact ordinary HIA v15 ABI; not a kernel header. */','#ifndef HEPTAKERNEL_ORDINARY_MATH_V15_H','#define HEPTAKERNEL_ORDINARY_MATH_V15_H','#include <stdint.h>','#include <stdbool.h>','#include <stddef.h>','#ifdef __cplusplus','extern "C" {','#endif','']
 for n,(q,(args,result,effects)) in sorted(exports.items()):
  params=[]
  for i,t in enumerate(args):
   if t=='readbuf':params.extend([('const void *',f'arg{i}_bytes'),('size_t',f'arg{i}_len')])
   elif t=='mutbuf':params.extend([('void *',f'arg{i}_bytes'),('size_t',f'arg{i}_len')])
   else:params.append((ctype[t],f'arg{i}'))
  assert len(params)<=6
  cargs=', '.join(t+' '+arg for t,arg in params) if params else 'void'
  decl=ctype[result]+' '+n+'('+cargs+');';header.append(decl)
  cat['exports'][n]={'source':q['source'],'source_blob':q['source_blob'],'object_sha256':q['object_sha256'],'hia_arguments':args,'hia_result':result,'effects':effects,'c_declaration':decl}
 header.extend(['','#ifdef __cplusplus','}','#endif','#endif',''])
 h='\n'.join(header).encode();c=(json.dumps(cat,sort_keys=True,indent=2)+'\n').encode()
 assert sha(h)==lock['header_sha256'] and sha(c)==lock['catalog_sha256']
 stage=P(tempfile.mkdtemp(prefix='.ordinary-math-v23-',dir=out.parent))
 try:
  objects=[];sites=0;objdir=stage/'objects';objdir.mkdir()
  for i,q in enumerate(rows):
   p=q['source'];o=objdir/f'{i:02}.o'
   o.write_bytes(subprocess.check_output([str(cc)],input=sources[p],env={'PATH':''}))
   assert sha(o.read_bytes())==q['object_sha256'],('cold object pin mismatch',p)
   actual={line.split()[-1] for line in run('nm','-u',o).splitlines() if line.strip()}
   assert actual==set(imports[p])
   rel=run('readelf','-Wr',o);counts={n:sum('R_X86_64_PLT32' in line and re.search(r'\b'+n+r'\b',line)!=None for line in rel.splitlines()) for n in actual}
   assert counts==q['actual_plt32'];sites+=sum(counts.values());objects.append(o)
  assert sites==lock['actual_plt32_sites']==507
  for name,order,expect in [('ordinary_math_v15.so',objects,lock['forward_sha256']),('reverse.so',list(reversed(objects)),lock['reverse_sha256'])]:
   lib=stage/name;subprocess.check_call(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(lib),*map(str,order)])
   assert sha(lib.read_bytes())==expect and not run('nm','-u',lib).strip() and 'NEEDED' not in run('readelf','-Wd',lib)
   assert {line.split()[-1] for line in run('nm','-D','--defined-only',lib).splitlines()}==set(exports)
  (stage/'catalog.json').write_bytes(c);(stage/'ordinary_math_v15.h').write_bytes(h)
  rec={'source_lock_blob':blob(rawlock),'remote_commit':lock['remote_commit'],'remote_tree':lock['remote_tree'],'source_objects':92,'objects_exact':92,'exports':len(exports),'typed_edges':len(edges),'actual_plt32_sites':sites,'forward_sha256':lock['forward_sha256'],'reverse_sha256':lock['reverse_sha256'],'catalog_sha256':sha(c),'header_sha256':sha(h),'prior_pack_or_objects_read':False,'scope':lock['scope']}
  (stage/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
  assert not out.exists();os.rename(stage,out);print(json.dumps(rec,sort_keys=True))
 finally:
  if stage.exists():shutil.rmtree(stage)
if __name__=='__main__':main()
