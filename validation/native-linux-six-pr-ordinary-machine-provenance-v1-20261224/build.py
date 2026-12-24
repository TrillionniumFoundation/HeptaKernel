#!/usr/bin/env python3
"""Compile only exact approved missing ordinary source IDs; inspect but never execute objects."""
import argparse,hashlib,json,os,re,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
SELECT=HERE.parent/'native-linux-six-pr-ordinary-provider-selection-v1-20261224'
sys.path.insert(0,str(SELECT))
from verify import load,policy,ident,require
COMPILER='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
TYPES={'u64':1,'u32':3,'u8':4,'readbuf':6,'mutbuf':7,'i64':11,'i32':13}
EFFECTS={'read':2,'write':4,'trap':8}
def sha(b):return hashlib.sha256(b).hexdigest()
def exact_roster():
 rows,idx=load();_,known,_=policy(rows);wi=json.loads((SELECT/'witness-index.json').read_text())
 chosen=wi['frozen_prefer_known_machine_provenance'];raw=(SELECT/chosen['file']).read_bytes();require(ident(raw)==chosen['selected_identity'],'wrong chosen witness')
 roster=sorted(set(json.loads(raw))-known);require(len(roster)==42,'wrong roster')
 return rows,idx,roster,chosen['selected_identity']
def strz(b,o):
 require(0<=o<len(b),'string offset');return b[o:b.index(0,o)].decode('ascii')
def elf(raw,row):
 require(raw[:16]==b'\x7fELF\x02\x01\x01'+bytes(9),'wrong ELF identity')
 typ,machine,version,entry,phoff,shoff,flags,ehsize,phents,phnum,shents,shnum,shstr=struct.unpack_from('<HHIQQQIHHHHHH',raw,16)
 require((typ,machine,version,entry,phoff,phnum,ehsize,shents)==(1,62,1,0,0,0,64,64),'not ELF64 x86_64 REL')
 require(shoff+shnum*64<=len(raw) and shstr<shnum,'bad section table')
 secs=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*64) for i in range(shnum)]
 def section(i):
  x=secs[i];require(x[4]+x[5]<=len(raw),'section truncated');return raw[x[4]:x[4]+x[5]]
 names=[strz(section(shstr),x[0]) for x in secs];require(len(set(names))==len(names),'duplicate section names')
 by={n:i for i,n in enumerate(names)};require(all(n in by for n in ['.text','.hia.abi','.symtab','.note.GNU-stack']),'missing section')
 require(secs[by['.note.GNU-stack']][2]==0,'executable stack note')
 text=section(by['.text']);abi=section(by['.hia.abi'])
 require(abi[:8]==b'HIALVW01','wrong typed ABI magic')
 ver,n,stride=struct.unpack_from('<QQQ',abi,8)
 require(ver==1 and stride==320 and len(abi)==32+n*stride,'wrong ABI shape')
 actual={};abi_rows=[]
 for i in range(n):
  off=32+i*stride;kind,nlen,arity,result,effects=struct.unpack_from('<5Q',abi,off)
  require(kind in (1,2) and 0<nlen<=152 and arity<=16,'invalid ABI record')
  name=abi[off+168:off+168+nlen].decode('ascii');params=list(struct.unpack_from('<'+'Q'*arity,abi,off+40))
  require((kind,name) not in actual,'duplicate ABI record')
  actual[(kind,name)]=(params,result,effects);abi_rows.append([kind,name,params,result,effects])
 expected={}
 for kind,key in [(1,'imports'),(2,'exports')]:
  for name,(params,result,effects) in row[key].items():
   require(len(result)<=1,'unsupported return arity')
   expected[(kind,name)]=([TYPES[x] for x in params],TYPES[result[0]] if result else 0,sum(EFFECTS[x] for x in effects))
 require(actual==expected,'typed ABI differs from source')
 symidx=by['.symtab'];sym=secs[symidx];strings=section(sym[6]);syms=section(symidx)
 require(sym[9]==24 and len(syms)%24==0,'bad symtab')
 symbols=[]
 for off in range(0,len(syms),24):
  name,info,other,shndx,value,size=struct.unpack_from('<IBBHQQ',syms,off)
  symbols.append((strz(strings,name),info,shndx,value,size))
 global_names={x[0] for x in symbols if x[1]>>4==1 and x[2]==by['.text']}
 undefined={x[0] for x in symbols if x[1]>>4==1 and x[2]==0}
 require(global_names==set(row['exports']) and undefined==set(row['imports']),'global symbol or undefined mismatch')
 reloc=[]
 for i,s in enumerate(secs):
  if s[1]!=4:continue
  require(names[i]=='.rela.text' and s[6]==symidx and s[7]==by['.text'] and s[9]==24,'unexpected relocation section')
  rel=section(i);require(len(rel)%24==0,'malformed relocation')
  for off in range(0,len(rel),24):
   at,info,addend=struct.unpack_from('<QQq',rel,off);si,kind=info>>32,info&0xffffffff
   require(si<len(symbols) and kind==4 and addend==-4 and 0<at<=len(text)-4,'wrong PLT32 relocation')
   name=symbols[si][0];require(name in undefined and text[at-1]==0xe8,'relocation not typed external CALL')
   reloc.append([at,name,addend])
 require({x[1] for x in reloc}==undefined,'missing actual import relocation')
 return {'object':{'bytes':len(raw),'sha256':sha(raw)},'abi_sha256':sha(abi),'text_sha256':sha(text),'abi_records':sorted(abi_rows),'exports':sorted(global_names),'undefined':sorted(undefined),'actual_typed_PLT32_calls':len(reloc),'relocations':sorted(reloc)}
def disk(parent,start=False):
 d=os.statvfs(parent);require(d.f_bavail*d.f_frsize>=(5.3 if start else 5)*(1<<30) and d.f_favail>=70000,'resource hard gate')
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--source-dir',required=True,type=Path);ap.add_argument('--output',required=True,type=Path);ap.add_argument('--start',required=True,type=int);ap.add_argument('--count',required=True,type=int);a=ap.parse_args()
 cc=a.compiler.resolve();require(sha(cc.read_bytes())==COMPILER,'wrong qualified compiler')
 rows,idx,roster,witness=exact_roster();require(0<=a.start<len(roster) and 0<a.count<=len(roster)-a.start,'bad batch')
 o=a.output.resolve();disk(o.parent,True);require(not o.exists(),'existing output');o.mkdir()
 result=[]
 for i,b in enumerate(roster[a.start:a.start+a.count],a.start):
  disk(o);row=rows[b];d=o/b;d.mkdir();raw=(a.source_dir/(b+'.hepta')).read_bytes();r={'ordinal':i,'source':ident(raw),'fixed_occurrences':row['occurrences'],'status':'HOLD'}
  arms=[]
  try:
   require(ident(raw)=={'bytes':row['bytes'],'sha256':row['sha256'],'git_blob':b},'wrong source blob')
   arms=[]
   for name in ('cold-a','cold-b'):
    sub=d/name;sub.mkdir();(sub/'exact.hepta').write_bytes(raw)
    z=subprocess.run([str(cc)],cwd=sub,input=(sub/'exact.hepta').read_bytes(),env={'PATH':'','LC_ALL':'C'},capture_output=True,timeout=30)
    (sub/'stdout.o').write_bytes(z.stdout);(sub/'stderr').write_bytes(z.stderr)
    arms.append({'returncode':z.returncode,'stdout':ident(z.stdout),'stderr':ident(z.stderr)})
    require(z.returncode==0,'compiler rejected fixed source')
   r['cold_arms']=arms;ra=(d/'cold-a/stdout.o').read_bytes();rb=(d/'cold-b/stdout.o').read_bytes();require(ra==rb,'cold object mismatch')
   ia=elf(ra,row);ib=elf(rb,row);require(ia==ib,'cold inspection mismatch')
   r.update(status='PASS_EXACT_OBJECT_ABI_RELOCATABLE_ONLY',inspection=ia,cold_identical=True)
  except (ValueError,KeyError,IndexError,UnicodeError,struct.error,subprocess.TimeoutExpired) as exc:
   r.update(reason=str(exc),cold_arms=locals().get('arms',[]));print('HOLD',i,b,str(exc),flush=True)
  result.append(r);(d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
  if r['status'].startswith('PASS'):print('PASS',i,b,r['inspection']['actual_typed_PLT32_calls'],flush=True)
 report={'scope':'only fixed previously approved static ordinary sources, no object execution, no linking','actual_new_link':False,'actual_kernel_caller_qualified':False,'whole_linux_acceptance':'HOLD','production_changed':False,'fixed_index':idx,'fixed_selected_witness':witness,'compiler_sha256':COMPILER,'start':a.start,'count':a.count,'passed':sum(r['status'].startswith('PASS') for r in result),'results':result}
 (o/'receipt.json').write_text(json.dumps(report,sort_keys=True,separators=(',',':'))+'\n')
if __name__=='__main__':main()
