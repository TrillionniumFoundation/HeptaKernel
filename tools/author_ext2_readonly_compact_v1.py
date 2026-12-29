#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Partition only the ext2 public entry; keep all eighteen helpers byte-for-byte."""
from pathlib import Path
import argparse,hashlib,json,re,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'src/ext2_readonly.hepta'
SOURCE=ROOT/'src/ext2_readonly_compact_v1.hepta'
ABI=ROOT/'compatibility/ext2-readonly-compact-v1-abi.json'
ORIGINAL_BYTES=57666
ORIGINAL_SHA256='e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6'
OLD_ABI=ROOT/'compatibility/ext2-readonly-abi.json'
PHASES=('ec_preflight','ec_stat','ec_read')
ORDER=('start','request','shape','operation','path','pathbyte','pathlen','filesystem',
 'resolve','inode','result','stat','read','range','amount','copy','empty','error',
 'invalid','namelong','isdir')
EARLY=ORDER[:8]
BRANCH='  branch v72 resolve(filesystem_im,filesystem_req,filesystem_out) error(v70)\n'
REPLACEMENT='  branch v72 good() error(v70)\n'
GOOD='block good()\n  ec_zero:u64 = const() {"value":0}\n  ret(ec_zero)\n'
ENTRY='''block start(image:readbuf,request:readbuf,output:mutbuf)
  ec_status:u64 = call(image,request,output) {"function":"ec_preflight"}
  ec_zero:u64 = const() {"value":0}
  ec_ok:bool = compare.eq(ec_status,ec_zero)
  branch ec_ok resolve(image,request,output) error(ec_status)
'''
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def functions(text):
 rows=list(re.finditer(r'^fn ([A-Za-z_0-9]+)\([^\n]*\n[\s\S]*?^end$',text,re.M))
 assert rows and len({m.group(1) for m in rows})==len(rows)
 return {m.group(1):m.group(0) for m in rows},rows
def blocks(function):
 header,body=function.split('\n',1);assert body.endswith('end')
 body=body[:-3]
 rows=list(re.finditer(r'^block ([A-Za-z_0-9]+)\([^\n]*\)\n',body,re.M))
 assert rows and rows[0].start()==0
 result={}
 for i,m in enumerate(rows):
  assert m.group(1) not in result
  result[m.group(1)]=body[m.start():rows[i+1].start() if i+1<len(rows) else len(body)]
 assert ''.join(result.values())==body
 return header,result

def params(block):
 head=block.split('\n',1)[0];return head[head.index('(')+1:-1]
def wrapped(block,target):
 names=','.join(p.split(':',1)[0] for p in params(block).split(','))
 value=target+'_value'
 return (block.split('\n',1)[0]+'\n  '+value+':u64 = call('+names+') {"function":"'
         +target+'"}\n  ret('+value+')\n')
def helper(name,entry,body):
 return 'fn '+name+'('+params(entry)+') -> (u64) effects(read,write,trap) entry(start)\n'+body+'end'
def renamed_entry(block,old,new):
 assert block.startswith('block '+old+'(')
 return 'block '+new+block[len('block '+old):]
def original_parts(raw):
 assert len(raw)==ORIGINAL_BYTES and sha(raw)==ORIGINAL_SHA256
 text=raw.decode('utf-8');fs,rows=functions(text)
 assert len(fs)==19 and next(iter(fs))=='f0' and all(x not in fs for x in PHASES)
 header,b=blocks(fs['f0']);assert tuple(b)==ORDER
 assert b['filesystem'].count(BRANCH)==1
 assert header=='fn f0(image:readbuf,request:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)'
 return text,fs,rows,header,b
def unnumbered(raw):
 text,fs,rows,header,b=original_parts(raw)
 main=(header+'\n'+ENTRY+''.join(b[x] for x in ('resolve','inode','result'))
       +wrapped(b['stat'],'ec_stat')+wrapped(b['read'],'ec_read')+b['error']+'end')
 pre=''.join(b[x] for x in EARLY).replace(BRANCH,REPLACEMENT)+GOOD+''.join(b[x] for x in ('error','invalid','namelong'))
 stat=renamed_entry(b['stat'],'stat','start')
 read=renamed_entry(b['read'],'read','start')+''.join(b[x] for x in ('range','amount','copy','empty','error','isdir'))
 parts=[main,helper('ec_preflight',b['start'],pre),helper('ec_stat',b['stat'],stat),helper('ec_read',b['read'],read)]
 candidate=text[:rows[0].start()]+'\n'.join(parts)+text[rows[0].end():]
 encoded=candidate.encode('utf-8')
 return encoded
def restore_unnumbered(candidate,raw):
 text,fs,rows,header,old=original_parts(raw)
 new=candidate.decode('utf-8');nf,nr=functions(new)
 assert tuple(nf)==('f0',*PHASES,*tuple(fs)[1:])
 assert new[:nr[0].start()]==text[:rows[0].start()]
 assert new[nr[3].end():]==text[rows[0].end():]
 for name in tuple(fs)[1:]:assert nf[name]==fs[name]
 mh,mb=blocks(nf['f0']);ph,pb=blocks(nf['ec_preflight'])
 sh,sb=blocks(nf['ec_stat']);rh,rb=blocks(nf['ec_read'])
 assert mh==header
 assert tuple(mb)==('start','resolve','inode','result','stat','read','error')
 assert mb['start']==ENTRY
 assert mb['stat']==wrapped(old['stat'],'ec_stat') and mb['read']==wrapped(old['read'],'ec_read')
 assert ph==helper('ec_preflight',old['start'],'').split('\n')[0]
 assert sh==helper('ec_stat',old['stat'],'').split('\n')[0]
 assert rh==helper('ec_read',old['read'],'').split('\n')[0]
 assert tuple(pb)==(*EARLY,'good','error','invalid','namelong') and pb['good']==GOOD
 assert tuple(sb)==('start',)
 assert tuple(rb)==('start','range','amount','copy','empty','error','isdir')
 assert pb['filesystem'].count(REPLACEMENT)==1
 assert mb['error']==pb['error']==rb['error']
 inverse={x:pb[x] for x in EARLY}
 inverse['filesystem']=inverse['filesystem'].replace(REPLACEMENT,BRANCH)
 inverse.update({x:mb[x] for x in ('resolve','inode','result','error')})
 inverse['stat']=renamed_entry(sb['start'],'start','stat')
 inverse['read']=renamed_entry(rb['start'],'start','read')
 inverse.update({x:rb[x] for x in ('range','amount','copy','empty','isdir')})
 inverse.update({x:pb[x] for x in ('invalid','namelong')})
 recovered=header+'\n'+''.join(inverse[x] for x in ORDER)+'end'
 assert recovered==fs['f0']
 return (new[:nr[0].start()]+recovered+new[nr[3].end():]).encode('utf-8')

def canonical_names(function):
 names=re.findall(r'^  ([A-Za-z_0-9]+):[a-z0-9]+ = ',function,re.M)
 assert len(names)==len(set(names))
 mapping={name:'v'+str(index) for index,name in enumerate(names)}
 return mapping
def rename_values(function,mapping):
 pattern=r'\b(?:'+'|'.join(re.escape(name) for name in mapping)+r')\b'
 return re.sub(pattern,lambda match:mapping[match.group(0)],function)
def transform_first_four(text,replacements):
 fs,rows=functions(text);assert len(rows)==22
 for a,b in zip(rows[:3],rows[1:4]):assert text[a.end():b.start()]=='\n'
 return text[:rows[0].start()]+'\n'.join(replacements)+text[rows[3].end():]
def generate(raw):
 text=unnumbered(raw).decode();fs,rows=functions(text)
 first=[rename_values(fs[name],canonical_names(fs[name])) for name in ('f0',*PHASES)]
 candidate=transform_first_four(text,first).encode()
 assert restore(candidate,raw)==raw
 return candidate
def restore(candidate,raw):
 expected=unnumbered(raw).decode();ef,er=functions(expected)
 text=candidate.decode();actual,ar=functions(text)
 assert tuple(actual)==tuple(ef)
 first=[]
 for name in ('f0',*PHASES):
  mapping=canonical_names(ef[name]);reverse={v:k for k,v in mapping.items()}
  assert len(reverse)==len(mapping)
  assert re.findall(r'^  ([A-Za-z_0-9]+):[a-z0-9]+ = ',actual[name],re.M)==list(reverse)
  first.append(rename_values(actual[name],reverse))
 return restore_unnumbered(transform_first_four(text,first).encode(),raw)

def contract(raw,candidate):
 old=OLD_ABI.read_bytes()
 assert sha(old)=='0d98c3e9447e803c9c248587d40c7a9e789ea31ec898172c9191a440db0f677c'
 result=json.loads(old);result['schema']='heptakernel.ext2-readonly-compact-abi.v1'
 result['source']='src/ext2_readonly_compact_v1.hepta'
 result['source_sha256']=sha(candidate)
 result['original_source']={'path':'src/ext2_readonly.hepta','bytes':len(raw),'sha256':sha(raw)}
 result['original_abi']={'path':'compatibility/ext2-readonly-abi.json','bytes':len(old),'sha256':sha(old)}
 text,fs,rows,header,b=original_parts(raw)
 result['transformation']={
  'kind':'public-entry phase partition with a full byte-exact inverse',
  'author':'tools/author_ext2_readonly_compact_v1.py',
  'public_machine_words':6,
  'new_phase_ssa_naming':'Dense v0..vN instruction results, with a checked one-to-one inverse for the first four functions only',
  'new_helpers':{'ec_preflight':6,'ec_stat':6,'ec_read':7},
  'unchanged_helpers':[{'name':name,'bytes':len(value.encode()),'sha256':sha(value.encode())}
                       for name,value in fs.items() if name!='f0'],
  'unchanged_helper_suffix_sha256':sha(text[rows[0].end():].encode()),
  'main_keeps':['resolve','inode_get','stat/pread branch'],
  'preflight_order':['request extent','path length','request shape','operation and output extent',
                     'pathname bytes and component lengths','super_validate'],
  'read_order':['directory refusal','offset/count/file size','selected mapping preflight','copy'],
  'error_precedence':'The original blocks and branch conditions are reconstructed byte-for-byte; each completed helper returns before the next phase.',
  'output_mutation':'Only original stat stores or original read_copy write output; new scaffolding has no stores.',
  'buffer_ownership':'The original synchronous immutable image/request and disjoint output preconditions are unchanged.',
  'not_body_preserving_adapter':True}
 result['qualification_status']='Source-only candidate; exact original/candidate native differential and unchanged static stack gate determine qualification separately'
 result['default_runtime_adopted']=False
 result['full_linux_acceptance']='HOLD'
 return (json.dumps(result,indent=2)+'\n').encode()
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--write',action='store_true');parser.add_argument('--check',action='store_true')
 parser.add_argument('--report',type=Path,required=True);args=parser.parse_args()
 assert args.write != args.check
 raw=ORIGINAL.read_bytes();candidate=generate(raw);abi=contract(raw,candidate)
 assert not args.report.exists()
 if args.write:
  assert not SOURCE.exists() and not ABI.exists()
  SOURCE.write_bytes(candidate);ABI.write_bytes(abi)
 assert SOURCE.read_bytes()==candidate and ABI.read_bytes()==abi
 assert ORIGINAL.read_bytes()==raw and restore(SOURCE.read_bytes(),raw)==raw
 fs,_=functions(raw.decode());new,_=functions(candidate.decode())
 result={'schema':'heptakernel.ext2-readonly-compact-author.v1','status':'PASS',
         'original':identity(ORIGINAL),'candidate':identity(SOURCE),'abi':identity(ABI),
         'author':identity(Path(__file__)),'original_public_blocks':list(ORDER),
         'original_function_count':len(fs),'candidate_function_count':len(new),
         'unchanged_helpers':list(fs)[1:],'unchanged_helper_count':18,
         'full_source_inverse_equal':True,'original_source_unchanged':True,
         'compiler_calls':0,'native_calls':0,'guest_calls':0,
         'default_runtime_adopted':False,'full_linux_acceptance':'HOLD'}
 args.report.parent.mkdir(parents=True,exist_ok=True)
 args.report.write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({'status':'PASS','report':str(args.report),'candidate':result['candidate']},sort_keys=True))
if __name__=='__main__':main()
