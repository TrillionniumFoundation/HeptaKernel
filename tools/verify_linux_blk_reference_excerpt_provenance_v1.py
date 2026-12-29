#!/usr/bin/env python3
"""Byte-only original excerpt provenance; no compilation, execution or migration."""
import argparse,collections,hashlib,json,os,pathlib as P,subprocess as S
p=argparse.ArgumentParser();p.add_argument('--reference-root',action='append',type=P.Path,required=True);p.add_argument('--upstream-root',action='append',type=P.Path,required=True);p.add_argument('--linux-tree',type=P.Path,required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-blk-reference-excerpt-provenance-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def same(b,e):return all(e[k]==v for k,v in ident(b).items())
def find(roots,names,e):
 for r in roots:
  for n in names:
   f=r/n
   if f.is_file():
    b=f.read_bytes()
    if same(b,e):return b
 raise ValueError('missing exact locked bytes '+str(names))
fixed={r['path']:r for r in lock['fixed_reference_rows']}
assert len(fixed)==69 and all(not r['upstream_whole_paths'] and r['status']=='NON_WHOLE_BLOB_UNCLASSIFIED' for r in fixed.values())
sources={};alts=collections.defaultdict(set);locks=[]
for l in lock['fixed_source_locks']:
 b=find(a.reference_root,[l['path']],l);assert l['git_blob_sha1']==l['remote_blob'];d=json.loads(b);assert d['linux_commit']==lock['linux_commit']
 up=d['upstream'];up={up['path']:{k:v for k,v in up.items() if k!='path'}} if 'path' in up else up
 for k,v in up.items():
  assert sources.setdefault(k,v)==v;alts[k].add(d.get('source_basenames',{}).get(k,P.Path(k).name))
 locks.append((l,d,up))
assert len(locks)==67 and len(sources)==83
# Exact source tree metadata only (no lazy fetch, no original C/HIA execution).
r=S.run(['git','-C',str(a.linux_tree),'ls-tree',lock['linux_commit'],'--',*sorted(sources)],stdout=S.PIPE,stderr=S.PIPE,check=True,env={**os.environ,'GIT_NO_LAZY_FETCH':'1'})
trees={x.split('\t')[1]:x.split('\t')[0].split()[2] for x in r.stdout.decode().splitlines()}
assert trees=={k:v['git_blob_sha1'] for k,v in sources.items()}
data={k:find(a.upstream_root,sorted(alts[k]|{k}),v) for k,v in sources.items()}
def extract(b,start,end,inc=True):
 start=start.encode() if isinstance(start,str) else start;end=end.encode() if isinstance(end,str) else end
 i=b.index(start);j=b.index(end,i);return b[i:j+len(end) if inc else j]
def body(b,marker):return extract(b,marker,b'\n}',True)
# Explicit original extractor styles used by the seven recent ordinary value
# verifiers, and by the upstream KUnit pure-reference-only fixture.
def recent(name,which):
 if 'crc78_locked' in name:
  a=data['lib/crc/crc7.c'];b=data['lib/crc/crc8.c']
  return extract(a,b'static const u8 crc7_be_syndrome_table',b'\n};')+b'\n'+body(a,b'u8 crc7_be(')+b'\n'+b''.join(body(b,m)+b'\n' for m in (b'void crc8_populate_msb(',b'void crc8_populate_lsb(',b'u8 crc8('))
 if 'crc64_be_locked' in name:
  a=data['lib/crc/crc64-main.c'];b=data['lib/crc/gen_crc64table.c']
  return extract(b,b'#define CRC64_ECMA182_POLY',b'\n')+body(b,b'static void generate_crc64_table(')+b'\n'+body(a,b'static inline u64 __maybe_unused\ncrc64_be_generic(')+b'\n'
 if 'crc4_locked' in name:
  a=data['lib/crc/crc4.c'];return extract(a,b'static const uint8_t crc4_tab[]',b'\n};')+b'\n'+body(a,b'uint8_t crc4(')+b'\n'
 if 'crc32_be_c_locked' in name:
  a=data['lib/crc/crc32-main.c'];b=data['lib/crc/gen_crc32table.c'];c=data['include/linux/crc32poly.h']
  return b''.join(extract(c,m,b'\n') for m in (b'#define CRC32_POLY_BE',b'#define CRC32C_POLY_LE'))+b''.join(body(b,m)+b'\n' for m in (b'static void crc32init_le_generic(',b'static void crc32cinit_le(',b'static void crc32init_be('))+b''.join(body(a,b'static inline u32 __maybe_unused\n'+m)+b'\n' for m in (b'crc32_be_base(',b'crc32c_base('))
 if 'crc16_ibm_locked' in name:
  b=data['lib/crc/crc16.c'];return extract(b,b'static const u16 crc16_table',b'\n};')+b'\n'+body(b,b'u16 crc16(')+b'\n'
 if 'libgcc_shift_locked' in name:
  raw=extract(data['include/linux/libgcc.h'],b'typedef int word_type',b'\n} DWunion;')+b'\n'
  return raw+b''.join(body(data[f],m)+b'\n' for f,m in (('lib/cmpdi2.c',b'word_type notrace __cmpdi2('),('lib/ashldi3.c',b'long long notrace __ashldi3('),('lib/ashrdi3.c',b'long long notrace __ashrdi3('),('lib/lshrdi3.c',b'long long notrace __lshrdi3(')))
 if 'libgcc_mul_locked' in name:
  raw=extract(data['include/linux/libgcc.h'],b'typedef int word_type',b'\n} DWunion;')+b'\n'
  return raw+extract(data['lib/muldi3.c'],b'#define W_TYPE_SIZE',b'\nEXPORT_SYMBOL(__muldi3);',False)+b'\n'
 if 'crc_kunit_scalar_locked' in name:
  b=data['lib/crc/tests/crc_kunit.c']
  if which=='original.c.inc':return extract(b,b'struct crc_variant {',b'\n};')+b'\n'+body(b,b'static u64 crc_mask(')+b'\n'+body(b,b'static u64 crc_ref(')+b'\n'
  assert which=='variants.c.inc'
  return b''.join(extract(b,('static const struct crc_variant crc_variant_'+v+' = {').encode(),b'\n};')+b'\n' for v in ('crc7_be','crc16','crc32_le','crc32_be','crc32c','crc64_be'))
 raise ValueError('unknown recent reference recipe')
result=[]
for l,d,up in locks:
 if isinstance(d.get('fixtures'),dict):
  fixtures=[dict(path='tests/linux_reference/crc_kunit_scalar_locked/'+k,**v) for k,v in d['fixtures'].items()]
 else:fixtures=d.get('fixtures') or [d['fixture']]
 for idx,f in enumerate(fixtures):
  n=f['path'];actual=find(a.reference_root,[n],f);assert fixed[n]['git_blob']==f['git_blob_sha1']
  if d.get('extraction_rules'):
   parts=[extract(data[path],start,end,inc) for path,start,end,inc in d['extraction_rules']]
   reconstructed=b'\n\n'.join(parts)+b'\n';kind='explicit_locked_rule_excerpt_join';rule_count=len(parts)
  elif d.get('source_signatures'):
   src=next(k for k in up if k=='include/linux/blk-integrity.h') if len(fixtures)==2 else next(iter(up));b=data[src];parts=[]
   for sig in d['source_signatures']:
    tok=sig.encode()
    if len(fixtures)==2:
     starts=[i for i in range(len(b)) if b.startswith(tok,i)];assert len(starts)==2
     i=starts[idx]
    else:i=b.index(tok)
    j=b.index(b'\n}',i)+2;parts.append(b[i:j])
   reconstructed=b'\n\n'.join(parts)+b'\n';kind='locked_conditional_or_signature_excerpt_join';rule_count=len(parts)
  else:
   reconstructed=recent(n,P.Path(n).name);kind='explicit_recent_verifier_excerpt_join';rule_count=None
  assert reconstructed==actual,(n,ident(actual),ident(reconstructed))
  result.append(dict(path=n,pr_git_blob=f['git_blob_sha1'],fixture_identity=ident(actual),source_lock_path=l['path'],source_lock_sha256=l['sha256'],source_lock_remote_blob=l['remote_blob'],source_paths=sorted(up),classification='EXACT_LOCKED_EXCERPT_NOT_WHOLE_SOURCE',excerpt_recipe=kind,rule_count=rule_count,byte_reconstruction_verified=True,original_tree_path_identity_verified=True,whole_source_blob_match=False))
assert {r['path'] for r in result}==set(fixed) and len(result)==69
controls={}
b=find(a.reference_root,[locks[0][0]['path']],locks[0][0]);controls['altered_lock_bytes_rejected']=not same(b+b'x',locks[0][0])
f0=result[0];b=find(a.reference_root,[f0['path']],f0['fixture_identity']);controls['altered_excerpt_bytes_rejected']=not same(b+b'x',f0['fixture_identity'])
assert all(controls.values())
print(json.dumps(dict(scope=lock['scope'],fixed_pr_head=lock['source_head'],linux_commit=lock['linux_commit'],fixed_reference_rows=len(result),exact_source_locks=len(locks),unique_original_whole_file_paths=len(sources),whole_source_file_identities_verified=len(data),whole_original_fixture_blob_matches=0,exact_reconstructed_excerpt_rows=len(result),recipe_counts=dict(collections.Counter(r['excerpt_recipe'] for r in result)),source_tree_identities=sources,rows=sorted(result,key=lambda r:r['path']),controls=controls,new_compilation_or_execution=0,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
