#!/usr/bin/env python3
"""Original immutable data objects versus exact previously qualified ordinary callable projections."""
import argparse,hashlib,json,os,pathlib as P,re,subprocess as S
p=argparse.ArgumentParser()
for k in ('stage','compiler','previous-gap-root','lib-value-root','bit-value-root','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-ordinary-immutable-table-data-abi-gaps-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.stage);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();assert ident(comp.read_bytes())['sha256']==lock['compiler_sha256']
prior=json.loads(check((a.previous_gap_root/lock['previous_data_abi_gap']['path']).read_bytes(),lock['previous_data_abi_gap']))['terminal_summary'];assert prior['status']=='ORIGINAL_DATA_SYMBOL_ABI_HOLD' and not prior['qualified_public_data_export_contract_found']
vr={}
for n,d in [('ctype',a.lib_value_root),('hex',a.lib_value_root),('bitrev',a.bit_value_root)]:
 q=lock['prior_value_receipts'][n];vr[n]=json.loads(check((d/q['path']).read_bytes(),q))
assert vr['ctype']['all_table_entries_exact'] and not vr['ctype']['production_data_symbol_replaced'] and vr['ctype']['original_table_data_sha256']==lock['ctype_original_data_sha256']
orig={n:check((a.stage/n).read_bytes(),r).decode() for n,r in lock['original'].items()}
assert vr['ctype']['table_source_sha256']==lock['original']['ctype.c']['sha256'] and vr['ctype']['header_source_sha256']==lock['original']['ctype.h']['sha256']
assert vr['bitrev']['original_source_files']['lib/bitrev.c']['sha256']==lock['original']['bitrev.c']['sha256']
# Only exact original static declaration excerpts, no hexdump body, device policy or actual parser.
def extract(t,name):
 i=t.index(name);return t[i:t.index('};',i)+2]
ctype=extract(orig['ctype.c'],'const unsigned char _ctype[]');rev=extract(orig['bitrev.c'],'const u8 byte_rev_table[256]')
defs='\n'.join(re.findall(r'^#define\s+_(?:U|L|D|C|P|S|X|SP)\s+0x[0-9a-fA-F]+[^\n]*',orig['ctype.h'],re.M));assert len(defs.splitlines())==8
hexlo=re.search(r'^const char hex_asc\[\] = "[0-9a-f]+";',orig['hexdump.c'],re.M).group();hexhi=re.search(r'^const char hex_asc_upper\[\] = "[0-9A-F]+";',orig['hexdump.c'],re.M).group()
code='typedef unsigned char u8;\n'+defs+'\n'+ctype+'\n'+rev+'\n'+hexlo+'\n'+hexhi+'\n';cf=b/'original-declarations.c';cf.write_text(code)
expected={'byte_rev_table':bytes(int(f'{x:08b}'[::-1],2) for x in range(256)),'hex_asc':b'0123456789abcdef\0','hex_asc_upper':b'0123456789ABCDEF\0'}
# Exact original ctype table is independently preserved by #438's full 256-byte reference row.
def objsym(o,n):
 l=next(x for x in run('readelf','-Ws',o).decode().splitlines() if x.split()[-1:]==[n]);v=l.split();return dict(address=int(v[1],16),size=int(v[2]),type=v[3],binding=v[4],visibility=v[5],section_index=int(v[6]))
def section(o,i):
 l=next(x for x in run('readelf','-WS',o).decode().splitlines() if re.match(r'^\s*\[\s*'+str(i)+r'\]',x));m=re.match(r'^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S+)',l);assert m;return dict(name=m[1],type=m[2],address=int(m[3],16),offset=int(m[4],16),size=int(m[5],16),flags=m[6])
orig_profiles=[]
for width in (64,32):
 o=b/f'original-{width}.o';run('gcc','-m'+str(width),'-O2','-fno-common','-c',cf,'-o',o);assert f'ELF{width}' in run('readelf','-h',o).decode();rows=[]
 for n,size in [('_ctype',256),('byte_rev_table',256),('hex_asc',17),('hex_asc_upper',17)]:
  sym=objsym(o,n);assert sym['type']=='OBJECT' and sym['binding']=='GLOBAL' and sym['size']==size
  sec=section(o,sym['section_index']);assert sec['name']=='.rodata' and 'A' in sec['flags'] and 'X' not in sec['flags'] and 'W' not in sec['flags']
  off=sec['offset']+sym['address']-sec['address'];data=o.read_bytes()[off:off+size]
  if n=='_ctype':assert ident(data)['sha256']==lock['ctype_original_data_sha256']
  else:assert data==expected[n]
  rows.append(dict(name=n,original_symbol=sym,original_section=sec,exact_data=ident(data)))
 orig_profiles.append(dict(width=width,object=ident(o.read_bytes()),symbols=rows))
assert [x['exact_data'] for x in orig_profiles[0]['symbols']]==[x['exact_data'] for x in orig_profiles[1]['symbols']]
assert sum(x['original_symbol']['size'] for x in orig_profiles[0]['symbols'])==546
results=[]
for p in lock['providers']:
 raw=check((a.stage/(p['module']+'.hepta')).read_bytes(),p['source']);o=b/(p['module']+'.o');o.write_bytes(run(comp,input=raw,env={'PATH':''}));oi=ident(o.read_bytes());assert oi['sha256']==p['expected_object_sha256']
 exports=[];s=run('readelf','-Ws',o).decode()
 for n in p['original_data_symbols']:assert not any(l.split()[-1:]==[n] for l in s.splitlines())
 for n in p['relevant_callable_symbols']:
  sym=objsym(o,n);sec=section(o,sym['section_index']);assert sym['type']=='FUNC' and sec['name']=='.text' and 'X' in sec['flags'];exports.append(dict(name=n,symbol=sym,section=sec))
 results.append(dict(module=p['module'],source=p['source'],source_head=p['source_head'],object=oi,callable_symbols=exports,original_data_symbols=p['original_data_symbols'],corresponding_data_symbols_present=False))
end=resource()
print(json.dumps(dict(status='FOUR_ORIGINAL_IMMUTABLE_DATA_SYMBOL_ABIS_HOLD',scope=lock['scope'],original_exact_excerpt=ident(code.encode()),original_object_profiles=orig_profiles,original_data_symbols=4,original_data_bytes=546,already_qualified_callable_projections=results,ordinary_value_projection_scope={'_ctype':'256 original values already qualified','byte_rev_table':'256 original values already qualified','hex_asc':'16 valid nibble indices only, original terminal NUL remains data bytes','hex_asc_upper':'16 valid nibble indices only, original terminal NUL remains data bytes'},original_static_data_exports_replaced=0,prior_profile_contract_gap_preserved=prior['status'],prior_ordinary_value_qualification_unchanged=True,actual_original_value_corpus_repeated=False,compiler_profile_changed=False,real_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=end),indent=2,sort_keys=True))
