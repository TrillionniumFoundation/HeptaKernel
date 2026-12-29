#!/usr/bin/env python3
"""Exact immutable numeric original data symbol and frozen callable profile boundary."""
import argparse,hashlib,json,os,pathlib as P,re,subprocess as S
p=argparse.ArgumentParser()
for k in ('upstream','inputs','candidate-source','candidate-object','compiler','build'):p.add_argument('--'+k,type=P.Path,required=True)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-libgcc-clz-table-data-abi-gap-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,r):assert all(r[k]==v for k,v in ident(b).items());return b
def resource():
 s=os.statvfs(a.upstream);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000;return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());comp=a.compiler.resolve();assert ident(comp.read_bytes())['sha256']==lock['compiler_sha256']
src=a.upstream.resolve();orig=check(src.read_bytes(),lock['original_source']);nums=bytes(int(x) for x in re.findall(rb'\d+',orig[orig.index(b'{'):orig.index(b'}')]));assert len(nums)==256 and nums==bytes(x.bit_length() for x in range(256))
def object_symbol(path,name):
 l=next(x for x in run('readelf','-Ws',path).decode().splitlines() if x.split()[-1:]==[name]);t=l.split();assert t[0].endswith(':');return dict(address=int(t[1],16),size=int(t[2]),type=t[3],binding=t[4],visibility=t[5],section_index=int(t[6]))
def section(path,index):
 l=next(x for x in run('readelf','-WS',path).decode().splitlines() if re.match(r'^\s*\[\s*'+str(index)+r'\]',x));m=re.match(r'^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S+)',l);assert m
 return dict(name=m[1],type=m[2],address=int(m[3],16),offset=int(m[4],16),size=int(m[5],16),flags=m[6])
orig_profiles=[]
for width in (64,32):
 o=b/f'original-{width}.o';run('gcc','-m'+str(width),'-O2','-fno-common','-c',src,'-o',o);info=run('readelf','-h',o).decode();assert f'ELF{width}' in info
 s=object_symbol(o,'__clz_tab');assert s['type']=='OBJECT' and s['size']==256 and s['binding']=='GLOBAL'
 sec=section(o,s['section_index']);assert sec['name']=='.rodata' and 'A' in sec['flags'] and 'W' not in sec['flags'] and 'X' not in sec['flags']
 off=sec['offset']+s['address']-sec['address'];data=o.read_bytes()[off:off+s['size']];assert data==nums
 orig_profiles.append(dict(width=width,object=ident(o.read_bytes()),symbol=s,section=sec,exact_symbol_data=ident(data),actual_original_data_symbol=True))
# Original C host verifies every data element of its exact standalone original table.
cf=b/'check-original.c';cf.write_text('''extern const unsigned char __clz_tab[];
int main(void){for(unsigned i=0;i<256;i++){unsigned v=i,len=0;while(v){v>>=1;len++;}if(__clz_tab[i]!=len)return 1;}return 0;}
''');exe=b/'check-original';run('gcc','-O2',cf,src,'-o',exe);run(exe)
# The already-qualified value-only callable is an ELF FUNC, not the original data ABI.
raw=check(a.candidate_source.read_bytes(),lock['scalar_candidate']);obj=a.candidate_object.resolve();oi=ident(obj.read_bytes());assert oi['sha256']==lock['scalar_candidate_object_sha256']
candidate_symbol=object_symbol(obj,'native_linux_libgcc_clz_tab_byte_value_v1');csec=section(obj,candidate_symbol['section_index']);assert candidate_symbol['type']=='FUNC' and csec['name']=='.text' and 'X' in csec['flags']
symtext=run('readelf','-Ws',obj).decode();assert not any(l.split()[-1:]==['__clz_tab'] for l in symtext.splitlines())
# Frozen public profile and exact core scalar authoring declaration resolver; no invented data grammar.
profile=json.loads(check((a.inputs/P.Path(lock['profile']['path']).name).read_bytes(),lock['profile']));doc=check((a.inputs/P.Path(lock['public_doc']['path']).name).read_bytes(),lock['public_doc']).decode();author=check((a.inputs/P.Path(lock['export_author']['path']).name).read_bytes(),lock['export_author']).decode()
line=author[author.index('def validate_exports'):author.index('def export_wrapper')];assert 'lookup_identifier(s, w, FBASE + 240, FSTRIDE, get(w, 64))' in line and 'if f == get(w, 64):\n            return fail(w, 68)' in line
assert profile['compiler_sha256']==lock['compiler_sha256'] and profile['profile']=='hepta.hia.program.disjoint.v1'
assert 'scalar' in profile['public_parameters'] and 'scalar/unit' in profile['public_results'] and profile['relocations']=='R_X86_64_PLT32 E8 operand with addend -4 only' and 'selfhost_elf' in doc
# Existing exports syntax only; declaring a data name that has no function cannot be exported by this frozen callable profile.
# Positive is the exact already-qualified source; negative changes only the callable export name list.
positive=run(comp,input=raw,env={'PATH':''});assert ident(positive)==oi
m=re.search(rb'^exports\((.*?)\)',raw,re.M);assert m is not None and b'__clz_tab' not in m[1]
declared=raw[:m.end(1)]+b',__clz_tab'+raw[m.end(1):]
negative=S.run([str(comp)],input=declared,env={'PATH':''},capture_output=True);assert negative.returncode!=0 and not negative.stdout
# A second known callable syntax negative names only the original data symbol, without inventing any type or directive.
only=raw[:m.start(1)]+b'__clz_tab'+raw[m.end(1):]
neg2=S.run([str(comp)],input=only,env={'PATH':''},capture_output=True);assert neg2.returncode!=0 and not neg2.stdout
result=dict(status='ORIGINAL_DATA_SYMBOL_ABI_HOLD',scope=lock['scope'],original_table_source=lock['original_source'],original_data_byte_identity=ident(nums),original_data_profiles=orig_profiles,original_data_host_check=dict(rows=256,returncode=0,executable=ident(exe.read_bytes())),candidate_callable_object=oi,candidate_callable_symbol=candidate_symbol,candidate_callable_section=csec,original_symbol_present_in_candidate=False,positive_exact_callable_recompile=True,profile_contract={k:profile[k] for k in ('profile','object_target','public_parameters','public_results','relocations','metadata_contract')},original_core_export_resolver_excerpt_sha256=ident(line.encode())['sha256'],public_doc_fixed_sha256=lock['public_doc']['sha256'],declared_data_name_without_function_refusals=[dict(case='append original table name to existing callable export list',returncode=negative.returncode,stdout_bytes=len(negative.stdout),stderr=negative.stderr.decode(errors='replace')[:240],source=ident(declared)),dict(case='only original table name in callable export list',returncode=neg2.returncode,stdout_bytes=len(neg2.stdout),stderr=neg2.stderr.decode(errors='replace')[:240],source=ident(only))],qualified_public_data_export_contract_found=False,negative_scope='Exact frozen documented callable export profile only; no claim about other or future HIA profiles, no invented grammar.',ordinary_value_projection_qualification_unchanged=True,actual_data_symbol_replacement=0,actual_toolchain_replacements=0,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=resource())
print(json.dumps(result,indent=2,sort_keys=True))
