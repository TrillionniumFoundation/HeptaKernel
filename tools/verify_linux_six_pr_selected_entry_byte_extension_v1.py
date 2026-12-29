#!/usr/bin/env python3
"""Selected ordinary byte/string/Unicode fixture rows, same prebuilt exact images."""
import argparse,ctypes as C,hashlib,json,os,pathlib as P,re,struct,collections,base64
p=argparse.ArgumentParser()
for k in ('plan-receipt','actual-receipt','prior-receipt','source-stage','forward','reverse','table-root'):p.add_argument('--'+k,type=P.Path,required=True)
p.add_argument('--recipe-root',type=P.Path,action='append',required=True);a=p.parse_args()
root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-six-pr-selected-entry-byte-extension-v1-lock.json').read_text())
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(b,e):assert all(e[k]==v for k,v in ident(b).items());return b
def pick(roots,f):
 for r in roots:
  p=r/f['path']
  if p.is_file():
   b=p.read_bytes()
   if all(f[k]==v for k,v in ident(b).items()):return b
 raise ValueError(f['path'])
recipes={f['path']:pick(a.recipe_root,f) for f in lock['prior_recipe_files']}
tables={f['tag']:(f,check((a.table_root/f['path']).read_bytes(),f)) for f in lock['original_public_tables']}
def resource():
 s=os.statvfs(a.forward);assert s.f_bavail*s.f_frsize>=int(5.3*(1<<30)) and s.f_favail>=70000
 return dict(available_bytes=s.f_bavail*s.f_frsize,available_inodes=s.f_favail)
start=resource()
plan=json.loads(check(a.plan_receipt.read_bytes(),lock['selected_plan_receipt']));parts={}
for n,x in plan['shards'].items():
 if n.startswith(('selected_rows-','held_rows-')):parts[n]=json.loads(check((a.plan_receipt.parent/n).read_bytes(),x))
selected=sum([v for n,v in sorted(parts.items()) if n.startswith('selected_rows-')],[]);held=sum([v for n,v in sorted(parts.items()) if n.startswith('held_rows-')],[])
assert len(selected)==180 and len(held)==103
actual=json.loads(check(a.actual_receipt.read_bytes(),lock['actual_link_receipt']))['terminal_summary']
for i,f in enumerate((a.forward,a.reverse)):assert hashlib.sha256(f.read_bytes()).hexdigest()==actual['ordered_link_images'][i]['sha256']
libs=[C.CDLL(str(f.resolve())) for f in (a.forward,a.reverse)]
prior=json.loads(check(a.prior_receipt.read_bytes(),lock['prior_extension_receipt']));prior_names=set(prior['terminal_summary']['baseline_direct_exports'])
for n,x in prior['shards'].items():prior_names.update(k for k,v in json.loads(check((a.prior_receipt.parent/n).read_bytes(),x)))
assert len(prior_names)==168
signatures={};owner={};sel=set()
for row in selected:
 f=row['source'];b=check((a.source_stage/str(f['pr'])/f['path']).read_bytes(),f['source_identity']);t=b.decode()
 fs={n:([z.split(':')[1] for z in ps.split(',') if z],rs) for n,ps,rs in re.findall(r'^fn (\w+)\((.*?)\) -> \((.*?)\) effects\(',t,re.M)}
 for n in row['exports']:
  assert n not in signatures;signatures[n]=fs[n];owner[n]=row['object_sha256']
  if 438 in row['approved_lane_occurrences']:sel.add(n)
assert len(signatures)==477 and len(sel)==194
M=(1<<64)-1;INVALID=1<<63;EINVALID=(-22)&M;EILSEQ=(-84)&M;Q=C.c_uint64
TYPE={'u64':Q,'i64':C.c_int64,'u32':C.c_uint32,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool}
class V:
 def __init__(self,data):
  self.n=len(data);self.before=b'\xa9'*16;self.after=b'\xb7'*16;self.buf=C.create_string_buffer(self.before+data+self.after)
 def ptr(self):return C.addressof(self.buf)+16
 def data(self):return self.buf.raw[16:16+self.n]
 def check(self,want):
  assert self.data()==want and self.buf.raw[:16]==self.before and self.buf.raw[16+self.n:16+self.n+16]==self.after
entries={};counts=collections.Counter();digest=hashlib.sha256()
def invoke(lib,operation,args,want,outputs=None,label='prior safe ordinary byte fixture'):
 n='native_linux_'+operation+'_v1';assert n in sel,n
 types,ret=signatures[n];assert len(types)==len(args) and ret in TYPE
 physical=[];argtypes=[];view_state={};readonly=set();mut=set();logical=[]
 for typ,v in zip(types,args):
  if typ in ('mutbuf','readbuf'):
   obj,ln=v if isinstance(v,tuple) else (v,v.n);assert isinstance(obj,V) and 0<=ln<=obj.n
   data=obj.data();view_state[obj]=data;logical.append(dict(type=typ,length=ln,bytes_hex=data.hex()))
   physical.extend((obj.ptr(),ln));argtypes.extend((C.c_void_p,C.c_size_t));(mut if typ=='mutbuf' else readonly).add(obj)
  else:
   argtypes.append(TYPE[typ]);physical.append(v);logical.append(v)
 f=getattr(lib,n);f.argtypes=argtypes;f.restype=TYPE[ret];got=f(*physical)
 assert int(got)&M==want&M,(n,logical,got,want)
 outputs=outputs or {};assert set(outputs)<=mut
 for v,b in view_state.items():v.check(outputs.get(v,b))
 outcome=[dict(before=view_state[v].hex(),after=outputs.get(v,view_state[v]).hex()) for v in mut]
 rec=dict(fixture=label,inputs=logical,expected_raw_u64=want&M,expected_mutable_views=outcome)
 if n not in entries:entries[n]=dict(object_sha256=owner[n],parameters=types,result=ret,rows=[],actual_calls=0)
 # Only one copy of duplicate order-equal known fixture rows in the record.
 entries[n]['actual_calls']+=1;entries[n]['rows'].append(rec);counts[n]+=1
 digest.update((json.dumps([n,rec],sort_keys=True,separators=(',',':'))+'\n').encode())
def packed(used,rc):return (used<<32)|(rc&0xffffffff)
def decconfig(count,width,null):return ((width&0xffffffff)<<32)|(int(null)<<31)|count
def spec(flags,base,prec,width):return flags|(base<<8)|((prec&65535)<<16)|((width&0xffffffff)<<32)
def limits(n,b):return ((b&0xffffffff)<<32)|(n&0xffffffff)
def make16(vals,e):return b''.join(x.to_bytes(2,'big' if e==2 else 'little') for x in vals)
# Extract exact original byte mapping table identities from retained public C.
header=tables['ctype_header'][1].decode();ct=tables['ctype_table'][1].decode();mac={n:int(v,16) for n,v in re.findall(r'^#define\s+(_[A-Z]+)\s+(0x[0-9a-fA-F]+)',header,re.M)}
assert mac=={'_U':1,'_L':2,'_D':4,'_C':8,'_P':16,'_S':32,'_X':64,'_SP':128}
ctbody=ct.split('const unsigned char _ctype[] = {',1)[1].split('};',1)[0];ctbody=re.sub(r'/\*.*?\*/','',ctbody,flags=re.S)
ctab=[sum(0 if t.strip()=='0' else mac[t.strip()] for t in x.strip().split('|')) for x in ctbody.split(',') if x.strip()];assert len(ctab)==256
masks={'isalnum':7,'isalpha':3,'iscntrl':8,'isgraph':23,'islower':2,'isprint':151,'ispunct':16,'isspace':32,'isupper':1,'isxdigit':68}
def code_tables(raw):
 raw=raw.decode()
 def body(n):return re.sub(r'/\*.*?\*/','',re.search(r'\b'+n+r'\[256\]\s*=\s*\{(.*?)\};',raw,re.S).group(1),flags=re.S)
 pages=re.findall(r'^static const unsigned char (page[0-9a-f]+)\[256\]',raw,re.M);out={}
 for n in ('charset2uni','charset2lower','charset2upper',*pages):
  v=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',body(n))];assert len(v)<=256;out[n]=v+[0]*(256-len(v))
 rev={}
 for i,n in enumerate(re.findall(r'page[0-9a-f]+|NULL',body('page_uni2charset'))):
  if n!='NULL':assert int(n[4:],16)==i;rev[i]=n
 return out,rev
for lib in libs:
 def q(op,args,want,outputs=None,label='prior safe ordinary byte fixture'):invoke(lib,op,args,want,outputs,label)
 # Original generic string graph boundary rows, excluding strsep and all
 # other unselected objects. Synthetic canaries check unchanged writes.
 z=V(b'\0');p0=V(b'');w=V(b'\0')
 q('strnlen',[p0,1],INVALID);q('memchr',[p0,0,1],INVALID);q('memchr_inv',[p0,0,1],INVALID);q('memcmp',[p0,p0,1],INVALID)
 for op in ('memset','memset16','memset32','memset64'):q(op,[p0,0,1],INVALID)
 q('memcpy',[p0,p0,1],INVALID)
 for op in ('sized_strscpy_scalar','sized_strscpy_aligned'):q(op,[p0,p0,0],(-7)&M)
 for op in ('strnchr','strnchrnul'):q(op,[p0,1,0],INVALID)
 for op in ('strncmp','strncasecmp'):q(op,[p0,p0,1],INVALID)
 q('strnstr',[p0,z,M],0);q('strstr',[p0,z],0);q('strlen',[p0],INVALID)
 for op in ('strchr','strchrnul','strrchr'):q(op,[p0,0],INVALID)
 for op in ('strspn','strcspn'):q(op,[z,p0],0)
 q('strpbrk',[z,p0],M);q('memmove',[p0,0,0,0],0);q('memscan',[p0,0,0],0);q('bcmp',[p0,p0,0],0)
 for op in ('strcmp','strcasecmp','strcpy','stpcpy','strcat'):q(op,[p0,z],INVALID)
 q('strncat',[p0,p0,0],0);q('strlcat',[w,z,0],INVALID)
 for width,op in ((1,'memset'),(2,'memset16'),(4,'memset32'),(8,'memset64')):
  out=V(b'\x91'*(width+2));value=0xdeadbeef12345678;q(op,[out,value,1],0,{out:(value%(1<<(width*8))).to_bytes(width,'little')+b'\x91'*2},'prior generic write expected-prefix model')
 out=V(b'\x91'*5);src=V(b'abc');q('memcpy',[out,src,3],0,{out:b'abc\x91\x91'},'prior generic write expected-prefix model')
 q('memcpy_and_pad',[p0,p0,M,0],0);q('string_upper',[p0,z],INVALID);q('string_lower',[p0,z],INVALID);q('string_is_terminated',[p0,0],0)
 q('string_get_size',[p0,0,0,0],3);q('hex_dump_to_buffer',[p0,p0,(16<<32)|1,0],M)
 q('hex_to_bin',[65],10);q('hex_to_bin',[0],M)
 out=V(b'\x91'*2);q('hex2bin',[out,V(b'ab'),1],0,{out:b'\xab\x91'})
 out=V(b'\x91'*3);q('bin2hex',[out,V(b'\xab'),1],2,{out:b'ab\x91'})
 q('hex_nibble_lower',[10],97);q('hex_nibble_upper',[15],70)
 for op,expected in [('hex_byte_pack',b'ab'),('hex_byte_pack_upper',b'AB')]:
  out=V(b'\x91'*2);q(op,[out,0xab],2,{out:expected})
 q('bcd2bin',[0x99],99);q('bin2bcd',[99],0x99);q('bcd_is_valid_u8',[0xff],0)
 for x in (65,0xff):
  mask=ctab[x];ops={'ctype_mask':mask,**{n:int(bool(mask&v)) for n,v in masks.items()},'isascii':int(x<=127),'toascii':x&127,'isdigit':int(48<=x<=57),'isodigit':int(48<=x<=55),'tolower':(x+32 if mask&1 else x)&255,'toupper':(x-32 if mask&2 else x)&255,'tolower_fast_byte':x|32}
  for op,want in ops.items():q(op,[x],want,label='fixed original ctype table + prior model')
 for raw in (b'',b'f',b'fo',b'foo'):
  encoded=base64.b64encode(raw);out=V(b'\x91'*8);q('base64_encode',[out,V(raw),1,0],len(encoded),{out:encoded+b'\x91'*(8-len(encoded))},'canonical prior ordinary base64 model')
  out=V(b'\x91'*8);q('base64_decode',[out,V(encoded),1,0],len(raw),{out:raw+b'\x91'*(8-len(raw))},'canonical prior ordinary base64 model; no original C UB replay')
 # Old actual unaligned and sort/search rows; the selected fast variant alone.
 for e,bits in [('le',16),('le',24),('le',32),('le',64),('be',16),('be',24),('be',32),('be',48),('be',64)]:
  order='little' if e=='le' else 'big';tag=e+str(bits);value=1<<(bits-1);data=b'!'+value.to_bytes(bits//8,order);g=V(data);out=V(data)
  q('get_unaligned_'+tag,[g,1],value);q('put_unaligned_'+tag,[out,1,value|1],0,{out:b'!'+(value|1).to_bytes(bits//8,order)})
  if bits==64:
   out=V(b'\x91'*8);q('get_unaligned_'+tag+'_checked',[g,1,out],0,{out:value.to_bytes(8,'little')})
 for sign in (False,True):
  suf=('s' if sign else 'u')+'64';vals=[M,1,1,1<<63,0];order=lambda x:x^(1<<63) if sign else x;ordered=sorted(vals,key=order);lo,hi=0,len(ordered);key=order(1)
  while lo<hi:
   mid=(lo+hi)//2;v=order(ordered[mid])
   if v==key:off=mid*8;break
   if v<key:lo=mid+1
   else:hi=mid
  else:off=M
  old=struct.pack('<5Q',*vals);want=struct.pack('<5Q',*ordered);q('bsearch_'+suf,[V(want),5,1],off)
  b=V(old);q('sort_'+suf,[b,5],0,{b:want});b=V(old);q('sort_bsearch_'+suf,[b,5,1],off,{b:want})
 # Independent copied seq state and decimal/number/string formatting exactly
 # matching old ordinary smoke literals, never a live seq_file.
 out=V(b'\x91'*8);q('seq_buf_init',[out],0,{out:b'\0'+b'\x91'*7});q('seq_buf_clear',[out],0,{out:b'\0'+b'\x91'*7})
 q('seq_buf_puts',[out,V(b'ab\0'),0],packed(2,0),{out:b'ab\0'+b'\x91'*5})
 q('seq_buf_putc',[out,2,0x80],packed(3,0),{out:b'ab\x80'+b'\x91'*5});q('seq_buf_pop',[out,3],packed(2,-128))
 q('seq_buf_putmem',[out,V(b'XY'),2,2],packed(4,0),{out:b'abXY'+b'\x91'*4})
 q('seq_buf_get_buf',[8,4],(4<<32)|4);q('seq_buf_commit',[8,4,0],4);q('seq_buf_str',[out,4],0,{out:b'abXY\0'+b'\x91'*3})
 q('seq_buf_has_overflowed',[8,9],1);q('seq_buf_set_overflow',[8],9);q('seq_buf_buffer_left',[8,4],4);q('seq_buf_used',[8,9],8)
 q('seq_buf_putmem_hex',[out,V(b'\xab'),4,1],packed(7,0),{out:b'abXYab '+b'\x91'})
 out=V(b'\x91'*32);g=V(b':\0');q('num_to_str',[out,42,32,4],4,{out:b'  42'+b'\x91'*28})
 q('num_to_str_at',[out,4,123,28],3,{out:b'  42123'+b'\x91'*25})
 q('seq_put_decimal_ull_width',[out,g,42,decconfig(7,4,False)],12,{out:b'  42123:  42'+b'\x91'*20})
 q('seq_put_hex_ll',[out,g,0xaf,decconfig(12,2,False)],15,{out:b'  42123:  42:af'+b'\x91'*17})
 q('seq_put_decimal_ll',[out,g,1<<63,decconfig(15,0,False)],18,{out:b'  42123:  42:af:-0'+b'\x91'*14})
 q('seq_put_decimal_ull',[out,g,0,decconfig(18,0,True)],19,{out:b'  42123:  42:af:-00'+b'\x91'*13})
 out=V(b'\x91'*8);g=V(b'abcde\0');q('printf_number_values',[out,0xaf,spec(112,16,-1,6)],6,{out:b'0x00af'+b'\x91'*2})
 q('printf_string_nocheck_values',[out,g,spec(0,0,-1,7)],7,{out:b'  abcde'+b'\x91'})
 q('printf_widen_string_values',[out,0,7,spec(2,0,-1,8)],8,{out:b'  abcde '})
 out=V(b'\x91'*8);q('seq_putc_values',[out,0,ord('a')],1,{out:b'a'+b'\x91'*7})
 q('seq_write_values',[out,V(b'bc'),1,2],3<<32,{out:b'abc'+b'\x91'*5})
 q('seq_puts_values',[out,V(b'de\0'),3],5,{out:b'abcde'+b'\x91'*3})
 q('seq_pad_values',[out,5,7,ord('!')],8,{out:b'abcde  !'})
 q('int_pow_scalar',[3,5],243);out=V(b'\x91'*8);q('int_pow',[V(struct.pack('<QQ',3,5)),out],0,{out:struct.pack('<Q',243)})
 q('div_u64_scalar',[M,10],M//10);q('div_u64_remainder_scalar',[M,10],M%10)
 # Exact prior legacy UCS2-vs-strict UTF copied fixture flow.
 g=V(struct.pack('<HH',0xd800,0));out=V(b'\x91'*4);dst=V(b'\x91'*4);cp=V(b'\x91'*4)
 q('ucs2_strnlen',[g,1],1);q('ucs2_strlen',[g],1);q('ucs2_strsize',[g,4],2);q('ucs2_strncmp',[g,g,2],0)
 q('ucs2_strscpy',[cp,g,2],1,{cp:g.data()});q('ucs2_utf8size',[g],3);q('ucs2_as_utf8',[out,g,4],3,{out:b'\xed\xa0\x80\0'})
 q('utf8_to_utf32',[(out,3),3,dst],EILSEQ);q('utf8_decode_token',[(out,3),0,3],EILSEQ)
 out=V(b'\x91'*6);q('utf32_to_utf8',[out,0x100,2,0],2,{out:b'\xc4\x80'+b'\x91'*4})
 q('utf32_to_utf8_at',[out,2,0x41,1,0],1,{out:b'\xc4\x80A'+b'\x91'*3})
 src=V(b'A\xf0\x90\x80\x80\0')
 for e in (0,2):
  code=make16([65,0xd800,0xdc00],e);out=V(b'\x91'*8);back=V(b'\x91'*6);q('utf8s_to_utf16s',[src,out,limits(6,4),e],3,{out:code+b'\x91'*2})
  q('utf16s_to_utf8s',[(out,6),back,limits(3,6),e],5,{back:src.data()[:5]+b'\x91'})
 out=V(b'\x91'*4);q('utf16s_to_utf8s',[V(make16([0xd800,65,0xdc00,66,0],2)),out,limits(5,4),2],2,{out:b'AB\x91\x91'})
 out=V(b'\x91'*2);q('nls_default_uni2char',[out,0x100,1],EINVALID);q('nls_default_char2uni',[V(b'\0'),out,0],EINVALID,{out:b'\0\0'})
 q('nls_default_tolower',[0xc0],0xc0);q('nls_default_toupper',[0xe0],0xe0);q('nls_default_strnicmp',[V(b'A\0Z'),V(b'a\0z'),3],0);q('nls_default_nullsize',[],1)
 # Exact original table-backed old single-byte profile smoke and aliases.
 for tag,(pin,raw) in tables.items():
  if tag.startswith('ctype_'):continue
  tbl,rev=code_tables(raw);x=pin['fixture_byte'];code=tbl['charset2uni'][x];back=tbl[rev[code>>8]][code&255] if code>>8 in rev else 0
  lower=lambda b:tbl['charset2lower'][b] or b
  upper=lambda b:tbl['charset2upper'][b] or b
  prefix='nls_'+tag+'_';out=V(b'\x91'*2)
  q(prefix+'char2uni',[V(bytes([x])),out,0],1 if code else EINVALID,{out:struct.pack('<H',code)},'locked original codepage table prior smoke')
  out=V(b'\x91'*2);q(prefix+'uni2char',[out,code,1],1 if back else EINVALID,{out:bytes([back])+b'\x91' if back else out.data()},'locked original codepage reverse table prior smoke')
  q(prefix+'tolower',[x],lower(x));q(prefix+'toupper',[x],upper(x));a1=bytes([x,0,65]);b1=bytes([lower(x),0,97])
  q(prefix+'strnicmp',[V(a1),V(b1),3],int(any(lower(i)!=lower(j) for i,j in zip(a1,b1))));q(prefix+'nullsize',[],1)
  if tag=='cp1251':
   out=V(b'\x91');q(prefix+'uni2char',[out,0x491,1],1,{out:b'\xa5'});o=V(b'\x91'*2);q(prefix+'char2uni',[out,o,1],1,{o:struct.pack('<H',0x490)})
end=resource();tested=set(entries);assert tested<=sel
print(json.dumps(dict(scope=lock['scope'],same_exact_linked_images=[x['sha256'] for x in actual['ordered_link_images']],selected_ordinary_library_exports=len(sel),direct_this_extension=len(tested),new_direct_unique=len(tested-prior_names),prior_direct_unique=len(prior_names),cumulative_direct_unique=len(tested|prior_names),remaining_not_directly_sampled=477-len(tested|prior_names),remaining_selected_library_exports_not_sampled=sorted(sel-tested),actual_native_calls=sum(counts.values()),original_C_new_calls=0,actual_rebuilds=0,held_objects=103,canary_checks_every_view=True,actual_guard_page_read_proof_claimed=False,original_base64_strict_C_UB_not_replayed=True,entries=entries,transcript_sha256=digest.hexdigest(),resource_before=start,resource_after=end,actual_linux_replacements=0,whole_linux='HOLD'),sort_keys=True,indent=2))
