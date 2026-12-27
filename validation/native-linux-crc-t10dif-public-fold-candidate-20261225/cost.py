import pathlib,sys,subprocess,tempfile,hashlib,re,random,struct,json,statistics,ctypes
P=pathlib.Path(__file__).resolve().parent
R=pathlib.Path(sys.argv[1]).resolve()
S=R/'hk_root_20261224/crc-t10-values-stage'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(*a,**k):return subprocess.check_output([str(x) for x in a],**k)
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
old=(S/'src/linux_crc_t10dif_supplied_values_v1.hepta').read_bytes()
new=(P/'candidate.hepta').read_bytes()
orig=(S/'tests/linux_reference/crc_t10_values_locked/lib/crc/crc-t10dif-main.c').read_bytes()
assert sha(orig)=='b11ff4162329ddeff73e48040c4fbdb00a29f117be9a8cb80412b6b93651564b'
def body(b,m):i=b.index(m);return b[i:b.index(b'\n}',i)+2]
table=orig[orig.index(b'static const u16 t10_dif_crc_table'):orig.index(b'static inline u16 __maybe_unused')]
exact=table+body(orig,b'static inline u16 __maybe_unused\ncrc_t10dif_generic(')+b'\n#define crc_t10dif_arch crc_t10dif_generic\n'+body(orig,b'u16 crc_t10dif_update(')
assert sha(exact)=='c8340d5dad55daf7799df13399b924df331f5e44e386d1586ba9a2c7ab581ee7'
rng=random.Random(20261224);rows=[(b'123456789',0)]
rows.extend((rng.randbytes(n),rng.randrange(65536)) for n in range(1024))
rows.extend((rng.randbytes(n),s) for n in [1024,1025,4095,4096,8191,8192,16383,16384] for s in (0,65535))
rows.extend((rng.randbytes(rng.randrange(4097)),rng.randrange(65536)) for _ in range(256))
corpus=b''.join(struct.pack('<II',len(b),s)+b for b,s in rows)
def advance(v):
 for _ in range(8):v=((v<<1)&65535)^(0x8bb7 if v&32768 else 0)
 return v
vals=[int(v,16) for v in re.findall(rb'0x([0-9a-fA-F]+)',table)]
assert vals==[advance(i<<8) for i in range(256)]
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);libs={}
 ids={}
 for name,src in [('old',old),('new',new)]:
  ob=run(C,input=src,env={'PATH':''});(d/(name+'.o')).write_bytes(ob)
  lib=d/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',d/(name+'.o'),'-o',lib)
  ids[name]={'source':sha(src),'object':sha(ob),'elf':sha(lib.read_bytes())};libs[name]=lib
  assert not run('nm','-u',lib).strip()
 (d/'original.c').write_bytes(b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint16_t u16;\n#define __maybe_unused\n'+exact+b'\nuint64_t native_linux_crc_t10dif_supplied_values_v1(const void*p,uint64_t n,uint64_t s){if(n>16384||s>65535)return UINT64_C(0x8000000000000000);return crc_t10dif_update(s,p,n);}\n')
 libs['C']=d/'C.so';run('cc','-O2','-shared','-fPIC',d/'original.c','-o',libs['C'])
 # Actual entire one-byte mix domain on original and both compiled native versions.
 for name,lib in libs.items():
  f=ctypes.CDLL(str(lib)).native_linux_crc_t10dif_supplied_values_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_uint64];f.restype=ctypes.c_uint64
  z=ctypes.create_string_buffer(b'\0',1)
  for v in range(65536):assert f(z,1,v)==advance(v),(name,v)
  assert f(None,16385,0)==1<<63 and f(None,1,65536)==1<<63
 run('cc','-O2',P/'bench.c','-ldl','-o',d/'bench')
 blocks=[];pinned=None
 for pair in [('old','new'),('C','new')]:
  for order in [pair+pair[::-1],pair[::-1]+pair]:
   times=[]
   for arm in order:
    obs=list(map(int,run(d/'bench',libs[arm],input=corpus).split()))
    if pinned is None:pinned=obs[:2]
    assert obs[:2]==pinned
    times.append({'arm':arm,'ns':obs[2]})
   a,b=pair;ratio=statistics.mean(t['ns'] for t in times if t['arm']==b)/statistics.mean(t['ns'] for t in times if t['arm']==a)
   blocks.append({'pair':pair,'times':times,'new_ratio':ratio})
 out={'ids':ids,'corpus_sha':sha(corpus),'rows':len(rows),'full_mix_rows_each':65536,'timed_calls':len(rows)*8*len(blocks)*4,'checksum_bytes':pinned,'blocks':blocks,'compiler_sha':sha(C.read_bytes()),'gcc':run('cc','--version').decode().splitlines()[0],'cpu':next(l for l in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name'))}
 print(json.dumps(out,indent=2))
