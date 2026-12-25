#!/usr/bin/env python3
"""Materialize exact previously qualified public mathematical C excerpts and local bounded wrappers."""
import hashlib,importlib.util,re,subprocess
from pathlib import Path
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):return subprocess.run(list(map(str,args)),check=True,capture_output=True,**kw).stdout
def module(root,stage,name):
 p=root/stage/'tests'/name;sp=importlib.util.spec_from_file_location(name.removesuffix('.py'),p);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
def build(root,d,wrapper):
 root=root.resolve();d.mkdir(parents=True,exist_ok=True)
 m8=module(root,'crc8-values-stage','linux_crc8_supplied_values_native_v1.py')
 m47=module(root,'crc47-values-stage','linux_crc47_supplied_values_native_v1.py')
 m16=module(root,'crc16-values-stage','linux_crc16_supplied_values_native_v1.py')
 m32=module(root,'crc32-values-stage','linux_crc32_supplied_values_native_v1.py')
 mt=module(root,'crc-t10-values-stage','linux_crc_t10dif_supplied_values_native_v1.py')
 c,h=(m8.orig(p) for p in m8.PINS);define=next(l for l in h.splitlines() if l.startswith(b'#define CRC8_TABLE_SIZE'))
 e8=b'\n'.join(m8.body(c,m) for m in (b'void crc8_populate_msb(',b'void crc8_populate_lsb(',b'u8 crc8('))
 c4=m47.orig('lib/crc/crc4.c');c7=m47.orig('lib/crc/crc7.c')
 table4=c4[c4.index(b'static const uint8_t crc4_tab'):c4.index(b'/**\n * crc4 -')];table7=c7[c7.index(b'static const u8 crc7_be_syndrome_table'):c7.index(b'/**\n * crc7_be -')]
 e4=table4+m47.body(c4,b'uint8_t crc4(');e7=table7+m47.body(c7,b'u8 crc7_be(')
 c16,ccitt,itu,h16,hcc,hitu=(m16.orig(p) for p in m16.PINS);exact=[]
 for file,table_start,fn,hd,inline in [(c16,b'static const u16 crc16_table',b'u16 crc16(',None,None),(ccitt,b'u16 const crc_ccitt_table',b'u16 crc_ccitt(',hcc,b'static inline u16 crc_ccitt_byte('),(itu,b'const u16 crc_itu_t_table',b'u16 crc_itu_t(',hitu,b'static inline u16 crc_itu_t_byte(')]:
  at=file.index(table_start);end=file.index(b'};',at)+2;table=file[at:end];exact.append(table+b'\n'+(m16.body(hd,inline)+b'\n' if hd else b'')+m16.body(file,fn))
 e16=b'\n'.join(exact)
 c,g,poly,h=(m32.orig(p) for p in m32.PINS);generics=b'\n'.join(m32.body(c,b'static inline u32 __maybe_unused\n'+n.encode()+b'_base(') for n in m32.NAMES)
 maps=b'\n'.join(x for x in c.splitlines() if x.startswith(b'#define crc32') and b'_arch' in x);assert len(maps.splitlines())==3
 wrappers=b'\n'.join(m32.body(c,b'u32 '+n.encode()+b'(') for n in m32.NAMES);e32=generics+b'\n'+maps+b'\n'+wrappers
 (d/'lib/crc').mkdir(parents=True);(d/'include/linux').mkdir(parents=True);(d/'include/generated').mkdir(parents=True)
 (d/'lib/crc/gen_crc32table.c').write_bytes(g);(d/'include/linux/crc32poly.h').write_bytes(poly);(d/'include/generated/autoconf.h').write_bytes(b'')
 run('cc','-std=c11','-O2','lib/crc/gen_crc32table.c','-o','generator',cwd=d);tables=run(d/'generator')
 for mode,name in enumerate(('crc32table_le','crc32table_be','crc32ctable_le')):
  i=tables.index(name.encode());j=tables.index(b'};',i);vals=[int(v,16) for v in re.findall(rb'0x([0-9a-f]+)',tables[i:j])];assert vals==[m32.crc(bytes([k]),0,mode) for k in range(256)]
 c,h=(mt.orig(p) for p in mt.PINS);t=c[c.index(b'static const u16 t10_dif_crc_table'):c.index(b'static inline u16 __maybe_unused')]
 et=t+mt.body(c,b'static inline u16 __maybe_unused\ncrc_t10dif_generic(')+b'\n#define crc_t10dif_arch crc_t10dif_generic\n'+mt.body(c,b'u16 crc_t10dif_update(')
 parts={'CRC8_define':(define,'8301f64955fb5cbe2841f3b21d495a4bb3b3118873e7a680fcbfaea33d244874'),'CRC8':(e8,'a0250e186258b3ac90cdcf1695250fa5d1cf86c963f6dfe9c4e7fad49db6084e'),'CRC4':(e4,'aea380cb3749754ba4b55b3cc658fef1db7db8dfddda1f6b3979b5f7c54452a4'),'CRC7':(e7,'35080aaea7a15d221caf290f49105c802dea1e81db7b554eec4463cf2deb7a3b'),'CRC16':(e16,'19b5f58a651c7bbca4ead98b6960f5487258772b9326925f57d6960c92824dc8'),'CRC32_table':(tables,'8992943fad11324c5d86cb156ea3ec26e91829ae3bacf181636eed9459101971'),'CRC32':(e32,'0bd8e87fc3ea8ccb6e72d06febb35b387a8f671280845daedc7a26a64af83b8a'),'T10':(et,'c8340d5dad55daf7799df13399b924df331f5e44e386d1586ba9a2c7ab581ee7')}
 for name,(b,expected) in parts.items():assert sha(b)==expected,name
 pre=b'#include <stdint.h>\n#include <stddef.h>\ntypedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;\n#define __maybe_unused\n#define ____cacheline_aligned\n'
 combined=pre+b'\n'.join(x[0] for x in parts.values())+b'\n'+wrapper.read_bytes()
 (d/'original_reference.c').write_bytes(combined);libs={}
 for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
  so='original-'+name+'.so';run('cc','-std=gnu11','-fno-builtin',*opts,'-shared','-fPIC','original_reference.c','-o',so,cwd=d);libs[name]=d/so
 return libs,{'original_excerpts_sha256':{k:v[1] for k,v in parts.items()},'wrappers_sha256':sha(wrapper.read_bytes()),'generated_original_table_entries':768,'combined_reference_sha256':sha(combined),'C_profiles':{k:sha(v.read_bytes()) for k,v in libs.items()}}
