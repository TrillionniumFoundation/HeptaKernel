#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied ILP32 scale at explicitly supplied 16KiB/64KiB mem_unit only; no system observation."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sysinfo32_large_values_v1 import author
from test_linux_sysinfo32_values_v1_native import code,ident,run,U64,U32,FIELDS

def model(d):
 x=bytearray(d);ram,swap,unit=(struct.unpack_from('<I',d,i)[0] for i in (16,32,52));assert unit in (16384,65536)
 if (ram+swap)*unit>U32:return bytes(x)
 for off in FIELDS:struct.pack_into('<I',x,off,(struct.unpack_from('<I',d,off)[0]*unit)&U32)
 struct.pack_into('<I',x,52,1);return bytes(x)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();f=C.CDLL(str(so)).native_linux_sysinfo32_scale_large_pages_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,o

def invoke(f,data,il=64,ol=64):
 i=C.create_string_buffer(b'\x51'*13+data+b'\x63'*16);o=C.create_string_buffer(b'\xa7'*96);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[77:]==ov[77:]
 if rc:assert v==ov
 return rc,v[13:77]
def prog(c,rows,negative):
 lines=[]
 for i,r in enumerate(rows):
  out=bytearray(model(r))
  if i==0 and negative:out[0]^=1
  lines.append('{{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,out))))
 return c+'\nstruct row{unsigned char input[64],output[64];};\nstatic const struct row rows[]={\n'+'\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;memcpy(&x,rows[i].input,64);if(original(&x))return 1;for(unsigned j=0;j<64;j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}return 0;}
void _start(void){int result=evaluate();register int v0 __asm__("$2")=4001;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--qemu-mipsel',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mipsel.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sysinfo32-large-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_reference_harness_inputs'].items());mips=(a.linux_root/'arch/mips/Kconfig').read_text();common=(a.linux_root/'arch/Kconfig').read_text();assert all(f'select HAVE_PAGE_SIZE_{n}KB if !CPU_R3000' in mips and f'config PAGE_SIZE_{n}KB' in common and f'depends on HAVE_PAGE_SIZE_{n}KB' in common for n in (16,64));assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='40be2a933d47494134ddc8947ce09c41af6ea29056a4e552da8e8cd8375f2229';source=(ROOT/'src/linux_sysinfo32_large_values_v1.hepta').read_bytes();assert source==author().encode();f,o=native(a.build,a.compiler,source,'native');rng=random.Random(16384655);rows=[]
 def row(ram,swap,unit):
  b=bytearray(rng.randbytes(64));struct.pack_into('<I',b,16,ram);struct.pack_into('<I',b,32,swap);struct.pack_into('<I',b,52,unit);return bytes(b)
 for unit in (16384,65536):
  cap=U32//unit;edge=(0,1,cap-1,cap,cap+1,cap+2,2**31-1,2**31,U32-1,U32)
  for ram in edge:
   for swap in edge:rows.append(row(ram,swap,unit))
  for i in range(512):rows.append(row(rng.getrandbits(15 if unit==65536 and i%2 else 17 if unit==16384 and i%2 else 32),rng.getrandbits(15 if unit==65536 and i%2 else 17 if unit==16384 and i%2 else 32),unit))
 digest=H.sha256();scaled={16384:0,65536:0};unchanged={16384:0,65536:0};guards=0
 for r in rows:
  rc,v=invoke(f,r);assert rc==0 and v==model(r);digest.update(v);unit=struct.unpack_from('<I',r,52)[0];scaled[unit]+=int(v!=r);unchanged[unit]+=int(v==r)
 for il,ol in ((0,64),(63,64),(65,64),(64,0),(64,63),(64,65)):assert invoke(f,rows[0],il,ol)[0]==U64-21;guards+=1
 for unit in (0,1,4096,8192,16383,16385,32768,65535,65537,U32):assert invoke(f,row(1,2,unit))[0]==U64-21;guards+=1
 refs={};c=code(a.linux_root);flags=['-mabi=32','-march=mips32r2','-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');exe=a.build/label;src.write_text(prog(c,rows,neg));run([gcc,'-'+opt,*flags,src,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'little endian' in hdr and b'MIPS' in hdr and b'o32' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,before,after,r in [('cap16','cap16:u64 = const() {"value":262143}','cap16:u64 = const() {"value":262144}',row(262144,0,16384)),('cap64','cap64:u64 = const() {"value":65535}','cap64:u64 = const() {"value":65536}',row(65536,0,65536)),('wrong_shift','sh16:u64 = const() {"value":14}','sh16:u64 = const() {"value":13}',row(1,0,16384)),('sum_wrap','branch wraps unchanged(bi,bo) scale_or_not(bi,bo,fits,bs)','branch wraps scale_or_not(bi,bo,fits,bs) scale_or_not(bi,bo,fits,bs)',row(U32,1,65536))]:
  mut=source.replace(before.encode(),after.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm,r)!=(0,model(r));mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'scaled':scaled,'unscaled':unchanged,'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'physical_o32':'HOLD; actual target ELF32 C QEMU-user only','page_config_evaluation':'lexical source selects only; explicit unit input numerical scope, no physical runtime or Kconfig evaluation claim','live_system_observation':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'scaled':scaled,'unscaled':unchanged,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
