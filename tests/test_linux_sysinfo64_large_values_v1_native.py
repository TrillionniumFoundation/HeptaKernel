#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original LP64 copied 8/16/64KiB value scale, never actual memory observation."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sysinfo64_large_values_v1 import author,FIELDS
from test_linux_sysinfo32_values_v1_native import code,ident,run,U64,U32
ERR=U64-21
PAGES=(8192,16384,65536)
def model(raw):
 x=bytearray(raw);r,s=(struct.unpack_from('<Q',raw,i)[0] for i in (32,64));u=struct.unpack_from('<I',raw,104)[0];assert u in PAGES
 if (r+s)*u>U64:return raw
 for i in FIELDS:struct.pack_into('<Q',x,i,(struct.unpack_from('<Q',raw,i)[0]*u)&U64)
 struct.pack_into('<I',x,104,1);return bytes(x)
def native(d,compiler,source,label):
 d.mkdir(parents=True,exist_ok=True);obj=d/(label+'.o');so=d/(label+'.so')
 obj.write_bytes(run([compiler],input=source,env={'PATH':''}));assert not run(['nm','-u',obj]).strip();run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);f=C.CDLL(str(so)).native_linux_sysinfo64_scale_large_pages_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,ident(obj.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,il=112,ol=112):
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*142);prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==prior and v[:13]==before[:13] and v[125:]==before[125:]
 if rc:assert v==before
 return rc,v[13:125]
def original(linux):
 c=code(linux)
 c=c.replace('sizeof(long)==4,"ILP32"','sizeof(long)==8,"LP64"').replace('sizeof(struct sysinfo)==64','sizeof(struct sysinfo)==112').replace('totalram)==16','totalram)==32').replace('totalswap)==32','totalswap)==64').replace('mem_unit)==52,"native32 layout"','mem_unit)==104,"native64 layout"')
 assert 'sizeof(long)==8' in c and 'mem_unit)==104' in c
 return c
def prog(c,rows,negative,arch):
 vals=[]
 for i,r in enumerate(rows):
  want=bytearray(model(r))
  if negative and i==0:want[0]^=1
  vals.append('{{%s},{%s}},'%(','.join(map(str,r)),','.join(map(str,want))))
 start=('__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("syscall"::"a"(60),"D"((long)r):"memory","rcx","r11");__builtin_unreachable();}' if arch=='x64' else 'void _start(void){int result=evaluate();register long v0 __asm__("$2")=5058;register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}')
 return c+'''
struct row{unsigned char input[112],output[112];};
static const struct row rows[]={
'''+ '\n'.join(vals)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;memcpy(&x,rows[i].input,112);if(original(&x))return 1;for(unsigned j=0;j<112;j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}return 0;}
'''+start+'\n'
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','mips-root','qemu-mips64el'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mips64el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sysinfo64-large-values-v1-source-lock.json').read_bytes());assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==i for p,i in lock['reused_reference_harness_inputs'].items())
 mips=(a.linux_root/'arch/mips/Kconfig').read_text();sparc=(a.linux_root/'arch/sparc/Kconfig').read_text();common=(a.linux_root/'arch/Kconfig').read_text()
 assert all(f'select HAVE_PAGE_SIZE_{n}KB if !CPU_R3000' in mips and f'config PAGE_SIZE_{n}KB' in common for n in (16,64)) and 'select HAVE_PAGE_SIZE_8KB' in sparc.split('config SPARC64\n')[1]
 assert '58\tn64\texit' in (a.linux_root/'arch/mips/kernel/syscalls/syscall_n64.tbl').read_text() and '__NR_Linux\t5000' in (a.linux_root/'arch/mips/include/uapi/asm/unistd.h').read_text()
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2'
 # Existing signed QEMU-user extraction; pin exact binary.
 assert ident(emu.read_bytes())['sha256']=='34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149'
 src=(ROOT/'src/linux_sysinfo64_scale_large_pages_values_v1.hepta').read_bytes();assert src==author().encode();provs=[native(d/('cold_'+i),compiler,src,'scale') for i in ('a','b')];assert provs[0][1:]==provs[1][1:]
 rng=random.Random(81921638465536)
 def row(r,s,u):
  b=bytearray(rng.randbytes(112));struct.pack_into('<Q',b,32,r);struct.pack_into('<Q',b,64,s);struct.pack_into('<I',b,104,u);return bytes(b)
 rows=[]
 for u in PAGES:
  cap=U64//u;edges=(0,1,cap-1,cap,cap+1,cap+2,2**63-1,2**63,U64-1,U64)
  rows += [row(r,s,u) for r in edges for s in edges]
  rows += [row(rng.getrandbits(cap.bit_length()-1 if i%2 else 64),rng.getrandbits(cap.bit_length()-1 if i%2 else 64),u) for i in range(256)]
 sha=H.sha256();counts={str(u):[0,0] for u in PAGES};guards=0
 for r in rows:
  want=model(r);u=struct.unpack_from('<I',r,104)[0];counts[str(u)][int(want!=r)]+=1;sha.update(want)
  for f,*_ in provs:assert invoke(f,r)==(0,want)
 for f,*_ in provs:
  for il,ol in ((0,112),(111,112),(113,112),(112,0),(112,111),(112,113)):
   assert invoke(f,rows[0],il,ol)[0]==ERR;guards+=1
  for u in (0,1,4096,8191,8193,16383,16385,32768,65535,65537,U32):
   assert invoke(f,row(1,2,u))[0]==ERR;guards+=1
 refs={};c=original(a.linux_root)
 for arch in ('x64','mips64el'):
  flags=['-m64','-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if arch=='x64' else ['-mabi=64','-march=mips64r2','-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=arch+'_'+opt+('_negative' if neg else '');p=d/(label+'.c');exe=d/label;p.write_text(prog(c,rows,neg,arch));run([gcc if arch=='mips64el' else 'gcc','-'+opt,*flags,p,'-o',exe],env=env if arch=='mips64el' else None);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'little endian' in hdr and (b'MIPS' in hdr if arch=='mips64el' else b'Advanced Micro Devices X86-64' in hdr)
   rc=S.run([str(emu),str(exe)] if arch=='mips64el' else [str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,witness in [('shift_8','s8:u64 = const() {"value":13}','s8:u64 = const() {"value":12}',row(1,0,8192)),('shift_16','s16:u64 = const() {"value":14}','s16:u64 = const() {"value":13}',row(1,0,16384)),('shift_64','s64:u64 = const() {"value":16}','s64:u64 = const() {"value":15}',row(1,0,65536)),('sum_wrap','branch wraps unchanged(bi,bo) scale_or_not(bi,bo,fits,bs)','branch wraps scale_or_not(bi,bo,fits,bs) scale_or_not(bi,bo,fits,bs)',row(U64,1,65536)),('unit_write','wu:u32 = call(po,uoff,one,width4)','wu:u32 = call(po,uoff,one,width8)',row(1,0,8192))]:
  mut=src.replace(old.encode(),new.encode(),1);assert mut!=src;f,o,_=native(d,compiler,mut,label);assert invoke(f,witness)!=(0,model(witness));mutants[label]=o
 r={'status':'PASS','cases_per_provider':len(rows),'unscaled_scaled':counts,'guards':guards,'mutants':mutants,'object':provs[0][1],'provider':provs[0][2],'originals':refs,'mips_compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'transcript_sha256':sha.hexdigest(),'new_hia_exports':1,'scope':'explicit copied LP64 memory values; supplied unit only, no live observation or selected target config','physical_mips64':'HOLD; actual N64 C ELF64 QEMU-user, ordinary HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases_per_provider':len(rows),'guards':guards,'counts':counts}))
if __name__=='__main__':main()
