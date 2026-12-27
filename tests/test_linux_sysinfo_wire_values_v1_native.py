#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure anonymous supplied public struct sysinfo endian layout, never query the system."""
import argparse,gzip,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_sparc64_time_be_values_v1_native as native
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
import author_linux_sysinfo_wire_values_v1 as author
LOCK=ROOT/'compatibility/linux-sysinfo-wire-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
U64=(1<<64)-1
def guard(d,q):
 s=os.statvfs(d);assert s.f_bavail*s.f_frsize>=5.3*1024**3 and s.f_favail>=70000
 assert sum(p.stat().st_size for p in d.rglob('*') if p.is_file())+q.stat().st_size<=15*1024**2
def expected(b,size):
 # Independently defined fields, actual native widths; untouched reserved bytes.
 width=8 if size==112 else 4;out=bytearray(b)
 fam=[(i*width,width) for i in range(10)]
 fam.extend(((10*width,2),(10*width+2,2)))
 tail=88 if width==8 else 44
 fam.extend(((tail,width),(tail+width,width),(tail+2*width,4)))
 for o,w in fam:out[o:o+w]=int.from_bytes(b[o:o+w],'big').to_bytes(w,'little')
 return bytes(out)
def original(arch,size,count):
 w=8 if size==112 else 4;tail=88 if w==8 else 44;fu=108 if w==8 else 56;fs=0 if w==8 else 8
 s=f'''#include <linux/sysinfo.h>
typedef unsigned long long u64;
_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__&&sizeof(__kernel_ulong_t)=={w}&&sizeof(struct sysinfo)=={size},"true target layout");
#define AT(F,O,W) _Static_assert(__builtin_offsetof(struct sysinfo,F)==(O)&&sizeof(((struct sysinfo*)0)->F)==(W),"original field layout " #F);
AT(uptime,0,{w}) AT(loads,{w},{3*w}) AT(totalram,{4*w},{w}) AT(freeram,{5*w},{w}) AT(sharedram,{6*w},{w}) AT(bufferram,{7*w},{w}) AT(totalswap,{8*w},{w}) AT(freeswap,{9*w},{w})
AT(procs,{10*w},2) AT(pad,{10*w+2},2) AT(totalhigh,{tail},{w}) AT(freehigh,{tail+w},{w}) AT(mem_unit,{tail+2*w},4) AT(_f,{fu},{fs})
struct row{{unsigned char in[{size}],le[{size}];}};
_Static_assert(sizeof(struct row)=={2*size}&&__builtin_offsetof(struct row,le)=={size},"fixture layout");
extern const struct row rows[{count}];
static void putle(unsigned char*out,unsigned offset,u64 v,unsigned n){{for(unsigned i=0;i<n;i++)out[offset+i]=(unsigned char)(v>>(8*i));}}
#define E(F,V) putle(out,__builtin_offsetof(struct sysinfo,F),(u64)(V),sizeof(v.F))
static int evaluate(void){{for(unsigned row=0;row<{count};row++){{const struct row*r=&rows[row];struct sysinfo v;unsigned char*ptr=(unsigned char*)&v;unsigned char out[{size}];for(unsigned i=0;i<{size};i++){{ptr[i]=r->in[i];out[i]=ptr[i];}}
E(uptime,(__kernel_ulong_t)v.uptime);for(unsigned j=0;j<3;j++)putle(out,__builtin_offsetof(struct sysinfo,loads)+j*sizeof(v.loads[0]),v.loads[j],sizeof(v.loads[0]));
E(totalram,v.totalram);E(freeram,v.freeram);E(sharedram,v.sharedram);E(bufferram,v.bufferram);E(totalswap,v.totalswap);E(freeswap,v.freeswap);E(procs,v.procs);E(pad,v.pad);E(totalhigh,v.totalhigh);E(freehigh,v.freehigh);E(mem_unit,v.mem_unit);
for(unsigned i=0;i<{size};i++)if(out[i]!=r->le[i])return 2;}}return 0;}}
'''
 if arch=='s390x':return s+'void _start(void){register long r2 __asm__("2")=evaluate();__asm__ volatile("svc 1"::"r"(r2):"memory");__builtin_unreachable();}\n'
 return s+'void _start(void){int result=evaluate();register int d0 __asm__("d0")=1;register int d1 __asm__("d1")=result;__asm__ volatile("trap #0"::"r"(d0),"r"(d1):"memory");__builtin_unreachable();}\n'
def rodata(b):
 assert b[:4]==b'\x7fELF' and b[5]==2
 if b[4]==2:o=struct.unpack_from('>Q',b,40)[0];ent,n,si=struct.unpack_from('>HHH',b,58);fmt='>IIQQQQIIQQ'
 else:o=struct.unpack_from('>I',b,32)[0];ent,n,si=struct.unpack_from('>HHH',b,46);fmt='>IIIIIIIIII'
 rows=[struct.unpack_from(fmt,b,o+i*ent) for i in range(n)];st=rows[si];names=b[st[4]:st[4]+st[5]]
 return next(b[row[4]:row[4]+row[5]] for row in rows if names[row[0]:].split(b'\0',1)[0]==b'.rodata')
def main():
 p=argparse.ArgumentParser()
 for n in ('linux-root','headers','build','compiler','target-root','qemu'):p.add_argument('--'+n,type=P.Path,required=True)
 p.add_argument('--arch',choices=('s390x','m68k'),required=True);a=p.parse_args();d=a.build.resolve();d.mkdir();q=a.qemu.resolve();g=a.target_root.resolve();gcc=g/'usr/bin'/(a.arch+'-linux-gnu-gcc');c=a.compiler.resolve();guard(d,q)
 l=json.loads(LOCK.read_text());assert all(iv(ROOT/p)==x for p,x in l['inputs'].items()) and all(iv(a.linux_root/p)==x for p,x in l['source'].items()) and all(iv(a.headers/p)==x for p,x in l['headers'][a.arch].items()) and iv(gcc)==l['target_compilers'][a.arch] and iv(q)['sha256']==l['qemu'][a.arch]['sha256'] and iv(q)['bytes']==l['qemu'][a.arch]['bytes']
 core.tool(c,l['compiler_sha256']);src=(ROOT/'src/linux_sysinfo_wire_values_v1.hepta').read_bytes();assert src==author.author().encode()
 pairs=[native.native(d/('cold_'+n),c,src,list(author.EXPORTS)) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3]
 n=112 if a.arch=='s390x' else 64;symbol=author.EXPORTS[0 if n==112 else 1];rng=random.Random(6202618+n)
 xs=[bytes(n),b'\xff'*n]
 for i in range(n):
  for a0 in (0x01,0xa5):
   b=bytearray(n);b[i]=a0;xs.append(bytes(b))
 xs.extend(rng.randbytes(n) for _ in range(128))
 dig=H.sha256();guards=0
 for b in xs:
  want=expected(b,n);dig.update(want)
  for pair in pairs:
   f=pair[0][symbol];assert native.invoke(f,b,n)==(0,want) and native.invoke(f,want,n)==(0,b)
 for pair in pairs:
  for il,ol in ((0,n),(n-1,n),(n+1,n),(n,0),(n,n-1),(n,n+1)):
   assert native.invoke(pair[0][symbol],xs[0],n,il,ol)[0]==U64-21;guards+=1
 # Actual C using declared fields from the original installed header, no real query.
 src_c=d/'original.c';src_c.write_text(original(a.arch,n,len(xs)));flags=['-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str(a.headers.resolve())]
 env=dict(os.environ,PATH=str(g/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(g/'usr/lib/x86_64-linux-gnu'))
 refs={};fixtures={};aliases={}
 def archive(p):
  b=p.read_bytes();dest=p.with_name(p.name+'.gz');z=gzip.compress(b,compresslevel=6,mtime=0)
  for other in sorted(d.glob('*.gz')):
   if other.read_bytes()==z:
    assert gzip.decompress(other.read_bytes())==b;guard(d,q);aliases[dest.name]=other.name;p.unlink();return iv(other)
  dest.write_bytes(z);assert gzip.decompress(dest.read_bytes())==b;guard(d,q);p.unlink();return iv(dest)
 for bad in (False,True):
  label='negative' if bad else 'positive';payload=bytearray(b''.join(b+expected(b,n) for b in xs))
  if bad:payload[n]^=1
  data=d/(label+'.bin');data.write_bytes(payload);asm=d/(label+'.S');asm.write_text('.section .rodata,"a",%progbits\n.balign 4\n.global rows\n.type rows,%object\nrows:\n.incbin "'+data.name+'"\n.size rows,.-rows\n')
  od=d/(label+'_data.o');core.run([gcc,*flags,'-c',asm.name,'-o',od.name],env=env,cwd=d);assert rodata(od.read_bytes())==payload;guard(d,q)
  fixtures[label]={'payload':iv(data),'data_object':iv(od),'payload_archive':archive(data),'assembly_archive':archive(asm)}
  for opt in (('O2',) if bad else ('O0','O2')):
   lab=opt+('_negative' if bad else '');obj=d/(lab+'.o');exe=d/lab;core.run([gcc,'-'+opt,*flags,'-c',src_c.name,'-o',obj.name],env=env,cwd=d);core.run([gcc,*flags,obj.name,od.name,'-o',exe.name],env=env,cwd=d);hh=core.run(['readelf','-Wh',exe]);assert b'big endian' in hh and (b'IBM S/390' in hh and b'ELF64' in hh if n==112 else b'MC68000' in hh and b'ELF32' in hh)
   rc=S.run([str(q),str(exe)]).returncode;assert rc==(2 if bad else 0);guard(d,q)
   refs[lab]={'elf':iv(exe),'object':iv(obj),'rc':rc,'elf_archive':archive(exe),'object_archive':archive(obj)}
  fixtures[label]['data_object_archive']=archive(od)
 muts={};start=src.index(('fn '+symbol+'(').encode());end=src.index(b'\nend\n',start)
 for name,i,old,new in (('wrong_field_endian',0,7 if n==112 else 3,0),('wrong_reserved_byte',84 if n==112 else 56,84 if n==112 else 56,85 if n==112 else 57)):
  a0=f'in{i}:usize = const() {{"value":{old}}}'.encode();a1=f'in{i}:usize = const() {{"value":{new}}}'.encode();assert a0 in src[start:end]
  altered=src[:start]+src[start:end].replace(a0,a1,1)+src[end:];fs,o,*_=native.native(d/name,c,altered,list(author.EXPORTS));b=bytearray(n);b[old]=0xa5;assert native.invoke(fs[symbol],bytes(b),n)!=(0,expected(b,n));muts[name]=o;guard(d,q)
 r={'status':'PASS_FIXED_ANONYMOUS_PUBLIC_STRUCT_ENDIAN_LAYOUT_ONLY','arch':a.arch,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'selected_export':symbol,'cases_per_provider':len(xs),'both_directions_per_case':True,'guards':guards,'mutants':muts,'originals':refs,'fixture_objects':fixtures,'source_archive':archive(src_c),'exact_archive_aliases':aliases,'transcript_sha256':dig.hexdigest(),'actual_sysinfo_or_kernel_api_called':False,'physical_target_hia':'HOLD'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(d,q);print(json.dumps({'arch':a.arch,'cases':len(xs),'guards':guards,'mutants':len(muts)}))
if __name__=='__main__':main()
