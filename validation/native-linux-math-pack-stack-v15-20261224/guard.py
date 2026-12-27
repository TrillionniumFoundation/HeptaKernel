#!/usr/bin/env python3
"""Actual ordinary userspace guarded pthread stack and external C ABI calls."""
import hashlib,json,pathlib,re,shutil,struct,subprocess,sys,tempfile
P=pathlib.Path
pack,smoke,static=map(P,sys.argv[1:4]);pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
lib=pack/'ordinary_math_v15.so';header=pack/'ordinary_math_v15.h';cat=pack/'catalog.json'
assert [sha(p.read_bytes()) for p in (lib,header,cat)]==["6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8","1b41919e0469bdc0e77f67f3d5899192bad28a0d216fafe7e8bacba8018b7c7c","5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"]
assert blob(smoke.read_bytes())=="785fbad27dbff2df2263e60c8fc8a70bac32d759"
assert blob(static.read_bytes())=="50b9fdb4247b149800e292be9699abba39f56d81"
st=json.loads(static.read_bytes());assert st['library_sha256']==sha(lib.read_bytes()) and st['maximum_conservative_call_stack_bytes']==9488
records=json.loads(smoke.read_bytes())['records'];catalog=json.loads(cat.read_text())['exports'];assert len(records)==291 and len(catalog)==221
# Explicit additional inputs for the two largest static paths, without
# making a claim that the runtime inputs necessarily realize the static max.
records += [{'symbol':'native_linux_log2_round_power_typed_kernel_value_v1','args':[0,0,0,2,17],'expected':32,'case':'worst_frame_route_sample'}, {'symbol':'native_linux_int_log_v1','input_hex':struct.pack('<Q',2**32-1).hex(),'expected_output_hex':struct.pack('<3Q',536870911,161614247,0).hex(),'case':'large_table_route_sample'}]
ctype={'u64':'uint64_t','i64':'int64_t','u32':'uint32_t','i32':'int32_t','u8':'uint8_t','bool':'bool'};M=2**64-1
def literal(t,v):
 if t=='bool':return 'true' if v else 'false'
 return '('+ctype[t]+')UINT64_C('+str(int(v)&M)+')'
def byteslit(b):return '{'+','.join(str(x) for x in b)+'}'
lines=['#define _GNU_SOURCE','#include "ordinary_math_v15.h"','#include <string.h>','#include <stdio.h>','#include <pthread.h>','#include <sys/mman.h>','#include <sys/resource.h>','#include <sys/wait.h>','#include <signal.h>','#include <unistd.h>','#include <stdlib.h>','_Static_assert(sizeof(void*)==8 && sizeof(size_t)==8,"ordinary LP64");','__attribute__((noinline)) static int ordinary_cases(void){']
buffers={};used=set()
for i,r in enumerate(records):
 n=r['symbol'];d=catalog[n];used.add(n)
 if 'args' in r:
  arg=','.join(literal(t,v) for t,v in zip(d['hia_arguments'],r['args']));e=literal(d['hia_result'],r['expected'])
  lines.append(f'if({n}({arg})!={e})return {i%200+1};')
 elif r['case']=='short_output_refusal':
  p,e=buffers[n];ib=byteslit(b'x'*8+p+b'x'*8);ob=byteslit(b'x'*8+e+b'x'*8)
  lines.extend([f'{{uint8_t in[]={ib},out[]={ob};const uint8_t ei[]={ib},eo[]={ob};',f'if({n}(in+8,{len(p)},out+8,{len(e)-1})!=UINT64_C({r["actual_status"]}))return {i%200+1};',f'if(memcmp(in,ei,sizeof(in))||memcmp(out,eo,sizeof(out)))return {i%200+1};}}'])
 else:
  p=bytes.fromhex(r['input_hex']);e=bytes.fromhex(r['expected_output_hex']);buffers[n]=(p,e);ib=byteslit(b'x'*8+p+b'x'*8);ob=byteslit(b'x'*(len(e)+16));eb=byteslit(b'x'*8+e+b'x'*8)
  lines.extend([f'{{uint8_t in[]={ib},out[]={ob};const uint8_t ei[]={ib},eo[]={eb};',f'if({n}(in+8,{len(p)},out+8,{len(e)})!=0)return {i%200+1};',f'if(memcmp(in,ei,sizeof(in))||memcmp(out,eo,sizeof(out)))return {i%200+1};}}'])
lines.append('return 0;}');assert used==set(catalog)
lines.append('''
struct task {void *stack;size_t size;int value,exact;};
__attribute__((noinline)) static void *worker(void *arg){
 struct task*t=arg;pthread_attr_t a;void *p=NULL;size_t n=0;
 if(pthread_getattr_np(pthread_self(),&a))return NULL;
 if(pthread_attr_getstack(&a,&p,&n)){pthread_attr_destroy(&a);return NULL;}
 pthread_attr_destroy(&a);t->exact=(p==t->stack&&n==t->size);
 t->value=ordinary_cases();return NULL;
}
static int guard_fault(volatile uint8_t *p){
 pid_t child=fork();if(child<0)return 0;
 if(child==0){*p=7;_exit(99);}
 int status=0;if(waitpid(child,&status,0)!=child)return 0;
 return WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV;
}
int main(void){
 const size_t usable=32768;
 long ps=sysconf(_SC_PAGESIZE);if(ps<=0||usable%(size_t)ps)return 100;
 size_t page=(size_t)ps,total=usable+2*page;
 uint8_t* region=mmap(NULL,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED)return 101;
 uint8_t* stack=region+page;
 if(mprotect(stack,usable,PROT_READ|PROT_WRITE))return 102;
 memset(stack,0xa5,usable);
 pthread_attr_t attr;pthread_t thread;struct task t={stack,usable,999,0};
 if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack,usable))return 103;
 if(pthread_create(&thread,&attr,worker,&t))return 104;
 pthread_attr_destroy(&attr);
 if(pthread_join(thread,NULL)||!t.exact)return 105;
 size_t untouched=0;while(untouched<usable&&stack[untouched]==0xa5)untouched++;
 struct rlimit no_core={0,0};if(setrlimit(RLIMIT_CORE,&no_core))return 106;
 int low=guard_fault(region),high=guard_fault(region+page+usable);
 if(!low||!high)return 107;
 printf("%zu %zu %zu %d %d %d %d\n",page,usable,untouched,t.exact,low,high,t.value);
 munmap(region,total);
 return t.value?11:0;
}
'''.replace('%d\n"', '%d\\n"'))
csource='\n'.join(lines)+'\n'
with tempfile.TemporaryDirectory() as td:
 d=P(td);shutil.copyfile(lib,d/lib.name);shutil.copyfile(header,d/header.name)
 results=[]
 for name,flags in [('O0',['-O0']),('O2',['-O2']),('bad',['-O2'])]:
  cp=d/(name+'.c');text=csource
  if name=='bad':
   k=next(i for i,x in enumerate(lines) if x.startswith('if(native_linux_'))
   altered=lines[k].replace(')!=',')==',1);assert altered!=lines[k]
   text='\n'.join(lines[:k]+[altered]+lines[k+1:])+'\n'
  cp.write_text(text);o=d/(name+'.o');exe=d/name
  subprocess.check_call(['gcc','-std=gnu11','-Wall','-Wextra','-Werror','-fno-omit-frame-pointer','-fstack-usage',*flags,'-pthread','-c',str(cp),'-o',str(o)])
  usage={}
  for line in o.with_suffix('.su').read_text().splitlines():
   desc,size,mode=line.split('\t');usage[desc.split(':')[-1]]={'bytes':int(size),'kind':mode}
  assert all(n in usage for n in ('ordinary_cases','worker'))
  own=usage['ordinary_cases']['bytes']+usage['worker']['bytes'];assert own<=4096,(name,own)
  subprocess.check_call(['gcc','-pthread',str(o),'-L'+str(d),'-l:'+lib.name,'-Wl,-rpath,$ORIGIN','-o',str(exe)])
  r=subprocess.run([str(exe)],env={'PATH':''},capture_output=True,text=True)
  assert r.returncode==(11 if name=='bad' else 0),(name,r.returncode,r.stdout,r.stderr)
  page,size,untouched,exact,low,high,worker_result=map(int,r.stdout.strip().split())
  assert size==32768 and exact==low==high==1
  if name!='bad':assert worker_result==0 and untouched>0
  results.append({'name':name,'exit':r.returncode,'elf_sha256':sha(exe.read_bytes()),'C_worker_and_consumer_compiler_stack_bytes':own,'C_stack_usage':{n:usage[n] for n in ('ordinary_cases','worker')},'actual_page_bytes':page,'actual_guarded_user_stack_bytes':size,'actual_stack_attribute_exact':True,'observed_untouched_marker_prefix_bytes':untouched,'both_guard_fault_controls':2,'worker_result':worker_result})
 print(json.dumps({'pack_sha256':sha(lib.read_bytes()),'static_stack_receipt_blob':blob(static.read_bytes()),'all_export_fixture_receipt_blob':blob(smoke.read_bytes()),'conservative_native_stack_pointer_bytes':st['maximum_conservative_call_stack_bytes'],'ordinary_C_caller_reserve_bytes':4096,'engineering_threefold_native_plus_reserve':3*(st['maximum_conservative_call_stack_bytes']+8)+4096,'actual_process_profiles':results,'actual_pack_export_entries':len(used),'actual_native_calls_per_positive_guard_thread':len(records),'additional_large_stack_route_vectors':2,'generated_guard_C_sha256':sha(csource.encode()),'scope':'Actual ordinary userspace pthread caller stack with caller-owned mapped guarded memory, two isolated child guard fault controls, selected numeric calls and exact dynamic pack. Static bound describes native fixed frame/direct call SP excursion; compiler measured own C frame reserve; marker prefix is observation, not proof of untouched data or libc overhead; no kernel stack, interrupt, device, actual kernel pointer or production replacement.'},indent=2,sort_keys=True))
