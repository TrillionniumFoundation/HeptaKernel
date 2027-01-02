/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated transport only. All ownership, VM publication, leases, directory
 * traversal, planning and copying execute the bound native HIA providers.
 * The included original fixture differs solely in backing-array stride.
 */
#include "directory_workspace327_fd_cpl3_guest_v3_lease.inc"
DECL3(native_default_task_domain_vm_state_init);
DECL2(native_default_task_domain_usercopy_bind_v1);
DECL3(native_ext2_dir_fd_init);
DECL3(native_ext2_dir_fd_open);
DECL3(native_ext2_dir_fd_dispatch);
DECL3(native_ext2_dir_whole_call_dispatch_v1);
DECL3(native_disk_init_usercopy_plan);
extern u64 native_disk_init_usercopy(u64,u64,u64,u64,u64,u64);
extern u64 native_disk_init_syscall_start(u64,u64,u64,u64,u64);
extern u8 directory_image[],directory_image_end[],directory_canonical[];
extern u8 directory_user0[],directory_user0_end[],directory_user1[],directory_user1_end[];
extern u8 directory_stack_top[],gdt[],directory_capture_callback[],native_dir_cpl3_capture[];
extern const u64 directory_case[],directory_setup[];
extern const u8 directory_case_end[],directory_setup_end[];
u64 directory_setup_index;
u64 directory_capture_descriptor[2] ALIGNED(16);
u64 directory_header[40] ALIGNED(64);
u8 directory_before_lease[256] ALIGNED(64);
u8 directory_raw_before[160] ALIGNED(64),directory_raw_after[160] ALIGNED(64);
u64 directory_plan[24] ALIGNED(64),directory_request[8] ALIGNED(64);
u64 directory_events,directory_task=1,directory_capture_entries,directory_normal_returns;
u64 directory_lease_calls,directory_fd_calls,directory_whole_calls,directory_terminal_calls;
u64 directory_plan_calls,directory_vm_calls,directory_start_calls,directory_capture_pointer;
u64 directory_task_calls[2],directory_control,directory_control_length=192;
NOINLINE void directory_binary(const volatile u8 *p,u64 n) {
 for(u64 i=0;i<n;i++) __asm__ volatile("outb %0,$0xea"::"a"(p[i]));
}
NOINLINE void directory_before(void) { bytes_copy(directory_before_lease,lease_state,256); }
NOINLINE void directory_trace(u64 kind,u64 entry,u64 result,u64 expected,u64 operation) {
 u64 *h=directory_header;unsigned int lo,hi;
 for(u64 i=0;i<40;i++) h[i]=0;
 h[0]=0x3230334c50433344ULL;h[1]=2;h[2]=directory_events++;h[3]=kind;
 h[4]=directory_task;h[5]=entry;h[6]=result;h[7]=expected;h[8]=operation;
 h[9]=read_cr3();
 __asm__ volatile("mov %%cr0,%0":"=r"(h[10]));__asm__ volatile("mov %%cr4,%0":"=r"(h[11]));
 __asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(0xc0000080));h[12]=((u64)hi<<32)|lo;
 __asm__ volatile("pushfq;popq %0":"=r"(h[13])::"memory");
 h[14]=directory_capture_pointer;h[15]=directory_capture_entries;h[16]=directory_normal_returns;
 h[17]=160;h[18]=253952;h[19]=57344;h[20]=LENGTH;h[21]=49152;
 h[22]=((u64 *)directory_before_lease)[8];h[23]=lease_state[8];
 h[24]=directory_lease_calls;h[25]=directory_fd_calls;h[26]=directory_whole_calls;
 h[27]=directory_terminal_calls;h[28]=directory_plan_calls;h[29]=directory_vm_calls;
 h[30]=192;h[31]=64;h[38]=directory_case[2];h[39]=directory_case[3];
 if(kind==9 || kind==10) {
  h[32]=(u64)directory_plan;h[33]=directory_control_length;h[34]=(u64)contexts[1];
  h[35]=65600;h[36]=(u64)(contexts[1]+66016);h[37]=4096;
 }
 directory_binary((const volatile u8 *)h,320);
 directory_binary(directory_before_lease,256);directory_binary((const volatile u8 *)lease_state,256);
 directory_binary((const volatile u8 *)contexts,253952);directory_binary((const volatile u8 *)images,57344);
 directory_binary(BASE,LENGTH);
 for(u64 t=0;t<2;t++) for(u64 role=0;role<6;role++)
  directory_binary((const volatile u8 *)((u64 *)(pair+(t?33024:16640)+128))[role],4096);
 directory_binary(directory_raw_before,160);directory_binary(directory_raw_after,160);
 directory_binary((const volatile u8 *)directory_plan,192);
 directory_binary((const volatile u8 *)directory_request,64);
}
NOINLINE u64 directory_lease_call(u64 expected,u64 operation) {
 directory_before();
 u64 r=directory327_lease((u64)lease_config,(u64)lease_state,expected,operation);
 directory_lease_calls++;directory_trace(1,0,r,expected,operation);return r;
}
NOINLINE u64 directory_fd_call(u64 entry,u64 nr,u64 fd,u64 argument,u64 count) {
 u64 token=directory_task?19:21;
 require(directory_lease_call(token,2)==0,18001);
 volatile u64 *q=(volatile u64 *)BASE;
 q[0]=nr;q[3]=fd;q[4]=argument;q[5]=count;
 directory_before();u64 r;
 if(entry==0) r=native_ext2_dir_fd_init(directory_image,directory_image_end-directory_image,
  (void *)BASE,1336192,contexts[directory_task]+66016,4096);
 else if(entry==1) r=native_ext2_dir_fd_open(directory_image,directory_image_end-directory_image,
  (void *)BASE,1336192,contexts[directory_task]+66016,4096);
 else {
  require(entry==2,18002);
  r=native_ext2_dir_fd_dispatch(directory_image,directory_image_end-directory_image,
   (void *)BASE,1336192,contexts[directory_task]+66016,4096);
 }
 directory_fd_calls++;directory_trace(4,entry,r,token,directory_setup_index);return r;
}
NOINLINE void directory_controls(void) {
 u64 *ctx=(u64 *)contexts[1];u64 oldpte,oldheader,oldframe;
 for(directory_control=0;directory_control<8;directory_control++) {
  directory_task=1;switch_root(images[1]);directory_control_length=192;
  for(u64 i=0;i<4096;i++) contexts[1][66016+i]=0x3c;
  directory_request[0]=0x3130305143554b48ULL;directory_request[1]=1;directory_request[2]=1;
  directory_request[3]=0x40004ff0;directory_request[4]=32;
  directory_request[5]=0;directory_request[6]=0;directory_request[7]=0;
  directory_before();
  u64 r=native_disk_init_usercopy_plan(directory_request,64,contexts[1],65600,directory_plan,192);
  directory_plan_calls++;directory_trace(8,directory_control,r,19,0);
  require(r==0 && directory_plan[6]==2 && directory_plan[5]==32,18100+directory_control);
  oldpte=((u64 *)(images[1]+20480))[5];oldheader=ctx[0];oldframe=ctx[41088/8+2];
  if(directory_control==0) directory_plan[0]=0x3130305043554b48ULL;
  if(directory_control==1) switch_root(images[0]);
  if(directory_control==2) directory_plan[7]++;
  if(directory_control==3) ((u64 *)(images[1]+20480))[5]=oldpte&~2ULL;
  if(directory_control==4) directory_control_length=192+(1ULL<<32);
  if(directory_control==5) directory_plan[2]=1+(1ULL<<32);
  if(directory_control==6) ctx[0]=0x313030434d564b48ULL;
  if(directory_control==7) ctx[41088/8+2]=ctx[53456/8];
  directory_before();directory_trace(9,directory_control,0,19,directory_control_length);
  r=native_disk_init_usercopy((u64)directory_plan,directory_control_length,
    (u64)contexts[1],65600,(u64)(contexts[1]+66016),4096);
  directory_terminal_calls++;directory_trace(10,directory_control,r,19,directory_control_length);
  require(r==((directory_control==0||directory_control==4||directory_control==5)?(u64)-22:(u64)-5),
    18200+directory_control);
  switch_root(images[1]);((u64 *)(images[1]+20480))[5]=oldpte;ctx[0]=oldheader;ctx[41088/8+2]=oldframe;
 }
 directory_before();directory_trace(0,3,0,19,0);
}
NOINLINE void directory327_fd_cpl3_main(void) {
 require(read_cr3()==(u64)images[1] && lease_state[8]==16,18003);
 require(directory_case[0]==0x323054414d433344ULL && directory_case[1]==2,18500);
 require(directory_case[2]<10 && directory_case[3]>=2 && directory_case[3]<=6,18501);
 require(directory_case[4]==1 && directory_case[5]>=2 && directory_case[5]<=3,18502);
 require(directory_case[6]==(u64)(directory_image_end-directory_image) && !directory_case[7],18503);
 require((u64)directory_image==0x4000000 && directory_case[6]<=0x800000,18504);
 require((u64)directory_case_end-(u64)directory_case==64,18505);
 require((u64)directory_setup_end-(u64)directory_setup==40*directory_case[5],18506);
 directory_task=1;directory_before();directory_trace(0,0,0,16,0);
 for(u64 t=0;t<2;t++) {
  directory_task=t;directory_before();
  const u8 *snapshot=mapping_input+(t?196992:106624);
  u64 r=native_default_task_domain_vm_state_init(configs[t],64,(void *)snapshot,24704,contexts[t],122880);
  directory_vm_calls++;directory_trace(2,t,r,16,0);require(r==0,18300+t);
  directory_before();r=native_default_task_domain_usercopy_bind_v1(configs[t],64,contexts[t],65600);
  directory_vm_calls++;directory_trace(3,t,r,16,0);require(r==0,18310+t);
 }
 directory_task=1;require(directory_lease_call(16,1)==0 && lease_state[8]==19,18320);
 for(u64 i=0;i<1336192;i++) BASE[i]=0x5a;
 for(u64 i=128;i<704;i++) BASE[i]=0;
 for(u64 i=9696;i<18688;i++) BASE[i]=0;
 for(u64 i=18784;i<19200;i++) BASE[i]=0;
 bytes_copy((void *)(BASE+704),directory_canonical,8992);
 for(u64 t=0;t<2;t++) {
  u64 *frames=(u64 *)(contexts[t]+41088);
  for(u64 i=0;i<4096;i++) ((volatile u8 *)frames[1])[i]=0;
  for(u64 i=123040;i<126976;i++) contexts[t][i]=0x6b;
  if(t) bytes_copy((void *)frames[0],directory_user1,directory_user1_end-directory_user1);
  else bytes_copy((void *)frames[0],directory_user0,directory_user0_end-directory_user0);
 }
 directory_before();directory_trace(0,1,0,19,0);
 for(directory_setup_index=0;directory_setup_index<directory_case[5];directory_setup_index++) {
  const u64 *q=directory_setup+directory_setup_index*5;
  require(q[0]<3,18321);(void)directory_fd_call(q[0],q[1],q[2],q[3],q[4]);
 }
 directory_controls();
 directory_capture_descriptor[0]=(u64)directory_capture_callback;
 directory_capture_descriptor[1]=(u64)directory_stack_top;
 u64 r=native_disk_init_syscall_start((u64)directory_capture_descriptor,(u64)directory_capture_callback,
  (u64)directory_stack_top,(u64)gdt,(u64)native_dir_cpl3_capture);
 directory_start_calls++;require(r==0,18323);
 emit("D327C:USER\n");
}
NOINLINE u64 directory327_fd_cpl3_callback(u64 *frame) {
 require((u64)frame==(u64)directory_stack_top-160,18400);
 directory_capture_pointer=(u64)frame;directory_capture_entries++;
 bytes_copy(directory_raw_before,frame,160);bytes_copy(directory_raw_after,frame,160);
 require(frame[16]==0x43 && frame[19]==0x3b && frame[18]==0x40002ff0,18401);
 if(frame[14]==0x800000000000ff00ULL) {
  require(frame[9]==(directory_task?1:directory_case[3]-1),18402);
  directory_before();directory_trace(6,directory_task,0,lease_state[8],0);
  if(directory_task) {
   switch_root(images[0]);require(directory_lease_call(19,2)==(u64)-11,18403);
   switch_root(images[1]);require(directory_lease_call(19,3)==0,18404);
   switch_root(images[0]);require(directory_lease_call(20,1)==0,18405);
   directory_task=0;
   for(u64 i=0;i<20;i++) frame[i]=0;
   frame[15]=0x40000000;frame[16]=0x43;frame[17]=0x202;frame[18]=0x40002ff0;frame[19]=0x3b;
   bytes_copy(directory_raw_after,frame,160);directory_before();directory_trace(0,2,0,21,0);
   return (u64)frame;
  }
  require(directory_lease_call(21,3)==0 && lease_state[8]==24,18406);
  switch_root(images[1]);directory_before();directory_trace(7,0,0,24,0);
  require(directory_capture_entries==directory_case[3]+2 && directory_normal_returns==directory_case[3] &&
    directory_whole_calls==directory_case[3] && directory_fd_calls==directory_case[5] &&
    directory_lease_calls==directory_case[5]+directory_case[3]+5 &&
    directory_plan_calls==8 && directory_terminal_calls==8 && directory_vm_calls==4 &&
    directory_start_calls==1 && directory_task_calls[1]==1 &&
    directory_task_calls[0]==directory_case[3]-1,18407);
  emit("D327C:DONE\n");return 0;
 }
 require((frame[14]&0xffffffffULL)==217,18408);
 u64 token=directory_task?19:21;
 require(directory_lease_call(token,2)==0,18410);
 bytes_copy(contexts[directory_task]+122880,frame,160);directory_before();
 u64 r=native_ext2_dir_whole_call_dispatch_v1(directory_image,directory_image_end-directory_image,
   contexts[directory_task],123040,(void *)BASE,1336192);
 directory_whole_calls++;require(r==0,18411);
 bytes_copy(frame,contexts[directory_task]+122880,160);bytes_copy(directory_raw_after,frame,160);
 directory_normal_returns++;directory_task_calls[directory_task]++;
 directory_trace(5,217,r,token,0);return (u64)frame;
}

/* Native device stage: dedicated resources remain owned until guest exit. */
extern u64 directory_device_e820_invoke(const void *,u64,void *,u64,void *,u64);
extern u64 directory_device_snapshot_invoke(u64,u64,u64,u64,u64);
u64 device_meta[32] ALIGNED(64);
u8 device_request[3104] ALIGNED(64);
u64 device_reply[2] ALIGNED(16),device_unused[2] ALIGNED(16);
u64 device_admission_call[32] ALIGNED(64);
u64 device_calls[9][32] ALIGNED(64);
NOINLINE u64 device_zero(const volatile u8 *p,u64 size) {
 for(u64 i=0;i<size;i++) if(p[i]) return 0;
 return 1;
}
NOINLINE u64 directory327_device_snapshot_v3(void) {
 u64 size=(u64)(directory_image_end-directory_image),count=size/512;
 require((u64)directory_image==0x4000000 && size && size<=0x800000 && !(size%512),18600);
 require((u64)resident_end<=0x5de000 && read_cr3()==(u64)images[1],18601);
 device_meta[0]=0x3330445053334448ULL;device_meta[1]=3;
 device_meta[3]=0x4000000;device_meta[4]=size;device_meta[5]=count;device_meta[6]=1000000;
 device_meta[7]=(size+4095)/4096;device_meta[12]=read_cr3();device_meta[16]=(u64)resident_end;
 __asm__ volatile("pushfq;popq %0":"=r"(device_meta[14])::"memory");
 require(!(device_meta[14]&0x600),18602);
 u64 entries=((u64 *)(boot+6872))[2],request_size=24+24*entries;
 require(entries && entries<=128 && request_size<=3096,18603);
 device_meta[17]=entries;device_meta[18]=request_size;
 bytes_copy(device_request,boot+6872,request_size);
 ((u64 *)device_request)[0]=0x4000000;((u64 *)device_request)[1]=device_meta[7];
 device_meta[8]=1;
 u64 admission=directory_device_e820_invoke(device_request,request_size,device_reply,16,device_unused,16);
 device_meta[9]=admission;
 require((unsigned int)admission==0 && device_reply[0]==0 && device_reply[1]==device_meta[7],18604);
 require(device_zero((const volatile u8 *)device_unused,16),18605);
 require(device_zero((const volatile u8 *)0x5f0000,256),18606);
 require(device_zero((const volatile u8 *)0x5e0000,36864),18607);
 require(device_zero(directory_image,size),18608);
 for(u64 i=0;i<8;i++) {
  u64 address=0x4000000,bytes=size,first=0,sectors=count,budget=1000000;
  if(i==0) address=0x800000;
  if(i==1) bytes+=1ULL<<32;
  if(i==2) { bytes=0;sectors=0; }
  if(i==3) { sectors=16385;bytes=16385*512ULL; }
  if(i==4) budget=0;
  if(i==5) budget+=1ULL<<32;
  if(i==6) first=~0ULL;
  if(i==7) { sectors+=1ULL<<32;bytes+=(1ULL<<32)*512; }
  u64 result=directory_device_snapshot_invoke(address,bytes,first,sectors,budget);
  device_meta[10]++;
  require(result==(u64)-22,18620+i);
  require(device_zero((const volatile u8 *)0x5f0000,256),18640+i);
  require(device_zero((const volatile u8 *)0x5e0000,36864),18660+i);
  require(device_zero(directory_image,size),18680+i);
 }
 u64 result=directory_device_snapshot_invoke(0x4000000,size,0,count,1000000);
 device_meta[10]++;
 require(result==0,18700);
 device_meta[11]=1;device_meta[13]=read_cr3();
 __asm__ volatile("pushfq;popq %0":"=r"(device_meta[15])::"memory");
 require(device_meta[12]==device_meta[13] && !(device_meta[15]&0x600),18701);
 device_meta[2]=1;
 emit("D327D:READY\n");return 0;
}
