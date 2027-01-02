/* SPDX-License-Identifier: GPL-2.0-only
 * Isolated non-HIA caller: run the complete original 327-page qualification,
 * then call the original directory providers only while the actual CR3 holds
 * a checked lease. This does not implement an HIA provider or a CPL3 gate.
 */
#include "directory_workspace327_lease_guest_v1.c"
DECL3(native_ext2_dir_fd_init);
DECL3(native_ext2_dir_fd_open);
DECL3(native_ext2_dir_fd_dispatch);
extern const u8 directory_image[],directory_image_end[],directory_canonical[];
u8 directory_output[4096] ALIGNED(64);
u8 directory_lease_before[256] ALIGNED(64);
u64 directory_header[24] ALIGNED(64);
u64 directory_events,directory_calls,directory_lease_calls;

NOINLINE void directory_binary(const volatile u8 *source,u64 length) {
 for(u64 i=0;i<length;i++) __asm__ volatile("outb %0,$0xea"::"a"(source[i]));
}
NOINLINE void directory_record(u64 kind,u64 entry,u64 expected,u64 operation,u64 result) {
 u64 *h=directory_header;unsigned int lo,hi;
 for(u64 i=0;i<24;i++) h[i]=0;
 h[0]=0x3130444637323344ULL;h[1]=1;h[2]=directory_events++;
 h[3]=kind;h[4]=entry;
 if(kind==2) { const volatile u64 *r=(const volatile u64 *)BASE;
  h[5]=r[0];h[6]=r[3];h[7]=r[4];h[8]=r[5]; }
 h[9]=expected;h[10]=operation;h[11]=result;h[12]=read_cr3();
 __asm__ volatile("mov %%cr0,%0":"=r"(h[13]));
 __asm__ volatile("mov %%cr4,%0":"=r"(h[14]));
 __asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(0xc0000080));
 h[15]=((u64)hi<<32)|lo;
 __asm__ volatile("pushfq;popq %0":"=r"(h[16])::"memory");
 h[17]=LENGTH;h[18]=4096;h[19]=256;
 h[20]=((u64 *)directory_lease_before)[8];h[21]=lease_state[8];
 directory_binary((const volatile u8 *)h,192);
 directory_binary(directory_lease_before,256);
 directory_binary((const volatile u8 *)lease_state,256);
 directory_binary(BASE,LENGTH);directory_binary(directory_output,4096);
}
NOINLINE u64 directory_lease_call(u64 expected,u64 operation) {
 bytes_copy(directory_lease_before,lease_state,256);
 u64 result=directory327_lease((u64)lease_config,(u64)lease_state,expected,operation);
 directory_lease_calls++;
 directory_record(1,0,expected,operation,result);return result;
}
NOINLINE void directory_seed(void) {
 require(lease_state[8]==19,18000);
 for(u64 i=0;i<1336192;i++) BASE[i]=0x5a;
 for(u64 i=128;i<704;i++) BASE[i]=0;
 for(u64 i=9696;i<18688;i++) BASE[i]=0;
 for(u64 i=18784;i<19200;i++) BASE[i]=0;
 bytes_copy((void *)(BASE+704),directory_canonical,8992);
 for(u64 i=0;i<4096;i++) directory_output[i]=0xa5;
 bytes_copy(directory_lease_before,lease_state,256);
 directory_record(0,1,19,0,0);
}
NOINLINE u64 directory_call(u64 entry,u64 nr,u64 fd,u64 argument,u64 count,u64 token) {
 require(directory_lease_call(token,2)==0,18001);
 volatile u64 *request=(volatile u64 *)BASE;
 request[0]=nr;request[3]=fd;request[4]=argument;request[5]=count;
 bytes_copy(directory_lease_before,lease_state,256);
 u64 result;
 if(entry==0) result=native_ext2_dir_fd_init(directory_image,directory_image_end-directory_image,
    (void *)BASE,1336192,directory_output,4096);
 else if(entry==1) result=native_ext2_dir_fd_open(directory_image,directory_image_end-directory_image,
    (void *)BASE,1336192,directory_output,4096);
 else {
  require(entry==2,18002);
  result=native_ext2_dir_fd_dispatch(directory_image,directory_image_end-directory_image,
    (void *)BASE,1336192,directory_output,4096);
 }
 directory_calls++;
 directory_record(2,entry,token,0,result);return result;
}
NOINLINE void directory327_fd_main(void) {
 require(read_cr3()==(u64)images[1] && lease_state[8]==16,18003);
 bytes_copy(directory_lease_before,lease_state,256);
 directory_record(0,0,16,0,0);
 require(directory_lease_call(16,1)==0 && lease_state[8]==19,18004);
 directory_seed();
 require(directory_call(0,0,0,0,0,19)==0,18005);
 require(directory_call(1,0,2,524288,0,19)==0,18006);
 require(directory_call(2,217,0,0,4096,19)==80,18007);
 require(directory_call(2,217,0,0,4096,19)==0,18008);
 switch_root(images[0]);
 require(directory_lease_call(19,2)==(u64)-11,18009);
 switch_root(images[1]);
 require(directory_lease_call(19,3)==0 && lease_state[8]==20,18010);
 switch_root(images[0]);
 require(directory_lease_call(20,1)==0 && lease_state[8]==21,18011);
 require(directory_call(2,217,0,0,4096,21)==0,18012);
 require(directory_call(2,8,0,0,0,21)==0,18013);
 require(directory_call(2,217,0,0,4096,21)==80,18014);
 require(directory_lease_call(21,3)==0 && lease_state[8]==24,18015);
 switch_root(images[1]);
 require(directory_calls==7 && directory_lease_calls==12 && directory_events==21,18016);
 emit("D327FD:DONE\n");
}
