/* SPDX-License-Identifier: GPL-2.0-only */
/* Real Linux ARCH_GET_{FS,GS} copyout observations; no HIA implementation here. */
typedef unsigned long U;
typedef unsigned char B;
static inline long sc(U n,U a,U b,U c,U d,U e,U f){
 register U r10 __asm__("r10")=d,r8 __asm__("r8")=e,r9 __asm__("r9")=f;
 long v; __asm__ volatile("syscall":"=a"(v):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return v;
}
static U port_mode;
static void emit(const void *p,U n){const B *s=p;if(port_mode){for(U i=0;i<n;i++)__asm__ volatile("outb %0,$0xe8"::"a"(s[i]));}
 else{while(n){long z=sc(1,1,(U)s,n,0,0,0);if(z<=0)sc(60,90,0,0,0,0,0);s+=z;n-=z;}}}
__attribute__((noreturn)) static void stop(U code){
 if(port_mode){unsigned int v=code?((code&63)+2):0x10;__asm__ volatile("outl %0,$0xf4"::"a"(v));}
 sc(60,code,0,0,0,0,0);for(;;){}
}
static void need(int x,U code){if(!x)stop(code);}
static void word(U v){emit(&v,8);}
static B pattern(U i,U id){return (B)(61+29*i+37*id);}
static U get_base(U op){U v=~0UL;need(sc(158,op,(U)&v,0,0,0,0)==0,91);return v;}
static void one(U id,U op,U mode,U offset,U expected_base){
 B *p=(B*)sc(9,0,12288,3,0x22,~0UL,0);need((U)p<(~0UL-4095),92);
 for(U i=0;i<12288;i++)p[i]=pattern(i,id);
 if(mode==1)need(sc(10,(U)p,4096,1,0,0,0)==0,93);
 if(mode==2)need(sc(10,(U)(p+4096),4096,1,0,0,0)==0,94);
 if(mode==3)need(sc(10,(U)(p+4096),4096,0,0,0,0)==0,95);
 if(mode==4)need(sc(11,(U)(p+4096),4096,0,0,0,0)==0,96);
 U destination=(U)p+offset;
 if(mode==5)destination=offset;
 long result=sc(158,op,destination,0,0,0,0);
 if(mode==1)need(sc(10,(U)p,4096,3,0,0,0)==0,97);
 if(mode==2||mode==3)need(sc(10,(U)(p+4096),4096,3,0,0,0)==0,98);
 if(mode==4)need(sc(9,(U)(p+4096),4096,3,0x32,~0UL,0)==(long)(p+4096),99);
 U after_base=get_base(op);
 U changed=0;for(U i=0;i<12288;i++)if((mode!=4||i<4096||i>=8192)&&p[i]!=pattern(i,id))changed++;
 U row[10]={id,op,mode,offset,(U)p,destination,(U)result,expected_base,after_base,changed};
 emit(row,sizeof(row));emit(p,12288);
 need(sc(11,(U)p,12288,0,0,0,0)==0,100);
}
__attribute__((noreturn)) void reference_main(void){
 port_mode=sc(173,0xe8,1,1,0,0,0)==0;
 if(port_mode)need(sc(173,0xf4,4,1,0,0,0)==0,101);
 B uts[390];for(U i=0;i<390;i++)uts[i]=0;need(sc(63,(U)uts,0,0,0,0,0)==0,102);
 U initial_fs=get_base(0x1003),initial_gs=get_base(0x1004);
 need(sc(158,0x1002,0x123456789UL,0,0,0,0)==0,103);
 need(sc(158,0x1001,0x7fffffffefffUL,0,0,0,0)==0,104);
 U fs=get_base(0x1003),gs=get_base(0x1004);need(fs==0x123456789UL&&gs==0x7fffffffefffUL,105);
 emit("TLSGET99",8);U header[8]={1,94,4096,12288,80,initial_fs,initial_gs,port_mode};emit(header,sizeof(header));emit(uts,390);
 U id=0;
 for(U which=0;which<2;which++){U op=which?0x1004:0x1003,value=which?gs:fs;
  one(id++,op,0,0,value);one(id++,op,0,1,value);one(id++,op,0,4088,value);one(id++,op,0,8184,value);
  for(U i=1;i<8;i++)one(id++,op,0,4096-i,value);
  one(id++,op,1,0,value);
  for(U i=1;i<8;i++)one(id++,op,1,4096-i,value);
  for(U mode=2;mode<=4;mode++)for(U i=1;i<8;i++)one(id++,op,mode,4096-i,value);
  U invalid[7]={0,1,~0UL,~0UL-7,0x800000000000UL,0x8000000000000000UL,0xffff800000000000UL};
  for(U i=0;i<7;i++)one(id++,op,5,invalid[i],value);
 }
 need(id==94,106);
 need(sc(158,0x1002,initial_fs,0,0,0,0)==0,107);
 need(sc(158,0x1001,initial_gs,0,0,0,0)==0,108);
 word(get_base(0x1003));word(get_base(0x1004));word(id);emit("TLSGETOK",8);
 const char msg[]="HEPTAKERNEL_TLS_GET_COPYOUT_REFERENCE COMPLETE\n";sc(1,2,(U)msg,sizeof(msg)-1,0,0,0);stop(0);
}
__asm__(".global _start\n_start:\n xor %ebp,%ebp\n andq $-16,%rsp\n call reference_main\n ud2\n");
