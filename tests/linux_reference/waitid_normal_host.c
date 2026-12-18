/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary owned-child host Linux waitid observations; no guest or fault probe. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if !defined(__linux__) || !defined(__x86_64__)
#error "Linux x86_64 LP64 only"
#endif
_Static_assert(sizeof(long)==8 && sizeof(void *)==8 && sizeof(siginfo_t)==128,"LP64");
_Static_assert(sizeof(struct utsname)==390 && SYS_waitid==247 && SYS_exit==60,"Linux ABI");
_Static_assert(P_ALL==0 && P_PID==1 && WEXITED==4 && WNOHANG==1 && WNOWAIT==0x01000000,"wait constants");
_Static_assert(SIGCHLD==17 && CLD_EXITED==1,"normal event");
struct guarded {unsigned char left[64];siginfo_t info;unsigned char right[64];};
_Static_assert(sizeof(struct guarded)==256 && offsetof(struct guarded,info)==64 &&
    offsetof(struct guarded,right)==192,"fully allocated siginfo guards");
_Static_assert(offsetof(siginfo_t,si_signo)==0 && offsetof(siginfo_t,si_errno)==4 &&
    offsetof(siginfo_t,si_code)==8 && offsetof(siginfo_t,si_pid)==16 &&
    offsetof(siginfo_t,si_uid)==20 && offsetof(siginfo_t,si_status)==24,"siginfo fields");
static volatile sig_atomic_t interrupted;
static pid_t child_owned;
static int go_pipe[2]={-1,-1},ready_pipe[2]={-1,-1};
static uint64_t forks,children,attempts,returns,consumed,cleanup_waits,cleanup_kills;
static void signal_seen(int n){interrupted=n;}
static int write_all(int fd,const void *v,size_t size){
 const unsigned char *p=v;
 while(size){ssize_t n=write(fd,p,size);
  if(n<0 && errno==EINTR && !interrupted)continue;
  if(n<=0)return 0;
  p+=(size_t)n;size-=(size_t)n;
 }return 1;
}
static void close_fd(int *fd){if(*fd>=0){(void)close(*fd);*fd=-1;}}
static void close_pipes(void){
 close_fd(&go_pipe[0]);close_fd(&go_pipe[1]);
 close_fd(&ready_pipe[0]);close_fd(&ready_pipe[1]);
}
static int cleanup(void){
 alarm(0);close_pipes();if(child_owned<=0)return 1;
 int status=0,sent=0;
 for(unsigned i=0;i<40;i++){
  cleanup_waits++;pid_t r=waitpid(child_owned,&status,WNOHANG);
  if(r==child_owned || (r<0 && errno==ECHILD)){child_owned=0;return 1;}
  if(r<0 && errno!=EINTR)return 0;
  /* Only a still-owned, unreaped child can be signalled. No concurrent waiter exists. */
  if(r==0 && !sent){cleanup_kills++;sent=1;
   if(kill(child_owned,SIGKILL)<0 && errno!=ESRCH)return 0;}
  struct timespec t={0,50000000};
  while(nanosleep(&t,&t)<0 && errno==EINTR){}
 }return 0;
}
static _Noreturn void fail(const char *where){
 int saved=errno,clean=cleanup();
 uint64_t tail[10]={forks,children,attempts,returns,consumed,cleanup_waits,cleanup_kills,
  (uint64_t)child_owned,(uint64_t)saved,(uint64_t)clean};
 (void)write_all(1,"WIDFAIL1",8);(void)write_all(1,tail,sizeof(tail));
 dprintf(2,"WAITID_NORMAL FAIL %s errno=%d signal=%d cleanup=%d\n",where,saved,(int)interrupted,clean);
 _exit(1);
}
static void need(int yes,const char *where){if(!yes)fail(where);}
static void emit(const void *p,size_t n){if(!write_all(1,p,n))fail("record-write");}
static void read_ready(void){
 unsigned char b=0;ssize_t n;
 do{n=read(ready_pipe[0],&b,1);}while(n<0 && errno==EINTR && !interrupted);
 need(n==1 && b==0x52 && !interrupted,"owned-child-ready");close_fd(&ready_pipe[0]);
}
static void observe(uint64_t index,uint64_t stage,int which,pid_t child,int options){
 struct guarded region;unsigned char before[256];
 for(size_t i=0;i<sizeof(region);i++)
  ((unsigned char *)&region)[i]=(unsigned char)(0x5b+13*index+29*stage+7*i);
 memcpy(before,&region,256);pid_t target=which==P_ALL?0:child;
 need(!interrupted,"signal-before-entry");attempts++;
 uint64_t enter[8]={index,stage,(uint64_t)which,(uint64_t)target,
  (uint64_t)options,(uint64_t)child,(uint64_t)getpid(),attempts};
 emit("WIDTRY01",8);emit(enter,sizeof(enter));emit(before,256);
 errno=0;
 long ret=syscall(SYS_waitid,which,target,&region.info,options,(void *)0);
 int err=errno;returns++;
 uint64_t done[12]={index,stage,(uint64_t)ret,(uint64_t)err,
  (uint64_t)(int64_t)region.info.si_signo,(uint64_t)(int64_t)region.info.si_errno,
  (uint64_t)(int64_t)region.info.si_code,(uint64_t)(int64_t)region.info.si_pid,
  (uint64_t)region.info.si_uid,(uint64_t)(int64_t)region.info.si_status,returns,attempts};
 emit("WIDRET01",8);emit(done,sizeof(done));emit(&region,256);
 /* Preserve the complete returned bytes before any semantic assertion. */
 need(!memcmp(before,&region,64) &&
  !memcmp(before+192,((unsigned char *)&region)+192,64),"guards");
 need(!interrupted,"wait-interrupted");
 if(stage<2)need(ret==0 && err==0 && region.info.si_pid==0 &&
  region.info.si_signo==0 && region.info.si_code==0,"live-no-event");
 else if(stage<6)need(ret==0 && err==0 && region.info.si_pid==child &&
  region.info.si_signo==SIGCHLD && region.info.si_code==CLD_EXITED &&
  region.info.si_errno==0,"normal-event");
 else need(ret==-1 && err==ECHILD,"consumed-echild");
 if(stage==5){child_owned=0;consumed++;}
}
static void one(uint64_t index,int which,unsigned code,int nohang){
 need(child_owned==0 && !interrupted,"one-owned-child");
 need(pipe(go_pipe)==0 && pipe(ready_pipe)==0,"pipes");
 alarm(4);forks++;pid_t child=fork();need(child>=0,"fork");
 if(child==0){
  (void)signal(SIGTERM,SIG_DFL);(void)signal(SIGALRM,SIG_DFL);
  close_fd(&go_pipe[1]);close_fd(&ready_pipe[0]);
  unsigned char ready=0x52,b=0;ssize_t n;
  if(!write_all(ready_pipe[1],&ready,1))_exit(251);
  close_fd(&ready_pipe[1]);
  do{n=read(go_pipe[0],&b,1);}while(n<0 && errno==EINTR);
  close_fd(&go_pipe[0]);
  (void)syscall(SYS_exit,(n==1 && b==0x5a)?(long)code:252);
  _exit(253);
 }
 child_owned=child;children++;close_fd(&go_pipe[0]);close_fd(&ready_pipe[1]);read_ready();
 uint64_t head[7]={index,(uint64_t)which,code,(uint64_t)nohang,
  (uint64_t)getpid(),(uint64_t)child,1};
 emit("WIDCASE1",8);emit(head,sizeof(head));
 observe(index,0,which,child,WEXITED|WNOHANG);
 observe(index,1,which,child,WEXITED|WNOWAIT|WNOHANG);
 unsigned char go=0x5a;need(write_all(go_pipe[1],&go,1),"release-child");close_fd(&go_pipe[1]);
 observe(index,2,which,child,WEXITED|WNOWAIT);
 observe(index,3,which,child,WEXITED|WNOWAIT|WNOHANG);
 observe(index,4,which,child,WEXITED|WNOWAIT);
 observe(index,5,which,child,WEXITED|(nohang?WNOHANG:0));
 observe(index,6,which,child,WEXITED|WNOHANG);
 observe(index,7,which,child,WEXITED|WNOWAIT|WNOHANG);
 alarm(0);close_pipes();
}
int main(void){
 struct sigaction action;memset(&action,0,sizeof(action));sigemptyset(&action.sa_mask);
 action.sa_handler=signal_seen;
 need(sigaction(SIGALRM,&action,NULL)==0 && sigaction(SIGTERM,&action,NULL)==0,"deadline-signals");
 action.sa_handler=SIG_DFL;need(sigaction(SIGCHLD,&action,NULL)==0,"child-signal");
 action.sa_handler=SIG_IGN;need(sigaction(SIGPIPE,&action,NULL)==0,"output-signal");
 sigset_t mask;sigemptyset(&mask);sigaddset(&mask,SIGALRM);sigaddset(&mask,SIGTERM);sigaddset(&mask,SIGCHLD);
 need(sigprocmask(SIG_UNBLOCK,&mask,NULL)==0,"local-signal-mask");
 struct utsname uts;need(uname(&uts)==0,"uname");
 uint64_t head[12]={1,32,8,128,64,256,sizeof(uts),6,4,(uint64_t)getpid(),(uint64_t)getuid(),4};
 const uint64_t offsets[6]={0,4,8,16,20,24};
 emit("WIDN1001",8);emit(head,sizeof(head));emit(&uts,sizeof(uts));emit(offsets,sizeof(offsets));
 const unsigned codes[8]={0,1,2,63,127,128,254,255};uint64_t index=0;
 for(int which=0;which<=1;which++)
  for(unsigned c=0;c<8;c++)
   for(int nohang=0;nohang<=1;nohang++)one(index++,which,codes[c],nohang);
 need(index==32 && forks==32 && children==32 && attempts==256 && returns==256 &&
  consumed==32 && child_owned==0 && cleanup_waits==0 && cleanup_kills==0,"complete-counts");
 uint64_t tail[8]={forks,children,attempts,returns,consumed,cleanup_waits,cleanup_kills,(uint64_t)child_owned};
 emit("WIDEND01",8);emit(tail,sizeof(tail));
 dprintf(2,"WAITID_NORMAL COMPLETE children=32 waitid=256\n");return 0;
}
