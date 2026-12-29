/* Ordinary supplied numeric values and caller-owned byte arrays only. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#define ROWS 4096
#define GROUPS 6
#define CASES 10
typedef uint64_t (*uni_fn)(void*,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*ch_fn)(const void*,uint64_t,void*,uint64_t,uint64_t);
typedef uint64_t (*case_fn)(uint64_t);
typedef uint64_t (*cmp_fn)(const void*,uint64_t,const void*,uint64_t,uint64_t);
typedef uint64_t (*null_fn)(void);
typedef uint64_t (*err_fn)(uint64_t,void*,uint64_t);
struct functions {uni_fn uni;ch_fn ch;case_fn low,high;cmp_fn cmp;null_fn z;err_fn err;};
struct input { uint64_t code,bound,raw_case,count,err,errcap; unsigned char byte,a[8],b[8];};
struct output {uint64_t status[6]; unsigned char uni[4],ch[4],err[32];};
static const char *tags[CASES]={"cp737","cp775","cp852","cp855","cp857","cp860","cp874","iso8859_6","cp1255","errname"};
static struct input inputs[ROWS];
static uint64_t rng=UINT64_C(0x7461626c656e6c73);
static uint64_t next(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng;}
static void init(void){
 for(unsigned i=0;i<ROWS;i++){
  struct input *p=&inputs[i];uint64_t x=next();p->byte=(unsigned char)i;
  switch(i%4){case 0:p->code=i&127;break;case 1:p->code=x&65535;break;case 2:p->code=0x400+(i&255);break;default:p->code=0x2500+(i&255);break;}
  if(i%7==0)p->code|=(next()&UINT64_C(0xffffffffffff0000));
  switch(i%17){case 0:p->bound=0;break;case 1:p->bound=UINT64_MAX;break;case 2:p->bound=UINT64_C(0x100000001);break;default:p->bound=1;break;}
  p->raw_case=(next()&~UINT64_C(255))|p->byte;p->count=i%9;
  for(unsigned j=0;j<8;j++)p->a[j]=(unsigned char)next(),p->b[j]=p->a[j];
  if(i&1)p->b[(i>>1)%8]^=(unsigned char)(1+(i&127));
  switch(i%4){case 0:p->err=1+(i%149);break;case 1:p->err=(uint64_t)-(int64_t)(1+(i%149));break;case 2:p->err=512+(i%20);break;default:p->err=next();break;}
  if(i%11==0)p->err=(next()&UINT64_C(0xffffffff00000000))|(p->err&UINT64_C(0xffffffff));
  p->errcap=i%13==0?0:i%13==1?4:32;
 }
}
static void *sym(void *h,const char *tag,const char *kind){
 char n[128];if(!strcmp(tag,"errname"))snprintf(n,sizeof(n),"native_linux_errname_v1");
 else snprintf(n,sizeof(n),"native_linux_nls_%s_%s_v1",tag,kind);
 dlerror();void *p=dlsym(h,n);const char *err=dlerror();if(err||!p){fprintf(stderr,"%s %s\n",n,err?err:"null");exit(3);}return p;
}
static void load(void *h,struct functions *f,unsigned n){
 const char *tag=tags[n];if(n==CASES-1){f->err=(err_fn)sym(h,tag,"");return;}
 f->uni=(uni_fn)sym(h,tag,"uni2char");f->ch=(ch_fn)sym(h,tag,"char2uni");
 f->low=(case_fn)sym(h,tag,"tolower");f->high=(case_fn)sym(h,tag,"toupper");
 f->cmp=(cmp_fn)sym(h,tag,"strnicmp");f->z=(null_fn)sym(h,tag,"nullsize");
}
static void eval(const struct functions *f,unsigned n,const struct input *p,struct output *o){
 memset(o,0,sizeof(*o));memset(o->uni,0x91,4);memset(o->ch,0x91,4);memset(o->err,0x91,32);
 if(n==CASES-1){o->status[0]=f->err(p->err,o->err,p->errcap);return;}
 o->status[0]=f->uni(o->uni,4,p->code,p->bound);
 o->status[1]=f->ch(&p->byte,1,o->ch,4,p->bound);
 o->status[2]=f->low(p->raw_case);o->status[3]=f->high(p->raw_case);
 o->status[4]=f->cmp(p->a,8,p->b,8,p->count);o->status[5]=f->z();
}
static uint64_t hash_bytes(uint64_t h,const void *p0,size_t n){
 const unsigned char *p=p0;for(size_t i=0;i<n;i++){h^=p[i];h*=UINT64_C(1099511628211);}return h;
}
static uint64_t digest(uint64_t h,const struct output *o){
 /* Include every return and every output byte, including untouched sentinels. */
 h=hash_bytes(h,o->status,sizeof(o->status));
 h=hash_bytes(h,o->uni,sizeof(o->uni));h=hash_bytes(h,o->ch,sizeof(o->ch));h=hash_bytes(h,o->err,sizeof(o->err));return h;
}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))exit(9);return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static uint64_t timed(const struct functions *f,unsigned tag,uint64_t *elapsed){
 uint64_t h=UINT64_C(14695981039346656037);struct output o;
 uint64_t start=now();for(unsigned i=0;i<ROWS;i++){eval(f,tag,&inputs[i],&o);h=digest(h,&o);}*elapsed=now()-start;return h;
}
int main(int argc,char **argv){
 if(argc!=4)return 2;int mode=atoi(argv[3]);if(mode<0||mode>1)return 2;
 void *h[2]={dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),dlopen(argv[2],RTLD_NOW|RTLD_LOCAL)};if(!h[0]||!h[1])return 3;
 struct functions fs[2][CASES]={0};for(unsigned n=0;n<CASES;n++)for(unsigned side=0;side<2;side++)load(h[side],&fs[side][n],n);
 init();printf("input,%u,%u,%016llx\n",ROWS,GROUPS,(unsigned long long)hash_bytes(UINT64_C(14695981039346656037),inputs,sizeof(inputs)));
 for(unsigned k=0;k<CASES;k++){unsigned n=mode?CASES-1-k:k;uint64_t check=UINT64_C(14695981039346656037);
  /* Exact untimed per-row old/new comparison before every measured profile. */
  for(unsigned i=0;i<ROWS;i++){struct output a,b;eval(&fs[0][n],n,&inputs[i],&a);eval(&fs[1][n],n,&inputs[i],&b);
   if(memcmp(&a,&b,sizeof(a))){fprintf(stderr,"row mismatch %s %u\n",tags[n],i);return 4;}check=digest(check,&a);}
  printf("verify,%s,%u,%016llx\n",tags[n],ROWS,(unsigned long long)check);
  uint64_t dt;for(unsigned i=0;i<2;i++)if(timed(&fs[mode^i][n],n,&dt)!=check)return 5;
  for(unsigned g=0;g<GROUPS;g++)for(unsigned j=0;j<4;j++){unsigned side=((j==1||j==2)?1:0)^mode;uint64_t ns,d=timed(&fs[side][n],n,&ns);if(d!=check||!ns)return 6;
   printf("sample,%s,%u,%u,%u,%llu,%u,%016llx\n",tags[n],g,j,side,(unsigned long long)ns,ROWS*(n==CASES-1?1:6),(unsigned long long)d);}
 }
 dlclose(h[1]);dlclose(h[0]);return 0;
}
