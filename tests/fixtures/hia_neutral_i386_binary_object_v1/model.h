// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
static u32 model(u32 x,u32 y) {
 unsigned k=y&31U;
#if MODE==0
 return x+y;
#elif MODE==1
 return x-y;
#elif MODE==2
 return x^y;
#elif MODE==3
 return x&y;
#elif MODE==4
 return x|y;
#elif MODE==5
 return x*y;
#elif MODE==6
 return x<<k;
#elif MODE==7
 return x>>k;
#elif MODE==8
 return (x<<k)|(x>>((32U-k)&31U));
#elif MODE==9
 return (x>>k)|(x<<((32U-k)&31U));
#elif MODE==10
 return x<y;
#elif MODE==11
 return x==y;
#elif MODE==12
 return x>y;
#else
#error invalid MODE
#endif
}
