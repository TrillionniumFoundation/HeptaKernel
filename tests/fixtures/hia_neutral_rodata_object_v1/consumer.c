// SPDX-License-Identifier: GPL-2.0-only
/* Neutral immutable data readback, not a Linux/kernel symbol. */
#include <stdint.h>
#include <stddef.h>
extern const unsigned char __ordinary_rodata[256];
extern const unsigned char expected_begin[],expected_end[];
__asm__(".section .rodata\n.global expected_begin\n.global expected_end\nexpected_begin:\n.incbin \"expected.bin\"\nexpected_end:\n.previous\n");
int main(void)
{
 if(expected_end-expected_begin!=256)return 3;
 uint64_t s=0,t=0;
 for(unsigned i=0;i<256;i++){
  unsigned char a=__ordinary_rodata[i],b=expected_begin[i];
  if(a!=b)return 2;
  s=s*UINT64_C(1099511628211)^a;t=t*UINT64_C(1099511628211)^b;
 }
 return s==t?0:4;
}
