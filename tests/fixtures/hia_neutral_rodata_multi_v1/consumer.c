// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
extern const unsigned char __ordinary_data_a[17],__ordinary_data_b[17],__ordinary_data_c[256],__ordinary_data_d[256];
extern const unsigned char expected_start[],expected_end[];
__asm__(".section .rodata\n.global expected_start\n.global expected_end\nexpected_start:\n.incbin \"expected.bin\"\nexpected_end:\n.previous\n");
int main(void){
 const volatile unsigned char *p[]={__ordinary_data_a,__ordinary_data_b,__ordinary_data_c,__ordinary_data_d};
 const unsigned sizes[]={17,17,256,256};unsigned pos=0;
 if(expected_end-expected_start!=546)return 3;
 for(unsigned a=0;a<4;a++)for(unsigned i=0;i<sizes[a];i++)if(p[a][i]!=expected_start[pos++])return 2;
 return pos==546?0:3;
}
