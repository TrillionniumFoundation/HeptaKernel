// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stddef.h>
#define BASE UINT64_C(0x8000000000000000)
uint64_t neutral_select(const unsigned char *rows, size_t n) {
    if(n==0)return BASE+3;
    if(n>16)return BASE+1;
    unsigned g=0;size_t first_g=n, first_w=n;
    for(size_t i=0;i<n;i++){
        if(rows[i]==1){if(g==0)first_g=i;g++;}
        else if(rows[i]==2){if(first_w==n)first_w=i;}
        else return BASE+1;
    }
    if(g>1)return BASE+2;
    return g?first_g:first_w;
}
