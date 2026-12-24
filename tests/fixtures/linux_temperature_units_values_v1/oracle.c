// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include <limits.h>
_Static_assert(sizeof(long)==8,"LP64");
#include "round.inc"
#include "round_alias.inc"
#include "temperature.inc"
long original_value(unsigned op,long t,long offset) {
    switch(op) {
    case 0:return milli_kelvin_to_millicelsius(t);
    case 1:return millicelsius_to_milli_kelvin(t);
    case 2:return kelvin_to_millicelsius(t);
    case 3:return millicelsius_to_kelvin(t);
    case 4:return deci_kelvin_to_celsius(t);
    case 5:return celsius_to_deci_kelvin(t);
    case 6:return deci_kelvin_to_millicelsius_with_offset(t,offset);
    case 7:return deci_kelvin_to_millicelsius(t);
    case 8:return millicelsius_to_deci_kelvin(t);
    case 9:return kelvin_to_celsius(t);
    case 10:return celsius_to_kelvin(t);
    default:abort();
    }
}
#ifdef UB_CONTROL
int main(int argc,char **argv){
    if(argc!=4)return 2;
    volatile long r=original_value((unsigned)strtoul(argv[1],0,0),strtol(argv[2],0,0),strtol(argv[3],0,0));
    return r==0?0:3;
}
#endif
