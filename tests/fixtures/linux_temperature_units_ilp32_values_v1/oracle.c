/* SPDX-License-Identifier: GPL-2.0-only */
_Static_assert(sizeof(long)==4 && sizeof(void*)==4,"true ILP32");
#include "../linux_temperature_units_values_v1/round.inc"
#include "../linux_temperature_units_values_v1/round_alias.inc"
#include "../linux_temperature_units_values_v1/temperature.inc"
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
    default:return 0;
    }
}

struct row {unsigned op;long t,o,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
void _start(void){
    unsigned status=0;
    for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        long want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(original_value(rows[i].op,rows[i].t,rows[i].o)!=want){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
