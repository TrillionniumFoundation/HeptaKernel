// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
#include <stdarg.h>
pair native_hia_neutral_sysv_variadic_v1(uint64_t n,...){
 pair r={0,0};if(n>8){r.status=1;return r;}
 va_list ap;va_start(ap,n);for(uint64_t i=0;i<n;i++)r.sum+=va_arg(ap,uint64_t);va_end(ap);return r;
}
