/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_MINMAX_H
#define HEPTAKERNEL_DEC64_MINMAX_H
#define min(a,b) ({ typeof(a) _a=(a); typeof(b) _b=(b); _a<_b?_a:_b; })
#endif
