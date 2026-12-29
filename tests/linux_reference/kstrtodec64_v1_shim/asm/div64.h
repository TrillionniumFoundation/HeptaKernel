/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_ASM_DIV64_H
#define HEPTAKERNEL_DEC64_ASM_DIV64_H
/* Support for unexpanded macros in the unchanged math declaration header. */
#define do_div(n,base) ({ unsigned int _base=(base); unsigned int _rem=(n)%_base; (n)/=_base; _rem; })
#endif
