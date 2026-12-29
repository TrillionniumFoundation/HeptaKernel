/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_OPTIONS_CONST_H
#define HEPTA_CMDLINE_OPTIONS_CONST_H
/* Kernel integer-literal spelling only; no arithmetic implementation. */
#define __AC(X, Y) (X##Y)
#define _AC(X, Y) __AC(X, Y)
#define _UL(X) _AC(X, UL)
#define _ULL(X) _AC(X, ULL)
#endif
