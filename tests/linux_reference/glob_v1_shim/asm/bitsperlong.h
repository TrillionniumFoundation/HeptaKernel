/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEPTA_GLOB_BITS_PER_LONG_H
#define HEPTA_GLOB_BITS_PER_LONG_H
#define __BITS_PER_LONG 64
_Static_assert(__CHAR_BIT__ == 8 && sizeof(unsigned long) == 8,
               "This fixture requires LP64 with 8-bit bytes");
#endif
