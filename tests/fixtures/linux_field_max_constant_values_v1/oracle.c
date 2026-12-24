/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stdlib.h>
#include "compiletime_error.inc"
#include "noreturn.inc"
#include "compiletime.inc"
#include "build_pow2.inc"
#include "build_assert.inc"
#include "field_check.inc"
#include "field_max.inc"
#ifndef CONTROL
#include "literal_cases.inc"
#else
uint64_t test(uint64_t variable){(void)variable;return CONTROL;}
#endif
