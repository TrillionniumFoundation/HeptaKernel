/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_MULADD_MATH_H
#define HEPTAKERNEL_MULADD_MATH_H
#include <linux/types.h>
#include <linux/compiler.h>
/* Parsed by an unused signed inline header helper; no signed API is invoked. */
#define abs(value) ({ __auto_type heptakernel_abs_value=(value); heptakernel_abs_value<0 ? -heptakernel_abs_value : heptakernel_abs_value; })
#endif
