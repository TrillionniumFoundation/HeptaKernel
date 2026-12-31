/* SPDX-License-Identifier: GPL-2.0-only */
/* Host types, alignment and the selected generic configuration; no CRC logic. */
#ifndef HEPTAKERNEL_CRC32_HOST_TYPES_H
#define HEPTAKERNEL_CRC32_HOST_TYPES_H
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
#define __maybe_unused __attribute__((unused))
#define ____cacheline_aligned __attribute__((aligned(64)))
#define BIT(index) (1UL << (index))
#define IS_ENABLED(option) 0
#endif
