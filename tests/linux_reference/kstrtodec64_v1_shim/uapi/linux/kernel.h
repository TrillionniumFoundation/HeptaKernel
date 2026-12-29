/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_UAPI_KERNEL_H
#define HEPTAKERNEL_DEC64_UAPI_KERNEL_H
#define __KERNEL_DIV_ROUND_UP(n,d) (((n)+(d)-1)/(d))
#define __KERNEL_DIV_ROUND_CLOSEST(x,d) (((x)+(d)/2)/(d))
#endif
