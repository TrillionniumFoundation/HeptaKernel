/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_UUID_GUID_STRING_H
#define HEPTAKERNEL_UUID_GUID_STRING_H
#include <linux/types.h>
/* Declarations for uncalled static-inline helpers in the unchanged uuid.h. */
void *memcpy(void *destination,const void *source,size_t length);
int memcmp(const void *left,const void *right,size_t length);
#endif
