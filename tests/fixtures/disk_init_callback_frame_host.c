/* SPDX-License-Identifier: GPL-2.0-only */
/* Only the privileged bridge is replaced in the host frame test. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

uint64_t frame_trace[7];
uint64_t frame_values[3];
uint32_t frame_status;

uint32_t native_disk_init_usercopy_frame(unsigned char *packet, size_t packet_len,
                                        unsigned char *user, size_t user_len,
                                        unsigned char *context, size_t context_len)
{
    frame_trace[0]++;
    frame_trace[1] = (uintptr_t)packet;
    frame_trace[2] = packet_len;
    frame_trace[3] = (uintptr_t)user;
    frame_trace[4] = user_len;
    frame_trace[5] = (uintptr_t)context;
    frame_trace[6] = context_len;
    if (packet_len != 160 || user_len != 4096 || context_len != 122880)
        return UINT32_MAX;
    memcpy(packet + 112, frame_values, 8);
    memcpy(context + 79280 + 8, frame_values + 1, 16);
    packet[159] ^= 1;
    user[0] ^= 2;
    user[4095] ^= 4;
    context[0] ^= 8;
    context[122879] ^= 16;
    return frame_status;
}

#ifdef CALLBACK_OBSERVE_STUB
uint64_t observer_call[7];
uint64_t observer_status;

uint64_t native_disk_init_callback_observe(unsigned char *runtime, size_t runtime_len,
                                          unsigned char *slot, size_t slot_len,
                                          uint64_t frame, uint64_t callback_rsp)
{
    observer_call[0]++;
    observer_call[1] = (uintptr_t)runtime;
    observer_call[2] = runtime_len;
    observer_call[3] = (uintptr_t)slot;
    observer_call[4] = slot_len;
    observer_call[5] = frame;
    observer_call[6] = callback_rsp;
    return observer_status;
}
#endif
