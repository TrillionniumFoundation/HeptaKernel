/* SPDX-License-Identifier: GPL-2.0-only */
/* Valid SysV u32 return: only EAX is significant to the caller. */
.text
.global native_disk_init_descriptor_tables
.type native_disk_init_descriptor_tables,@function
native_disk_init_descriptor_tables:
    subq $8,%rsp
    call descriptor_provider_observer
    addq $8,%rsp
    movabsq $0xa5a5a5a500000000,%rdx
    orq %rdx,%rax
    ret
.size native_disk_init_descriptor_tables,.-native_disk_init_descriptor_tables
.section .note.GNU-stack,"",@progbits
