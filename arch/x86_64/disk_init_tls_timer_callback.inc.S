/* Versioned IRQ callback adapter. Original RDI/RSI remain untouched.
 * The original IRQ terminal already captured 160 bytes and performed SWAPGS.
 * No owner state is inferred here; the complete new HIA provider validates it.
 */
.globl native_disk_init_tls_irq_callback
.type native_disk_init_tls_irq_callback,@function
native_disk_init_tls_irq_callback:
    subq $8,%rsp
tls_irq_context_site:
    leaq system_context(%rip),%rdx
tls_irq_provider_call_site:
    call native_disk_init_tls_timer_irq
tls_irq_provider_call_return:
    addq $8,%rsp
    ret
tls_irq_adapter_end:
.size native_disk_init_tls_irq_callback,.-native_disk_init_tls_irq_callback
