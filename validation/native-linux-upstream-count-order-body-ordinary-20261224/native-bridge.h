/* Two exact typed ordinary count-order numerical calls, no bitmap. */
extern uint64_t native_linux_count_order32_value_v1(uint64_t);
extern uint64_t native_linux_count_order64_value_v1(uint64_t);
static unsigned native_calls;
static int get_count_order(unsigned int count){
    native_calls++;
    uint64_t v=native_linux_count_order32_value_v1(count);
    return v==UINT64_MAX?-1:(int)v;
}
static int get_count_order_long(unsigned long count){
    native_calls++;
#ifdef PROFILE32
    uint64_t v=native_linux_count_order32_value_v1(count);
#else
    uint64_t v=native_linux_count_order64_value_v1(count);
#endif
    return v==UINT64_MAX?-1:(int)v;
}
