"""Independent Python word semantics; not the HIA binary-search algorithm."""
U64_MASK=(1<<64)-1
EINVAL=(-22)&U64_MASK
EXPORTS=("native_linux_fls32_v1","native_linux_fls64_v1","native_linux_ffs32_v1",
         "native_linux_fls64_nonzero_v1","native_linux_ffs64_nonzero_v1")

def evaluate(entry,value):
    if type(value) is not int or not 0<=value<=U64_MASK:
        raise ValueError("u64 carrier")
    if entry==EXPORTS[0]:return (value&0xffffffff).bit_length()
    if entry==EXPORTS[1]:return value.bit_length()
    if entry==EXPORTS[2]:
        word=value&0xffffffff
        return (word&-word).bit_length()
    if entry==EXPORTS[3]:return value.bit_length()-1 if value else EINVAL
    if entry==EXPORTS[4]:return (value&-value).bit_length()-1 if value else EINVAL
    raise ValueError("unknown export")
