"""Independent wide-integer contract for Linux clocks_calc_mult_shift."""
MASK=(1<<64)-1
U32=(1<<32)-1
EINVAL=(1<<64)-22
EXPORTS=("native_linux_clock_mult_shift_v1",)

def pair(from_,to,maxsec):
    if not (0<from_<=U32 and 0<=to<=U32 and 0<=maxsec<=U32):
        raise ValueError("normalized defined Linux input")
    accuracy=32-((maxsec*from_)//(1<<32)).bit_length()
    candidates=[(shift,((to*(1<<shift))+(from_//2))//from_) for shift in range(32,0,-1)]
    for shift,quotient in candidates:
        if quotient < (1<<accuracy):
            return quotient & U32,shift
    return candidates[-1][1] & U32,0

def expected(case):
    if case.get("entry")!=EXPORTS[0] or case.get("output_index")!=3:
        raise ValueError("entry/output contract")
    args=case.get("args")
    if not isinstance(args,(tuple,list)) or len(args)!=4:
        raise ValueError("argument count")
    if any(type(value) is not int or not 0<=value<=MASK for value in args[:3]):
        raise ValueError("raw u64 word")
    if type(args[3]) not in (bytes,bytearray,memoryview):
        raise ValueError("byte output")
    view=memoryview(args[3])
    if view.ndim!=1 or view.format!="B" or not view.c_contiguous:
        raise ValueError("contiguous bytes")
    output=bytearray(view)
    values=tuple(args[:3])
    source,target,maxsec=(x&U32 for x in values)
    if len(output)!=8 or source==0:
        return EINVAL,(*values,output)
    mult,shift=pair(source,target,maxsec)
    output[:]=mult.to_bytes(4,"little")+shift.to_bytes(4,"little")
    return 0,(*values,output)
