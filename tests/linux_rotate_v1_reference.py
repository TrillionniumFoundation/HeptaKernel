"""Independent bit-position permutation reference."""
EXPORTS=tuple(f"native_linux_{direction}{width}_v1" for width in (8,16,32,64) for direction in ("rol","ror"))
WIDTHS={f"native_linux_{direction}{width}_v1":(width,1 if direction=="rol" else -1) for width in (8,16,32,64) for direction in ("rol","ror")}
def evaluate(entry,word,shift):
    if any(type(x) is not int or x<0 or x>=1<<64 for x in (word,shift)):
        raise ValueError("u64 carrier")
    if entry not in WIDTHS:raise ValueError("unknown export")
    width,direction=WIDTHS[entry];steps=(shift&0xffffffff)*direction
    result=0
    for bit in range(width):
        if word&(1<<bit):result|=1<<((bit+steps)%width)
    return result
