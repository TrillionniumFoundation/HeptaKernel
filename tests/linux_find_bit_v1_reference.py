"""Independent simple per-bit oracle for checked borrowed bitmap slices."""
SPECS={"native_linux_find_next_"+stem+"_v1":(n,op) for stem,n,op in (("bit",1,"set"),("zero_bit",1,"zero"),("and_bit",2,"and"),("andnot_bit",2,"andnot"),("or_bit",2,"or"))}
EXPORTS=tuple(SPECS);EINVAL=(1<<64)-22
def evaluate(entry,*args):
    count,op=SPECS[entry]; assert len(args)==count+2
    roots=args[:count];size,offset=args[-2:]
    assert all(type(x) is int and 0<=x<1<<64 for x in (size,offset))
    if size>4096:return EINVAL
    if offset>=size:return size
    need=((size+63)//64)*8
    if any(len(x)<need for x in roots):return EINVAL
    for i in range(offset,size):
        first=bool(roots[0][i//8]&(1<<(i%8)));second=bool(roots[1][i//8]&(1<<(i%8))) if count==2 else False
        if {"set":first,"zero":not first,"and":first and second,"andnot":first and not second,"or":first or second}[op]:return i
    return size
