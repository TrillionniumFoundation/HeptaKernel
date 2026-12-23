"""Frozen deterministic cases for the draft supplied-value limits module."""
from linux_clocksource_limits_v1_reference import ADJUST, RAW_DELTA, MAX_NSECS, MASK64, MASK32
def row(name, entry, args, origin):
    return {"id":name, "entry":entry, "args":args, "origin":origin,
            "output_index":4 if entry == MAX_NSECS else None}
def selected_cases():
    rows = []
    mults = (0,1,2,100,(1<<31)-1,1<<31,MASK32-1,MASK32)
    shifts = (0,1,31,32,62,63,64,MASK32)
    adjs = (0,1,2,11,(1<<31)-1,1<<31,MASK32-1,MASK32)
    masks = (0,1,7,MASK32,(1<<63)-1,1<<63,MASK64-1,MASK64)
    counter = 0
    for mult in mults:
        for shift in shifts:
            for adj in adjs:
                for mask in masks:
                    rows.append(row("limits-grid-"+str(counter), MAX_NSECS,
                        [mult,shift,adj,mask,bytes([0xa5])*16], "boundary-cross-product"))
                    counter += 1
    alias = (0,1<<32,1<<63,MASK64 & ~MASK32)
    for index, high in enumerate(alias):
        for low in (0,1,63,64,MASK32):
            rows.append(row("adjust-alias-"+str(index)+"-"+str(low), ADJUST, [high|low], "u32-alias"))
            rows.append(row("limits-alias-"+str(index)+"-"+str(low), MAX_NSECS,
                [high|100,high|low,high|11,MASK64,bytes(range(16))], "u32-alias"))
    for mask in range(17):
        rows.append(row("raw-small-"+str(mask), RAW_DELTA, [mask], "separate-floor-boundary"))
    for bit in range(64):
        for delta in (-1,0,1):
            mask = ((1<<bit)+delta) & MASK64
            rows.append(row("raw-bit-"+str(bit)+"-"+str(delta), RAW_DELTA,[mask],"bit-boundary"))
    for mult in (0,1,9,10,11,99,100,101,1000,MASK32-1,MASK32,1<<32,MASK64):
        rows.append(row("adjust-literal-"+str(mult), ADJUST,[mult],"adjustment-boundary"))
    for index, length in enumerate((0,1,7,8,15,16,17,31,32,64)):
        for mult, shift, adj in ((100,1,11),(0,0,0),(1,64,0),(MASK32,1,1)):
            rows.append(row("shape-"+str(index)+"-"+str(mult)+"-"+str(shift), MAX_NSECS,
                [mult,shift,adj,MASK64,bytes((x*37+17)&255 for x in range(length))],"shape-cross-product"))
    state = 0xd1b54a32d192ed03
    for index in range(512):
        values=[]
        for _ in range(4):
            state=(state*6364136223846793005+1442695040888963407)&MASK64
            values.append(state)
        mult, shift, adj, mask = values
        shift = ((shift & ~MASK32) | (shift % 70))
        rows.append(row("deterministic-"+str(index), MAX_NSECS,
            [mult,shift,adj,mask,bytes([index&255])*16],"deterministic-wide"))
    return tuple(rows)
