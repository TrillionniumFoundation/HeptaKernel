"""Deterministic supplied-value frequency conversion cases."""
ENTRY="native_linux_clock_mult_shift_v1"
MASK=(1<<64)-1
U32=(1<<32)-1
FREQUENCIES=(0,1,2,3,1000,32768,1000000,19200000,24000000,100000000,1000000000,1<<31,U32-1,U32)
TARGETS=(0,1,2,3,1000,32768,1000000,1000000000,1<<31,U32)
RANGES=(0,1,2,3,10,60,600,3600,65535,1<<31,U32)
LENGTHS=(0,1,4,7,8,9,15,16,31,32,63,64)

def row(label,values,length=8,origin="frequency-grid"):
    return {"id":label,"entry":ENTRY,"args":(*values,bytearray((17+31*i)%256 for i in range(length))),
            "output_index":3,"origin":origin}

def selected_cases():
    rows=[]
    for i,source in enumerate(FREQUENCIES):
        for j,target in enumerate(TARGETS):
            for k,maxsec in enumerate(RANGES):
                rows.append(row("grid/%02d/%02d/%02d"%(i,j,k),(source,target,maxsec)))
    triples=((1,1,0),(2,1,1),(1,U32,0),(U32,U32,U32),(0,1,1),(19200000,1000000000,600),
             (32768,1000000000,600),(24000000,1000000000,3600),(1<<31,U32,65535),(U32,1,U32))
    for i,values in enumerate(triples):
        for axis in range(3):
            for j,high in enumerate((1<<32,1<<63,U32<<32)):
                changed=list(values);changed[axis]|=high
                rows.append(row("alias/%02d/%d/%d"%(i,axis,j),changed,origin="complete-raw-u64-alias"))
    for i,values in enumerate(((1,1,0),(0,1,1),(U32,U32,U32))):
        for length in LENGTHS:
            rows.append(row("shape/%d/%d"%(i,length),values,length,"whole-output-shape"))
    state=0x9E3779B97F4A7C15
    for index in range(512):
        values=[]
        for _ in range(3):
            state=(state*6364136223846793005+1442695040888963407)&MASK
            values.append(state)
        rows.append(row("deterministic/%04d"%index,values,origin="deterministic-full-word"))
    assert len({value["id"] for value in rows})==len(rows)
    return tuple(rows)
