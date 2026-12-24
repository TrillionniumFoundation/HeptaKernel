"""Cross-word, tail, shape, no-read and seeded random cases."""
import random
from linux_find_bit_v1_reference import SPECS,evaluate
def selected_cases():
    for entry,(n,_) in SPECS.items():
        samples=set()
        for size in (0,1,7,8,9,31,32,63,64,65,127,128,129,191,192,193,255,256,257,511,512,513,4095,4096):
            required=((size+63)//64)*8
            offsets={0,size,max(0,size-1),size+1,(1<<64)-1,1,63,64,65,127,128,129}
            for offset in offsets:
                for fill1,fill2 in ((0,0),(255,255),(0,255),(255,0),(85,170),(170,85)):
                    roots=(bytes([fill1])*required,bytes([fill2])*required)[:n]
                    samples.add((*roots,size,offset))
            # Poison all tail bits, and ensure one bit on either side of each word boundary.
            for b in {0,1,7,8,63,64,65,127,128,129,max(0,size-1),size}:
                tail=bytearray(required)
                if b<required*8:tail[b//8]|=1<<(b%8)
                for offset in {max(0,b-1),b,b+1}:
                    samples.add((*((bytes(tail),b"\xff"*required)[:n]),size,offset))
            if required:
                for j in range(n):
                    roots=[b"\xff"*required]*n;roots[j]=roots[j][:-1]
                    samples.add((*roots,size,0))
                    samples.add((*roots,size,size))
        for size in (0,1,64,65,4097,(1<<64)-1):
            samples.add((*([b""]*n),size,0));samples.add((*([b""]*n),size,size))
        rng=random.Random(0x46494e44424954+n)
        for _ in range(512):
            size=rng.randrange(0,4097);required=((size+63)//64)*8
            roots=tuple(rng.randbytes(required+rng.randrange(3)) for _ in range(n))
            samples.add((*roots,size,rng.randrange(0,size+2)))
        for i,args in enumerate(sorted(samples)):
            yield {"id":f"{entry}-{i:05d}","entry":entry,"args":args,"output_index":None}
def expected(case):return evaluate(case["entry"],*case["args"]),case["args"]
