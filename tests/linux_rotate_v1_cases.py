import random
from linux_rotate_v1_reference import WIDTHS,evaluate
def selected_cases():
    mask=(1<<64)-1
    for entry,(width,_) in WIDTHS.items():
        pairs=set()
        edge_words={0,1,mask,(1<<width)-1,1<<(width-1),0xaaaaaaaaaaaaaaaa,0x5555555555555555,0xfedcba9876543210}
        edge_shifts=set(range(2*width+1))|{0xffffffff,1<<32,(1<<32)+1,mask,1<<63}
        pairs.update((w,s) for w in edge_words for s in edge_shifts)
        pairs.update((1<<b,s) for b in range(width) for s in range(width))
        rng=random.Random(0x524f54415445+width)
        pairs.update((rng.getrandbits(64),rng.getrandbits(64)) for _ in range(1024))
        for i,(word,shift) in enumerate(sorted(pairs)):
            yield {"id":f"{entry}-{i:05d}","entry":entry,"args":(word,shift),"output_index":None}
def expected(case):
    return evaluate(case["entry"],*case["args"]),case["args"]
