"""Frozen scalar bit-scan boundary and spread vectors."""
import random
from linux_bit_scan_v1_reference import EXPORTS, evaluate, U64_MASK

def selected_cases():
    values={0,1,2,3,U64_MASK,U64_MASK-1,0xffffffff,1<<32,0xffffffff00000000,
            1<<63,(1<<63)-1,0xaaaaaaaaaaaaaaaa,0x5555555555555555}
    for bit in range(64):
        word=1<<bit
        values.update((word,word-1,word+1))
        for other in (0,1,17,31,32,47,63):
            values.add(word|(1<<other))
    rng=random.Random(0x4249545343414e)
    values.update(rng.getrandbits(64) for _ in range(1024))
    # An exhaustive 16-bit subdomain plus high-half camouflage for the 32-bit ABI
    # can be exercised separately; this fixed native qualification is bounded.
    values.update(range(256))
    values.update((0x9abcdeff<<32)|x for x in range(256))
    for entry in EXPORTS:
        for index,value in enumerate(sorted(values)):
            yield {"id":f"{entry}-{index:04d}","entry":entry,"args":(value,),"output_index":None}

def expected(case):
    return evaluate(case["entry"],case["args"][0]),case["args"]
