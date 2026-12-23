"""Boundary and sign-partition cases with complete raw-word identifiers."""
import linux_ktime_add_safe_v1_reference as reference

def selected_words():
    m, h = reference.MODULUS, reference.SIGN
    words = {0, 1, 2, 3, h-3, h-2, h-1, h, h+1, h+2, m-3, m-2, m-1,
             0x5555555555555555, 0xAAAAAAAAAAAAAAAA}
    for bit in range(64):
        words.update(((1 << bit) + delta) % m for delta in (-2, -1, 0, 1, 2))
    return tuple(sorted(words))

def selected_pairs():
    m, h = reference.MODULUS, reference.SIGN
    words = selected_words()
    anchors = (0, 1, 2, h-2, h-1, h, h+1, m-2, m-1)
    pairs = {(a,b) for a in words for b in anchors}
    pairs.update((b,a) for a in words for b in anchors)
    for a in words:
        pairs.add((a,a))
        for boundary in (h,m):
            for delta in (-2,-1,0,1,2):
                b=(boundary-a+delta) % m
                pairs.update(((a,b),(b,a)))
    return tuple(sorted(pairs))

def selected_cases():
    entry=reference.EXPORTS[0]
    return [{"id":entry+":%016x:%016x"%(a,b),"entry":entry,"args":[a,b],"output_index":None}
            for a,b in selected_pairs()]

def expected(case):
    if type(case) is not dict or set(case)!={"id","entry","args","output_index"}:
        raise ValueError("exact case fields")
    if type(case["entry"]) is not str or case["entry"] not in reference.EXPORTS or type(case["args"]) is not list or len(case["args"])!=2 or case["output_index"] is not None:
        raise ValueError("exact scalar case shape")
    a,b=(reference.raw_word(value) for value in case["args"])
    if type(case["id"]) is not str or case["id"]!=case["entry"]+":%016x:%016x"%(a,b):
        raise ValueError("complete word identity")
    return reference.oracle(case["entry"],[a,b]),list(case["args"])
