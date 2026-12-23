"""Deterministic full-word stimuli and the shared scalar-observer interface."""
import linux_ktime_scalars_v1_reference as reference

def selected_words():
    m = reference.MODULUS
    s = 1 << 63
    words = {0, 1, 2, m - 1, m - 2, s - 1, s, s + 1,
             0x5555555555555555, 0xAAAAAAAAAAAAAAAA,
             0x0101010101010101, 0xFEFEFEFEFEFEFEFE}
    for bit in range(64):
        for delta in (-1, 0, 1):
            words.add(((1 << bit) + delta) % m)
    for factor in (1000, 1000000):
        for target in (m, s, m - 1, s - 1):
            threshold = target // factor
            for delta in (-2, -1, 0, 1, 2):
                words.add((threshold + delta) % m)
        words.update((factor - 1, factor, factor + 1, m - factor))
    return tuple(sorted(words))

def selected_pairs():
    words = selected_words()
    anchors = (0, 1, (1 << 63) - 1, 1 << 63, reference.MASK)
    pairs = {(a, b) for a in words for b in anchors}
    pairs.update((b, a) for a in words for b in anchors)
    for value in words:
        pairs.add((value, value))
        pairs.add((value, reference.MASK - value))
    return tuple(sorted(pairs))

def selected_cases():
    result = []
    for entry in reference.EXPORTS:
        arguments = ((word,) for word in selected_words()) if reference.ARITY[entry] == 1 else selected_pairs()
        for args in arguments:
            result.append({"id": entry + ":" + ":".join("%016x" % x for x in args),
                           "entry": entry, "args": list(args), "output_index": None})
    return result

def expected(case):
    if type(case) is not dict or set(case) != {"id", "entry", "args", "output_index"}:
        raise ValueError("exact scalar case fields")
    entry, args = case["entry"], case["args"]
    if type(entry) is not str or entry not in reference.EXPORTS or type(args) is not list:
        raise ValueError("exact export and argument list")
    if len(args) != reference.ARITY[entry] or case["output_index"] is not None:
        raise ValueError("scalar-only argument/result shape")
    for value in args:
        reference.raw_word(value)
    if case["id"] != entry + ":" + ":".join("%016x" % x for x in args):
        raise ValueError("case id must preserve every word")
    return reference.oracle(entry, args), list(args)
