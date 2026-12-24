"""Deterministic prefix corpus; literal outcomes do not depend on the HIA or oracle."""
MASK = (1 << 64) - 1
EINVAL = (-22) & MASK
EXPORT = "native_linux_kstrtobool_v1"
LITERALS = (
    ("empty", bytes.fromhex(""), EINVAL, None),
    ("true-e", bytes.fromhex("65"), 0, 1),
    ("true-E", bytes.fromhex("45"), 0, 1),
    ("true-y", bytes.fromhex("79"), 0, 1),
    ("true-Y", bytes.fromhex("59"), 0, 1),
    ("true-t", bytes.fromhex("74"), 0, 1),
    ("true-T", bytes.fromhex("54"), 0, 1),
    ("true-1", bytes.fromhex("31"), 0, 1),
    ("false-d", bytes.fromhex("64"), 0, 0),
    ("false-D", bytes.fromhex("44"), 0, 0),
    ("false-n", bytes.fromhex("6e"), 0, 0),
    ("false-N", bytes.fromhex("4e"), 0, 0),
    ("false-f", bytes.fromhex("66"), 0, 0),
    ("false-F", bytes.fromhex("46"), 0, 0),
    ("false-0", bytes.fromhex("30"), 0, 0),
    ("missing-second-o", bytes.fromhex("6f"), EINVAL, None),
    ("missing-second-O", bytes.fromhex("4f"), EINVAL, None),
    ("true-second-on", bytes.fromhex("6f6e"), 0, 1),
    ("true-second-oN", bytes.fromhex("6f4e"), 0, 1),
    ("true-second-On", bytes.fromhex("4f6e"), 0, 1),
    ("true-second-ON", bytes.fromhex("4f4e"), 0, 1),
    ("false-second-of", bytes.fromhex("6f66"), 0, 0),
    ("false-second-oF", bytes.fromhex("6f46"), 0, 0),
    ("false-second-Of", bytes.fromhex("4f66"), 0, 0),
    ("false-second-OF", bytes.fromhex("4f46"), 0, 0),
    ("true-prefix-only", bytes.fromhex("6f6e6c79"), 0, 1),
    ("true-prefix-on-garbage", bytes.fromhex("6f6e2067617262616765"), 0, 1),
    ("false-prefix-of", bytes.fromhex("6f66"), 0, 0),
    ("false-prefix-offanything", bytes.fromhex("6f6666616e797468696e67"), 0, 0),
    ("tail-enabled", bytes.fromhex("656e61626c6564"), 0, 1),
    ("tail-true!", bytes.fromhex("7472756521"), 0, 1),
    ("tail-yes!", bytes.fromhex("79657321"), 0, 1),
    ("tail-disabled", bytes.fromhex("64697361626c6564"), 0, 0),
    ("tail-nonsense", bytes.fromhex("6e6f6e73656e7365"), 0, 0),
    ("tail-fault", bytes.fromhex("6661756c74"), 0, 0),
    ("tail-1tail", bytes.fromhex("317461696c"), 0, 1),
    ("tail-0tail", bytes.fromhex("307461696c"), 0, 0),
    ("on-nul-tail", bytes.fromhex("6f4e00ff"), 0, 1),
    ("of-nul-tail", bytes.fromhex("4f4600ff"), 0, 0),
    ("nul", bytes.fromhex("00"), EINVAL, None),
    ("control-zero-fold", bytes.fromhex("10"), EINVAL, None),
    ("control-one-fold", bytes.fromhex("11"), EINVAL, None),
    ("high80", bytes.fromhex("80"), EINVAL, None),
    ("highff", bytes.fromhex("ff"), EINVAL, None),
    ("invalid-second-x", bytes.fromhex("6f78"), EINVAL, None),
    ("invalid-second-nul", bytes.fromhex("6f00"), EINVAL, None),
    ("invalid-second-newline", bytes.fromhex("6f0a"), EINVAL, None),
    ("invalid-second-high", bytes.fromhex("4fff"), EINVAL, None),
    ("blank-first", bytes.fromhex("206f6e"), EINVAL, None),
    ("newline-first", bytes.fromhex("0a79"), EINVAL, None),
    ("nonascii-first", bytes.fromhex("c379"), EINVAL, None),
    ("e-nul", bytes.fromhex("6500"), 0, 1),
    ("d-nul", bytes.fromhex("6400"), 0, 0),
    ("digit1-nul", bytes.fromhex("3100"), 0, 1),
    ("digit0-nul", bytes.fromhex("3000"), 0, 0),
)
SUFFIXES = (b"", b"\0", b"\n", b"junk", bytes(range(256)), b"\xff" * 4097)
PREFIXES = (b"e", b"E", b"y", b"Y", b"t", b"T", b"1",
            b"d", b"D", b"n", b"N", b"f", b"F", b"0",
            b"on", b"oN", b"On", b"ON", b"of", b"oF", b"Of", b"OF",
            b"ox", b"o\0", b"\0x", b"\x10x", b"\x11x", b"\xffx")
OUTPUT_SIZES = (0, 2, 7, 8, 16, 4096)


def row(label, captured, output=b"\xa5", family="corpus"):
    if type(label) is not str or type(captured) is not bytes or type(output) is not bytes:
        raise TypeError("exact immutable corpus row")
    return {"label": label, "entry": EXPORT, "captured": captured,
            "output": output, "family": family}


def selected_cases():
    yield row("empty", b"", family="empty")
    for value in range(256):
        yield row("single-%02x" % value, bytes((value,)), family="single")
    for first in range(256):
        for second in range(256):
            yield row("pair-%02x-%02x" % (first, second), bytes((first, second)), family="pair")
    for index, (label, captured, _status, _value) in enumerate(LITERALS):
        yield row("literal-%02d-%s" % (index, label), captured, family="literal")
    for prefix_index, prefix in enumerate(PREFIXES):
        for suffix_index, suffix in enumerate(SUFFIXES):
            yield row("suffix-%02d-%02d" % (prefix_index, suffix_index),
                      prefix + suffix, family="suffix")
    for capture_index, captured in enumerate((b"", b"e", b"d", b"o", b"on", b"ox")):
        for size in OUTPUT_SIZES:
            yield row("shape-%d-%d" % (capture_index, size), captured,
                      bytes((index * 73 + 0xA5) & 255 for index in range(size)), family="shape")
