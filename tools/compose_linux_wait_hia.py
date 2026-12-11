"""Compose byte-pinned HIA wait components into one compiler input."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER = b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf"
PINS = {
    "linux_child_wait_status.hepta": (
        "592227aae7c5b59479c5638085c2fd0e0209d152aa2e03dd106e532e019803bd",
        b"exports(linux_child_wait_status)"),
    "linux_wait_preflight.hepta": (
        "32c23c80911417da8b54acd03f65c31e43d86b2cc228a627c4d4b88eb7f3cb30",
        b"exports(linux_wait4_preflight,linux_waitid_preflight)"),
}


def compose(root=ROOT):
    bodies = []
    for name, (digest, want) in PINS.items():
        raw = (root / "src" / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"wait source identity changed: {name}")
        header, exports, body = raw.split(b"\n", 2)
        if header != HEADER or exports != want:
            raise ValueError(f"wait source header changed: {name}")
        if not body.endswith(b"\n"):
            raise ValueError(f"wait source terminator changed: {name}")
        bodies.append(body)
    frag = (root / "src/linux_wait_selected_event.hia-fragment").read_bytes()
    exports = b"exports(linux_wait4_selected_event,linux_waitid_selected_event)"
    return HEADER + b"\n" + exports + b"\n" + b"".join([*bodies, frag])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    a.output.write_bytes(compose())
