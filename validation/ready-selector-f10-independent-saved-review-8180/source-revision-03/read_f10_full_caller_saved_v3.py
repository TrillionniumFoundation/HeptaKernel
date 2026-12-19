#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent saved-data review of the fixed complete f10 caller relation.
Reads saved source, bytes, graphs, traces and original process records.
No author module, decoder, proof engine, object or target is imported or called.
This verifies a fixed certificate and its custody, not a new hardware theorem.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import struct
import sys
import time
import traceback
from decimal import Decimal

FIXED = json.loads(r'''{
  "checker": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/checker.data",
    "bytes": 74780,
    "sha256": "5764ddf51d0dd5f6e9c57d5d2b2967726175c818de6292f60d45d311cfb9c9bc",
    "git_blob": "37cd97823d1d4e97f0741ccd97cab296f1ccb781"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/source.data",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/stderr.data",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder.data",
    "bytes": 1528942,
    "sha256": "210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",
    "git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_source.data",
    "bytes": 60024,
    "sha256": "bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555",
    "git_blob": "de1e97e3b1fa99728483579e36dfa94a46f70405"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_execution.data",
    "bytes": 28789,
    "sha256": "b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa",
    "git_blob": "3878f8d5d641ad98865347a889b92051b4ac7a09"
  },
  "decoder_recipe": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_recipe.data",
    "bytes": 4262,
    "sha256": "27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8",
    "git_blob": "c921d384030cb498d2106822a10be089ebb90ae7"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/decoder_stdout.data",
    "bytes": 1245,
    "sha256": "cbb98ad28bdb0044bd37c5f2a8ca54f9b975d13083b3ecd189f904715d88441a",
    "git_blob": "b171b7457fe7ffbf4b18f2c2eac5fa4e2db4c450"
  },
  "interface": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface.data",
    "bytes": 31955,
    "sha256": "a2ae1fb6de566995433d08f563bce27eae9dddf60c8b076fd895fd268db02773",
    "git_blob": "f51e127a110f980abeb05691dde0e866ef9564ed"
  },
  "interface_source": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_source.data",
    "bytes": 36001,
    "sha256": "0a7585bfb5c96463c8951c573db127823ad83212c5a56402432d2c95e8fea9ba",
    "git_blob": "5492dfa1468c1cad576922962cb775b2b5c219cc"
  },
  "interface_execution": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_execution.data",
    "bytes": 9835,
    "sha256": "5a70ab2d11e23501d357789f6ee8c46a5e303d048fbca05d8928265fa088934d",
    "git_blob": "e9fc898f05866517bfc75cc9b76b34724a1ab38e"
  },
  "interface_recipe": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_recipe.data",
    "bytes": 4927,
    "sha256": "15373486dd4f50e78526217f9b63f7e2dbc54c549c8e9fa1138c69a96c717cb2",
    "git_blob": "5fabe314616d5c2338aea9678c067b3a86b67804"
  },
  "interface_wrapper": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_wrapper.data",
    "bytes": 3742,
    "sha256": "562a7c47de649835bb07d0adddbe38b8a254b882b84c4a35515ccc07d8d23067",
    "git_blob": "a076b1373c9db403f3692f6e17164519073893c6"
  },
  "interface_hash_factory": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/interface_hash_factory.data",
    "bytes": 2849,
    "sha256": "fd59e970cf8f8516c51029f33f62cc8e90d1448a05d199b178dfe0b2323d27f0",
    "git_blob": "be80d42aa70ef12760e0212611b91dd52d698299"
  },
  "helper_relation": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_relation.data",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "helper_source": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_source.data",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "helper_observer": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_observer.data",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "helper_execution": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_execution.data",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "helper_stdout": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/helper_stdout.data",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
  },
  "observer": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/observer.data",
    "bytes": 29926,
    "sha256": "0f3eb6149a6d6d51c0f4d7aaacaad03eaeddcbb6ac0e994e860effc0dc7437b0",
    "git_blob": "0e1053963dc6b99549c735e322eee479c5d25c4f"
  },
  "proof": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/proof.data",
    "bytes": 2190873,
    "sha256": "f3c5956897e2da74f895316d47ce393318d19430fdcca6bb8ffa73af04d70fbd",
    "git_blob": "8b67b188c344d4a6572eb441cfb07a5f1f3decd4"
  },
  "original": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/original.data",
    "bytes": 43365,
    "sha256": "8ae942a6066a34aa4b94400e8e1febfcffce914d6e1dc865b4b82f3b14771bc0",
    "git_blob": "e9aa493f645c8700c59e1aaf7a68be9b3727982e"
  },
  "recipe": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/recipe.data",
    "bytes": 17864,
    "sha256": "0b69bdd00ea954f1fe6e9b93795dd02e201e5b8ce5d5519d98db451dc53592a8",
    "git_blob": "fd057e289fa60d88500c16256dc0e60054acabd0"
  },
  "stdout": {
    "path": "/tmp/heptakernel-8180-f10-saved-review-k-01/inputs/stdout.data",
    "bytes": 488,
    "sha256": "45fe8471591f96a0ebadc35161218719c9a7db621878cb457e5c257f515a0bb7",
    "git_blob": "e2d4f113e9bb0d203d9bc24ed50b67d6a236b762"
  }
}''')
ORIGINAL_FIXED = json.loads(r'''{
  "checker": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/prove-f10-full-caller.mjs",
    "bytes": 74780,
    "sha256": "5764ddf51d0dd5f6e9c57d5d2b2967726175c818de6292f60d45d311cfb9c9bc",
    "git_blob": "37cd97823d1d4e97f0741ccd97cab296f1ccb781"
  },
  "source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-source.hepta",
    "bytes": 85613,
    "sha256": "60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",
    "git_blob": "d4de068775008199b30699cd89f756220d5b8f6a"
  },
  "object": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/stack-object.data",
    "bytes": 73120,
    "sha256": "8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",
    "git_blob": "ee8035b0ebab314f02a2bfa7f262f80721dd24bd"
  },
  "stderr": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/empty.stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  "decoder": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoded-report.json",
    "bytes": 1528942,
    "sha256": "210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",
    "git_blob": "9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"
  },
  "decoder_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-source.py.txt",
    "bytes": 60024,
    "sha256": "bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555",
    "git_blob": "de1e97e3b1fa99728483579e36dfa94a46f70405"
  },
  "decoder_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-original-execution.json",
    "bytes": 28789,
    "sha256": "b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa",
    "git_blob": "3878f8d5d641ad98865347a889b92051b4ac7a09"
  },
  "decoder_recipe": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder-frozen-recipe.json",
    "bytes": 4262,
    "sha256": "27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8",
    "git_blob": "c921d384030cb498d2106822a10be089ebb90ae7"
  },
  "decoder_stdout": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-decoder.stdout",
    "bytes": 1245,
    "sha256": "cbb98ad28bdb0044bd37c5f2a8ca54f9b975d13083b3ecd189f904715d88441a",
    "git_blob": "b171b7457fe7ffbf4b18f2c2eac5fa4e2db4c450"
  },
  "interface": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-result.json",
    "bytes": 31955,
    "sha256": "a2ae1fb6de566995433d08f563bce27eae9dddf60c8b076fd895fd268db02773",
    "git_blob": "f51e127a110f980abeb05691dde0e866ef9564ed"
  },
  "interface_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-source.js.txt",
    "bytes": 36001,
    "sha256": "0a7585bfb5c96463c8951c573db127823ad83212c5a56402432d2c95e8fea9ba",
    "git_blob": "5492dfa1468c1cad576922962cb775b2b5c219cc"
  },
  "interface_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-original.json",
    "bytes": 9835,
    "sha256": "5a70ab2d11e23501d357789f6ee8c46a5e303d048fbca05d8928265fa088934d",
    "git_blob": "e9fc898f05866517bfc75cc9b76b34724a1ab38e"
  },
  "interface_recipe": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-recipe.json",
    "bytes": 4927,
    "sha256": "15373486dd4f50e78526217f9b63f7e2dbc54c549c8e9fa1138c69a96c717cb2",
    "git_blob": "5fabe314616d5c2338aea9678c067b3a86b67804"
  },
  "interface_wrapper": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-wrapper.js.txt",
    "bytes": 3742,
    "sha256": "562a7c47de649835bb07d0adddbe38b8a254b882b84c4a35515ccc07d8d23067",
    "git_blob": "a076b1373c9db403f3692f6e17164519073893c6"
  },
  "interface_hash_factory": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/f10-call-interface-hash-factory.js.txt",
    "bytes": 2849,
    "sha256": "fd59e970cf8f8516c51029f33f62cc8e90d1448a05d199b178dfe0b2323d27f0",
    "git_blob": "be80d42aa70ef12760e0212611b91dd52d698299"
  },
  "helper_relation": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-block-relation.json",
    "bytes": 1449511,
    "sha256": "c3b28cada7eabeefe9b39441064987e37681c09dec1a6e912be7923629a0f12e",
    "git_blob": "3936f807a7b4217057fb47cd8006eef3a29215f6"
  },
  "helper_source": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof-source.mjs.txt",
    "bytes": 51446,
    "sha256": "73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",
    "git_blob": "d97d78b9836e50188774209b9b6ef3957c18847e"
  },
  "helper_observer": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-observer-source.mjs.txt",
    "bytes": 7871,
    "sha256": "6caa7d619b1b4b198650dced70bd4a9b22d35b4f8226ebea79cc9dfc1e973853",
    "git_blob": "0817112bbe58f414c63e306022aaa8bb86254ea9"
  },
  "helper_execution": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-original-executions.json",
    "bytes": 8985,
    "sha256": "b128695ea9b59de0d07e8ce8ac4e6adcac3537e81a7b2cac75b29f9bcffb9420",
    "git_blob": "cf9fac7904fca5dc6b6f699a2ff9001b709271a6"
  },
  "helper_stdout": {
    "path": "/tmp/heptakernel-8180-f10-full-caller-proof-r-01/inputs/helper-proof.stdout",
    "bytes": 358,
    "sha256": "21e1b24899c1d5123e036ac83b49a3fe995ded76d690ae6cfee0e983d36b655a",
    "git_blob": "12f2581f6816023088a927e542bebebda200585f"
  }
}''')
BASE = Path("/tmp/heptakernel-8180-f10-saved-review-k-01")
OUTPUT = BASE / "data-03"
STATUS = "SAVED_F10_FULL_CALLER_INDEPENDENT_DATA_JOIN_PASS"
MAX_INPUT = 4 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
FLAGS = ("CF","PF","AF","ZF","SF","OF")
BLOCKS = {"start":25179,"topology":25669,"idlemode":26102,"runningmode":26315,
          "checkblock":26696,"preempt":26909,"compensate":27320,"blockpath":27446,"invalid":27572}
CALLS = {
 27047: {"callee":"f38","target":70373,"next":27052,"block":"preempt",
         "args":["bits","realn","pc"],"source_slots":[-960,-928,-880],"result":"pick","result_slot":-976,
         "child_span":[-2192,16],"translated_span":[-4016,-1808]},
 27404: {"callee":"f11","target":18083,"next":27409,"block":"compensate",
         "args":["cs","cw","cn","cc","ct"],"source_slots":[-1040,-1056,-1072,-1088,-1104],"result":"cr","result_slot":-1120,
         "child_span":[-1712,16],"translated_span":[-3536,-1808]},
 27530: {"callee":"f12","target":22013,"next":27535,"block":"blockpath",
         "args":["xs","xw","xn","xc","xt"],"source_slots":[-1136,-1152,-1168,-1184,-1200],"result":"xr","result_slot":-1216,
         "child_span":[-4432,16],"translated_span":[-6256,-1808]}
}
U64 = (1 << 64) - 1


class Refusal(Exception):
    pass

def need(ok, reason):
    if not ok:
        raise Refusal(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def tri(row):
    need(isinstance(row, dict), "identity is an object")
    out = {k: row[k] for k in ("bytes", "sha256", "git_blob")}
    need(type(out["bytes"]) is int and out["bytes"] >= 0, "identity exact byte count")
    need(re.fullmatch(r"[0-9a-f]{64}", out["sha256"]) is not None, "identity SHA256")
    need(re.fullmatch(r"[0-9a-f]{40}", out["git_blob"]) is not None, "identity Git")
    return out

def duplicate_free(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, "duplicate JSON key: " + k)
        out[k] = v
    return out

def integer(token):
    need(len(token) <= 256, "bounded exact integer token")
    return int(token)

def parse(raw, metadata=False):
    need(type(raw) is bytes and len(raw) <= MAX_INPUT, "bounded JSON raw bytes")
    def fractional(token):
        need(metadata and len(token) <= 128, "fractional token outside execution metadata")
        value = Decimal(token)
        need(value.is_finite(), "finite metadata decimal")
        return value
    def nonfinite(token):
        raise Refusal("nonfinite JSON token " + token)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=duplicate_free,
                      parse_int=integer, parse_float=fractional, parse_constant=nonfinite)

def dump(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("ascii")

def data_id(value):
    return identity(dump(value))

def stat_data(s):
    return {"dev": str(s.st_dev), "ino": str(s.st_ino), "size": str(s.st_size),
            "mode": str(s.st_mode), "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns)}

def plain_parents(path):
    need(path.is_absolute() and ".." not in path.parts, "absolute fixed path")
    for parent in reversed(path.parents):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode), "non-symlink ancestry")

def read_whole(path, expected):
    path = Path(path)
    plain_parents(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600, "0600 regular input")
    need(before.st_size == expected["bytes"] <= MAX_INPUT, "fixed bounded whole input size")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        need(stat_data(opened) == stat_data(before), "open/lstat same input")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, min(65536, expected["bytes"] + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            need(total <= expected["bytes"], "input did not grow")
        raw = b"".join(chunks)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    need(stat_data(before) == stat_data(after) == stat_data(path.lstat()), "stable complete input read")
    need(identity(raw) == tri(expected), "complete input identity: " + path.name)
    return raw, {"path": str(path), **identity(raw), "stat": stat_data(after)}

def write_new(path, raw):
    need(len(raw) <= MAX_REPORT, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        pos = 0
        while pos < len(raw):
            n = os.write(fd, raw[pos:])
            need(n > 0, "output write makes progress")
            pos += n
        os.fsync(fd)
    finally:
        os.close(fd)
    current, _ = read_whole(path, identity(raw))
    need(current == raw, "complete output readback")
    return identity(raw)

def ptr(region, offset=0):
    return {"k": "ptr", "region": region, "offset": offset}

def var(name, bits=64):
    return {"k": "var", "name": name, "b": bits}

def eq_const(value, n):
    return value == {"k": "const", "v": str(n), "b": n.bit_length()}



def same_id(actual, expected, why):
    need(tri(actual) == tri(expected), why)

def complete_terminal(record, chunk):
    need(isinstance(record, dict) and record.get("chunk_id") == chunk
         and type(record.get("exit_code")) is int and record["exit_code"] == 0
         and record.get("output") == "" and "session_id" not in record,
         "original successful completed terminal: " + chunk)

def frozen_strings(source, marker):
    text = source.decode("ascii")
    need(text.count(marker) == 1, "one frozen literal array marker")
    start = text.index(marker) + len(marker)
    end = text.index("\n];", start) + 2
    value = parse(text[start:end].encode("ascii"))
    need(type(value) is list and all(type(x) is str for x in value), "complete frozen literal strings")
    return value

def saved_originals(data, proof, decoder):
    original = parse(data["original"], True)
    recipe = parse(data["recipe"], True)
    stdout = parse(data["stdout"])
    need(original["schema"] == "heptakernel.f10-full-caller-refinement-original-execution.v1",
         "complete original caller execution schema")
    need(original["status"] == "ONE_NEW_CONDITIONAL_SYMBOLIC_DATA_OBSERVATION_COMPLETED",
         "original caller completed status")
    initial = original["original_initial"]
    need(initial["chunk_id"] == "86ac7e" and initial["session_id"] == 59397
         and initial["output"] == "" and "exit_code" not in initial,
         "the original initial asynchronous caller observation")
    need(original["original_session_id"] == 59397 and len(original["original_polls"]) == 1,
         "one recorded original session and poll")
    poll = original["original_polls"][0]
    need(poll["tool"] == "write_stdin" and poll["arguments"] ==
         {"session_id":59397,"chars":"","yield_time_ms":1000,"max_output_tokens":2000},
         "original session poll arguments")
    complete_terminal(original["original_terminal"], "13ec41")
    need(poll["original"] == original["original_terminal"], "original poll is the completed terminal")
    for field, role in (("checker","checker"),("observer","observer"),("recipe","recipe"),
                        ("result","proof"),("stdout","stdout"),("stderr","stderr")):
        same_id(original[field], FIXED[role], "whole caller original " + field)
    need(original["stdout"]["complete_text"].encode("ascii") == data["stdout"]
         and original["stderr"]["complete_text"] == "" and data["stderr"] == b"",
         "complete original caller streams")
    need(original["failure_marker_absent"] is True and original["all_21_complete_postreads_equal"] is True
         and original["complete_report_Git_readback_equal"] is True, "original result retention")
    need(original["calls"] == {"observer_process_invocations":1,"checker_API_invocations":1,
         "within_call_normalized_metadata_refusal_controls":4,"old_author_decoder_or_proof_replays":0,
         "target_compiler_native_guest_owner_loading_calls":0,"refs_written":0},
         "one original new caller observation, no prior producer replay")
    same_id(recipe["checker"], FIXED["checker"], "recipe checker")
    same_id(recipe["observer"], FIXED["observer"], "recipe observer")
    need(recipe["fixed_inputs"] == ORIGINAL_FIXED and recipe["fixed_input_count"] == 20
         and recipe["fixed_input_bytes"] == 3464255
         and recipe["observer_plus_fixed_input_count"] == 21
         and recipe["observer_plus_fixed_input_bytes"] == 3494181,
         "complete original fixed input recipe")
    invocation = recipe["invocation"]
    need(original["invocation"] == {"cmd":invocation["command"], **invocation["exec_options"]},
         "original actual command exactly equals its frozen recipe")
    need(invocation["environment"] == {"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C"}
         and invocation["external_timeout_seconds"] == 60
         and invocation["TERM_to_KILL_grace_seconds"] == 5
         and invocation["Node_options"] == ["--max-old-space-size=384"],
         "original environment and resource envelope retained")
    need(stdout == {"status":proof["status"], "output":tri(FIXED["proof"]),
         "instructions":400,"bytes":2539,"HIA_blocks":9,"CFG_edges":409,
         "local_path_matches":15,"entry_normal_routes":7,"conditional_callee_sites":3,
         "negative_controls":4,"complete_postreads_equal":True,
         "unconditional_callee_or_atomic_qualification":False,"target_execution":0},
         "entire original caller stdout agrees with the full report")
    expected = dict(ORIGINAL_FIXED)
    expected["self"] = {"path":"/tmp/heptakernel-8180-f10-full-caller-proof-r-01/observe-f10-full-caller.mjs",
                        **tri(FIXED["observer"])}
    receipts = proof["observer"]["inputs"]
    need(set(receipts) == set(expected) == set(original["complete_input_postreads"])
         and len(receipts) == 21, "all 21 original receipts")
    for role, pin in expected.items():
        row = receipts[role]
        same_id(row, pin, "whole original postread " + role)
        need(row["path"] == pin["path"] and row["complete_postread_equal"] is True
             and row == original["complete_input_postreads"][role],
             "complete original and saved report postread agree " + role)
        st = row["stat"]
        need(set(st) == {"dev","ino","mode","size","mtimeNs","ctimeNs","nlink"}
             and all(type(v) is str and re.fullmatch(r"[0-9]+",v) for v in st.values())
             and int(st["size"]) == pin["bytes"], "lossless original stat strings")
    for key in ("all_whole_inputs_and_used_instruction_bytes_bound","all_400_rows_and_409_edges_bound",
                "all_51_saved_call_interface_rows_bound","complete_postreads_equal",
                "requires_successful_original_process_terminal_complete_streams_and_no_failure_marker"):
        need(proof["observer"][key] is True, "original observer claim " + key)
    need(proof["observer"]["old_input_sources_read_only_never_imported"] ==
         ["decoder_source","interface_source","interface_wrapper","interface_hash_factory","helper_source","helper_observer"],
         "all original data-source imports remain excluded")
    return {"original_record":tri(FIXED["original"]),"checker":tri(FIXED["checker"]),
            "observer":tri(FIXED["observer"]),"recipe":tri(FIXED["recipe"]),
            "result":tri(FIXED["proof"]),"initial_chunk":"86ac7e","session":59397,
            "terminal":{"chunk_id":"13ec41","exit_code":0},"whole_original_streams_bound":True,
            "whole_original_receipts":21,"historical_source_stage_is_not_the_actual_result":True}

def saved_ancestry(data, proof, decoder):
    ro = parse(data["decoder_execution"], True)
    rr = parse(data["decoder_recipe"], True)
    rs = parse(data["decoder_stdout"])
    need(ro["schema"] == "heptakernel.ready-f10-full-decode-original-execution.v1"
         and ro["status"] == "ONE_NEW_FIXED_DATA_DECODE_COMPLETED"
         and ro["new_decoder_invocations"] == 1 and ro["session"] is None
         and ro["failure_marker_absent_after_terminal"] is True, "original whole-f10 decoder custody")
    complete_terminal(ro["original_initial"], "bf6ade")
    complete_terminal(ro["original_terminal"], "bf6ade")
    need(ro["original_initial"] == ro["original_terminal"], "decoder completed in original call")
    for field,role in (("source","decoder_source"),("report","decoder"),("stdout","decoder_stdout"),
                       ("stderr","stderr"),("frozen_recipe","decoder_recipe")):
        same_id(ro[field],FIXED[role],"original decoder " + field)
    need(ro["stdout"]["text"].encode("ascii") == data["decoder_stdout"] and ro["stderr"]["text"] == "",
         "whole decoder streams")
    need(ro["launch"]["command"] == rr["command"] and ro["launch"]["argv"] == rr["argv"]
         and ro["launch"]["exec_options"] == rr["exec_options"], "decoder original invocation")
    same_id(rr["method"], FIXED["decoder_source"], "frozen decoder source")
    same_id(rs["report"], FIXED["decoder"], "decoder stdout whole report")
    need(rs["status"] == decoder["status"] and rs["instructions"] == 400 and rs["bytes"] == 2539
         and rs["CFG_edges"] == 409 and rs["machine_calls"] == 3 and rs["postreads_equal"] is True,
         "complete decoder terminal inventory")
    for role in ("source","object"):
        same_id(decoder["inputs"][role], FIXED[role], "decoder whole input " + role)
    same_id(decoder["method"], FIXED["decoder_source"], "decoder method identity")
    helper = parse(data["helper_relation"])
    ho = parse(data["helper_execution"], True)
    hs = parse(data["helper_stdout"])
    need(ho["schema"] == "heptakernel.ready-helper-block-proof-original-executions.v1"
         and ho["complete_primary_streams_preserved"] is True and ho["old_results_modified"] is False
         and ho["subject_execution_total"] == 0, "complete revised helper original history")
    accepted = [x for x in ho["attempts"] if x["ordinal"] == 3]
    need(len(accepted) == 1, "one original revised-contract helper record")
    ha = accepted[0]
    need(ha["status"] == "REVISED_CONTRACT_FIRST_STATIC_DATA_PASS" and ha["proof_invocations"] == 1,
         "correct revised helper observation")
    complete_terminal(ha["original_terminal"], "16cc19")
    for field,role in (("checker","helper_source"),("driver","helper_observer"),("result","helper_relation"),
                       ("stdout","helper_stdout"),("stderr","stderr")):
        same_id(ha[field], FIXED[role], "original helper " + field)
    same_id(hs["output"], FIXED["helper_relation"], "whole helper stdout output")
    need(hs["status"] == helper["status"] and hs["instructions"] == 328 and hs["bytes"] == 1998
         and hs["HIA_blocks"] == 13 and hs["CFG_edges"] == 339 and hs["complete_postreads_equal"] is True
         and hs["target_execution"] == 0, "whole helper stdout inventory")
    for field,role in (("checker","helper_source"),("self","helper_observer"),("source","source"),("object","object")):
        same_id(helper["observer"]["inputs"][field], FIXED[role], "helper original input " + field)
    need(helper["observer"]["complete_postreads_equal"] is True
         and all(r["complete_postread_equal"] is True for r in helper["observer"]["inputs"].values()),
         "complete helper postreads retained")
    interface = parse(data["interface"])
    io = parse(data["interface_execution"], True)
    ir = parse(data["interface_recipe"], True)
    need(io["schema"] == "heptakernel.ready-f10-call-interface-original-V8-execution.v1"
         and io["status"] == "ONE_NEW_V8_DATA_API_COMPLETED"
         and io["API_same_source_reruns"] == 0 and io["old_methods_or_target_calls"] == 0,
         "unique original interface data observation")
    for field,role in (("source","interface_source"),("recipe","interface_recipe"),
                       ("wrapper","interface_wrapper"),("complete_return","interface")):
        same_id(io[field], FIXED[role], "original interface " + field)
    same_id(ir["source"], FIXED["interface_source"], "interface source recipe")
    same_id(ir["pure_identity_factory"], FIXED["interface_hash_factory"], "interface identity source")
    actual,tool = io["actual_observation"],io["original_tool_completion"]
    need(tool["kind"] == "original functions.exec tool completion" and tool["status_text"] == "Script completed"
         and actual["status"] == "COMPLETED_NEW_DATA_API_RETURN_AND_ALL_POSTREADS"
         and actual["API_invocations"] == 1 and actual["error"] is None and actual["postread_error"] is None
         and actual["postread_count"] == 5 and actual["not_an_OS_process_terminal"] is True,
         "actual V8 completion and complete immutable postreads, no invented OS terminal")
    same_id(actual["complete_return"],FIXED["interface"],"actual interface return")
    direct = parse(tool["direct_output_text"].encode("ascii"), True)
    same_id(direct["result"],FIXED["interface"],"original interface tool output")
    need(direct["status"] == actual["status"] and direct["API_invocations"] == 1
         and direct["postreads"] == 5 and direct["selected_rows"] == 51 and direct["bytes"] == 327
         and direct["synthetic_refusals"] == 3 and direct["old_methods_or_targets"] == 0
         and direct["error"] is None and direct["postread_error"] is None, "complete interface tool summary")
    oldroles={"checker":"interface_source","hash_factory":"interface_hash_factory","source":"source",
              "report":"decoder","original":"decoder_execution"}
    snapshots=actual["complete_postreads"]
    need(len(snapshots)==5 and {r["role"] for r in snapshots}==set(oldroles), "five original interface roles")
    for row in snapshots:
        need(row["complete_immutable_text_recheck_equal"] is True, "whole original interface postread")
        same_id(row,FIXED[oldroles[row["role"]]],"whole interface original role")
    need(interface["status"]=="FIXED_SOURCE_AND_SAVED_CALL_INTERFACE_DATA_JOIN_PASS"
         and interface["immutable_input_strings_rehashed"] is True, "whole original interface result")
    for field,role in (("source","source"),("report","decoder"),("original","decoder_execution")):
        same_id(interface["inputs"][field],FIXED[role],"interface input binding")
    need(interface["original_decoder"]["terminal"]=="bf6ade"
         and interface["original_decoder"]["exit_code"]==0
         and interface["original_decoder"]["whole_original_stdio_and_transport_joined"] is True,
         "interface references the same original whole decoder")
    evidence=proof["observer"]["original_observations"]
    for key,record in (("decoder","decoder_execution"),("helper","helper_execution"),
                       ("call_interface","interface_execution")):
        same_id(evidence[key]["record"],FIXED[record],"caller ancestry original " + key)
    same_id(evidence["decoder"]["report"],FIXED["decoder"],"caller ancestor decoder")
    same_id(evidence["helper"]["report"],FIXED["helper_relation"],"caller ancestor helper")
    same_id(evidence["call_interface"]["report"],FIXED["interface"],"caller ancestor interface")
    return helper,interface,{"decoder_terminal":"bf6ade","helper_terminal":"16cc19",
        "helper_original_attempt_ordinal":3,"interface_original_V8_API_calls":1,
        "all_complete_original_streams_and_inputs_bound":True,
        "old_decoder_helper_interface_invocations_by_this_reader":0}



def source_join(data, proof, interface):
    text=data["source"].decode("ascii")
    pattern=re.compile(r"^fn (f[0-9]+)\(([^\n)]*)\) -> \((u64|u32)\) effects\(([^\n)]*)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)\n(?:(?!^end$).*\n)*?end\n",re.M)
    functions=list(pattern.finditer(text))
    need(len(functions)==32 and len({m[1] for m in functions})==32,"whole fixed source has 32 unique functions")
    full={m[1]:m for m in functions}
    fn=full["f10"];need(fn.start()==30968 and len(fn[0].encode("ascii"))==2168,"entire f10 source extent")
    fid=identity(fn[0].encode("ascii"))
    need(fid["git_blob"]=="387f0dac2588676c318e9761d266f2eb48bfa1ca","whole f10 function source")
    def params(s):
        out=[]
        for token in s.split(",") if s else []:
            m=re.fullmatch(r"([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)",token)
            need(m is not None,"complete typed parameter token")
            out.append({"name":m[1],"type":m[2]})
        return out
    parameters=params(fn[2])
    need(parameters==[{"name":x,"type":"u64"} for x in ("slot","before","count","current","selected","reason")]
         and fn[3]=="u64" and fn[4].split(",")==["privilege","atomic","read","write","trap"] and fn[5]=="start",
         "unchanged complete public f10 declaration")
    slots={};order=[];blocks=[];current=None
    def add(item):
        need(item["name"] not in slots,"unique full-function SSA name")
        slot=-32-16*len(order)
        slots[item["name"]]={"name":item["name"],"type":item["type"],"offset":slot}
        order.append(slots[item["name"]])
    for item in parameters:add(item)
    for line in fn[0].splitlines()[1:-1]:
        m=re.fullmatch(r"block ([a-z_]+)\(([^)]*)\)",line)
        if m:
            need(current is None or current["term"] is not None,"previous source block terminated")
            current={"name":m[1],"params":params(m[2]),"ops":[],"term":None};blocks.append(current)
            for item in current["params"]:
                if current["name"]=="start":need(item in parameters,"source entry binds declaration")
                else:add(item)
            continue
        need(current is not None and current["term"] is None,"source statement belongs to one live block")
        m=re.fullmatch(r"  ([A-Za-z_][A-Za-z_0-9]*):(u64|bool) = ([a-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
        if m:
            name,typ,op,args,attrs=m.groups();args=args.split(",") if args else []
            item={"name":name,"type":typ,"op":op,"args":args,"attributes":attrs,"raw":line,"attrs":attrs}
            need(op in {"const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","bit.and","int.sub.wrap","call"},
                 "complete f10 operation vocabulary")
            if op=="const":
                a=parse(attrs.encode("ascii"));need(set(a)=={"value"} and type(a["value"]) is int and 0<=a["value"]<=U64 and args==[] and typ=="u64","u64 source constant")
                item["value"]=str(a["value"])
            elif op=="call":
                a=parse(attrs.encode("ascii"));need(set(a)=={"function"},"only complete call function attribute")
                c=next((v for v in CALLS.values() if v["block"]==current["name"]),None)
                need(c is not None and a["function"]==c["callee"] and args==c["args"] and name==c["result"] and typ=="u64","exact three source calls")
                site=next(k for k,v in CALLS.items() if v is c)
                item["callee"]=c["callee"];item["site"]=site
                callee=full[c["callee"]]
                need(callee[3]=="u64" and all(v["type"]=="u64" for v in params(callee[2]))
                     and len(params(callee[2]))==len(args),"same full-source typed callee")
            else:need(attrs is None,"no hidden operation attributes")
            add(item);current["ops"].append(item);continue
        m=re.fullmatch(r"  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",line)
        if m:
            current["term"]={"kind":"branch","value":m[1],"yes":{"target":m[2],"args":m[3].split(",") if m[3] else []},
                             "no":{"target":m[4],"args":m[5].split(",") if m[5] else []}};continue
        m=re.fullmatch(r"  ret\((\w+)\)",line)
        need(m is not None,"every source line parsed without execution")
        current["term"]={"kind":"ret","value":m[1]}
    need([b["name"] for b in blocks]==list(BLOCKS) and len(order)==76
         and sum(len(b["ops"]) for b in blocks)==31,"all nine blocks, 31 operations, 76 SSA cells")
    byname={b["name"]:b for b in blocks}
    for b in blocks:
        live={x["name"]:x["type"] for x in b["params"]}
        for op in b["ops"]:
            need(all(a in live for a in op["args"]),"block-local source values")
            if op["op"].startswith("compare."):
                need(op["type"]=="bool" and len(op["args"])==2 and all(live[a]=="u64" for a in op["args"]),"unsigned comparison types")
            elif op["op"]=="bool.and":need(op["type"]=="bool" and [live[a] for a in op["args"]]==["bool","bool"],"boolean conjunction types")
            elif op["op"] in ("bit.and","int.sub.wrap"):need(op["type"]=="u64" and [live[a] for a in op["args"]]==["u64","u64"],"u64 arithmetic types")
            live[op["name"]]=op["type"]
        term=b["term"];need(term is not None,"whole source terminator")
        if term["kind"]=="ret":need(live[term["value"]]=="u64","whole u64 return")
        else:
            need(live[term["value"]]=="bool","typed source branch")
            for e in (term["yes"],term["no"]):
                target=byname[e["target"]]
                need(len(e["args"])==len(target["params"])
                     and [live[a] for a in e["args"]]==[v["type"] for v in target["params"]],"typed parallel edge")
    need(proof["source_function"]=={"byte_offset":30968,"bytes":2168,"parameters":parameters,"result":"u64",
         "effects":["privilege","atomic","read","write","trap"],"SSA_variables":76},"complete saved source declaration")
    need(len(proof["blocks"])==9,"all original proof blocks")
    for b,p in zip(blocks,proof["blocks"]):
        need(b["name"]==p["name"] and p["start"]==BLOCKS[b["name"]]
             and p["typed_parameters"]==[{**v,"slot":slots[v["name"]]["offset"]} for v in b["params"]]
             and p["source_operations"]==b["ops"] and p["source_terminator"]==b["term"],
             "complete source parameters/operations/terminator match each saved block")
    need(interface["source_function"]["derived_slots"]==order,"all 76 interface slots agree with independent source order")
    same_id(interface["source_function"]["identity"],fid,"interface whole source function")
    for site,c in CALLS.items():
        need([slots[a]["offset"] for a in c["args"]]==c["source_slots"]
             and slots[c["result"]]["offset"]==c["result_slot"],"independent complete source call slot map")
    premises=frozen_strings(data["checker"],"const PRECONDITIONS=")
    need(len(premises)==13 and proof["preconditions"]==premises,"all thirteen original premises retained verbatim")
    return blocks,slots,{"whole_source":tri(FIXED["source"]),"function_identity":fid,"byte_offset":30968,
        "parameters":parameters,"SSA_order":order,"source_blocks":list(BLOCKS),"source_operations":31,
        "source_premises":premises,"input_source_imported_or_evaluated":False}

def literal(n):
    need(type(n) is int and 0<=n<=U64,"exact unsigned expression constant")
    return {"k":"const","v":str(n),"b":n.bit_length()}

def negated(x):
    need(type(x) is dict and x.get("b",2)<=1,"boolean saved expression")
    if x["k"]=="const":return literal(1 if x["v"]=="0" else 0)
    return x["a"][0] if x["k"]=="not" else {"k":"not","a":[x],"b":1}

def source_value(op, values):
    args=[values[a] for a in op["args"]];kind=op["op"]
    if kind=="const":return literal(int(op["value"]))
    if kind=="call":
        return {"k":"normal_call_result","activation":"one arbitrary paired f10 invocation",
                "site":op["site"],"callee":op["callee"],
                "event":"one matched source/machine call event at this site","a":args,"b":64}
    if kind.startswith("compare."):
        cmp=kind.split(".")[1]
        if cmp=="ne":return negated({"k":"eq","a":args,"b":1})
        return {"k":cmp,"a":args,"b":1}
    if kind in ("bool.and","bit.and"):
        return {"k":"bool_and" if max(x["b"] for x in args)<=1 else "and64",
                "a":args,"b":min(x["b"] for x in args)}
    need(kind=="int.sub.wrap","complete local expression operation")
    return {"k":"sub64","a":args,"b":64}

def path_signature(p):
    out={k:p[k] for k in ("kind","condition","assigned","calls")}
    if p["kind"]=="goto":out.update(target=p["target"],args=p["args"])
    else:need(p["kind"]=="ret","only complete source exits");out["value"]=p["value"]
    return out

def local_source_relations(blocks,slots,proof):
    rows=[]
    for b,p in zip(blocks,proof["blocks"]):
        env={v["name"]:var("f10."+b["name"]+"."+v["name"],64 if v["type"]=="u64" else 1) for v in b["params"]}
        assigned=[];calls=[]
        for op in b["ops"]:
            value=source_value(op,env);env[op["name"]]=value
            assigned.append({"name":op["name"],"offset":slots[op["name"]]["offset"],"value":value})
            if op["op"]=="call":
                calls.append({"site":op["site"],"callee":op["callee"],"source_result":op["name"],
                              "args":[env[a] for a in op["args"]],"result":value})
        term=b["term"]
        if term["kind"]=="ret":
            expected=[{"kind":"ret","value":env[term["value"]],"condition":[],"assigned":assigned,"calls":calls}]
        else:
            test=env[term["value"]]
            expected=[{"kind":"goto","target":edge["target"],"args":[env[a] for a in edge["args"]],
                       "condition":[condition],"assigned":assigned,"calls":calls}
                      for edge,condition in ((term["yes"],test),(term["no"],negated(test)))]
        need(p["source_paths"]==expected,"all source expressions independently reconstructed: "+b["name"])
        matches=p["all_matches"];need(len(matches)==len(expected)==len(p["machine_paths"]),"all local source/machine paths paired")
        need({m["source_path"] for m in matches}==set(range(len(expected)))
             and {m["machine_path"] for m in matches}==set(range(len(expected))),"unique complete local path pairing")
        for match in matches:
            a=expected[match["source_path"]];m=p["machine_paths"][match["machine_path"]]
            need(path_signature(m)==a and match["kind"]==a["kind"] and match["condition"]==a["condition"],
                 "every saved assignment, call value, edge argument or full return equals parsed source expression")
            for flag in ("all_assignment_values_equal","all_calls_and_full_u64_results_equal","all_edge_arguments_or_return_values_equal"):
                need(match[flag] is True,"saved local match property")
            rows.append({"block":b["name"],"machine_path":match["machine_path"],"source_path":match["source_path"],
                         "kind":a["kind"],"assignment_count":len(a["assigned"]),"callee_sites":[x["site"] for x in a["calls"]],
                         "complete_path_signature":a})
    need(len(rows)==15 and sum(r["assignment_count"] for r in rows)==59,"all 15 local relations and 59 path assignments")
    return rows



def normal_op(mnemonic):
    if mnemonic=="movabs":return "mov"
    if mnemonic=="movzbl":return "movzx"
    if mnemonic in ("setb","setbe","sete","setne"):return "setcc"
    if mnemonic=="je":return "jcc"
    return mnemonic

def encoded_integer(operand):
    need(operand["kind"]=="immediate" and type(operand["encoded_width"]) is int
         and operand["encoded_width"] in (8,32,64) and operand["operation_width"] in (8,64)
         and re.fullmatch(r"(?:[0-9a-f]{2})+",operand["raw_hex"]) is not None,
         "complete exact immediate metadata")
    raw=bytes.fromhex(operand["raw_hex"])
    need(len(raw)*8==operand["encoded_width"],"encoded immediate width")
    unsigned=int.from_bytes(raw,"little",signed=False)
    signed=int.from_bytes(raw,"little",signed=True)
    need(type(operand["unsigned_value"]) is int and type(operand["signed_value"]) is int
         and operand["unsigned_value"]==unsigned and operand["signed_value"]==signed,
         "wide immediate values are exact integers from raw bytes")
    interpretation=operand["interpretation"]
    need(interpretation in ("sign_extend","bit_pattern"),"fixed immediate interpretation")
    effective=signed if interpretation=="sign_extend" else unsigned
    need(type(operand["effective_value"]) is int
         and operand["effective_value"]==(effective&((1<<operand["operation_width"])-1)),
         "exact operation-width immediate, including values above 2^53")
    return effective

def raw_targets(row):
    end=row["next_offset"];raw=bytes.fromhex(row["raw_hex"]);mn=row["mnemonic"];c=row["control"]
    if mn in ("je","jmp","call"):
        prefix={"je":b"\x0f\x84","jmp":b"\xe9","call":b"\xe8"}[mn]
        need(raw.startswith(prefix) and len(raw)==len(prefix)+4 and len(row["operands"])==1,
             "fixed complete relative control encoding")
        operand=row["operands"][0]
        need(operand["kind"]=="relative_target" and operand["encoding"]["raw_hex"]==raw[-4:].hex(),
             "relative displacement bytes")
        displacement=int.from_bytes(raw[-4:],"little",signed=True)
        need(encoded_integer(operand["encoding"])==displacement and operand["text_offset"]==end+displacement
             and c["target"]==end+displacement,"raw next-IP plus signed displacement")
        target=end+displacement
        if mn=="je":
            need(c["kind"]=="conditional_branch" and c["fallthrough"]==end,"conditional JE")
            return [target,end]
        if mn=="jmp":
            need(c["kind"]=="direct_jump" and c["fallthrough"] is None,"direct JMP")
            return [target]
        callee=CALLS.get(row["text_offset"])
        need(callee is not None and target==callee["target"] and end==callee["next"]
             and c["kind"]=="direct_call" and c["fallthrough"]==end
             and c["call_fallthrough_requires_normal_return"] is True,
             "only three conditional normal callee interfaces")
        return ["callee:"+str(target),end]
    if mn=="ret":
        need(raw==b"\xc3" and c["kind"]=="return" and c["target"] is None and c["fallthrough"] is None,
             "exact one-byte RET boundary")
        return ["return"]
    need(c["kind"]=="fallthrough" and c["fallthrough"]==end and c["target"] is None
         and c["trap"] is None and c["call_fallthrough_requires_normal_return"] is False,
         "ordinary exact fallthrough")
    return [end]


def raw_graph(data,proof,decoder,helper,interface):
    need(decoder["schema"]=="heptakernel.ready-selector-f10-full-data-decode.v1"
         and decoder["status"]=="FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"
         and decoder["complete_postreads_equal"] is True,"complete original raw report")
    obj=data["object"]
    need(len(obj)==73120 and obj[:7]==b"\x7fELF\x02\x01\x01"
         and struct.unpack_from("<HH",obj,16)==(1,62),"whole ELF64 ET_REL data framing only")
    need(decoder["text_section"]["file_offset"]==64 and decoder["text_section"]["bytes"]==72470,
         "fixed complete text section layout")
    text=obj[64:64+72470]
    same_id(identity(text),decoder["text_section"],"whole original object text")
    same_id(identity(text),proof["observer"]["whole_text_identity"],"caller proof whole text")
    same_id(identity(text),helper["observer"]["text_identity"],"helper shares exact text")
    body=text[25073:27612]
    for pin in (decoder["interval"]["identity"],decoder["source_binding"]["raw_function_identity"],
                proof["observer"]["complete_f10_machine_identity"]):
        same_id(identity(body),pin,"whole fixed f10 bytes")
    need(decoder["source_binding"]["name"]=="f10"
         and decoder["source_binding"]["complete_machine_interval"]==[25073,27612]
         and decoder["source_binding"]["source_byte_offset"]==30968
         and decoder["source_binding"]["saved_frame_allocation"]==1808,
         "whole raw/source function extent")
    helper_raw=text[70373:72371]
    same_id(identity(helper_raw),helper["observer"]["fragment_identity"],"same exact helper pair bytes")
    same_id(identity(helper_raw),proof["observer"]["complete_helper_fragment_identity"],"caller helper fragment")
    rows=decoder["instructions"]
    need(len(rows)==decoder["instruction_count"]==400,"all 400 complete raw rows")
    index={};expected_edges=[];counts={};next_offset=25073
    for row in rows:
        pc=row["text_offset"];size=row["size"]
        need(type(pc) is int and type(size) is int and 1<=size<=15 and pc==next_offset
             and row["next_offset"]==pc+size and row["function"]=="f10",
             "continuous exact instruction coverage")
        raw=bytes.fromhex(row["raw_hex"])
        need(len(raw)==size and raw==text[pc:pc+size],"every complete raw row equals actual object bytes")
        need(row["operand_order"]=="semantic destination/lhs first"
             and row["encoding"]["legacy_prefixes"]==[] and row["synchronization"] is None,
             "no hidden prefix or direct synchronization operation")
        op=normal_op(row["mnemonic"])
        need(op in {"push","mov","movzx","sub","cmp","setcc","and","test","jcc","jmp","lea","call","leave","ret"},
             "complete finite f10 opcode family")
        counts[op]=counts.get(op,0)+1
        required={"setb":["CF"],"setbe":["CF","ZF"],"sete":["ZF"],"setne":["ZF"],"je":["ZF"]}.get(row["mnemonic"],[])
        need(row["flags"]["read"]==required,"all fixed CF/ZF raw consumers")
        for operand in row["operands"]:
            kind=operand["kind"]
            if kind=="immediate":
                encoded_integer(operand);need(raw.endswith(bytes.fromhex(operand["raw_hex"])),"immediate exact raw suffix")
            elif kind=="register":
                need(operand["parent"] in ("rax","rcx","rdx","rdi","rsi","rbp","rsp")
                     and operand["width"] in (8,32,64) and operand["bit_offset"]==0,"supported low register view")
                if "write" in operand["access"] and operand["width"]==32:
                    need(operand["write_zeroes_parent_bits"]==[32,64],"dword zeroes upper parent bits")
                if "write" in operand["access"] and operand["width"]==8:
                    need(operand["write_preserves_parent_bits"]==[8,64],"byte write preserves other bits")
            elif kind=="memory":
                if row["mnemonic"]=="lea":
                    address_sites={
                        27033:("rdi",-1808,"488dbdf0f8ffff"),
                        27040:("rsi",-1296,"488db5f0faffff"),
                        27390:("rdi",-1808,"488dbdf0f8ffff"),
                        27397:("rsi",-1296,"488db5f0faffff"),
                        27516:("rdi",-1808,"488dbdf0f8ffff"),
                        27523:("rsi",-1296,"488db5f0faffff")}
                    need(pc in address_sites and len(row["operands"])==2
                         and operand is row["operands"][1],"only six complete fixed LEA address operands")
                    parent,displacement,raw_hex=address_sites[pc]
                    dest=row["operands"][0]
                    need(row["raw_hex"]==raw_hex and dest["kind"]=="register"
                         and dest["parent"]==parent and dest["width"]==64
                         and dest["bit_offset"]==0 and dest["access"]=="write"
                         and operand["width"] is None and operand["access"]=="address"
                         and operand["base"]=="rbp" and operand["displacement"]==displacement,
                         "exact address-only LEA encoding and 64-bit destination; no dereference width")
                else:
                    need(operand["width"]==64 and operand["access"] in ("read","write"),
                         "every actual memory read or write is a qword access")
                need(operand["address_width"]==64 and operand["segment"]=="default"
                     and operand["base"] in ("rax","rcx","rdx","rdi","rsi","rbp","rsp")
                     and operand["index"] is None and operand["scale"]==1
                     and type(operand["displacement"]) is int and operand["rip_next_offset"] is None
                     and operand["rip_relative_target"] is None,"exact unindexed memory-address metadata")
            else:need(kind=="relative_target","only known explicit operand kinds")
        index[pc]=row;next_offset=row["next_offset"]
        for to in raw_targets(row):expected_edges.append((pc,to))
    need(next_offset==27612 and sum(r["size"] for r in rows)==2539,"all f10 bytes covered once")
    need(counts=={"push":1,"mov":313,"movzx":11,"sub":3,"cmp":11,"setcc":11,"and":11,
                  "test":6,"jcc":6,"jmp":12,"lea":6,"call":3,"leave":3,"ret":3},"whole exact opcode inventory")
    expected=set(expected_edges)
    need(len(expected)==len(expected_edges)==409,"all unique complete raw graph edges")

    rawedges=[]
    for e in decoder["graph"]["edges"]:
        pc=e["from"];need(type(pc) is int and pc in index,"graph edge starts at one complete instruction")
        to=e["to"];row=index[pc]
        if to=="return_to_caller":
            need(row["mnemonic"]=="ret" and e["kind"]=="return"
                 and e["coverage"]=="architectural_return_boundary" and e["target_decoded_here"] is False
                 and e["return_address_and_CET_validity_proved"] is False,"strict saved return spelling and boundary")
            to="return"
        elif row["mnemonic"]=="call" and to==CALLS[pc]["target"]:
            need(e["kind"]=="direct_call" and e["coverage"]=="external_fixed_callee_entry"
                 and e["target_decoded_here"] is False and e["callee_contract_adopted"] is False,
                 "raw external callee carries no adopted semantics")
            to="callee:"+str(to)
        else:
            need(type(to) is int and to in index and e["target_decoded_here"] is True
                 and e["coverage"]=="within_full_function","all remaining decoder edges internal")
            if row["mnemonic"]=="call":
                need(to==CALLS[pc]["next"] and e["requires_callee_returns_normally_to_exact_continuation"] is True
                     and e["callee_contract_adopted"] is False,"conditional normal call continuation preserved")
        rawedges.append((pc,to))
    need(len(rawedges)==409 and set(rawedges)==expected,"all complete decoder graph edges equal independent raw targets")
    proved=[]
    for e in proof["complete_CFG_edges"]:
        pc,to=e["from"],e["to"]
        need(e["function"]=="f10" and pc in index,"whole proof graph source")
        coverage="conditional_external_callee_interface" if type(to) is str and to.startswith("callee:") else "normal_return_boundary" if to=="return" else "within_complete_f10"
        need(e["coverage"]==coverage,"correct proved edge scope")
        if pc in CALLS:need(e["normal_contract_required"] is True,"both CALL edges retain normal-contract condition")
        else:need("normal_contract_required" not in e,"no invented call premise on other edge")
        proved.append((pc,to))
    need(len(proved)==proof["CFG_edge_count"]==409 and set(proved)==expected,"all saved proof graph edges equal raw")
    predecessors={str(pc):[] for pc in index}
    for pc,to in expected_edges:
        if type(to) is int:
            need(to in index,"normal control remains within complete f10");predecessors[str(to)].append(pc)
    predecessors={k:sorted(v) for k,v in predecessors.items()}
    need(predecessors=={k:sorted(v) for k,v in decoder["graph"]["predecessors"].items()}
         =={k:sorted(v) for k,v in proof["control"]["predecessors"].items()},
         "every raw/proof normal predecessor set")
    need(predecessors["25073"]==[] and proof["control"]["selected_instruction_offsets"]==list(index)
         and proof["control"]["excluded_instruction_offsets"]==[],"one complete function, nothing omitted")
    need(decoder["graph"]["normal_internal_edge_count"]==403 and decoder["graph"]["external_call_edge_count"]==3
         and decoder["graph"]["terminal_return_edge_count"]==3 and decoder["graph"]["traps"]==[],
         "403 internal, three conditional callees, three returns")
    prelude=[pc for pc in index if pc<25179]
    need(len(prelude)==17 and proof["control"]["prologue_instruction_offsets"]==prelude,"whole 17-row prologue")
    blocks=proof["blocks"];partition=list(prelude)
    for j,b in enumerate(blocks):
        end=blocks[j+1]["start"] if j+1<len(blocks) else 27612
        local=[pc for pc in index if b["start"]<=pc<end]
        need(b["end"]==end and b["instruction_offsets"]==local and b["instruction_count"]==len(local),
             "complete disjoint HIA block instruction partition")
        partition.extend(local)
    need(partition==list(index),"prologue plus all nine blocks cover each instruction once")
    selected=0
    for window in interface["selected_windows"]:
        for item in window["rows"]:
            r=index[item["offset"]]
            need((item["end"],item["size"],item["mnemonic"],item["raw_hex"])==
                 (r["next_offset"],r["size"],r["mnemonic"],r["raw_hex"]),"same 51 prior interface rows")
            selected+=1
    need(selected==51,"all saved local call interfaces included")
    return index,expected,{"whole_object":tri(FIXED["object"]),"whole_text":identity(text),
        "full_f10_bytes":identity(body),"helper_fragment":identity(helper_raw),"instructions":400,"bytes":2539,
        "edges":409,"internal_edges":403,"conditional_callee_edges":3,"return_edges":3,
        "opcode_counts":counts,"every_raw_row_and_all_predecessors_bound":True,
        "raw_return_spelling_normalized_only_after_exact_schema_check":3,
        "callee_normal_continuations_are_conditions_not_proved_effects":True}



def low_value(x,width):
    need(width in (8,32,64) and x.get("k")!="ptr","integer low-bit expression")
    if x["b"]<=width:return x
    if x["k"]=="const":return literal(int(x["v"])&((1<<width)-1))
    if x["k"]=="set_low8" and width==8:return x["a"][1]
    if x["k"]=="low":return low_value(x["a"][0],min(width,x["n"]))
    return {"k":"low","n":width,"a":[x],"b":width}

def compared(kind,a,b):
    need(kind in ("eq","lt","le") and a["k"]!="ptr" and b["k"]!="ptr","integer comparison certificate")
    if a==b:return literal(1 if kind in ("eq","le") else 0)
    if a["k"]==b["k"]=="const":
        x,y=int(a["v"]),int(b["v"]);return literal(int(x==y if kind=="eq" else x<y if kind=="lt" else x<=y))
    if kind=="eq":
        if a["k"]=="const" and a["b"]<=1 and b["b"]<=1:a,b=b,a
        if a["b"]<=1 and b["k"]=="const" and b["b"]<=1:
            return a if b["v"]=="1" else negated(a)
    return {"k":kind,"a":[a,b],"b":1}

def and_value(a,b):
    need(a["k"]!="ptr" and b["k"]!="ptr","integer bitwise certificate")
    if a["k"]==b["k"]=="const":return literal(int(a["v"])&int(b["v"]))
    if a["k"]=="low" and b["k"]=="const" and int(b["v"])<(1<<a["n"]):return and_value(a["a"][0],b)
    if b["k"]=="low" and a["k"]=="const" and int(a["v"])<(1<<b["n"]):return and_value(a,b["a"][0])
    if (a["k"]=="const" and a["v"]=="0") or (b["k"]=="const" and b["v"]=="0"):return literal(0)
    if a["k"]=="const" and a["v"]=="1" and b["b"]<=1:return b
    if b["k"]=="const" and b["v"]=="1" and a["b"]<=1:return a
    if a==b:return a
    return {"k":"bool_and" if max(a["b"],b["b"])<=1 else "and64","a":[a,b],"b":min(a["b"],b["b"])}

def sub_value(a,b):
    need(a["k"]!="ptr" and b["k"]!="ptr","integer wrapping subtraction certificate")
    if a["k"]==b["k"]=="const":return literal((int(a["v"])-int(b["v"]))&U64)
    return {"k":"sub64","a":[a,b],"b":64}

def pointer_key(p):
    need(type(p) is dict and p.get("k")=="ptr" and type(p["offset"]) is int
         and p["offset"]%8==0,"exact qword pointer cell")
    return p["region"]+":"+str(p["offset"])

def value_width(x,depth=0):
    need(type(x) is dict and depth<=256 and type(x.get("b")) is int and 0<=x["b"]<=64,
         "finite typed saved integer expression")
    k=x["k"]
    if k=="const":
        need(type(x["v"]) is str and re.fullmatch(r"(?:0|[1-9][0-9]*)",x["v"])
             and 0<=int(x["v"])<=U64 and x["b"]==int(x["v"]).bit_length(),"canonical exact literal")
    elif k in ("var","unknown_reg","unobserved_flag","arbitrary_accessible_stack_qword"):
        if k=="var":need(type(x["name"]) is str,"typed source symbol")
    else:
        need(k in ("not","eq","lt","le","bool_and","and64","sub64","low","set_low8","normal_call_result")
             and type(x.get("a")) is list,"restricted saved expression grammar")
        for a in x["a"]:value_width(a,depth+1)
        if k=="normal_call_result":
            c=CALLS.get(x.get("site"))
            need(c is not None and x["callee"]==c["callee"] and len(x["a"])==len(c["args"]) and x["b"]==64
                 and x["activation"]=="one arbitrary paired f10 invocation"
                 and x["event"]=="one matched source/machine call event at this site",
                 "full-u64 matched invocation witness, not a deterministic narrowed callee value")
    return x["b"]



def check_call_certificate(t,row,block,slots,mem,regs):
    site=row["text_offset"];c=CALLS[site];contract=t["normal_callee_contract"]
    need(block["name"]==c["block"] and row["next_offset"]==c["next"],"exact saved source call site")
    need(regs.get("rbp")==ptr("frame",0) and regs.get("rsp")==ptr("frame",-1808)
         and regs.get("rdi")==ptr("frame",-1808) and regs.get("rsi")==ptr("frame",-1296),
         "full argument/result pointers and live parent registers before CALL")
    need(mem.get("frame:-8")==ptr("output") and mem.get("frame:0")==ptr("caller_bp")
         and mem.get("frame:8")==ptr("return_ip"),"saved parent controls before conditional call")
    args=[]
    for j,name in enumerate(c["args"]):
        source_cell="frame:"+str(slots[name]["offset"]);argument_cell="frame:"+str(-1808+16*j)
        need(source_cell in mem and argument_cell in mem and mem[source_cell]==mem[argument_cell],
             "source value equals complete actual argument payload")
        value=mem[argument_cell];value_width(value);args.append(value)
    result={"k":"normal_call_result","activation":"one arbitrary paired f10 invocation","site":site,
            "callee":c["callee"],"event":"one matched source/machine call event at this site","a":args,"b":64}
    expected_reads=[{"address":ptr("frame",-1808+16*j),"width":64,"value":a,
                     "origin":"callee argument payload under its normal interface"} for j,a in enumerate(args)]
    result_write={"address":ptr("frame",-1296),"width":64,"value":result}
    need(contract["site"]==site and contract["callee"]==c["callee"] and contract["source_result"]==c["result"]
         and contract["source_operation"]=="call" and contract["direct_target"]==c["target"]
         and contract["normal_continuation"]==c["next"] and contract["args"]==args
         and contract["result"]==result and contract["argument_payload_reads"]==expected_reads,
         "complete ordered full-u64 event certificate")
    need(contract["argument_payload_bytes"]==8*len(args) and contract["argument_stride"]==16
         and contract["padding_read_or_initialized_claimed"] is False
         and contract["result_write"]==result_write and contract["whole_u64_result"] is True
         and contract["no_upper_bit_zeroing_or_return_code_assumed"] is True,
         "only payload cells and complete opaque u64 result")
    need(contract["before"]=={"RBP":ptr("frame"),"RSP":ptr("frame",-1808),
                             "RDI":ptr("frame",-1808),"RSI":ptr("frame",-1296)}
         and contract["normal_after"]=={"RBP":ptr("frame"),"RSP":ptr("frame",-1808),
                                       "continuation":c["next"],"result":result},
         "conditional exact parent return state")
    geometry=contract["control_geometry"]
    need(geometry["CALL_return"]==[-1816,-1808] and geometry["callee_saved_parent_BP"]==[-1824,-1816]
         and geometry["callee_BP"]==-1824 and geometry["child_complete_span"]==c["translated_span"]
         and geometry["parent_complete_span"]==[-1808,16],"both CALL/RET control qwords and complete activation")
    keep=contract["parent_preservation"]
    need(keep["complete_activation"]==[-1808,16] and keep["exception_result_qword"]==[-1296,-1288]
         and keep["saved_output_pointer"]==[-8,0] and keep["saved_BP"]==[0,8]
         and keep["incoming_return"]==[8,16]
         and keep["all_other_parent_bytes_preserved"]=="Required normal-callee contract, not inferred from this abstract map.",
         "complete parent preservation is a stated premise, not interval inference")
    outer=contract["enclosing_region_preservation"]
    need(outer["caller_argument_payloads"] is True and outer["caller_external_output_qword"] is True
         and outer["immutable_code"] is True and "explicit callee frame-condition premise" in outer["allowed_modified_regions"],
         "outer source/argument/output/code preservation remains required")
    if c["callee"]=="f38":
        need(contract["atomic_shared_target"] is None
             and contract["contract_kind"]=="EXISTING_FIXED_HELPER_RELATION_WITH_ALL_ITS_PRECONDITIONS",
             "existing helper relation stays separately conditional")
    else:
        target=contract["atomic_shared_target"]
        need(target["address"]==args[0] and target["bytes"]==8
             and target["physical_isolation_from_entire_live_parent_and_external_regions_required"] is True
             and contract["contract_kind"]=="EXPLICIT_MATCHED_NORMAL_CALLEE_EVENT_AND_PARENT_PRESERVATION_PREMISE",
             "effectful callee requires entire live parent and enclosing physical isolation")
    need(contract["child_instructions_or_physical_effects_executed"] is False
         and "no totality" in contract["nonreturning_or_faulting_callee_execution"],
         "callee execution and unconditional termination are not supplied")
    need(all(t["flags_forget"].get(flag) is True for flag in FLAGS)
         and set(t["flags_forget"])==set(FLAGS)|{"reason"}
         and t["register_forget"]["registers"]==["rax","rcx","rdx","rdi","rsi"],
         "all six flags and all five modeled volatile GPRs forgotten")
    need(t["memory_reads"]==[] and t["register_writes"]==[] and t["flags_read"]==[]
         and t["memory_writes"]==[{"address":ptr("frame",-1816),"width":64,"value":ptr("code",c["next"]),
                                  "origin":"near CALL return address at uniform code bias"}],
         "CALL transfer itself only records its control qword")
    mem["frame:-1296"]=result
    for name in ("rax","rcx","rdx","rdi","rsi"):regs.pop(name,None)
    return result,{"address":ptr("frame",-1296),"width":64,"origin":"conditional normal callee result"}



def trace_certificate(trace, index, block, slots, phase, path=None):
    need(type(trace) is list and trace and len(trace)<=400,"bounded complete saved straight/path certificate")
    if phase=="prologue":
        regs={"rbp":ptr("caller_bp"),"rsp":ptr("frame",8),"rdi":ptr("arguments"),"rsi":ptr("output")}
        mem={"frame:8":ptr("return_ip"),"frame:-1808":{"k":"arbitrary_accessible_stack_qword","b":64}}
        for j,name in enumerate(("slot","before","count","current","selected","reason")):
            mem["arguments:"+str(16*j)]=var("f10.start."+name)
    else:
        need(phase=="body" and block is not None,"only explicit prologue or source-block scope")
        regs={"rbp":ptr("frame"),"rsp":ptr("frame",-1808)}
        mem={"frame:-8":ptr("output"),"frame:0":ptr("caller_bp"),"frame:8":ptr("return_ip")}
        for p in block["params"]:
            mem["frame:"+str(slots[p["name"]]["offset"])]=var("f10."+block["name"]+"."+p["name"],64 if p["type"]=="u64" else 1)
    flags={"CF":None,"ZF":None};writers={"CF":None,"ZF":None}
    conditions=[];all_reads=[];writes=[];assigned=[];calls=[];edges=[];visited=[]
    left=False;returned=False;end_kind=None;next_pc=trace[0]["offset"]
    for ti,t in enumerate(trace):
        pc=t["offset"];need(pc in index and pc==next_pc and pc not in visited,"exact acyclic saved trace successor")
        visited.append(pc);row=index[pc];op=normal_op(row["mnemonic"])
        need(t["end"]==row["next_offset"] and t["op"]==op and t["condition"]==conditions,
             "every trace record is bound to the exact raw row and preceding path condition")
        if phase=="prologue":need(25073<=pc<25179 and row["next_offset"]<=25179,"whole prologue extent")
        else:
            need(BLOCKS[block["name"]]<=pc<block["machine_end"],"no hidden excursion outside this HIA block")
        expected={"offset":pc,"end":row["next_offset"],"op":op,"condition":list(conditions),
                  "register_writes":[],"memory_reads":[],"memory_writes":[],"flags_read":[]}
        operands=row["operands"]
        def reg_read(o):
            need(o["kind"]=="register" and o["bit_offset"]==0,"fixed low register view")
            need(o["parent"] in regs,"modeled volatile register cannot be read after CALL before a fresh definition")
            v=regs[o["parent"]]
            return v if o["width"]==64 else low_value(v,o["width"])
        def address(o):
            need(o["kind"]=="memory" and o["index"] is None and o["scale"]==1 and o["address_width"]==64,"unindexed address certificate")
            base=regs.get(o["base"])
            need(type(base) is dict and base.get("k")=="ptr","known symbolic memory base")
            return ptr(base["region"],base["offset"]+o["displacement"])
        def read(o):
            if o["kind"]=="register":return reg_read(o)
            if o["kind"]=="immediate":return literal(encoded_integer(o)&U64)
            need(o["kind"]=="memory" and o["width"]==64,"complete qword operand read")
            a=address(o);k=pointer_key(a);need(k in mem,"saved read has an initialized complete cell")
            v=mem[k];expected["memory_reads"].append({"address":a,"width":64,"value":v});return v
        def write(o,v):
            if o["kind"]=="register":
                name=o["parent"];width=o["width"]
                if width==64:regs[name]=v
                elif width==32:regs[name]=low_value(v,32)
                else:
                    need(width==8 and v.get("k")!="ptr","only low-byte partial write")
                    previous=regs.get(name,{"k":"unknown_reg","name":name,"b":64})
                    need(previous.get("k")!="ptr","no byte overwrite of symbolic pointer")
                    regs[name]={"k":"set_low8","a":[previous,low_value(v,8)],"b":64}
                expected["register_writes"].append({"register":name,"operand_width":width,"value":regs[name]})
                return
            need(o["kind"]=="memory" and o["width"]==64,"complete qword operand store")
            a=address(o);k=pointer_key(a)
            permitted=(a["region"]=="frame" and -1808<=a["offset"]<=-16
                       or a["region"]=="output" and a["offset"]==0
                       or phase=="prologue" and a["region"]=="frame" and a["offset"]==-8)
            need(permitted,"ordinary store remains private frame or declared output qword")
            if a["region"]=="output":need(v.get("k")!="ptr","complete integer output")
            mem[k]=v;writes.append({"address":a,"width":64})
            expected["memory_writes"].append({"address":a,"width":64,"value":v})
            if block and a["region"]=="frame":
                local=[x for x in block["ops"] if slots[x["name"]]["offset"]==a["offset"]]
                need(len(local)<=1,"unique assigned source cell")
                if local:assigned.append({"name":local[0]["name"],"offset":a["offset"],"value":v})
        def flag_read(name):
            v=flags[name];need(v is not None and v.get("k")!="unobserved_flag" and type(writers[name]) is int,"known reaching CF/ZF writer")
            expected["flags_read"].append({"flag":name,"value":v,"writer":writers[name]});return v
        def put_flags(cf,zf):
            flags.update(CF=cf,ZF=zf);writers.update(CF=pc,ZF=pc)
            expected["flags_written"]={"CF":cf,"ZF":zf,"other_flags":"Not observed in this fragment; no preservation claim."}
            expected["flags_source"]=pc
        if op in ("mov","movzx"):
            need(len(operands)==2,"two explicit move operands")
            dest,src=operands;v=read(src)
            if op=="movzx":
                need(src["kind"]=="register" and src["width"]==8 and dest["kind"]=="register" and dest["width"]==32,"exact zero extension")
                v=low_value(v,8)
            write(dest,v)
        elif op=="lea":
            need(len(operands)==2 and operands[0]["kind"]=="register" and operands[0]["width"]==64,"full pointer LEA")
            write(operands[0],address(operands[1]))
        elif op in ("and","sub"):
            need(len(operands)==2 and operands[0]["kind"]=="register" and operands[0]["width"]==64,"qword ALU destination")
            dest,src=operands;a,b=read(dest),read(src)
            if a.get("k")=="ptr":
                need(phase=="prologue" and op=="sub" and dest["parent"]=="rsp" and eq_const(b,1808),"only declared stack allocation")
                v=ptr(a["region"],a["offset"]-1808)
                put_flags({"k":"unobserved_flag","name":"allocation_CF","b":1},{"k":"unobserved_flag","name":"allocation_ZF","b":1})
            else:
                v=and_value(a,b) if op=="and" else sub_value(a,b)
                put_flags(literal(0) if op=="and" else compared("lt",a,b),compared("eq",v,literal(0)))
            write(dest,v)
        elif op in ("cmp","test"):
            need(len(operands)==2 and operands[0]["width"]==64,"full qword comparison")
            a,b=read(operands[0]),read(operands[1])
            put_flags(compared("lt",a,b) if op=="cmp" else literal(0),
                      compared("eq",a,b) if op=="cmp" else compared("eq",and_value(a,b),literal(0)))
        elif op=="setcc":
            need(len(operands)==1 and operands[0]["kind"]=="register" and operands[0]["width"]==8,"low-byte SETcc")
            mn=row["mnemonic"]
            if mn=="setb":value=flag_read("CF")
            elif mn=="sete":value=flag_read("ZF")
            elif mn=="setne":value=negated(flag_read("ZF"))
            else:
                need(mn=="setbe","only fixed unsigned-or-equal condition")
                cf,zf=flag_read("CF"),flag_read("ZF")
                value=negated(and_value(negated(cf),negated(zf)))
                if cf["k"]=="lt" and zf["k"]=="eq" and cf["a"]==zf["a"]:value=compared("le",*cf["a"])
            write(operands[0],value)
        elif op=="push":
            need(phase=="prologue" and pc==25073 and len(operands)==1 and operands[0]["kind"]=="register"
                 and operands[0]["parent"]=="rbp" and operands[0]["width"]==64 and regs["rsp"]==ptr("frame",8),
                 "sole normal saved-parent-BP push")
            v=read(operands[0]);regs["rsp"]=ptr("frame");mem["frame:0"]=v
            expected["register_writes"].append({"register":"rsp","operand_width":64,"value":regs["rsp"]})
            expected["memory_writes"].append({"address":ptr("frame"),"width":64,"value":v})
        elif op=="call":
            need(phase=="body" and pc in CALLS,"only explicit three normal callee cuts")
            result,cw=check_call_certificate(t,row,block,slots,mem,regs)
            c=CALLS[pc];contract=t["normal_callee_contract"]
            calls.append({"site":pc,"callee":c["callee"],"source_result":c["result"],"args":contract["args"],"result":result})
            writes.append(cw)
            flags={"CF":None,"ZF":None};writers={"CF":None,"ZF":None}
            expected["memory_writes"]=t["memory_writes"]
            expected["normal_callee_contract"]=contract
            expected["register_forget"]=t["register_forget"];expected["flags_forget"]=t["flags_forget"]
        elif op=="leave":
            need(not left and regs.get("rbp")==ptr("frame") and regs.get("rsp")==ptr("frame",-1808)
                 and mem.get("frame:0")==ptr("caller_bp"),"normal balanced frame before LEAVE")
            regs["rbp"]=ptr("caller_bp");regs["rsp"]=ptr("frame",8);left=True
            expected["memory_reads"].append({"address":ptr("frame"),"width":64,"value":mem["frame:0"]})
            expected["register_writes"].extend([{"register":"rbp","operand_width":64,"value":regs["rbp"]},
                                               {"register":"rsp","operand_width":64,"value":regs["rsp"]}])
        elif op=="ret":
            need(left and not returned and regs.get("rsp")==ptr("frame",8) and mem.get("frame:8")==ptr("return_ip")
                 and "output:0" in mem and ti==len(trace)-1,"normal RET uses unchanged complete return qword")
            regs["rsp"]=ptr("frame",16);returned=True;end_kind="ret"
            expected["memory_reads"].append({"address":ptr("frame",8),"width":64,"value":mem["frame:8"]})
            expected["register_writes"].append({"register":"rsp","operand_width":64,"value":regs["rsp"]})
        elif op=="jcc":
            need(row["mnemonic"]=="je","only fixed full-function JE")
            decision=flag_read("ZF")
        else:need(op=="jmp","all fixed certificate instructions accounted for")
        need(t==expected,"complete saved transfer fields agree with independent fixed equation check at "+str(pc))
        all_reads.extend({"instruction":pc,**r} for r in expected["flags_read"])
        if op=="jcc":
            if ti+1<len(trace):chosen=trace[ti+1]["offset"]
            else:
                need(path is not None and path["kind"]=="goto","branch at a recorded source-block exit")
                chosen=BLOCKS[path["target"]]
            allowed=raw_targets(row);need(chosen in allowed,"saved path takes one actual branch")
            fact=decision if chosen==row["control"]["target"] else negated(decision)
            if not eq_const(fact,1):
                need(not eq_const(fact,0),"no literal-false path reported as active")
                need(not conditions or conditions==[fact],"single source conditional per fixed local block")
                conditions=[fact]
            next_pc=chosen;edges.append((pc,chosen))
        elif op=="jmp":
            next_pc=row["control"]["target"];edges.append((pc,next_pc))
        elif op=="ret":
            next_pc="return";edges.append((pc,"return"))
        else:
            next_pc=row["next_offset"];edges.append((pc,next_pc))
            if op=="call":edges.append((pc,"callee:"+str(CALLS[pc]["target"])))
    need(mem.get("frame:-8")==ptr("output") and mem.get("frame:0")==ptr("caller_bp")
         and mem.get("frame:8")==ptr("return_ip"),"original private output/control cells preserved across this certificate")
    if phase=="prologue":
        need(next_pc==25179 and len(trace)==17 and regs.get("rbp")==ptr("frame")
             and regs.get("rsp")==ptr("frame",-1808),"exact prologue establishes the body frame")
        for name in ("slot","before","count","current","selected","reason"):
            need(mem.get("frame:"+str(slots[name]["offset"]))==var("f10.start."+name),
                 "complete external argument payload reaches declared entry slot")
        need(not returned and not calls and not assigned and not conditions,"pure fixed prologue certificate")
    else:
        need(path is not None and assigned==path["assigned"] and calls==path["calls"]
             and writes==path["writes"] and conditions==path["condition"],"all source-cell writes and ordered calls/conditions retained")
        if path["kind"]=="ret":
            need(returned and next_pc=="return" and regs.get("rbp")==ptr("caller_bp")
                 and regs.get("rsp")==ptr("frame",16) and mem["output:0"]==path["value"]
                 and sum(w["address"]["region"]=="output" for w in writes)==1,
                 "one complete output qword and normal return controls")
        else:
            need(path["kind"]=="goto" and not left and not returned and next_pc==BLOCKS[path["target"]]
                 and regs.get("rbp")==ptr("frame") and regs.get("rsp")==ptr("frame",-1808)
                 and all(w["address"]["region"]!="output" for w in writes),"complete live frame at source successor")
    return {"instruction_offsets":visited,"edges":edges,"flag_reads":all_reads,"assigned":assigned,
            "calls":calls,"writes":writes,"memory":mem,"registers":regs,"condition":conditions,
            "next":next_pc,"normal_return":returned}

def all_trace_certificates(blocks,slots,proof,index,expected_edges):
    byname={b["name"]:b for b in blocks}
    pre=trace_certificate(proof["entry"]["trace"],index,None,slots,"prologue")
    need(pre["instruction_offsets"]==proof["control"]["prologue_instruction_offsets"]
         and proof["entry"]["entry"]==25073 and proof["entry"]["end"]==25179
         and proof["entry"]["frame_bytes"]==1808,"complete original prologue metadata")
    covered=set(pre["instruction_offsets"]);edges=set(pre["edges"]);readrows=[];certificates=[];calls=[];allwrites=[{"block":None,"path":0,"instruction":t["offset"],**w} for t in proof["entry"]["trace"] for w in t["memory_writes"]]
    need(len(proof["entry"]["probe_reads"])==1,"one retained full-qword stack probe")
    probe=proof["entry"]["probe_reads"][0]
    need(probe["address"]==ptr("frame",-1808) and probe["width"]==64
         and probe["value"]=={"k":"arbitrary_accessible_stack_qword","b":64}
         and any(t["offset"]==probe["instruction"] and probe["address"] in [x["address"] for x in t["memory_reads"]]
                 for t in proof["entry"]["trace"]),"prologue probe is a real retained read with no initialized value claim")
    for block,p in zip(blocks,proof["blocks"]):
        local=dict(block);local["machine_end"]=p["end"]
        block_covered=set();block_edges=set()
        for pi,path in enumerate(p["machine_paths"]):
            cert=trace_certificate(path["trace"],index,local,slots,"body",path)
            covered.update(cert["instruction_offsets"]);block_covered.update(cert["instruction_offsets"])
            edges.update(cert["edges"]);block_edges.update(cert["edges"])
            if path["kind"]=="goto":
                target=byname[path["target"]]
                values=[cert["memory"].get("frame:"+str(slots[v["name"]]["offset"])) for v in target["params"]]
                need(values==path["args"] and all(v is not None and v.get("k")!="ptr" for v in values),
                     "every outgoing parallel-copy cell carries the complete source successor value")
            for read in cert["flag_reads"]:
                readrows.append({"function":"f10","block":block["name"],"path":pi,**read})
            for t in path["trace"]:
                if "normal_callee_contract" in t:calls.append({"block":block["name"],"path":pi,"offset":t["offset"],"contract":t["normal_callee_contract"],"register_forget":t["register_forget"],"flags_forget":t["flags_forget"]})
                for w in t["memory_writes"]:allwrites.append({"block":block["name"],"path":pi,"instruction":t["offset"],**w})
            certificates.append({"block":block["name"],"path":pi,"kind":path["kind"],
                                 "instructions":len(cert["instruction_offsets"]),"whole_trace":data_id(path["trace"]),
                                 "complete_assignment_count":len(cert["assigned"]),"callee_sites":[x["site"] for x in cert["calls"]],
                                 "return_or_successor":cert["next"],"raw_operand_equations_matched":True,
                                 "all_condition_reads_have_exact_saved_writer_and_value":True})
        need(block_covered==set(p["instruction_offsets"]),"every fixed block instruction appears in retained path certificates")
        saved_edges={(e["from"],e["to"]) for e in p["all_CFG_edges"]}
        # blockMachine does not duplicate RET edges in this per-block list; the whole-function list retains them.
        need(saved_edges=={e for e in block_edges if e[1]!="return"},"all saved local edges, with explicit whole-function RET boundary")
    need(covered==set(index) and edges==expected_edges and len(certificates)==15,"all 400 instructions and 409 edges reached by fixed certificates")
    need(len(calls)==4 and {c["offset"] for c in calls}==set(CALLS),"four local normal-call records at exactly three sites")
    need(calls==proof["call_contract_traces"],"every complete recorded normal-call interface")
    need(len(readrows)==36 and readrows==proof["flags_read_relations"],"all 36 path CF/ZF reads retain their exact reaching writers and values")
    return {"prologue":data_id(proof["entry"]),"local_certificates":certificates,
            "all_instruction_rows":400,"all_graph_edges":409,"saved_CF_ZF_path_reads":readrows,
            "normal_callee_contract_records":calls,"complete_ordinary_and_CALL_control_write_records":allwrites,
            "unknown_postcall_flags_and_volatile_GPRs_never_read_without_new_definition":True,
            "certificate_equations_only_no_target_or_author_invocation":True}


def substituted(expr,bindings,budget):
    budget[0]+=1;need(budget[0]<=200000,"bounded structural saved-expression substitution")
    value_width(expr)
    kind=expr["k"]
    if kind=="var":
        need(expr["name"] in bindings,"every local source symbol has an entry/edge binding")
        out=bindings[expr["name"]];need(out.get("k")!="ptr" and out["b"]<=expr["b"],"typed substitution preserves entire value")
        return out
    if kind=="const":return expr
    need(kind not in ("unknown_reg","unobserved_flag","arbitrary_accessible_stack_qword","set_low8"),
         "no private machine intermediate in a complete source relation")
    args=[substituted(a,bindings,budget) for a in expr["a"]]
    if kind=="not":return negated(args[0])
    if kind in ("eq","lt","le"):return compared(kind,*args)
    if kind in ("and64","bool_and"):return and_value(*args)
    if kind=="sub64":return sub_value(*args)
    if kind=="low":return low_value(args[0],expr["n"])
    need(kind=="normal_call_result" and expr["site"] in CALLS,"only fixed opaque normal-call witnesses")
    c=CALLS[expr["site"]]
    need(c["callee"]==expr["callee"] and len(args)==len(c["args"]) and expr["b"]==64,
         "same activation/site/callee witness under argument substitution")
    return {"k":"normal_call_result","activation":"one arbitrary paired f10 invocation","site":expr["site"],
            "callee":expr["callee"],"event":"one matched source/machine call event at this site","a":args,"b":64}

def condition_set(xs):
    need(type(xs) is list,"complete conjunction is an array")
    keys=[]
    for x in xs:
        need(value_width(x)<=1 and not eq_const(x,1),"only retained nontrivial exact predicates")
        keys.append(json.dumps(x,sort_keys=True,separators=(",",":")))
    need(len(keys)==len(set(keys)),"no repeated conjunct hides omitted condition")
    return set(keys)

def add_condition(xs,x):
    need(value_width(x)<=1,"boolean entry condition")
    if eq_const(x,1):return xs
    if eq_const(x,0) or any(eq_const(y,0) or y==negated(x) for y in xs):return [literal(0)]
    return xs if x in xs else xs+[x]

def complete_entry_join(blocks,slots,proof):
    byname={b["name"]:b for b in blocks};saved={b["name"]:b for b in proof["blocks"]}
    initial=[var("f10.entry."+name) for name in ("slot","before","count","current","selected","reason")]
    todo=[{"name":"start","args":initial,"condition":[],"route":[],"relations":[],"calls":[]}]
    finals=[];discarded=[];states=0;budget=[0]
    while todo:
        item=todo.pop();states+=1
        need(states<=64 and item["name"] not in item["route"],"complete finite acyclic source entry paths")
        b=byname[item["name"]];p=saved[b["name"]]
        need(len(item["args"])==len(b["params"]),"complete edge vector")
        bindings={"f10."+b["name"]+"."+v["name"]:item["args"][j] for j,v in enumerate(b["params"])}
        for match in p["all_matches"]:
            sp=p["source_paths"][match["source_path"]];mp=p["machine_paths"][match["machine_path"]]
            need(path_signature(sp)==path_signature(mp),"retained local complete equality precedes global substitution")
            source_condition=[substituted(x,bindings,budget) for x in sp["condition"]]
            machine_condition=[substituted(x,bindings,budget) for x in mp["condition"]]
            need(source_condition==machine_condition,"same entry-instantiated local source and machine branch")
            condition=list(item["condition"])
            for x in source_condition:condition=add_condition(condition,x)
            assignments=[{**x,"value":substituted(x["value"],bindings,budget)} for x in sp["assigned"]]
            machine_assignments=[{**x,"value":substituted(x["value"],bindings,budget)} for x in mp["assigned"]]
            need(assignments==machine_assignments,"every entry-instantiated source assignment remains equal")
            calls=[]
            for call in sp["calls"]:
                c=CALLS[call["site"]];args=[substituted(x,bindings,budget) for x in call["args"]]
                value=substituted(call["result"],bindings,budget);value_width(value)
                need(value["k"]=="normal_call_result" and value["site"]==call["site"] and value["a"]==args
                     and value["b"]==64 and call["source_result"]==c["result"],"opaque whole-u64 matched call event")
                calls.append({"site":call["site"],"callee":c["callee"],"source_result":c["result"],"args":args,"result":value})
            machine_calls=[]
            for call in mp["calls"]:
                machine_calls.append({**call,"args":[substituted(x,bindings,budget) for x in call["args"]],
                                      "result":substituted(call["result"],bindings,budget)})
            need(calls==machine_calls,"all ordered global call arguments and event outcomes coincide")
            route=item["route"]+[b["name"]];allcalls=item["calls"]+calls
            relation={"block":b["name"],"source_path":match["source_path"],"machine_path":match["machine_path"],
                      "parameter_bindings":bindings,"instantiated_assignments":assignments,"instantiated_calls":calls}
            relations=item["relations"]+[relation]
            if any(eq_const(x,0) for x in condition):
                discarded.append(route);continue
            need(len(allcalls)<=2 and sum(x["callee"] in ("f11","f12") for x in allcalls)<=1
                 and len({x["site"] for x in allcalls})==len(allcalls),"no repeated site or hidden additional callee")
            if sp["kind"]=="goto":
                args=[substituted(x,bindings,budget) for x in sp["args"]]
                need(args==[substituted(x,bindings,budget) for x in mp["args"]],"all complete outgoing edge values remain equal")
                todo.append({"name":sp["target"],"args":args,"condition":condition,"route":route,"relations":relations,"calls":allcalls})
                continue
            need(sp["kind"]=="ret","whole entry route ends in normal return")
            value=substituted(sp["value"],bindings,budget)
            need(value==substituted(mp["value"],bindings,budget) and value_width(value)<=64,"complete caller return qword equality")
            if b["name"]=="invalid":need(eq_const(value,65),"invalid branch exact 65")
            else:
                c=next(x for x in CALLS.values() if x["block"]==b["name"])
                need(value["k"]=="normal_call_result" and value["callee"]==c["callee"]
                     and value["b"]==64 and value==allcalls[-1]["result"],
                     "effectful-callee result forwarded as arbitrary complete u64")
            finals.append({"kind":"ret","source_block":b["name"],"source_value":value,"machine_result_qword":value,
                           "condition":condition,"route":route,"relations":relations,"calls":allcalls,
                           "source_and_machine_equal_under_explicit_normal_callee_contracts":True,
                           "callee_count":len(allcalls),"atomic_capable_callee_count":sum(x["callee"]!="f38" for x in allcalls),
                           "direct_atomic_instructions":0,"direct_fences":0,"normal_return_output_bytes":8,
                           "original_RBP_RSP_and_return_address_restored":True})
    expected_routes=[
        ["start","invalid"],["start","topology","idlemode","invalid"],["start","topology","idlemode","blockpath"],
        ["start","topology","runningmode","checkblock","invalid"],["start","topology","runningmode","checkblock","blockpath"],
        ["start","topology","runningmode","preempt","invalid"],["start","topology","runningmode","preempt","compensate"]]
    need(states==13 and len(finals)==7 and not discarded and {tuple(x["route"]) for x in finals}=={tuple(x) for x in expected_routes},
         "all seven complete source routes, no omitted literal-false route")
    original=proof["entry_relation"];rows=original["entry_to_normal_return_paths"]
    need(len(rows)==7 and len({tuple(x["route"]) for x in rows})==7,"all distinct saved entry partitions")
    byroute={tuple(x["route"]):x for x in rows}
    for expected in finals:
        actual=byroute[tuple(expected["route"])]
        need(set(actual)==set(expected),"complete saved global path schema")
        need(condition_set(actual["condition"])==condition_set(expected["condition"]),"entire entry conjunction, independent of presentation sort")
        need({k:v for k,v in actual.items() if k!="condition"}=={k:v for k,v in expected.items() if k!="condition"},
             "every complete saved entry path assignment/phi/call/return relation")
        slot,before,count,current,selected,_=initial
        for call in actual["calls"]:
            args=([and_value(before,literal(4294967295)),sub_value(count,literal(1)),current] if call["callee"]=="f38"
                  else [slot,before,sub_value(count,literal(1)),current,selected] if call["callee"]=="f11"
                  else [slot,before,count,current,selected])
            need(call["args"]==args and call["result"]["b"]==64,"entry-to-callee argument algebra preserves full return domain")
    need(original["entry_parameters"]==[{"name":n,"type":"u64","symbol":initial[j]}
          for j,n in enumerate(("slot","before","count","current","selected","reason"))]
         and original["visited_block_states"]==13 and original["constant_excluded_paths"]==[]
         and original["direct_calls_per_path_maximum"]==2
         and original["direct_atomic_capable_callee_calls_per_path_maximum"]==1
         and original["all_callee_return_terms_full_u64"] is True,"whole saved entry relation framing")
    need(type(original["substitution_nodes"]) is int and original["substitution_nodes"]==1058,
         "retained author substitution accounting; independent checker keeps its own separate count")
    return {"source_graph_states":states,"entry_normal_routes":7,
            "independent_saved_substitution_nodes":budget[0],"original_substitution_nodes_retained":1058,
            "all_entry_paths":[{"route":x["route"],"condition":byroute[tuple(x["route"])]["condition"],
                               "result":x["source_value"],"callee_sites":[c["site"] for c in x["calls"]],
                               "complete_saved_relation":data_id(byroute[tuple(x["route"])])} for x in finals],
            "invalid_65_routes":4,"full_u64_block_callee_routes":2,"full_u64_compensation_callee_routes":1,
            "event_witnesses_are_not_deterministic_callee_functions":True,
            "no_return_code_narrowing_or_fault_free_termination_claim":True}


def frame_and_write_join(slots,proof,index,trace_result,helper):
    ranges=[{"kind":"value","name":v["name"],"low":v["offset"],"high":v["offset"]+8,"type":v["type"]} for v in slots.values()]
    ranges.extend([{"kind":"saved_output","low":-8,"high":0},{"kind":"callee_result","low":-1296,"high":-1288}])
    ranges.extend({"kind":"scratch","low":-1808+16*j,"high":-1800+16*j} for j in range(6))
    need(len(ranges)==84 and ranges==proof["layout"]["ranges"],"every source/result/scratch/output slot from independent full-source order")
    for j,a in enumerate(ranges):
        need(-1808<=a["low"]<a["high"]<=0 and a["low"]%8==0 and a["high"]-a["low"]==8,
             "complete private qword interval")
        for b in ranges[j+1:]:need(a["high"]<=b["low"] or b["high"]<=a["low"],"all 84 declared private cells disjoint")
    layout=proof["layout"]
    need(layout["frame_bytes"]==1808 and layout["unnamed_gap"]=={"low":-16,"high":-8,"used_as_source_value":False}
         and layout["saved_BP"]=={"low":0,"high":8} and layout["incoming_return"]=={"low":8,"high":16},
         "padding not invented as a source/control value; two distinct incoming control cells")
    need(layout["external_arguments"]=={"payload_cells":[[16*j,16*j+8] for j in range(6)],"payload_bytes":48,
         "convex_hull_bytes":88,"intervening_padding_not_claimed_read":True},"only 48 external argument bytes, no padded-memory claim")
    geometries=layout["call_geometries"];need(len(geometries)==3,"three complete fixed callee geometries")
    for (site,c),g in zip(CALLS.items(),geometries):
        span=[x-1824 for x in c["child_span"]];args=[[-1808+16*j,-1800+16*j] for j in range(len(c["args"]))]
        kind=("EXISTING_FIXED_HELPER_RELATION_WITH_ALL_ITS_PRECONDITIONS" if c["callee"]=="f38"
              else "EXPLICIT_MATCHED_NORMAL_CALLEE_EVENT_AND_PARENT_PRESERVATION_PREMISE")
        need(g=={"site":site,"callee":c["callee"],"child_RBP_relative_to_parent":-1824,
                 "complete_child_activation":span,"child_contract_span":c["child_span"],
                 "argument_payload_cells":args,"argument_payload_bytes":8*len(args),"padding_not_claimed_read":True,
                 "result_qword":[-1296,-1288],"CALL_return":[-1816,-1808],"child_saved_BP":[-1824,-1816],
                 "parent_complete_activation":[-1808,16],"static_intervals_disjoint":True,
                 "physical_isolation_is_a_required_premise":True,"callee_contract_kind":kind},
             "exact translated child control, argument/result and complete activation geometry")
        need(span==c["translated_span"] and span[1]==-1808 and span[0]<-1824,
             "complete child span, including CALL return and saved parent BP")
        need(all(a[0]>=span[1] and (a[1]<=-1296 or a[0]>=-1288) for a in args),
             "actual caller-owned argument payloads do not overlap child or result")
    activation=proof["complete_activation_memory"]
    need(activation["coordinates"]=="relative to live f10 RBP" and activation["parent_locals"]==[-1808,0]
         and activation["parent_saved_BP"]==[0,8] and activation["parent_incoming_return"]==[8,16]
         and activation["parent_covered_span"]==[-1808,16] and activation["conservative_union_span"]==[-6256,16],
         "complete caller and transitive child envelope includes both read-only and written controls")
    need(activation["conditional_children"]==[{"site":g["site"],"callee":g["callee"],
          "complete_span":g["complete_child_activation"],"contract_kind":g["callee_contract_kind"]} for g in geometries],
         "all three child envelopes remain explicit conditional contracts")
    footprint=proof["combined_may_write_footprint"]
    need(footprint["parent_locals"]==[-1808,0] and footprint["parent_saved_BP"]==[0,8]
         and footprint["result_qword_in_parent"]==[-1296,-1288]
         and footprint["external_output"]=={"bytes":8,"region":"output","offset":0,"only_at_normal_f10_return":True}
         and footprint["complete_footprint_for_all_hardware_effects_claimed"] is False
         and footprint["conditional_child_complete_span_overapproximations"]==
             [{"site":g["site"],"callee":g["callee"],"range":g["complete_child_activation"]} for g in geometries],
         "ordinary caller footprint is not a bound on all callee shared-memory effects")
    ordinary=[];controls=[];all_sites=set()
    for w in trace_result["complete_ordinary_and_CALL_control_write_records"]:
        pc=w["instruction"];row=index[pc];a=w["address"]
        need(w["width"]==64 and type(a) is dict and a["k"]=="ptr","all saved writes are complete region-relative qwords")
        if pc in CALLS:
            need(a==ptr("frame",-1816) and w["value"]==ptr("code",CALLS[pc]["next"])
                 and w["origin"]=="near CALL return address at uniform code bias","conditional CALL control store")
            controls.append(w);continue
        need(row["mnemonic"] in ("mov","movabs","push"),"no omitted ordinary memory-writing instruction family")
        if row["mnemonic"]=="push":need(pc==25073 and a==ptr("frame"),"sole parent BP push")
        else:
            need(row["operands"][0]["kind"]=="memory" and row["operands"][0]["width"]==64,
                 "retained ordinary write corresponds to explicit raw destination")
            need((a["region"]=="frame" and -1808<=a["offset"]<=-8)
                 or (a["region"]=="output" and a["offset"]==0),"ordinary writes stay private or in declared output")
        need(not (a["region"]=="frame" and a["offset"]==8),"incoming return address is never written by ordinary f10")
        ordinary.append(w);all_sites.add(pc)
    raw_sites={pc for pc,row in index.items() if row["mnemonic"]=="push" or any(o["kind"]=="memory" and "write" in o["access"] for o in row["operands"])}
    need(all_sites==raw_sites and {x["instruction"] for x in controls}==set(CALLS),
         "complete independent raw ordinary-write inventory and three CALL control sites")
    output_sites={w["instruction"] for w in ordinary if w["address"]["region"]=="output"}
    need(output_sites=={27437,27563,27603},"all three normal-return output qword stores")
    need(all(x["value"].get("k")!="ptr" for x in ordinary if x["address"]["region"]=="output"),
         "full integer output values, not pointers")
    env=proof["callee_evidence"]
    need(proof["caller_has_direct_atomic_fence_shift_or_UD2"] is False
         and proof["complete_f11_or_f12_behavior_or_return_codes_proved_here"] is False
         and proof["atomic_or_fence_physical_effects_qualified"] is False
         and proof["unconditional_callee_termination_or_no_fault_claimed"] is False
         and proof["undefined_or_forgotten_flags_observed"] is False,
         "all original conditional/callee/physical qualification exclusions remain explicit")
    return {"complete_84_cell_layout":ranges,"call_geometries":geometries,
            "complete_activation_memory":activation,"saved_combined_may_write_footprint":footprint,
            "all_ordinary_memory_write_sites":sorted(all_sites),"all_ordinary_saved_write_records":ordinary,
            "all_CALL_control_write_records":controls,"normal_output_write_sites":sorted(output_sites),
            "conditional_callee_result_qword":[-1296,-1288],
            "all_raw_ordinary_write_sites_accounted_for":True,
            "incoming_parent_RET_qword_read_only":True,
            "additional_effectful_shared_target_isolation":["complete live parent [-1808,16)","all enclosing argument payloads",
                "enclosing external output qword","immutable code","every contracted child private activation"],
            "physical_nonaliasing_and_no_extra_callee_or_async_writes_are_premises_not_offset_conclusions":True,
            "shared_event_and_hardware_fence_effects_not_reconstructed_or_qualified":True}


def bound_callee_evidence(data,blocks,proof,helper,interface):
    need(helper["schema"]=="heptakernel.ready-helper-machine-block-relation.v1"
         and helper["status"]=="CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS"
         and (helper["instruction_count"],helper["bytes"],helper["HIA_blocks"],helper["CFG_edge_count"])==(328,1998,13,339),
         "exact earlier helper theorem remains a saved conditional input")
    for key in ("all_source_assignments_and_parallel_edge_values_equal","all_return_values_normalized","all_shift_trap_edges_unreachable_from_typed_function_entry"):
        need(helper[key] is True,"retained helper relation "+key)
    need(helper["undefined_or_forgotten_flags_observed"] is False
         and helper["observer"]["all_inputs_and_instruction_bytes_bound"] is True,"retained helper input/flag boundary")
    text=data["source"].decode("ascii");function_rows=[]
    for name,width,entry in (("f38",64,70373),("f39",32,71924)):
        m=re.search(r"^fn "+name+r"\([^\n]*\n(?:(?!^end$).*\n)*?end\n",text,re.M)
        need(m is not None,"entire fixed helper source function")
        hs=[x for x in helper["functions"] if x["name"]==name];need(len(hs)==1,"one helper saved function")
        hs=hs[0];blocks_names=re.findall(r"^block ([a-z_]+)\(",m[0],re.M)
        need([x["name"] for x in hs["blocks"]]==blocks_names and hs["all_returns_normalized_bits"]==width
             and hs["entry"]["entry"]==entry,"whole helper function boundaries and retained result width")
        function_rows.append({"name":name,"source_byte":m.start(),"source_bytes":len(m[0].encode("ascii")),
                              "entry":entry,"blocks":blocks_names,"normalized_output_bits":width})
    env=proof["callee_evidence"];hr=env["helper_relation"]
    need(hr["git_blob"]==FIXED["helper_relation"]["git_blob"] and hr["source_functions"]==function_rows
         and hr["complete_activation"]==helper["complete_activation_memory"]
         and hr["all_original_preconditions"]==helper["preconditions"]
         and hr["full_u64_output_is_not_narrowed"] is True
         and hr["normal_return_contract_adopted_only_under_all_original_premises"] is True,
         "same complete helper inputs and all original premises, no narrowing")
    need(helper["complete_activation_memory"]["f38_and_nested_f39"]["covered_span"]==[-2192,16]
         and helper["complete_activation_memory"]["standalone_f39"]["covered_span"]==[-800,16],
         "helper control-inclusive footprint remains conditional")
    need(interface["schema"]=="heptakernel.ready-f10-three-call-data-interface.v1"
         and interface["selected_instructions"]==51 and interface["selected_bytes"]==327,
         "earlier complete three-call interface")
    need(interface["geometry"]["parent_complete_activation"]==[-1808,16]
         and interface["geometry"]["callee_entry_SP"]==-1816
         and interface["geometry"]["callee_BP_after_normal_push_RBP"]==-1824
         and interface["geometry"]["result_qword_offset_in_child_coordinates"]==528,"same exact interface geometry")
    for site,c in CALLS.items():
        w=[x for x in interface["selected_windows"] if x["callee"]==c["callee"]]
        need(len(w)==1,"one complete earlier callee window")
        w=w[0];b=next(x for x in blocks if x["name"]==c["block"]);op=next(x for x in b["ops"] if x["op"]=="call")
        need(w["source_block"]==c["block"] and w["source_call"]==op["raw"]
             and w["call"]["offset"]==site and w["call"]["target"]==c["target"]
             and w["call"]["normal_continuation"]==c["next"],"same source and raw CALL in earlier interface")
        need(w["setup"]["RDI_relative_to_P"]==-1808 and w["setup"]["RSI_relative_to_P"]==-1296
             and w["setup"]["preCALL_RBP"]=="P" and w["setup"]["preCALL_RSP"]=="P-1808",
             "same whole actual vector setup")
        copies=[{"name":x["source_name"],"slot":x["source_slot"],"cell":x["argument_vector_qword"],
                 "bytes":x["bytes_copied"],"stride":x["stride_bytes"]} for x in w["argument_copies"]]
        need(copies==[{"name":name,"slot":c["source_slots"][j],"cell":[-1808+16*j,-1800+16*j],"bytes":8,"stride":16}
                     for j,name in enumerate(c["args"])],"all earlier complete argument copy windows")
        rr=w["result_reload"]
        need(rr["source_qword"]==[-1296,-1288] and rr["destination_source_variable"]==c["result"]
             and rr["destination_qword"]==[c["result_slot"],c["result_slot"]+8]
             and rr["bytes"]==8 and rr["range_not_narrowed"]==["0",str(U64)],"same unrestricted full-u64 reload")
    need(env["call_interface"]=={"git_blob":FIXED["interface"]["git_blob"],"selected_instructions":51,"selected_bytes":327,
          "geometry":interface["geometry"],"earlier_value_gap_addressed_by_this_new_local_relation":True},
         "complete earlier interface evidence matches")
    need(env["atomic_callees"]=={"names":["f11","f12"],"status":"EXPLICIT_CONDITIONAL_NORMAL_EVENT_INTERFACE_ONLY",
          "same_source_and_machine_event_required":True,"whole_u64_return_witness":True,
          "normal_return_and_private_parent_preservation_assumed":True,
          "enclosing_arguments_output_and_immutable_code_preservation_assumed":True,
          "callee_behavior_or_return_codes_proved_here":False,"atomic_or_fence_effects_proved_here":False},
         "f11/f12 remain opaque normal-event and frame-preservation premises")
    return {"helper_relation":hr,"call_interface":env["call_interface"],"atomic_callees":env["atomic_callees"],
            "no_callee_replay_or_later_qualification_imported":True}

def source_array_literal(source,marker):
    text=source.decode("ascii");need(text.count(marker)==1,"one fixed documentary array")
    tail=text[text.index(marker)+len(marker):]
    value,end=json.JSONDecoder(object_pairs_hook=duplicate_free,parse_int=integer,
                               parse_float=lambda x:(_ for _ in ()).throw(Refusal("non-string documentary literal"))).raw_decode(tail)
    need(type(value) is list and all(type(x) is str for x in value) and end<=16384,"finite literal array of strings")
    return value

def original_scope_and_controls(data,proof):
    need(proof["schema"]=="heptakernel.ready-selector-f10-full-caller-relation.v1"
         and proof["status"]=="CONDITIONAL_FIXED_F10_FULL_CALLER_REFINEMENT_PASS",
         "complete original conditional caller result")
    need((proof["full_decoded_instruction_count"],proof["full_function_bytes"],proof["ordinary_instruction_transfers"],
          proof["conditional_normal_callee_steps"],proof["HIA_blocks"],proof["source_statement_count"])==(400,2539,397,3,9,31),
         "ordinary transfers versus three conditional cuts remain distinct")
    for key in ("all_source_assignments_parallel_edges_and_call_arguments_equal","all_normal_return_values_equal_under_callee_contracts",
                "all_instruction_bytes_and_CFG_edges_accounted"):
        need(proof[key] is True,"saved whole-caller relation "+key)
    expected_scope={k:0 for k in ("target_execution","CPU_emulation","concrete_CPU_test_inputs","object_loading",
        "old_project_method_calls","old_decoder_calls","old_helper_proof_calls","compiler_calls","native_units","guest_boots","refs_written")}
    need(proof["scope"]==expected_scope,"original zero-execution scope retained")
    for field in ("trust_boundary","not_proved"):
        need(proof[field]==source_array_literal(data["checker"],field+":"),"every original documentary limitation remains verbatim")
    controls=proof["semantic_negative_controls"]
    expected=[("compare_pick_with_current_instead_of_selected",27073),("swap_f11_depart_argument_for_selected",27362),
              ("truncate_f11_return_to_low32_before_source_result_store",27416),("redirect_f12_call_to_f11",27530)]
    need(len(controls)==4,"all four original semantic metadata refusals retained")
    for row,(name,offset) in zip(controls,expected):
        need(row["name"]==name and row["offset"]==offset and row["status"]=="REFUSED"
             and type(row["reason"]) is str and row["reason"] and row["scope"]==
                 "Only normalized in-memory metadata is changed. No modified binary, target or callee is entered.",
             "saved refusal identity and its metadata-only boundary")
    return {"complete_original_scope":proof["scope"],"original_semantic_metadata_refusals":controls,
            "original_controls_reexecuted":False,"all_original_trust_boundaries":proof["trust_boundary"],
            "all_original_not_proved_items":proof["not_proved"]}


def new_metadata_refusals(blocks,slots,proof,index):
    b=next(x for x in blocks if x["name"]=="compensate")
    pb=next(x for x in proof["blocks"] if x["name"]=="compensate")
    original=next(t for t in pb["machine_paths"][0]["trace"] if t["offset"]==27404)
    cases=[]
    for name in ("truncate opaque event result to u32","preserve one postcall arithmetic flag","omit incoming parent RET from preservation span"):
        t=parse(dump(original))
        if name=="truncate opaque event result to u32":t["normal_callee_contract"]["result"]["b"]=32
        elif name=="preserve one postcall arithmetic flag":t["flags_forget"]["CF"]=False
        else:t["normal_callee_contract"]["parent_preservation"]["complete_activation"]=[-1808,8]
        regs={"rbp":ptr("frame"),"rsp":ptr("frame",-1808),"rdi":ptr("frame",-1808),"rsi":ptr("frame",-1296)}
        mem={"frame:-8":ptr("output"),"frame:0":ptr("caller_bp"),"frame:8":ptr("return_ip")}
        for j,(arg,value) in enumerate(zip(CALLS[27404]["args"],original["normal_callee_contract"]["args"])):
            mem["frame:"+str(slots[arg]["offset"])]=value;mem["frame:"+str(-1808+16*j)]=value
        reason=None
        try:check_call_certificate(t,index[27404],b,slots,mem,regs)
        except Refusal as e:reason=str(e)
        need(reason is not None,"new independent metadata refusal must reject "+name)
        cases.append({"name":name,"status":"REFUSED","reason":reason,"mutated_data":data_id(t)})
    return {"count":3,"cases":cases,
            "scope":"Mutated copies of one saved call certificate; only this new reader's finite data predicates are called.",
            "original_author_controls_or_targets_reexecuted":False}

def review_saved_data(data):
    proof=parse(data["proof"]);decoder=parse(data["decoder"])
    provenance=saved_originals(data,proof,decoder)
    helper,interface,ancestors=saved_ancestry(data,proof,decoder)
    blocks,slots,source=source_join(data,proof,interface)
    local=local_source_relations(blocks,slots,proof)
    index,edges,raw=raw_graph(data,proof,decoder,helper,interface)
    callees=bound_callee_evidence(data,blocks,proof,helper,interface)
    traces=all_trace_certificates(blocks,slots,proof,index,edges)
    entry=complete_entry_join(blocks,slots,proof)
    geometry=frame_and_write_join(slots,proof,index,traces,helper)
    controls=original_scope_and_controls(data,proof)
    refusals=new_metadata_refusals(blocks,slots,proof,index)
    return {"schema":"heptakernel.f10-independent-full-caller-saved-review.v1","status":STATUS,
            "evidence_level":"Independent saved-data custody, full-source expression and fixed-trace certificate checks; no target or previous proof invocation.",
            "bound_original":provenance,"bound_ancestors":ancestors,"whole_source_and_76_SSA_cells":source,
            "complete_400_raw_rows_and_409_edges":raw,"all_15_local_source_relations":local,
            "complete_saved_trace_certificate_checks":traces,"all_seven_entry_routes":entry,
            "conditional_callee_evidence":callees,"ordinary_writes_and_complete_activation":geometry,
            "original_scope_and_saved_controls":controls,"new_saved_metadata_refusals":refusals,
            "unchanged_original_thirteen_preconditions":proof["preconditions"],
            "remaining_obligations":[
                "All thirteen original sufficient premises remain a conjunction; source numeric guards confer no mapping or runtime ownership authority.",
                "f11/f12 are opaque matched normal events here. Their unconditional behavior, return-code restrictions, normal completion and physical effects are not supplied by this saved-data reader.",
                "The entire live parent, enclosing argument/output/code and child physical regions require the stated separation and frame-preservation premises; arithmetic offsets alone do not prove this.",
                "All six flags and modeled volatile GPRs are forgotten after each callee; each observed value or CF/ZF flag needs a new current definition.",
                "No final shared-memory value, rollback, SMP/IRQ safety, guest behavior or whole-kernel qualification follows."],
            "scope":{"new_saved_data_reader_only":True,"old_author_decoder_proof_or_interface_calls":0,
                "original_semantic_controls_reexecuted":False,"compiler_calls":0,"object_loads":0,
                "target_CPU_or_emulator_calls":0,"guest_owner_loader_calls":0,"ref_updates":0,
                "unconditional_f10_or_callee_correctness":False,"hardware_atomicity_or_fences_qualified":False,
                "physical_mapping_or_nonaliasing_qualified":False,"whole_Linux_qualified":False}}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--self-sha256",required=True)
    args=ap.parse_args()
    need(sys.implementation.name=="cpython" and sys.platform=="linux","fixed CPython/Linux data runtime")
    need(sys.flags.isolated==1 and sys.flags.ignore_environment==1 and sys.flags.no_site==1
         and sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0 and __debug__,"-I -S -B and unoptimized checks")
    need(re.fullmatch(r"[0-9a-f]{64}",args.self_sha256) is not None,"external exact source SHA256")
    resource.setrlimit(resource.RLIMIT_CPU,(45,45))
    resource.setrlimit(resource.RLIMIT_AS,(1536*1024*1024,1536*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(8*1024*1024,8*1024*1024))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,55.0)
    started=time.monotonic_ns()
    source_path=BASE/"read_f10_full_caller_saved_v3.py"
    need(Path(__file__).absolute()==source_path and BASE.is_dir(),"fixed new method location")
    plain_parents(source_path)
    own_stat=source_path.lstat()
    need(stat.S_ISREG(own_stat.st_mode) and stat.S_IMODE(own_stat.st_mode)==0o600
         and 1<=own_stat.st_size<=256*1024,"bounded new source file")
    own_bytes=source_path.read_bytes()
    own_id=identity(own_bytes)
    need(own_id["sha256"]==args.self_sha256,"source whole external frozen SHA")
    own_bytes,own_before=read_whole(source_path,own_id)
    need(len(FIXED)==25 and sum(x["bytes"] for x in FIXED.values())==5746771
         and sum(x["bytes"] for x in FIXED.values())+len(own_bytes)<=MAX_TOTAL,
         "all fixed source/data bytes fit explicit total budget")
    need(not OUTPUT.exists(),"fresh independent reader directory required")
    OUTPUT.mkdir(mode=0o700)
    before={};after={};data={};result=None;first_error=None
    try:
        before["new_method"]=own_before
        for role,pin in FIXED.items():
            data[role],before[role]=read_whole(Path(pin["path"]),pin)
        result=review_saved_data(data)
    except BaseException as e:
        first_error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
    for role,pin in {**FIXED,"new_method":{"path":str(source_path),**own_id}}.items():
        try:
            payload,receipt=read_whole(Path(pin["path"]),pin);after[role]=receipt
            need(role in before and receipt==before[role],"complete immutable before/after receipt "+role)
        except BaseException as e:
            if first_error is None:first_error={"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()}
            after[role]={"error":{"type":type(e).__name__,"message":str(e)},"whole_identity_not_accepted":True}
    elapsed=time.monotonic_ns()-started
    if first_error is not None:
        failure={"schema":"heptakernel.f10-independent-full-caller-saved-review-failure.v1","status":"FAIL",
                 "first_error":first_error,"new_method":own_id,"fixed_inputs":FIXED,
                 "before":before,"after":after,"elapsed_ns":elapsed,
                 "earlier_author_decoder_or_target_calls":0,
                 "success_report_authoritative":False}
        raw=dump(failure)
        try:write_new(OUTPUT/"failure.json",raw)
        except BaseException as retention_error:
            sys.stderr.write("failure retention error: "+type(retention_error).__name__+": "+str(retention_error)+"\n")
        sys.stderr.buffer.write(raw);sys.stderr.buffer.flush()
        return 1
    try:
        need(set(before)==set(after)==set(FIXED)|{"new_method"} and len(after)==26,"complete 26 source/input receipts")
        result["new_method"]=own_id;result["all_fixed_inputs"]=FIXED
        result["whole_input_and_method_receipts"]={role:{"before":before[role],"after":after[role],"equal":True} for role in sorted(before)}
        result["complete_postreads_equal"]=True;result["elapsed_ns"]=elapsed
        result["requires_successful_external_terminal_complete_streams_and_no_failure_marker"]=True
        raw=dump(result);report=write_new(OUTPUT/"f10-independent-review.json",raw)
        summary={"schema":"heptakernel.f10-independent-full-caller-summary.v1","status":STATUS,"report":report,
                 "instructions":400,"bytes":2539,"CFG_edges":409,"local_relations":15,"entry_routes":7,
                 "source_SSA_slots":76,"normal_callee_sites":3,"saved_call_records":4,"CF_ZF_path_reads":36,
                 "original_preconditions":13,"new_metadata_refusals":3,"whole_postreads":26,
                 "complete_postreads_equal":True,"old_author_decoder_or_target_calls":0}
        sys.stdout.buffer.write(dump(summary));sys.stdout.buffer.flush()
        return 0
    except BaseException as e:
        failure={"schema":"heptakernel.f10-independent-full-caller-saved-review-failure.v1","status":"FAIL",
                 "first_error":{"type":type(e).__name__,"message":str(e),"traceback":traceback.format_exc()},
                 "new_method":own_id,"before":before,"after":after,"success_report_authoritative":False,
                 "earlier_author_decoder_or_target_calls":0}
        raw=dump(failure)
        try:write_new(OUTPUT/"failure.json",raw)
        except BaseException as retention_error:sys.stderr.write("failure retention error: "+str(retention_error)+"\n")
        sys.stderr.buffer.write(raw);sys.stderr.buffer.flush()
        return 1

if __name__=="__main__":
    raise SystemExit(main())

