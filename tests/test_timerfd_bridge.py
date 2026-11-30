#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe host timerfd delivery driven by native HIA plans, not guest IRQ."""
import ctypes
import errno
import os
import select
import struct
import sys
import time

from test_timer_arm import Live, REQ, arm_oracle, bind
from test_timer_cancel import cancel_oracle
from test_timer_irq_plan import PLAN
from test_timer_pop import PAIR, oracle, state

NSEC = 1_000_000_000
TIMER_ABSTIME = 1


class Timespec(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("nsec", ctypes.c_long)]


class TimerSpec(ctypes.Structure):
    _fields_ = [("interval", Timespec), ("value", Timespec)]


class TimerFD:
    def __enter__(self):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.timerfd_create.argtypes = (ctypes.c_int, ctypes.c_int)
        libc.timerfd_create.restype = ctypes.c_int
        self.settime = libc.timerfd_settime
        self.settime.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.POINTER(TimerSpec), ctypes.c_void_p)
        self.settime.restype = ctypes.c_int
        self.gettime = libc.timerfd_gettime
        self.gettime.argtypes = (ctypes.c_int, ctypes.POINTER(TimerSpec))
        self.gettime.restype = ctypes.c_int
        fd = libc.timerfd_create(time.CLOCK_MONOTONIC, os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "timerfd_create")
        self.fd = fd
        self.program_calls = 0
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def apply(self, receipt, live_generation):
        status, generation, action, token, deadline, delay = receipt
        if status or generation != live_generation:
            return False
        if action == 2:
            # The owner drains already eligible native rows, not timerfd.
            assert token and delay == 0
            return False
        if action == 0:
            assert not (token or deadline or delay)
        else:
            assert action == 1 and token and deadline > 0 and delay > 0
        spec = TimerSpec(Timespec(0, 0), Timespec(*divmod(deadline, NSEC)))
        if self.settime(self.fd, TIMER_ABSTIME, ctypes.byref(spec), None) < 0:
            raise OSError(ctypes.get_errno(), "timerfd_settime")
        self.program_calls += 1
        return True

    def remaining(self):
        spec = TimerSpec()
        if self.gettime(self.fd, ctypes.byref(spec)) < 0:
            raise OSError(ctypes.get_errno(), "timerfd_gettime")
        assert spec.interval.sec == spec.interval.nsec == 0
        return spec.value.sec * NSEC + spec.value.nsec

    def read_count(self):
        payload = os.read(self.fd, 8)
        return struct.unpack("=Q", payload)[0]


def sample(live, fn, expected, now):
    request = PAIR.pack(expected, now)
    src = Live.make(request, 3, 11)
    rep = Live.make(b"\xc7" * PLAN.size, 5, 13)
    prev = live.storage.raw
    code = fn(ctypes.addressof(src) + 3, len(request), ctypes.addressof(rep) + 5, PLAN.size,
              ctypes.addressof(live.storage) + 7, len(live.model))
    words = PLAN.unpack_from(rep.raw, 5)
    assert src.raw == b"\xc7" * 3 + request + b"\xc7" * 11
    assert rep.raw[:5] == b"\xc7" * 5 and rep.raw[-13:] == b"\xc7" * 13
    assert code == words[0] and live.storage.raw == prev
    return words


def again(live, fn, now):
    return sample(live, fn, live.generation(), now)


def no_delivery(timer):
    try:
        timer.read_count()
    except BlockingIOError as exc:
        assert exc.errno == errno.EAGAIN
    else:
        raise AssertionError("unexpected timer delivery")


def run(arm, cancel, pop, plan):
    now = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    live = Live(state(7, []))
    with TimerFD() as timer:
        # Stale receipt is rejected before making any syscall.
        t0 = now()
        far = t0 + 60 * NSEC
        assert live.call(arm, arm_oracle, REQ.pack(live.generation(), far, 21)) == 0
        receipt = again(live, plan, t0)
        assert receipt[2:] == (1, 21, far, 60 * NSEC)
        assert timer.apply(receipt, live.generation())
        assert 0 < timer.remaining() <= 60 * NSEC
        assert live.call(cancel, cancel_oracle, REQ.pack(live.generation(), far, 21)) == 0
        assert sample(live, plan, receipt[1], now()) == (5, 0, 0, 0, 0, 0)
        assert not timer.apply(receipt, live.generation()) and timer.program_calls == 1
        empty = again(live, plan, now())
        assert empty[2:] == (0, 0, 0, 0)
        assert timer.apply(empty, live.generation())
        assert timer.remaining() == 0
        no_delivery(timer)

        # Program the actual host timer at an absolute clock deadline. Observe
        # a real descriptor wake and compare the sample with that deadline.
        t0 = now()
        expiry = t0 + 100_000_000
        assert live.call(arm, arm_oracle, REQ.pack(live.generation(), expiry, 31)) == 0
        receipt = again(live, plan, t0)
        assert receipt[2:] == (1, 31, expiry, 100_000_000)
        assert timer.apply(receipt, live.generation())
        readable, _, _ = select.select([timer.fd], [], [], 5.0)
        assert readable == [timer.fd] and timer.read_count() == 1
        observed = now()
        assert observed >= expiry
        due = again(live, plan, observed)
        assert due[2:] == (2, 31, expiry, 0)
        assert not timer.apply(due, live.generation())
        assert live.call(pop, oracle, PAIR.pack(live.generation(), observed)) == 0
        assert again(live, plan, now())[2:] == (0, 0, 0, 0)
        assert timer.apply(again(live, plan, now()), live.generation())
        assert timer.remaining() == 0
        no_delivery(timer)
        assert timer.program_calls == 4
    return live.count


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.flags.optimize or ctypes.sizeof(ctypes.c_long) != 8:
        raise SystemExit("usage on Linux LP64: test_timerfd_bridge.py ARM.so CANCEL.so POP.so PLAN.so")
    n = run(*(bind(arg) for arg in sys.argv[1:]))
    print(f"PASS real host timerfd absolute-program/wake/disarm; {n} queue mutations; exact stale plan no-apply")
