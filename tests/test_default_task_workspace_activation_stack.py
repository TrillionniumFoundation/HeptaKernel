#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject any broader atomic stack abstraction than the admitted encoding."""
import dataclasses
import unittest
from test_guest_workspace_activation import atomic_projection, stack


class AtomicProjectionTests(unittest.TestCase):
    def setUp(self):
        self.original = stack.Instruction(0x1000, bytes.fromhex('f0480fb10a'),
                                          'lock', 'cmpxchg QWORD PTR [rdx],rcx')

    def test_exact_projection_preserves_complete_byte_extent(self):
        result = atomic_projection(self.original)
        self.assertEqual((result.address, result.raw, result.following),
                         (self.original.address, self.original.raw, self.original.following))
        self.assertEqual((result.operation, result.operands), ('nop', ''))
        self.assertEqual(self.original.operation, 'lock')

    def test_other_widths_registers_stack_memory_and_encodings_rejected(self):
        rejected = (
            ('f00fb10a', 'cmpxchg DWORD PTR [rdx],ecx'),
            ('f0480fb1cc', 'cmpxchg rsp,rcx'),
            ('f0480fb1cd', 'cmpxchg rbp,rcx'),
            ('f0480fb10c24', 'cmpxchg QWORD PTR [rsp],rcx'),
            ('f0480fb14d00', 'cmpxchg QWORD PTR [rbp+0x0],rcx'),
            ('f0490fb10c24', 'cmpxchg QWORD PTR [r12],rcx'),
            ('f0480fb122', 'cmpxchg QWORD PTR [rdx],rsp'),
            ('f0480fb12a', 'cmpxchg QWORD PTR [rdx],rbp'),
            ('f0480fb102', 'cmpxchg QWORD PTR [rdx],rax'),
            ('f0480fb10a90', 'cmpxchg QWORD PTR [rdx],rcx'),
            ('f0480fc10a', 'xadd QWORD PTR [rdx],rcx'),
        )
        for raw, operands in rejected:
            with self.subTest(raw=raw, operands=operands), self.assertRaises(AssertionError):
                atomic_projection(dataclasses.replace(self.original,
                                  raw=bytes.fromhex(raw), operands=operands))

    def test_byte_and_decoder_disagreement_rejected(self):
        for changed in (
            dict(operation='cmpxchg'),
            dict(operands='cmpxchg QWORD PTR [rsp],rcx'),
            dict(raw=bytes.fromhex('f0480fb10b')),
        ):
            with self.subTest(changed=changed), self.assertRaises(AssertionError):
                atomic_projection(dataclasses.replace(self.original, **changed))


if __name__ == '__main__':
    unittest.main()
