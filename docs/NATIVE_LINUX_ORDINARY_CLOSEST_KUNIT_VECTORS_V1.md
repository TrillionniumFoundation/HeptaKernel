# Public ordered numerical tuple KUnit vectors

The exact original two numerical test bodies in Linux
`lib/tests/util_macros_kunit.c` are executed on their original literal
arrays. The original C arm compiles the locked original ascending and
descending macros. The ordinary HIA graph arms are called only with copied
literal numbers in the bounded, strictly sorted fixture domain [-4096,4096].
No real hardware, driver, timeout setting, configuration, or system array
is read or modified.

The existing HIA 4-value scalar entry handles each four-value tuple.
Five- and eight-value fixture tuples are composition tests: the host
adapter visits the first four-value HIA candidate and the second one- or
four-value HIA candidate, then invokes the exact two-value HIA entry to
merge them. For this small, strictly sorted domain every original
midpoint/difference expression is defined. Each chunk preserves the
closest value with lower-valued tie preference; comparing the two winners
with the same original ordering produces the closest overall value with
that same tie rule. The host passes only copied scalar values into the
existing native graph. This **does not implement a new native 5/8-tuple
API, arbitrary-length array migration, or full kernel KUnit boot**.

Original C and both ordinary graph link orders pass 2,602 ascending and
2,602 descending assertions. The two native arms have identical actual
1/2/4-value call counts and observe three genuine inter-chunk ties in each
direction. A real wrong tie-merge adapter fails one assertion per direction,
and a compiled altered original expectation also fails. The ordinary graph
lock is verified before loading. No default or production adoption.
