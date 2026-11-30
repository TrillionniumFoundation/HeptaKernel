# Descriptor-bound native two-table borrow acquisition (HOLD)

The new native HIA operation binds a lease acquisition to a selected
descriptor, not just a live object ID. The six little-endian u64 request
words are table ID, row index, expected descriptor generation, expected
object ID, expected ledger epoch, and lease slot (0 or 1). The mutable state
is the existing complete two-table reissue snapshot. The operation validates
the exact extent, table identities and bounds, row shape and mode, both
lease tokens, reconciled alias count, nonwrapping epoch, selected row and
slot. Only then does it update the selected token and epoch. All rows and
other ledger words are preserved. The five-word response is status, object
ID, issued token, descriptor generation and table ID. Status 1 means short
reply with no writes, 2 means malformed or refused admission without
state mutation, and 0 is success. This is an internal bounded operation,
not a Linux errno or syscall interface.

In particular, a closed descriptor must not acquire a new borrow merely
because a peer table still has a live alias to the same object. Tests
exercise both tables, all access modes and both slots, native close
receipts and the inherited two-borrow release subject. Joint terminal
boundaries at MAX-2 descriptor generation and MAX-3 epoch exercise actual
native reissue, both bound acquisitions, close, and both release orders.
Independent compiled controls remove generation, object, epoch, alias
count or vacancy checks or suppress the token write.

The state buffer is exclusively owned and serialized by its caller
throughout; the operation is not a multiword atomic transaction, a
global identity authority, a guest synchronization primitive, an
asynchronous I/O implementation, or global backing-page reclamation.
No Linux coverage row, production lock or acceptance gate is changed.

On the exact #368 tree, two independently compiled runs had identical
report SHA256 `2582908a6f9effe9f482140d3fcf8436befd40cc2e06f0e0d0f87a2494a7b03b`.
Each recorded 4,352 guarded calls, 60 joint terminal-boundary attempts
across 12 chains, 48 closed-alias attempts, and six compiled controls.
Twelve actual object-only acquisition contrasts on independent ledger copies
succeeded after the selected alias had closed, while the bound acquisition
refused on the unchanged live snapshot. The inherited reissue, cross-table
hold, two-borrow and final-close tests also passed on the same tree.
