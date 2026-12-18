# Runtime97 callback transport count correction

Three workflow assertions incorrectly changed the fixed callback transport count
from96 to97 during the native object-inventory update. The unchanged callback
observe and finish tests each still generate and require96 native transport
entries and96 normal returns, with48 reused allocations.

This correction restores those three assertions in the callback-finish,
callback-observe and complete82-target workflows. The kernel still contains97
objects and26 assembly CALL sites. No test case, execution, compiler profile,
stack policy or native implementation changes. All other workflow changes
from runtime96 to the published runtime97 source were reviewed separately.

The correction was found by source review before a complete runtime97
qualification was accepted. It grants no new native or guest execution credit.
The58-file source manifest binds the corrected source for the next original
27-campaign qualification and full82-target matrix. The original61aaef44
source and its setup history remain preserved.
