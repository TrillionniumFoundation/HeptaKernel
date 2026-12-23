# ktime_set ordinary native case adapter

The adapter preserves all 9,498 original corpus IDs, order and complete raw
argument words. It changes the source-only `export` field to the ordinary
runner's `entry` field and makes a fresh tuple for the arguments. No output
buffer is introduced.

`expected(case)` uses the unchanged independent wide-integer reference and
returns its complete raw result together with a new argument list. It does not
import the HIA author or text interpreter and does not mask, normalize or
convert the return value to a Boolean. Literal boundary checks include the
inclusive seconds clamp, full-width nanoseconds and signed-minimum seconds.

This adapter alone does not register or execute a native component. The shared
registry and complete author data closure, followed by actual object and native
qualification, are separate integration steps.
