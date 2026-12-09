# Pthread object notes

On x86-64, glibc and musl mutexes can have the same size and still put
the mutex kind in different places. For example, glibc's static recursive
initializer sets the kind at offset 16, where musl doesn't look for it.
Forwarding that object to musl unchanged can turn a recursive lock into a
normal lock and hang on the second lock call.

[pthread_object.c](../src/lib/pthread_object.c) keeps backing musl
objects for some glibc-layout mutexes and rwlocks. It uses the calling ELF's
`DT_NEEDED` entry for `libc.so.6` to help decide which ABI is in use, and
looks at `/proc/self/maps` to avoid taking the loader lock during that
lookup. This is a heuristic. Objects shared across the two ABIs aren't
supported. Glibc process-shared mutexes and mutex priority protocols are
rejected by the bridge.

The condition variable still uses musl's representation. Musl's wait
function touches the mutex directly, so the wrapper hands it the backing
mutex. A process-shared condition variable can't wait on a per-process
shadow. [pthread_clock.c](../src/lib/pthread_clock.c) also converts a
`pthread_cond_clockwait` deadline to the condition variable's own clock.
There's no general glibc pthread or thread-local storage implementation
behind these wrappers.

See the [mutex and rwlock fixtures](../tests/pthread_object.c) and the
[clock tests](../tests/pthread_clock.c) for cases exercised in the tree.
The [original design study](https://github.com/tyronetheqt/glibc2musl/blob/d740c5a/docs/PTHREAD-OBJECT-MODEL.md)
has measured layouts and proposed work across more object types. It's also
available as `git show d740c5a:docs/PTHREAD-OBJECT-MODEL.md`.
