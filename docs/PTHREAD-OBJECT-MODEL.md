# Pthread foreign-object model

> **Status: design analysis, not implemented and not a compatibility claim.**
> This document designs the next steps for the pthread object layer in
> [pthread_object.c](../src/lib/pthread_object.c). It records what the glibc
> 2.41 and musl 1.2.6 sources in `vendor/` actually do, and it distinguishes
> measured source facts from proposals. Nothing here promises that a
> particular glibc program will run.
>
> **Policy constraint:** the project never patches or forks musl
> ([GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md), "Compatibility policy").
> Every mechanism below is a shim, a preload, or a wrapper over a
> musl-exported function. Where the analysis says a change would need musl
> internals, the answer is "unsupported" or the real-glibc runtime, not a musl
> patch.
>
> **Baselines:** glibc 2.41 (`vendor/glibc-src/glibc-2.41`), musl 1.2.6
> (`vendor/musl-1.2.6`), x86-64 LP64 only, matching
> [g2m.h](../include/g2m.h) and the roadmap.

## 1. Problem and vocabulary

### 1.1 What "foreign" means

A **foreign object** is caller-owned storage whose bytes follow an ABI other
than the process's native one. In shim mode the process is musl, so the
foreign ABI is glibc's. The shim cannot change where the caller put the
object, and it cannot stop glibc-compiled code from reading or writing those
bytes directly.

Terms used below:

| Term | Meaning |
|---|---|
| **world** | An ABI that defines object bytes: `GLIBC` or `MUSL`. |
| **backing object** | The live implementation state: always a real musl object in this design. |
| **shadow** | A backing object in shim memory, keyed by a foreign object's address. |
| **key object** | The caller's foreign storage. Once shadowed it is identity and metadata only, never live lock state. |
| **forwarding** | No shadow; musl operates directly on the caller's storage because the live fields agree. |
| **provenance** | The recorded world/backing decision for one address. |
| **value object** | An object with no live implementation state (for example an attribute), where translation at each call is sufficient. |

### 1.2 The four questions every object type must answer

1. **Can foreign bytes exist in this process?** If no, there is nothing to
   bridge and a shadow would only add failure modes.
2. **Which fields are live in each layout?** Same size does not mean same
   meaning; the roadmap already measured that every public pthread type is
   the same size in both libcs ([GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md),
   Section 2.2 and Appendix A).
3. **Is forwarding provably safe while the object is live?** Forwarding is
   allowed only if no field the other world reads is live at the same time.
4. **Which single implementation owns the object?** Two implementations
   must never run on one address.

The current mutex interpreter answers 1-4 only for mutexes. This document
does the same for the rest of the pthread object family.

### 1.3 Evidence basis

Sizes and offsets come from the vendored headers and from the internal
structures in both source trees. Behavior comes from the source files cited
inline. The shim's current state comes from
[pthread_object.c](../src/lib/pthread_object.c),
[pthread_ext.c](../src/lib/pthread_ext.c),
[pthread_clock.c](../src/lib/pthread_clock.c), and the glibc-linked tests
[pthread_object.c](../tests/pthread_object.c) and
[pthread_ext.c](../tests/pthread_ext.c). Vendor paths are working-tree
references, not release contents. Project line numbers are a snapshot of the
working tree at the time of writing; function names are given where a range
may shift.

## 2. Object inventory

### 2.1 Sizes on x86-64

glibc sizes are from `sysdeps/nptl/bits/pthreadtypes-arch.h:25-40` and
`sysdeps/unix/sysv/linux/bits/semaphore.h:25-39`; musl sizes are from
`include/alltypes.h.in:58-64,85-91` and `include/semaphore.h:10-13`.

| Type | glibc 2.41 | musl 1.2.6 | Same size |
|---|---:|---:|---|
| `pthread_mutex_t` | 40 | 40 | yes |
| `pthread_mutexattr_t` | 4 | 4 | yes |
| `pthread_cond_t` | 48 | 48 | yes |
| `pthread_condattr_t` | 4 | 4 | yes |
| `pthread_rwlock_t` | 56 | 56 | yes |
| `pthread_rwlockattr_t` | 8 | 8 | yes |
| `pthread_attr_t` | 56 | 56 | yes |
| `pthread_barrier_t` | 32 | 32 | yes |
| `pthread_barrierattr_t` | 4 | 4 | yes |
| `sem_t` | 32 | 32 | yes |
| `pthread_once_t` | 4 | 4 | yes |
| `pthread_key_t` | 4 | 4 | yes |
| `pthread_spinlock_t` | 4 | 4 | yes |
| `pthread_t` | 8 | 8 | yes (not an object) |

Matching sizes are the reason a mistake is silent rather than a crash. They
are not evidence of compatibility.

### 2.2 Which objects can actually be foreign

In shim mode glibc's libc is not loaded. A glibc-compiled caller's calls
resolve to musl or to the shim unless the object is produced without a call.
Foreign bytes therefore have only four possible sources:

- a static initializer compiled into a glibc object;
- a value encoding written by a glibc-header macro or by the caller directly;
- memory shared with a process that runs a real glibc;
- a serialized or file-backed image of a glibc object.

Uninitialized garbage in caller storage is not an object: the shim must fail
closed on it (the adoption test does), never guess a layout from it.

The last two are process-shared or cross-runtime cases and are out of scope
for a per-process shadow (Section 7.6). For a private object in one process,
the static-initializer question decides everything.

Static initializers (glibc `sysdeps/nptl/pthread.h:90-99,114-119,155,186`;
musl `include/pthread.h:58-61`):

| Object | glibc static value | musl static value | Foreign live state possible? |
|---|---|---|---|
| `pthread_mutex_t` | all zero for normal; kind at byte 16 for recursive/errorcheck/adaptive | all zero | **yes**, the kind word |
| `pthread_cond_t` | all zero | all zero | no |
| `pthread_rwlock_t` | all zero for default; writer-preference sets the flags byte at offset 24 | all zero | no (musl never reads offset 24) |
| `pthread_once_t` | 0 | 0 | no (done value is also 2 in both) |
| `pthread_mutexattr_t` | no static initializer; zero is the default | same | value only |
| `pthread_condattr_t` | no static initializer; zero is the default | same | value only |
| `pthread_rwlockattr_t` | no static initializer; zero is the default | same | value only |
| `pthread_attr_t` | no standard static initializer | no standard static initializer | no |
| `pthread_barrier_t` | no static initializer | no static initializer | no |
| `sem_t` | no static initializer | no static initializer | no (named/shared only) |
| `pthread_key_t` | no static initializer | no static initializer | no (the key space is libc state) |

Creators matter as much as initializers. `pthread_cond_init`,
`pthread_rwlock_init`, `sem_init`, `pthread_once`, `pthread_key_create`,
`pthread_attr_init`, `pthread_barrier_init` and the cond/rwlock/barrier
attribute accessors are **not** interposed by the shim today, so a
glibc-compiled caller runs musl's implementations and produces musl-layout
objects. Only the mutex and mutex-attribute families are interposed
(Section 4).

**Conclusion:** in a private, single-process object, the only pthread lock
whose live fields can disagree is `pthread_mutex_t`. Condition variables,
rwlocks, semaphores, once words and keys are musl-native by construction.
That conclusion drives the rest of this document.

## 3. Layouts and live fields

### 3.1 `pthread_mutex_t` (40 bytes)

glibc: `sysdeps/nptl/bits/struct_mutex.h:27-74`. musl:
`src/internal/pthread_impl.h:86-91`.

| Offset | glibc field | musl field | Meaning in conflict |
|---:|---|---|---|
| 0 | `__lock` | `_m_type` | futex owner word vs type bits |
| 4 | `__count` | `_m_lock` | recursion count vs futex owner word |
| 8 | `__owner` | `_m_waiters` | owner tid vs waiter count |
| 12 | `__nusers` | unused | users for destroy |
| 16 | `__kind` | unused | type/robust/pshared/PI/PP bits |
| 20 | `__spins` | `_m_count` | adaptive spins vs recursion count |
| 24 | `__list.__prev` | `_m_prev` | robust list link |
| 32 | `__list.__next` | `_m_next` | robust list link |

Every 8-byte region is either occupied by a different meaning or unused on
one side. The most dangerous overlap is offset 0: a glibc-locked mutex stores
a thread id there, which musl reads as `_m_type`; a musl recursive mutex
stores type 1 there, which glibc reads as `__lock == 1`. Neither world can
interpret the other's live object safely.

The current adoption test reflects this. `g2m_mutex_adoptable`
([pthread_object.c:537-548](../src/lib/pthread_object.c)) requires the glibc
lock and owner words **and** the musl lock and waiter words to be zero. It
does not check glibc `__count`, `__nusers`, `__spins` or `__list`; a fresh
static initializer has all of them zero, and a used object is refused by the
checked fields.

### 3.2 `pthread_cond_t` (48 bytes)

glibc: `sysdeps/nptl/bits/thread-shared-types.h:94-102` (`__pthread_cond_s`);
musl: `src/internal/pthread_impl.h:92-98`.

| Offset | glibc field | musl field |
|---:|---|---|
| 0 | `__wseq` (64-bit) | `_c_shared` (pointer) |
| 8 | `__g1_start` (64-bit) | `_c_head` (pointer) / `_c_seq` (int) |
| 12 | high half of `__g1_start` | `_c_waiters` (int) |
| 16 | `__g_size[0]` | `_c_clock` (int) |
| 20 | `__g_size[1]` | unused |
| 24 | `__g1_orig_size` | unused |
| 28 | `__wrefs` (flags + waiter refs) | unused |
| 32 | `__g_signals[0]` | `_c_lock` (int) |
| 36 | `__g_signals[1]` | unused |
| 40 | padding | `_c_tail` (pointer) |

glibc's `__wrefs` low bits carry the shared and clock flags
(`sysdeps/nptl/pthreadP.h:183-184`: shared mask 1, monotonic mask 2; waiter
references are counted in steps of 8, `nptl/pthread_cond_wait.c:361-364`).
musl stores the clock in `_c_clock` and sharedness as a `(void *)-1` marker
(`src/thread/pthread_cond_init.c:3-10`). A glibc-initialized cond with a
monotonic clock has `__wrefs == 2` at offset 28; musl would read clock 0
(real time) and private. There is no private in-process path that produces
such an object (Section 2.2), but it is exactly why a cond from another
runtime must not be forwarded.

### 3.3 `pthread_rwlock_t` (56 bytes)

glibc: `sysdeps/nptl/bits/struct_rwlock.h:29-51`; musl:
`src/internal/pthread_impl.h:99-101`.

| Offset | glibc field | musl field |
|---:|---|---|
| 0 | `__readers` | `_rw_lock` |
| 4 | `__writers` | `_rw_waiters` |
| 8 | `__wrphase_futex` | `_rw_shared` |
| 12 | `__writers_futex` | unused |
| 16 | `__pad3` | unused |
| 20 | `__pad4` | unused |
| 24 | `__flags` (byte) | unused |
| 25 | `__shared` (byte) | unused |
| 28 | `__cur_writer` | unused |
| 32-55 | padding | unused |

A live glibc rwlock would alias musl's `_rw_shared` with glibc's
`__wrphase_futex`, so musl could switch to shared futexes from a private lock.
Again, no private in-process path creates a live glibc rwlock. The
writer-preference static initializer only sets byte 24, which musl never
reads; the lock still works with reader preference
(`src/thread/pthread_rwlock_tryrdlock.c:8-17`,
`src/thread/pthread_rwlock_unlock.c:5-15`). glibc's own preference logic is
`nptl/pthread_rwlock_common.c:310,538,628,834`.

### 3.4 `sem_t` (32 bytes)

glibc: `sysdeps/nptl/internaltypes.h:159-185` (`struct new_sem`) and
`nptl/sem_init.c:29-70`. musl: `include/semaphore.h:10-13`,
`src/thread/sem_init.c:5-15`.

| Offset | glibc field | musl field |
|---:|---|---|
| 0 | `data` low: value | `__val[0]`: value with bit 31 waiter flag |
| 4 | `data` high: `nwaiters` | `__val[1]`: waiters |
| 8 | `private` (128 private / 0 shared) | `__val[2]`: 128 private / 0 shared |
| 12 | `pad` | `__val[3]` unused |

The fields coincide, but the wait protocols do not: glibc futexes on the
32-bit value word with a separate waiter count, while musl sets bit 31 of the
value word before waiting (`src/thread/sem_timedwait.c:20-26`) and clears it
in `sem_post` (`src/thread/sem_post.c:7-19`). Byte compatibility is not
semantic compatibility.

### 3.5 `pthread_once_t` and `pthread_key_t`

`pthread_once_t` is a 4-byte int in both. glibc uses 0 (unrun), 1
(in progress), 2 (done), with fork generation in the high bits
(`sysdeps/nptl/pthreadP.h:172-174`, `nptl/pthread_once.c:44-47,80-125`).
musl uses 0, 1, 2 and 3 (in progress with waiters)
(`src/thread/pthread_once.c:11-37`). Done is 2 in both; in-progress values
differ, especially after a fork. `pthread_key_t` is an index into libc's
process-global TSD table (`nptl/pthread_key_create.c:24-49`,
`src/thread/pthread_key_create.c:31-58`); it has no object storage.

### 3.6 Attribute objects

Attributes are value objects: no live lock state, only an encoding. The
encodings differ, and the shim currently chooses to store glibc's encoding
for glibc callers ([pthread_object.c:857-1028](../src/lib/pthread_object.c)).

| Attribute | glibc encoding | musl encoding | Current shim |
|---|---|---|---|
| `pthread_mutexattr_t` | int; type bits 0-1, no-elision 512, robust bit 30, pshared bit 31, protocol bits 28-29, ceiling bits 12-27 (`pthreadP.h:141-150`) | unsigned; type bits 0-1, robust bit 2, pshared bit 7, PI bit 8 (`pthread_mutexattr_*.c`) | stores glibc type/ceiling/protocol and **both** robust (30/4) and pshared (31/128) bits; adaptive accepted, mapped to normal at init |
| `pthread_condattr_t` | bit 0 pshared, bits 1+ clock (`internaltypes.h:86-97`) | bit 31 pshared, low 31 bits clock (`pthread_condattr_setclock.c:3-9`, `pthread_condattr_setpshared.c`) | not interposed; all accessors are musl's |
| `pthread_rwlockattr_t` | `int lockkind` at 0, `int pshared` at 4 (`internaltypes.h:100-105`) | `__attr[0]` pshared, `__attr[1]` shim kind (`pthread_ext.c:91-120`) | kind stored in word 1, pshared left to musl |
| `pthread_attr_t` | 56-byte glibc struct | 56-byte musl struct (`pthread_impl.h:79-85`) | not interposed; all accessors are musl's |

A mutex attribute can therefore be in either encoding depending on who created
it, and the shim's dual-bit scheme is a deliberate attempt to make both
readers see something sane. It is not a complete translation: musl's PI bit
8 is not checked by `pthread_mutex_init`
([pthread_object.c:661-675](../src/lib/pthread_object.c)), so a glibc caller
that initializes a mutex from a musl-created PI attribute would silently get
a normal shadow.

## 4. The existing mutex interpreter

### 4.1 Caller classification

`G2M_CALLER_IS_GLIBC` classifies the caller, not the object, from the return
address ([pthread_object.c:311-312](../src/lib/pthread_object.c)). It reads
`/proc/self/maps`, finds the ELF load base, and treats the object as glibc
when `DT_NEEDED` lists `libc.so.6`
([pthread_object.c:57-282](../src/lib/pthread_object.c)). Results are cached
by return address in a 256-entry direct-mapped table
([pthread_object.c:284-309](../src/lib/pthread_object.c)). The design deliberately
avoids `dl_iterate_phdr` because the loader holds its rwlock while calling
`pthread_mutex_lock` during `dlopen`
([pthread_object.c:18-21](../src/lib/pthread_object.c)).

Consequences:

- An anonymous mapping (JIT, vdso, stack) is treated as musl, the process's
  native ABI. That is the documented default, not a proof.
- If `/proc` is unavailable, every caller is treated as musl
  ([pthread_object.c:59-63,193-194](../src/lib/pthread_object.c)), and no
  foreign mutex is interpreted.
- A glibc DSO that references pthread symbols but does not list `libc.so.6`
  in `DT_NEEDED` (unusual, but possible for an old `libpthread.so.0`-only
  dependency) is misclassified as musl. The classifier should arguably also
  accept `libpthread.so.0`; that is a Phase 2 item.
- Tail calls can attribute the return address to a different object than the
  one that passed the mutex. The result is still a consistent ABI choice for
  the call, but provenance should not be inferred from it alone.

### 4.2 Registry and adoption

The registry is a 1024-slot open-addressed table of
`{ address, shadow mutex, kind, robust }`
([pthread_object.c:386-498](../src/lib/pthread_object.c)). Slots are
tombstoned on removal. `g2m_slot_for` decides for a glibc caller
([pthread_object.c:554-591](../src/lib/pthread_object.c)):

- an existing slot wins;
- a normal non-robust mutex is **forwarded** to musl on the caller's storage;
- otherwise the object must be adoptable (all four checked fields zero),
  and a shadow is created with the translated kind/robustness.

Forwarding is load-bearing: glibc and musl both use an all-zero initializer
for a normal mutex, and musl's condition variables and rwlocks operate on the
original object. The comment at
[pthread_object.c:554-559](../src/lib/pthread_object.c) states this.

### 4.3 Destroy, robust, pshared, fork

- `pthread_mutex_destroy` returns `EBUSY` when the shadow's musl lock or waiter
  word is nonzero ([pthread_object.c:595-647,793-815](../src/lib/pthread_object.c)).
  glibc's own check is weaker: it returns `EBUSY` only for non-robust mutexes
  with `__nusers != 0` (`nptl/pthread_mutex_destroy.c:27-38`). The shim is
  stricter and also applies `EBUSY` to robust mutexes.
- Robust shadows are real musl robust mutexes: owner death produces
  `EOWNERDEAD`, `pthread_mutex_consistent` is forwarded to the shadow
  ([pthread_object.c:816-827](../src/lib/pthread_object.c)), and musl's robust
  list bookkeeping applies.
- Process-shared and PI/PP mutexes are rejected with `ENOTSUP`
  ([pthread_object.c:512-533,661-675](../src/lib/pthread_object.c)).
- The glibc `__owner` word at offset 8 is mirrored from the shadow for
  glibc-layout introspectors (notably Chromium's cached-tid probe),
  [pthread_object.c:604-628,712-791](../src/lib/pthread_object.c). This is
  metadata, not lock state; `__kind`, `__lock`, `__count` and `__list` are
  still not maintained.
- An `atfork` handler takes the registry lock in `prepare` and resets it in
  the child ([pthread_object.c:1030-1047](../src/lib/pthread_object.c)).
  Shadows held across `fork` stay locked in the child, as the header says
  ([pthread_object.c:31-32](../src/lib/pthread_object.c)).

### 4.4 Holes found in the current model

These are design findings, not necessarily present-day bugs that users can
trigger without undefined behavior.

| ID | Hole | Evidence |
|---|---|---|
| H1 | Fixed 1024-slot registry; static mutexes are never destroyed, so every distinct recursive/errorcheck/robust static mutex permanently consumes a slot. Exhaustion returns `ENOMEM` from `pthread_mutex_lock`. | `pthread_object.c:386-397,445-498`; no test covers exhaustion |
| H2 | `pthread_mutex_init` and `pthread_mutex_destroy` from a musl caller bypass the registry, so a shadow created for a glibc caller can survive destroy and be mistaken for a new object at the same address. | `pthread_object.c:658-659,799-800` |
| H3 | `pthread_cond_wait`/`pthread_cond_timedwait` are not interposed. If the paired mutex is shadowed, musl's cond wait unlocks and relocks the **original** object while the shadow stays held. | musl `src/thread/pthread_cond_timedwait.c:95,145`; shim has no cond wait wrapper |
| H4 | Mutex attribute storage is caller-dependent; mixed attribute use is unchecked and musl's PI bit is not decoded at init. | `pthread_object.c:857-1028`, `661-675` |
| H5 | `atfork` `prepare` holds the registry lock while other prepare handlers (registered later) run. A handler that locks a shim mutex would self-deadlock. | `pthread_object.c:1032-1045`; musl `src/thread/pthread_atfork.c:20-37`, `src/process/fork.c:50` |
| H6 | Asynchronous cancellation can fire while the registry lock is held, stranding it forever. The lock is not a cancellation point but async cancellation is delivered anywhere. | `pthread_object.c:399-419` |
| H7 | Shadows are never removed on `dlclose`; address reuse after unload can hit a stale entry. | registry has no loader hook |
| H8 | `/proc` unavailability silently disables all foreign interpretation. | `pthread_object.c:59-63,193-194` |
| H9 | Slots have no object-type tag, so address reuse across object types (union, arena) is indistinguishable. | `struct g2m_mutex_slot`, `pthread_object.c:389-394` |
| H10 | `EBUSY` semantics are stricter than glibc's and diverge for robust mutexes. | `pthread_object.c:595-604` vs `nptl/pthread_mutex_destroy.c:27-38` |
| H11 | The glibc object gets only an `__owner` metadata mirror; `__lock`, `__count`, `__kind` and the robust list are stale, so glibc-side introspection sees a partial view. That is inherent to the shadow model. | `pthread_object.c:604-628,712-791` |
| H12 | Fork inherits locked shadows held by vanished threads. | `pthread_object.c:31-32,1030-1047` |

## 5. The condition-variable coupling

### 5.1 glibc's condition variable is part of its mutex algorithm

glibc's cond wait registers a waiter, then releases the mutex with the
internal `__pthread_mutex_unlock_usercnt` (`nptl/pthread_cond_wait.c:373`),
waits, and reacquires with `__pthread_mutex_cond_lock`
(`nptl/pthread_cond_wait.c:447`; the cancellation path does the same at
line 170). `pthread_mutex_cond_lock` is a separate mutex entry point with
robust/PI handling (`nptl/pthread_mutex_cond_lock.c`). The cond object and
the mutex object are a single algorithm in glibc.

### 5.2 musl's condition variable reads the mutex directly

musl's `pthread_cond_timedwait` is no better:

- it reads `m->_m_type` and `m->_m_lock` directly for the ownership check
  (`src/thread/pthread_cond_timedwait.c:68`);
- it unlocks with the hidden `__pthread_mutex_unlock(m)` (line 95), which
  bypasses any interposition;
- it relocks with the public `pthread_mutex_lock(m)` (line 145);
- it requeues waiters onto `&m->_m_lock` and adjusts `m->_m_waiters`
  (lines 149-159).

### 5.3 The deadlock

Suppose a glibc caller holds a statically initialized recursive mutex. The
shim created a shadow and locked **it**. The caller then waits on a cond. If
the cond wait is musl's on the original mutex:

1. musl sees the original storage as an unlocked normal mutex and does not
   validate ownership.
2. musl waits on the cond while the shadow remains locked.
3. A signaler following the correct pattern locks the mutex before signaling.
   It locks the shadow and blocks.
4. The waiter never gets its signal; the signaler never gets the mutex.

Even without the signaler, mutual exclusion is broken: the waiter holds the
shadow while sleeping, so nobody can enter the critical section.

### 5.4 Options

| Option | Shape | Correctness | Cost | Verdict |
|---|---|---|---|---|
| **A. Guard** | In cond wait, if the mutex is shadowed, return `ENOTSUP`. | Honest, no corruption | Tiny | Acceptable interim, but does not extend support |
| **B. Always shadow** | Shadow every glibc mutex (including normal) and every cond; cond wait uses both shadows. | Coherent single world | Registry slot per mutex/cond, static exhaustion, performance, still no pshared, still no first-touch mixing | Reject for now |
| **C. Translate the mutex argument** | Keep the cond musl-native; in cond wait, pass the mutex's backing object (shadow if one exists, original otherwise). | Correct if the cond is musl-native, which Section 2.2 proves for private objects | Three wrappers and one helper | **Recommend** |
| **D. Reimplement cond wait** | Copy glibc's algorithm onto futexes, or write a new waiter queue. | Potentially correct | Large; cancellation, requeue, robust relock; creates a second cond implementation on the same object | Reject |

Option C works because a shadow is itself a real musl mutex. musl's cond
wait can unlock and relock it with its own internal calls, and its requeue
path targets the shadow's futex word. The cond object remains the one musl
cond object; only the mutex pointer changes. No cond state is duplicated.

Option C does not need a cond shadow at all. That is the key simplification:
"extending the shadow to cond" means extending the **pairing rule**, not the
registry.

### 5.5 What option C does not fix

- A cond created by a real glibc process and shared into this one. It is
  process-shared; rejected (Section 7.6).
- A mutex first touched by a musl caller while a glibc caller later shadows
  it. Adoption refuses a live object with `EINVAL`
  ([pthread_object.c:537-548,580-583](../src/lib/pthread_object.c)).
- glibc's exact cond algorithm and group bookkeeping. musl's implementation
  is used, with musl's semantics.
- Robust-mutex corner cases: musl's cond wait returns the relock error
  (`EOWNERDEAD`, `ENOTRECOVERABLE`) and defers cancellation; glibc's cleanup
  path differs. This must be tested, not assumed.

### 5.6 A separate clock bug in `pthread_cond_clockwait`

[pthread_clock.c:39-48](../src/lib/pthread_clock.c) converts the deadline to
`CLOCK_REALTIME` and calls `pthread_cond_timedwait`. musl's timed wait
interprets the deadline in the **cond's** clock, `c->_c_clock`
(`src/thread/pthread_cond_timedwait.c:65`), which `pthread_cond_init` takes
from the cond attribute (`src/thread/pthread_cond_init.c:7`). If the cond was
initialized with `CLOCK_MONOTONIC`, the shim passes a realtime timestamp that
musl reads as monotonic, producing an effectively unbounded wait (or an
immediate timeout, depending on clock values). glibc's `pthread_cond_clockwait`
uses the clock argument directly (`nptl/pthread_cond_wait.c:510-522`).

The fix is to convert from the requested clock to the cond's clock (read at
offset 16 per `src/internal/pthread_impl.h:95`), not always to realtime, and
to validate that the requested clock is `CLOCK_REALTIME` or
`CLOCK_MONOTONIC` as glibc does (`nptl/pthread_cond_wait.c:519-520`).

### 5.7 What a cond shadow would look like, and why it loses

A literal extension of the mutex table would record
`{ address, shadow cond, clock, shared, world }` and interpose the whole cond
family. That design is worth writing down because it is the obvious first
guess.

**Shape**

- `pthread_cond_init`: translate glibc's condattr encoding (bit 0 pshared,
  bits 1+ clock, `sysdeps/nptl/internaltypes.h:86-97`) into musl's (bit 31
  pshared, low 31 bits clock), initialize the shadow, and keep the caller's
  bytes as the key.
- `pthread_cond_wait`/`timedwait`/`clockwait`: wait on the shadow cond with
  the paired mutex's backing object.
- `pthread_cond_signal`/`broadcast`: look up the shadow and signal it.
- `pthread_cond_destroy`: wait for the shadow's waiters, then tombstone.

**Why it loses**

- `pthread_cond_signal` and `pthread_cond_broadcast` are async-signal-safe.
  Lookup can be made lock-free, but insertion, destroy and reclamation cannot,
  and the registry lock is a futex lock
  ([pthread_object.c:399-419](../src/lib/pthread_object.c)). That breaks R8.
- A musl caller that signals the original object would not wake a glibc
  waiter on the shadow. Making every caller use the shadow means interposing
  musl's own cond paths and risking recursion or split queues.
- Every glibc cond would consume a registry slot, including the vast
  majority that are all-zero static objects and already work natively. That
  worsens H1 for no gain.
- The only genuinely foreign cond state is process-shared or cross-runtime
  (Section 2.2), and a per-process shadow cannot share a wait queue across
  address spaces anyway.

**Verdict:** reject the cond shadow. The private-object problem is solved by
the mutex pairing in option C; the shared-object problem is not solved by any
shadow.

## 6. The unified model

### 6.1 Rules

**R1 - Identity and type.** A registry record is keyed by object address
**and** object type. Address reuse across types must not inherit a record.

**R2 - Sticky provenance.** Once an address has a record, every caller
resolves through that record: use its backing object, or fail. A caller from
the other ABI must not operate on the key storage.

**R3 - One implementation per object.** The backing object is the only live
implementation. The key object is identity and immutable metadata, with one
narrow exception: introspection mirrors such as glibc's `__owner` may be
written for compatibility, but they are never lock state and never consulted
to make a locking decision. Live state is never mirrored, copied, or
"synchronized" between the two objects.

**R4 - Forwarding needs a proof.** Forwarding is allowed only while no field
read by the other world is live. For a normal non-robust glibc mutex, the only
reader is musl (glibc code is not loaded), so forwarding while locked is
safe as long as every caller goes through the shim. For every other object
type the proof is "the object was created by musl", which is stronger.

**R5 - Value objects are translated, not shadowed.** Attributes have no live
state. Pick an encoding per object and translate at each boundary, or accept
`EINVAL` when a value cannot be represented.

**R6 - No shadow by construction.** If foreign bytes cannot exist, do not add
a registry, a wrapper, or a failure mode. Cond, rwlock, semaphore, once and
key are in this class privately.

**R7 - Fail closed.** On ambiguity return `EINVAL`, `ENOTSUP` or `ENOMEM`.
Never guess a layout, never fall back from a shadow to the key object.

**R8 - Async-signal safety.** A function that POSIX requires to be
async-signal-safe must not enter the registry. `pthread_cond_signal`,
`pthread_cond_broadcast` and `sem_post` stay native. A future cond shadow
would break this and is therefore rejected.

**R9 - Registry allocation discipline.** Registry storage must be obtained
with `mmap` (or preallocated), never `malloc`/`dlsym`/`dlopen` while the
registry lock is held. The allocator and loader have their own locks, and the
lock order is not controlled.

**R10 - Fork discipline.** The registry lock must be the last `prepare`
handler taken, or fork must use a generation-based reset that does not hold a
lock across other handlers. The child resets the lock and inherits shadow
state; POSIX allows only async-signal-safe calls in the child until `exec`.

### 6.2 Record states

```
record :=
  | EMPTY
  | TOMBSTONE
  | { MUTEX, SHADOW, kind, robust, owner_world=GLIBC }
  | { MUTEX, FORWARDED }        -- optional; not stored today
  | { <future type>, ... }
```

Today only `MUTEX/SHADOW` exists. `FORWARDED` should not be stored: a normal
mutex is all-zero and stateless in glibc's view, and storing it would consume
a slot per static mutex forever.

### 6.3 Decision procedure

For a call from caller world `C` on object `O` of type `T`:

1. Look up `(O, T)` in the registry.
   - If found: use its backing object; if the caller's operation cannot be
     expressed on that backing, return `EINVAL`/`ENOTSUP`.
   - If found as `TOMBSTONE`: treat as absent.
2. If `C == MUSL`: the object is native; forward to musl. (Exception: a
   record from step 1 wins.)
3. If `C == GLIBC`:
   - `T == mutex`: inspect the glibc kind word. If normal, non-robust and
     non-shared, forward. Otherwise require adoptability and create a shadow.
   - `T == cond/rwlock/sem/once/key`: the object is musl-native by
     construction; forward. For cond wait, translate the **mutex** argument
     per this procedure.
   - `T == attr`: translate the value.
4. If the object cannot be classified or adopted, fail closed.

## 7. Edge cases

### 7.1 Registry lifetime and reuse

- Slots live for the process. Static mutex shadows are never freed; the table
  must grow or the shim must accept `ENOMEM` (H1).
- `destroy` or re-`init` are the only transitions from shadow to empty.
  `destroy` must tombstone even when the call comes from a musl caller (H2).
- `init` at a recorded address must first drop the record. If the backing is
  busy, return `EBUSY`; do not reinitialize under a user.
- A caller that reuses memory without `destroy`/`init` is in undefined
  behavior; a stale record may be observed.
- `dlclose` of a glibc DSO with static mutexes leaks records and can create
  false matches after address reuse (H7). A loader hook is out of scope; the
  limitation must be documented.
- Type tags (R1) prevent a mutex record from being applied to a cond at the
  same address.

### 7.2 Destroy and `EBUSY`

glibc's mutex destroy returns `EBUSY` only for non-robust mutexes with
`__nusers != 0` (`nptl/pthread_mutex_destroy.c:27-38`); musl's destroy is
essentially a no-op (`src/thread/pthread_mutex_destroy.c`). The shim's
`g2m_shadow_busy` checks musl's lock and waiter words
([pthread_object.c:595-604](../src/lib/pthread_object.c)). This is
conservative and satisfies the existing test
([tests/pthread_object.c:267-283](../tests/pthread_object.c)), but it is not
glibc's exact rule. For robust mutexes glibc deliberately skips the check; the
shim does not. Document the divergence or match glibc in Phase 2.

Rwlock and semaphore destroy are no-ops in both libraries
(`nptl/pthread_rwlock_destroy.c`, `nptl/sem_destroy.c`,
`src/thread/pthread_rwlock_destroy.c`, `src/thread/sem_destroy.c`), so no
bridge is needed there. Cond destroy only waits for waiters: musl's at
`src/thread/pthread_cond_destroy.c`, glibc's at
`nptl/pthread_cond_destroy.c:40-59`. Neither reports `EBUSY`.

### 7.3 Fork

musl's `fork` runs atfork prepare handlers at `src/process/fork.c:50` before
blocking signals and taking its internal locks. The shim's prepare handler
takes the registry lock
([pthread_object.c:1032-1035](../src/lib/pthread_object.c)). Because handlers
run newest-first (`src/thread/pthread_atfork.c:20-37`), an application handler
registered after the shim runs before it today, but a handler from an older
preloaded library could run after it and re-enter the registry. That is H5.

In the child, the registry lock is reset
([pthread_object.c:1040-1045](../src/lib/pthread_object.c)), but any shadow held
by a vanished thread stays locked. This matches ordinary mutex behavior;
POSIX only permits async-signal-safe calls in the child until `exec`. Note
also that musl's once word has no fork-generation recovery (unlike glibc,
`nptl/pthread_once.c:44-47,96-108`), so a forked child must not call
`pthread_once` on an in-progress once word.

### 7.4 Cancellation

`pthread_cond_wait` is a cancellation point; `pthread_mutex_lock` is not.
Keeping musl's cond implementation preserves musl's cancellation semantics:
the mutex is reacquired before cleanup handlers run, and the shadow is the
mutex being reacquired under option C. The shim already bridges glibc
cleanup buffers onto musl's cancellation list
([linux_compat.c:333-477](../src/lib/linux_compat.c); see also
[DESIGN.md](DESIGN.md), "Linux-specific ABI additions").

The remaining cancellation hazard is the registry itself: async cancellation
inside `g2m_registry_lock` leaves the lock held (H6). Mitigations are to
disable async cancellation around registry critical sections or to make
insertion lock-free. Both are Phase 2 items.

### 7.5 Robust mutexes

The shadow is a real musl robust mutex, so owner death, `EOWNERDEAD`,
`pthread_mutex_consistent`, and `ENOTRECOVERABLE` are handled by musl's
kernel-assisted robust list. The glibc object's `__owner` is only a mirrored
tid for introspection; glibc's magic owner values (`PTHREAD_MUTEX_INCONSISTENT`,
`PTHREAD_MUTEX_NOTRECOVERABLE`, `sysdeps/nptl/pthreadP.h:53-55`) never appear
there, and `__lock`/`__kind`/`__list` remain stale. That is acceptable for
correct programs, which use the API, and unacceptable for debuggers or code
that inspects internals (H11).

Robust mutexes combined with condition variables are the least-tested area:
the wait releases the mutex, another thread can die holding it, and the
waiter's relock returns `EOWNERDEAD`. Phase 1 must include this case.

### 7.6 Process-shared limits

A per-process shadow cannot represent an object shared between address
spaces. This is already the stated limit for mutexes
([pthread_object.c:23-26](../src/lib/pthread_object.c)), and it applies to
every object type:

- A process-shared mutex is rejected at `pthread_mutex_init` with `ENOTSUP`
  (both glibc bit 31 and musl bit 7 are checked,
  [pthread_object.c:668-670](../src/lib/pthread_object.c)).
- A process-shared cond with a private mutex can still work **inside one
  process** as a musl cond, because no shadow is involved. Across processes
  with a real glibc peer it is unsupported.
- Process-shared rwlocks and semaphores are musl-native and work among
  processes that all use the shim; they do not interoperate with a real glibc
  process.
- Named semaphores (`sem_open`) are on-disk/shared objects. musl's format and
  glibc's format are not interchangeable across runtimes.

The only honest cross-runtime answer is the real-glibc runtime launcher
([DESIGN.md](DESIGN.md)).

### 7.7 Once, key and attribute objects

- `once`: no bridge. Zero initializer and done value 2 agree. In-progress
  values differ; a once word shared with a real glibc process is unsupported.
  Within one process all calls are musl's, so the word is musl's.
- `key`: no bridge. The key namespace belongs to the libc that created it.
  musl's `PTHREAD_KEYS_MAX` is 128 (`include/limits.h:66`) versus glibc's 1024
  (`sysdeps/unix/sysv/linux/bits/local_lim.h:64`). This is a resource limit,
  not a layout bridge, and cannot be fixed without musl internals.
  `PTHREAD_DESTRUCTOR_ITERATIONS` is 4 in both.
- attrs: value translation only. Mixing one attr object between glibc and
  musl callers is unsupported because the encoding is caller-dependent. The
  current dual-bit scheme should be kept or replaced by a canonical encoding,
  but not both.

### 7.8 Async-signal safety

The registry lock is a futex lock
([pthread_object.c:399-419](../src/lib/pthread_object.c)), not
async-signal-safe. Today it is only used by mutex operations, which are not
async-signal-safe either. `pthread_cond_signal`, `pthread_cond_broadcast` and
`sem_post` are async-signal-safe and must remain native (R8). This is a
primary reason not to shadow conds or semaphores.

### 7.9 `dlclose` and address reuse

There is no loader callback when a glibc DSO unloads. Its static shadows and
records remain. If another DSO maps at the same address and uses a pthread
object at the same offset, a stale record can match. Type tags and a
generation counter help only if the loader can bump them; it cannot without a
hook. Document as a limit; prefer larger address-keyed records and fail-closed
behavior when the original bytes no longer look adoptable.

## 8. What must stay unsupported

| Case | Why |
|---|---|
| Process-shared mutexes/conds across address spaces | A per-process shadow is not shared; a real glibc peer uses a different algorithm |
| PI/PP mutexes | musl implements PI locking on kernels that provide it but has no priority-protection support; the shim rejects both protocols today ([pthread_object.c:512-533,661-675](../src/lib/pthread_object.c)), and a plain shadow cannot preserve glibc's priority semantics |
| Mixing one object between glibc and musl callers before provenance exists | The shim cannot know which ABI first touched the storage; adoption refuses live objects |
| Direct field access by glibc code (inline macros, debuggers) | A preload cannot intercept a memory access |
| glibc's exact cond group algorithm, rwlock preference/recursion, adaptive spinning, lock elision | musl implements the same POSIX contract with different algorithms; performance hints are not correctness |
| glibc's exact mutex destroy/`EBUSY` and owner-died encodings | The shadow has musl's state, not glibc's |
| Async-signal-safe use of an object that needs the registry | Registry operations are not async-signal-safe; `pthread_cond_signal`/`sem_post` must stay native |
| Cross-runtime named semaphores and shared-memory objects | On-disk/shared formats differ and pshared is out of scope |
| Once words shared with a real glibc process | In-progress encodings differ (glibc fork generation) |
| More than 128 TSD keys | musl's `PTHREAD_KEYS_MAX` is 128; the shim cannot enlarge musl's thread structure |
| `fork` while another thread holds a shadow, then using it in the child | Inherited locked state; POSIX restricts the child to async-signal-safe calls |
| A static glibc mutex already locked when first seen | Adoption refuses it with `EINVAL`; the alternative is guessing a live layout |
| 32-bit, non-x86-64, non-LP64 | Project-wide architecture guards |

## 9. Phased implementation order

Each phase lists its work, its regression tests, its acceptance criteria, and
the reason to reject it. The phases are ordered by dependency and risk.

### Phase 1 (recommended next): cond waits use the mutex's backing object

This is the smallest phase that removes the deadlock in Section 5 without
introducing a second implementation of any object.

**Work items**

1. Add a helper `g2m_mutex_backing(pthread_mutex_t *m, pthread_mutex_t **backing, int *err)`:
   for a glibc caller run the existing `g2m_slot_for`; if a slot exists return
   `&slot->shadow`, if forwarded return `m`, otherwise return the error.
   For a musl caller return `m`.
2. Interpose `pthread_cond_wait` and `pthread_cond_timedwait` in the shim.
   Resolve musl's originals through `RTLD_NEXT` (do not call the public symbol
   from the wrapper, to avoid relying on interposition inside musl).
3. Route `pthread_cond_clockwait`
   ([pthread_clock.c:39-48](../src/lib/pthread_clock.c)) through the same
   wrapper.
4. Fix the clock conversion: read the cond's `_c_clock` at offset 16
   (`src/internal/pthread_impl.h:95`) and convert the requested clock to that
   clock. Validate `CLOCK_REALTIME`/`CLOCK_MONOTONIC` and return `EINVAL`
   otherwise, matching `nptl/pthread_cond_wait.c:519-520`.
5. Leave `pthread_cond_signal`, `pthread_cond_broadcast`,
   `pthread_cond_destroy` and `pthread_cond_init` untouched.

**Regression tests** (`tests/pthread_cond.c`, glibc-linked, built by
`scripts/build-glibc-test.sh` and run by `tests/run.sh`):

- Recursive static mutex plus cond: a waiter blocks with a bounded deadline;
  the main thread can lock the mutex (the decisive assertion), signals, and
  the waiter wakes, re-locks recursively, and unlocks.
- Error-check static mutex plus cond: same, with `EDEADLK`/`EPERM` checked on
  the correct thread.
- Robust mutex plus cond: waiter wakes normally; a second case has the owner
  thread exit while holding the mutex after wake, and the next locker gets
  `EOWNERDEAD`, calls `pthread_mutex_consistent`, and unlocks.
- Cancellation: cancel a waiter blocked with a shadowed mutex; the cleanup
  handler runs, and the mutex is unlockable afterwards with no deadlock.
- Clock: a cond initialized with `CLOCK_MONOTONIC` via `pthread_condattr_setclock`
  times out promptly through both `pthread_cond_timedwait` and
  `pthread_cond_clockwait` with `CLOCK_MONOTONIC` and `CLOCK_REALTIME`.
- Normal mutex plus cond: unchanged behavior.
- Every blocking step has a deadline and the test process has an alarm, as in
  [tests/pthread_object.c:32-36](../tests/pthread_object.c).

**Acceptance criteria**

- The test exits 0 under `make check-shim`, with no hang and no lost wakeup.
- A recursive mutex is observably released while the waiter sleeps.
- No condition-variable bytes are touched by the shim; a byte-for-byte
  snapshot before and after a wait differs only in musl's own fields.
- `pthread_cond_signal` remains a direct musl call (checked by a build
  inspection or by `nm` on the shim).

**Reject this phase if**

- musl's cond wait needs more than a valid musl mutex (for example it must
  know the cond's pairing metadata). The source analysis says it does not,
  but the test would decide.
- Cancellation reacquisition bypasses interposition and operates on the
  original mutex. The cancellation test would deadlock or observe the wrong
  owner.
- A robust-mutex relock error is lost or turns into a hang.
- A process-shared cond combined with a private shadowed mutex cannot be made
  to work within one process. In that case restrict the wrapper to private
  conds and return `ENOTSUP` for pshared ones.

### Phase 2: registry and provenance hardening

**Work items**

1. Add a type tag and world tag to each record (R1, R2).
2. Make `pthread_mutex_init` and `pthread_mutex_destroy` consult and update
   the registry for musl callers too (H2).
3. Make the table growable with `mmap`-backed storage outside the registry
   lock (H1, R9); keep tombstones and rehash under the lock.
4. Fix atfork ordering or replace the prepare lock with a fork generation
   (H5, R10).
5. Block async cancellation around registry critical sections, or make
   insertion lock-free (H6).
6. Add `libpthread.so.0` to caller classification and document the `/proc`
   fallback (H8, Section 4.1).
7. Match or explicitly document glibc's `EBUSY` rule (H10).

**Regression tests** (`tests/pthread_provenance.c`, glibc-linked, plus a
musl-built helper DSO loaded with `dlopen`):

- Create more than 1024 distinct recursive mutexes, lock/unlock each, and
  destroy them; the shim must not return `ENOMEM`. A second run leaves them
  alive to prove growth, not reuse.
- Create a shadow from the glibc side, then call `pthread_mutex_destroy`
  from the musl helper DSO, reinitialize the same address as a normal mutex,
  and verify that the second lock does not deadlock.
- Address reuse: recursive -> destroy -> normal at the same address ->
  `pthread_mutex_trylock` from the same thread returns `EBUSY`, not 0.
- Register an atfork prepare handler that locks a shim mutex; fork must not
  deadlock (bounded alarm).
- Fork with a shadow held by another thread; the child's trylock returns
  `EBUSY` and the child exits without touching it.
- `dlclose`/reopen at the same address is documented as unsupported; the test
  records the observed behavior rather than asserting correctness.

**Reject this phase if**

- Growable storage cannot be allocated without taking the allocator or
  loader lock while the registry lock is held. The fallback is a larger fixed
  table with a documented `ENOMEM`.
- Redirecting musl callers to a shadow breaks a musl-internal call. The
  helper-DSO test would show it.
- Atfork ordering cannot be made safe without changing musl. The fallback is
  to document that atfork handlers must not use shim mutexes, and to use a
  generation counter instead of a held lock where possible.

### Phase 3: native-object inventory and explicit non-bridges

**Work items**

1. Add layout guards (`_Static_assert`) for every type in Section 2.1, in
   both a glibc-header build and a musl-header build.
2. Add tests that prove the native ownership claims: after
   `pthread_cond_init` with a monotonic attr, musl's `_c_clock` at offset 16
   is `CLOCK_MONOTONIC`; after `pthread_rwlock_init` with pshared, musl's
   `_rw_shared` at offset 8 is 128; after `sem_init(&s, 0, n)`, musl's
   `__val[2]` at offset 8 is 128 and the value is `n`.
3. Add basic lock/wait/post/once/key tests for cond, rwlock, sem, once, key,
   barrier and spinlock.
4. Document the semantic deltas that are accepted rather than bridged:
   rwlock preference ignored, cond/once fork generation, key limit, glibc
   adaptive/elision hints.

**Regression tests** (`tests/pthread_native.c`, glibc-linked):

- Static zero cond wait/signal; cond with monotonic clock; condattr round trip.
- Static rwlock default and `PTHREAD_RWLOCK_WRITER_NONRECURSIVE_INITIALIZER_NP`
  read/write/unlock; the preference is not asserted, only correctness.
- `sem_init`/`sem_post`/`sem_wait`/`sem_trywait`/`sem_getvalue`/`sem_destroy`,
  including a signal-handler `sem_post` (async-signal-safe path must stay
  native).
- `pthread_once` from two threads, exactly one init; `pthread_key_create` with
  a destructor, and `PTHREAD_DESTRUCTOR_ITERATIONS`.
- Barrier and spinlock smoke tests.

**Reject this phase if**

- Any test shows a foreign live field in an object declared native. Then that
  object moves to a shadow design and this phase returns to Phase 1-style
  analysis.
- The layout guards fail on the supported toolchain: that is a finding, not a
  reason to weaken the guard.

### Phase 4 (rejected): process-shared and cross-runtime objects

**What it would require**

A shadow that is itself shared: a registry in shared memory, a stable object
identifier surviving different virtual addresses, and a protocol that a real
glibc process would also honor. The last part is impossible without running
glibc's implementation in that process.

**Why reject now**

- The current shim already rejects pshared mutexes
  ([pthread_object.c:668-670](../src/lib/pthread_object.c)).
- A real glibc peer uses glibc's algorithms on the same memory, so two
  implementations would run on one object, violating R3.
- Robust and PI process-shared mutexes need kernel state that a shadow in a
  different mapping cannot reproduce.
- The supported answer already exists: the real-glibc runtime launcher
  ([DESIGN.md](DESIGN.md)).

**What to do instead**

Keep `ENOTSUP` for pshared mutexes. Document that pshared cond/rwlock/sem
objects work only among processes that all run this shim and were initialized
by musl's entry points. Never claim interoperability with a real glibc
process.

### Phase 5 (rejected): full NPTL lock port or shadow-everything

**What it would be**

Either port glibc's NPTL lock implementation into the shim (the roadmap's
"subsystem reimplementation" alternative,
[GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md) Section 2.2), or shadow
every glibc mutex and cond so no object is ever forwarded.

**Why reject now**

- It creates two implementations of the same object unless every access is
  routed through one world, and routing is exactly what fails at the
  classification boundary.
- Static mutexes would exhaust the registry even faster than today (H1).
- It still cannot represent process-shared objects or a real glibc peer.
- The failure modes are deadlocks and lost wakeups, which are expensive to
  debug. Phase 1 gets the demonstrated deadlock with a fraction of the risk.
- The roadmap already recommends never silently aliasing the layouts
  ([GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md) Section 2.2).

**Revisit only if** Phase 3 finds a real private object that cannot be
handled natively, or if provenance conflicts become common in real programs.
The acceptance criterion would be a reproducible foreign object with a test,
not a hypothetical one.

### Recommendation

**Phase 1** is the smallest next phase: two cond-wait wrappers, one mutex
backing helper, and the cond-clock conversion fix. It removes the only
deadlock in ordinary private-thread use that the current model does not
already fail closed on, and it keeps exactly one implementation of each
object (musl's cond, musl's mutex backing). Phase 2 is the next investment,
but it is registry engineering rather than user-visible compatibility.

## Appendix A: live-field summary

| Object | Private foreign live state in-process | Owner after Phase 1 |
|---|---|---|
| mutex | yes (static NP initializers) | shadow if kind/robust/shared is nontrivial, else musl on the original |
| mutexattr | value only | translated value in the caller's word |
| cond | no | musl, always |
| condattr | no | musl |
| rwlock | no | musl |
| rwlockattr | value only | shim kind word + musl pshared word |
| attr | no | musl |
| barrier/barrierattr | no | musl |
| sem | no (named/shared only) | musl |
| once | no | musl |
| key | no | musl |
| spinlock | no | musl |

## Appendix B: source index

Project:

- [pthread_object.c](../src/lib/pthread_object.c),
  [pthread_ext.c](../src/lib/pthread_ext.c),
  [pthread_clock.c](../src/lib/pthread_clock.c)
- [linux_compat.c](../src/lib/linux_compat.c)
- [tests/pthread_object.c](../tests/pthread_object.c),
  [tests/pthread_ext.c](../tests/pthread_ext.c),
  [tests/pthread_clock.c](../tests/pthread_clock.c)
- [DESIGN.md](DESIGN.md), [GLIBC-BRIDGE-ROADMAP.md](GLIBC-BRIDGE-ROADMAP.md)

glibc 2.41 (vendor paths are working-tree references):

- `sysdeps/nptl/bits/pthreadtypes.h`,
  `sysdeps/nptl/bits/pthreadtypes-arch.h`,
  `sysdeps/nptl/bits/thread-shared-types.h`,
  `sysdeps/nptl/bits/struct_mutex.h`,
  `sysdeps/nptl/bits/struct_rwlock.h`
- `sysdeps/nptl/pthread.h`, `sysdeps/nptl/pthreadP.h`,
  `sysdeps/nptl/internaltypes.h`
- `nptl/pthread_mutex_*.c`, `nptl/pthread_mutexattr_*.c`
- `nptl/pthread_cond_wait.c`, `nptl/pthread_cond_init.c`,
  `nptl/pthread_cond_destroy.c`, `nptl/pthread_cond_common.c`,
  `nptl/pthread_condattr_*.c`
- `nptl/pthread_rwlock_*.c`, `nptl/sem_*.c`,
  `sysdeps/unix/sysv/linux/bits/semaphore.h`
- `nptl/pthread_once.c`, `nptl/pthread_key_create.c`,
  `nptl/pthread_keys.c`

musl 1.2.6 (vendor paths are working-tree references):

- `include/alltypes.h.in`, `include/pthread.h`,
  `include/semaphore.h`, `include/limits.h`
- `src/internal/pthread_impl.h`
- `src/thread/pthread_mutex_*.c`,
  `src/thread/pthread_cond_timedwait.c`,
  `src/thread/pthread_cond_init.c`,
  `src/thread/pthread_cond_destroy.c`,
  `src/thread/pthread_rwlock_*.c`,
  `src/thread/sem_*.c`,
  `src/thread/pthread_once.c`,
  `src/thread/pthread_key_create.c`
- `src/process/fork.c`, `src/thread/pthread_atfork.c`
