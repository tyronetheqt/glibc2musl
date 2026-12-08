/*
 * glibc-linked checks for src/lib/libc_alloc.c.
 *
 * The tested entry points are glibc-internal and are not exported by the
 * glibc sysroot used for linking, so every one is resolved with
 * dlsym(RTLD_DEFAULT) while the shim is preloaded.  The structures they
 * operate on are reproduced here with the same layout.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		failures++; \
	} \
} while (0)

static void *sym(const char *name)
{
	void *p = dlsym(RTLD_DEFAULT, name);

	if (p == NULL) {
		printf("FAIL dlsym %s: %s\n", name, dlerror());
		failures++;
	}
	return p;
}

/* ------------------------------------------------------------------ */
/* scratch buffers                                                    */
/* ------------------------------------------------------------------ */

struct scratch_buffer {
	void *data;
	size_t length;
	union {
		max_align_t __align;
		char __c[1024];
	} __space;
};

static void sb_init(struct scratch_buffer *b)
{
	b->data = b->__space.__c;
	b->length = sizeof(b->__space);
}

static void sb_free(struct scratch_buffer *b)
{
	if (b->data != b->__space.__c)
		free(b->data);
}

static void test_scratch_buffer(void)
{
	typedef bool (*grow_fn)(struct scratch_buffer *);
	typedef bool (*set_size_fn)(struct scratch_buffer *, size_t, size_t);
	grow_fn volatile grow = (grow_fn)sym("__libc_scratch_buffer_grow");
	grow_fn volatile grow_preserve =
		(grow_fn)sym("__libc_scratch_buffer_grow_preserve");
	set_size_fn volatile set_size =
		(set_size_fn)sym("__libc_scratch_buffer_set_array_size");
	struct scratch_buffer b;
	size_t i;

	if (grow == NULL || grow_preserve == NULL || set_size == NULL)
		return;

	/* Initial state: inline 1024-byte buffer. */
	sb_init(&b);
	CHECK(b.data == b.__space.__c);
	CHECK(b.length == 1024);

	/* Plain grow discards contents and moves to the heap. */
	CHECK(grow(&b) == true);
	CHECK(b.data != b.__space.__c);
	CHECK(b.length == 2048);
	CHECK(grow(&b) == true);
	CHECK(b.length == 4096);
	sb_free(&b);

	/* grow_preserve keeps the prefix. */
	sb_init(&b);
	for (i = 0; i < sizeof(b.__space.__c); i++)
		b.__space.__c[i] = (char)(i * 7 + 3);
	CHECK(grow_preserve(&b) == true);
	CHECK(b.data != b.__space.__c);
	CHECK(b.length == 2048);
	for (i = 0; i < sizeof(b.__space.__c); i++)
		CHECK(((char *)b.data)[i] == (char)(i * 7 + 3));
	/* Already on the heap: realloc path preserves contents too. */
	CHECK(grow_preserve(&b) == true);
	CHECK(b.length == 4096);
	CHECK(((char *)b.data)[100] == (char)(100 * 7 + 3));
	sb_free(&b);

	/* set_array_size: exact request larger than the inline buffer. */
	sb_init(&b);
	CHECK(set_size(&b, 100, 100) == true);
	CHECK(b.length == 10000);
	CHECK(b.data != b.__space.__c);
	sb_free(&b);

	/* Overflow: false, ENOMEM, and the buffer is valid to free again. */
	sb_init(&b);
	errno = 0;
	CHECK(set_size(&b, (size_t)-1 / 2, 4) == false);
	CHECK(errno == ENOMEM);
	CHECK(b.data == b.__space.__c);
	CHECK(b.length == 1024);
	sb_free(&b);

	/* A smaller request is satisfied without reallocating. */
	sb_init(&b);
	CHECK(set_size(&b, 16, 8) == true);
	CHECK(b.length == 1024);
	CHECK(b.data == b.__space.__c);
	sb_free(&b);
}

/* ------------------------------------------------------------------ */
/* allocation buffers                                                 */
/* ------------------------------------------------------------------ */

struct alloc_buffer {
	uintptr_t __alloc_buffer_current;
	uintptr_t __alloc_buffer_end;
};

static bool ab_failed(const struct alloc_buffer *b)
{
	return b->__alloc_buffer_current == 0;
}

static size_t ab_size(const struct alloc_buffer *b)
{
	return b->__alloc_buffer_end - b->__alloc_buffer_current;
}

static void test_alloc_buffer(void)
{
	typedef struct alloc_buffer (*allocate_fn)(size_t, void **);
	typedef void *(*alloc_array_fn)(struct alloc_buffer *, size_t, size_t,
					size_t);
	typedef struct alloc_buffer (*copy_bytes_fn)(struct alloc_buffer,
						     const void *, size_t);
	typedef struct alloc_buffer (*copy_string_fn)(struct alloc_buffer,
						      const char *);
	allocate_fn volatile allocate =
		(allocate_fn)sym("__libc_alloc_buffer_allocate");
	alloc_array_fn volatile alloc_array =
		(alloc_array_fn)sym("__libc_alloc_buffer_alloc_array");
	copy_bytes_fn volatile copy_bytes =
		(copy_bytes_fn)sym("__libc_alloc_buffer_copy_bytes");
	copy_string_fn volatile copy_string =
		(copy_string_fn)sym("__libc_alloc_buffer_copy_string");
	struct alloc_buffer b, b2;
	void *mem = NULL;
	int *ints;
	char *str;
	unsigned char src[16];

	if (allocate == NULL || alloc_array == NULL || copy_bytes == NULL
	    || copy_string == NULL)
		return;

	b = allocate(256, &mem);
	CHECK(mem != NULL);
	CHECK(!ab_failed(&b));
	CHECK(ab_size(&b) == 256);

	/* Alignment: 4-byte ints start on a 4-byte boundary even after one
	   odd byte. */
	b2 = copy_bytes(b, "x", 1);
	CHECK(ab_size(&b2) == 255);
	ints = alloc_array(&b2, sizeof(int), _Alignof(int), 4);
	CHECK(ints != NULL);
	CHECK(((uintptr_t)ints % _Alignof(int)) == 0);
	/* Alignment may have consumed padding before the array. */
	CHECK(ab_size(&b2) <= 255 - 4 * sizeof(int));
	ints[0] = 11;
	ints[3] = 44;

	/* copy_bytes copies and advances exactly by the copied length. */
	memset(src, 0xAB, sizeof(src));
	{
		size_t before = ab_size(&b2);

		b2 = copy_bytes(b2, src, sizeof(src));
		CHECK(!ab_failed(&b2));
		CHECK(ab_size(&b2) == before - sizeof(src));
	}

	/* copy_string copies the terminator too. */
	{
		size_t before = ab_size(&b2);

		str = (char *)b2.__alloc_buffer_current;
		b2 = copy_string(b2, "hello");
		CHECK(!ab_failed(&b2));
		CHECK(strcmp(str, "hello") == 0);
		CHECK(ab_size(&b2) == before - 6);
	}

	/* Sticky failure: an oversized array marks the buffer failed and
	   returns NULL; later operations stay failed. */
	b = allocate(8, &mem);
	CHECK(mem != NULL);
	CHECK(alloc_array(&b, sizeof(int), _Alignof(int), 100) == NULL);
	CHECK(ab_failed(&b));
	CHECK(copy_bytes(b, "y", 1).__alloc_buffer_current == 0);
	free(mem);

	/* malloc failure is reported as a failed buffer. */
	b = allocate((size_t)-1, &mem);
	CHECK(mem == NULL);
	CHECK(ab_failed(&b));
}

/* ------------------------------------------------------------------ */
/* dynamic arrays                                                     */
/* ------------------------------------------------------------------ */

struct dynarray_header {
	size_t used;
	size_t allocated;
	void *array;
};

struct dynarray_finalize_result {
	void *array;
	size_t length;
};

static void test_dynarray(void)
{
	typedef bool (*emplace_fn)(struct dynarray_header *, void *, size_t);
	typedef bool (*resize_fn)(struct dynarray_header *, size_t, void *,
				  size_t);
	typedef bool (*finalize_fn)(struct dynarray_header *, void *,
				    size_t, struct dynarray_finalize_result *);
	emplace_fn volatile emplace =
		(emplace_fn)sym("__libc_dynarray_emplace_enlarge");
	resize_fn volatile resize = (resize_fn)sym("__libc_dynarray_resize");
	resize_fn volatile resize_clear =
		(resize_fn)sym("__libc_dynarray_resize_clear");
	finalize_fn volatile finalize =
		(finalize_fn)sym("__libc_dynarray_finalize");
	int scratch[4];
	struct dynarray_header h;
	struct dynarray_finalize_result r;
	int *p;
	size_t i;

	if (emplace == NULL || resize == NULL || resize_clear == NULL
	    || finalize == NULL)
		return;

	/* Emplace on an empty array: default initial capacity. */
	memset(&h, 0, sizeof(h));
	CHECK(emplace(&h, NULL, sizeof(int)) == true);
	/* sizeof(int) is < 8, so the default capacity is 8 elements. */
	CHECK(h.allocated == 8);
	CHECK(h.array != NULL);

	/* Fill the first three elements and resize larger. */
	p = h.array;
	for (i = 0; i < 3; i++)
		p[i] = (int)(100 + i);
	h.used = 3;
	CHECK(resize(&h, 10, NULL, sizeof(int)) == true);
	CHECK(h.used == 10);
	CHECK(h.allocated == 10);
	p = h.array;
	for (i = 0; i < 3; i++)
		CHECK(p[i] == (int)(100 + i));
	/* Give the reallocated tail a known value so the clear check below
	   is meaningful. */
	for (i = 3; i < 10; i++)
		p[i] = 0;

	/* resize_clear zeroes the newly added part. */
	CHECK(resize_clear(&h, 12, NULL, sizeof(int)) == true);
	CHECK(h.used == 12);
	p = h.array;
	CHECK(p[10] == 0);
	CHECK(p[11] == 0);

	/* Finalize copies out exactly USED elements. */
	r.array = NULL;
	r.length = 0;
	CHECK(finalize(&h, NULL, sizeof(int), &r) == true);
	CHECK(r.length == 12);
	CHECK(r.array != NULL);
	{
		int *q = r.array;

		for (i = 0; i < 3; i++)
			CHECK(q[i] == (int)(100 + i));
		for (i = 3; i < 12; i++)
			CHECK(q[i] == 0);
	}
	free(r.array);

	/* Resize with an embedded scratch array preserves its contents. */
	memset(scratch, 0, sizeof(scratch));
	scratch[0] = 7;
	scratch[1] = 8;
	h.used = 2;
	h.allocated = 2;
	h.array = scratch;
	CHECK(resize(&h, 20, scratch, sizeof(int)) == true);
	CHECK(h.array != scratch);
	CHECK(((int *)h.array)[0] == 7);
	CHECK(((int *)h.array)[1] == 8);

	/* Overflow is rejected with ENOMEM. */
	errno = 0;
	CHECK(resize(&h, (size_t)-1, NULL, sizeof(int)) == false);
	CHECK(errno == ENOMEM);

	/* Finalizing an empty heap-backed array frees it and yields NULL. */
	free(h.array);
	memset(&h, 0, sizeof(h));
	h.array = malloc(64);
	CHECK(h.array != NULL);
	h.allocated = 16;
	CHECK(finalize(&h, NULL, sizeof(int), &r) == true);
	CHECK(r.array == NULL);
	CHECK(r.length == 0);

	/* Failure reporting aborts in a child. */
	{
		typedef void (*at_failure_fn)(size_t, size_t);
		at_failure_fn volatile at_failure =
			(at_failure_fn)sym("__libc_dynarray_at_failure");
		pid_t child;
		int status;

		if (at_failure != NULL) {
			child = fork();
			if (child == 0) {
				at_failure(4, 9);
				_exit(0);
			}
			CHECK(child > 0);
			CHECK(waitpid(child, &status, 0) == child);
			CHECK(WIFSIGNALED(status));
			CHECK(WTERMSIG(status) == SIGABRT);
		}
	}
}

/* ------------------------------------------------------------------ */
/* allocate once                                                      */
/* ------------------------------------------------------------------ */

struct once_state {
	int init_calls;
	int fini_calls;
	int value;
};

static void *once_init(void *closure)
{
	struct once_state *s = closure;
	int *p = malloc(sizeof(*p));

	s->init_calls++;
	if (p != NULL)
		*p = s->value;
	return p;
}

static void once_fini(void *closure, void *ptr)
{
	struct once_state *s = closure;

	s->fini_calls++;
	free(ptr);
}

struct conc_state {
	_Atomic int init_calls;
	_Atomic int fini_calls;
	int value;
};

static void *conc_init(void *closure)
{
	struct conc_state *s = closure;
	int *p = malloc(sizeof(*p));

	if (p != NULL)
		*p = s->value;
	__atomic_fetch_add(&s->init_calls, 1, __ATOMIC_RELAXED);
	return p;
}

static void conc_fini(void *closure, void *ptr)
{
	struct conc_state *s = closure;

	__atomic_fetch_add(&s->fini_calls, 1, __ATOMIC_RELAXED);
	free(ptr);
}

struct thread_arg {
	void **place;
	struct conc_state *state;
	pthread_barrier_t *barrier;
	void *seen;
};

static void *conc_thread(void *closure)
{
	struct thread_arg *arg = closure;
	void *(*slow)(void **, void *(*)(void *),
		      void (*)(void *, void *), void *);

	slow = (void *(*)(void **, void *(*)(void *),
			 void (*)(void *, void *), void *))
		dlsym(RTLD_DEFAULT, "__libc_allocate_once_slow");
	pthread_barrier_wait(arg->barrier);
	if (*arg->place == NULL)
		arg->seen = slow(arg->place, conc_init, conc_fini,
				 arg->state);
	else
		arg->seen = __atomic_load_n(arg->place, __ATOMIC_ACQUIRE);
	return NULL;
}

static void test_allocate_once(void)
{
	typedef void *(*slow_fn)(void **, void *(*)(void *),
				 void (*)(void *, void *), void *);
	slow_fn volatile slow =
		(slow_fn)sym("__libc_allocate_once_slow");
	struct once_state state = { 0, 0, 42 };
	void *place = NULL;
	void *first, *second;

	if (slow == NULL)
		return;

	/* Sequential calls through the documented fast path: init once. */
	if (place == NULL)
		first = slow(&place, once_init, once_fini, &state);
	else
		first = place;
	if (place == NULL)
		second = slow(&place, once_init, once_fini, &state);
	else
		second = place;
	CHECK(first != NULL);
	CHECK(first == second);
	CHECK(*(int *)place == 42);
	CHECK(state.init_calls == 1);
	CHECK(state.fini_calls == 0);
	free(place);

	/* Concurrent publication: exactly one value is published, every
	   losing allocation is deallocated, and all threads agree. */
	{
		enum { N = 8 };
		pthread_t threads[N];
		pthread_barrier_t barrier;
		struct thread_arg args[N];
		struct conc_state conc = { 0, 0, 123 };
		void *concurrent_place = NULL;
		int i;

		CHECK(pthread_barrier_init(&barrier, NULL, N) == 0);
		for (i = 0; i < N; i++) {
			args[i].place = &concurrent_place;
			args[i].state = &conc;
			args[i].barrier = &barrier;
			args[i].seen = NULL;
			CHECK(pthread_create(&threads[i], NULL, conc_thread,
					     &args[i]) == 0);
		}
		for (i = 0; i < N; i++)
			CHECK(pthread_join(threads[i], NULL) == 0);
		CHECK(concurrent_place != NULL);
		CHECK(*(int *)concurrent_place == 123);
		/* Exactly one allocation won; every other one was undone. */
		CHECK(__atomic_load_n(&conc.init_calls, __ATOMIC_RELAXED) >= 1);
		CHECK(__atomic_load_n(&conc.fini_calls, __ATOMIC_RELAXED) ==
		      __atomic_load_n(&conc.init_calls, __ATOMIC_RELAXED) - 1);
		for (i = 0; i < N; i++)
			CHECK(args[i].seen == concurrent_place);
		pthread_barrier_destroy(&barrier);
		free(concurrent_place);
	}
}

/* ------------------------------------------------------------------ */
/* netlink                                                            */
/* ------------------------------------------------------------------ */

struct ack_message {
	struct nlmsghdr nlh;
	struct nlmsgerr err;
};

static void make_ack(struct ack_message *ack, int error)
{
	memset(ack, 0, sizeof(*ack));
	ack->nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
	ack->nlh.nlmsg_type = NLMSG_ERROR;
	ack->nlh.nlmsg_flags = 0;
	ack->nlh.nlmsg_seq = 1;
	ack->err.error = error;
}

static void test_netlink(void)
{
	typedef void (*assert_fn)(int, ssize_t);
	assert_fn volatile assert_response =
		(assert_fn)sym("__netlink_assert_response");
	struct ack_message ack;
	int sv[2];
	int status;
	pid_t child;

	if (assert_response == NULL)
		return;

	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);

	/* EAGAIN on a blocking descriptor is the expected "no data yet"
	   result and returns. */
	errno = EAGAIN;
	assert_response(sv[0], -1);

	/* A pending success acknowledgement is accepted. */
	make_ack(&ack, 0);
	CHECK(send(sv[1], &ack, ack.nlh.nlmsg_len, 0) ==
	      (ssize_t)ack.nlh.nlmsg_len);
	errno = ENOBUFS;
	assert_response(sv[0], -1);

	/* A pending error acknowledgement aborts. */
	child = fork();
	if (child == 0) {
		make_ack(&ack, -EINVAL);
		if (send(sv[1], &ack, ack.nlh.nlmsg_len, 0) < 0)
			_exit(2);
		errno = ENOBUFS;
		assert_response(sv[0], -1);
		_exit(0);
	}
	CHECK(child > 0);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFSIGNALED(status));
	CHECK(WTERMSIG(status) == SIGABRT);

	/* A short successful response aborts too. */
	child = fork();
	if (child == 0) {
		assert_response(sv[0], 1);
		_exit(0);
	}
	CHECK(child > 0);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFSIGNALED(status));
	CHECK(WTERMSIG(status) == SIGABRT);

	close(sv[0]);
	close(sv[1]);
}

/* ------------------------------------------------------------------ */
/* stubs                                                              */
/* ------------------------------------------------------------------ */

static void test_stubs(void)
{
	typedef struct unwind_link *(*unwind_fn)(void);
	typedef size_t (*ifunc_fn)(const char *, void *, size_t);
	typedef int (*rtsig_fn)(int);
	typedef void (*early_init_fn)(_Bool);
	typedef void (*init_first_fn)(int, char **, char **);
	unwind_fn volatile unwind =
		(unwind_fn)sym("__libc_unwind_link_get");
	ifunc_fn volatile ifunc = (ifunc_fn)sym("__libc_ifunc_impl_list");
	rtsig_fn volatile rtsig = (rtsig_fn)sym("__libc_allocate_rtsig");
	early_init_fn volatile early_init =
		(early_init_fn)sym("__libc_early_init");
	init_first_fn volatile init_first =
		(init_first_fn)sym("__libc_init_first");

	if (unwind != NULL)
		CHECK(unwind() == NULL);

	if (ifunc != NULL) {
		void *array[4];

		memset(array, 0, sizeof(array));
		CHECK(ifunc("memcpy", array, 4) == 0);
	}

	if (rtsig != NULL) {
		errno = 0;
		CHECK(rtsig(1) == -1);
		CHECK(errno == ENOSYS);
	}

	if (early_init != NULL)
		early_init(1);
	if (init_first != NULL)
		init_first(1, NULL, NULL);
}

int main(void)
{
	test_scratch_buffer();
	test_alloc_buffer();
	test_dynarray();
	test_allocate_once();
	test_netlink();
	test_stubs();

	if (failures != 0) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	printf("libc_alloc: all checks passed\n");
	return 0;
}
