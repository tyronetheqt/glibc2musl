/*
 * Asynchronous resolver compatibility: getaddrinfo_a, gai_error,
 * gai_suspend and gai_cancel.
 *
 * glibc's <netdb.h> declares these under _GNU_SOURCE:
 *
 *     int getaddrinfo_a (int mode, struct gaicb *list[], int ent,
 *                        struct sigevent *sig);
 *     int gai_suspend (const struct gaicb *const list[], int ent,
 *                      const struct timespec *timeout);
 *     int gai_error (struct gaicb *req);
 *     int gai_cancel (struct gaicb *req);
 *
 * musl has no asynchronous resolver, so this file implements the API on
 * top of musl's synchronous getaddrinfo().
 *
 * Design
 * ------
 * Every submitted request is a heap node in one global list protected by
 * one mutex.  A small pool of detached worker threads (at most
 * GAI_MAX_WORKERS) pops queued nodes, calls getaddrinfo() without
 * holding the lock, then stores the result in the caller's gaicb,
 * broadcasts completion, and frees the node.  Workers leave after
 * GAI_IDLE_SECONDS without work, so a burst does not leave threads
 * parked forever.
 *
 * struct gaicb belongs to the caller.  The shim writes only ar_result
 * and __return, and orders those writes against gai_suspend(),
 * gai_cancel() and gai_error() through the mutex (the reads/writes of
 * __return are atomic so polling from another thread is well defined).
 * A request node is freed at completion, so gai_cancel() searches the
 * live list rather than trusting a pointer stored in the gaicb.
 *
 * GAI_WAIT attaches a stack-resident batch and waits until every
 * request it enqueued has finished or been canceled.  GAI_NOWAIT
 * attaches a heap batch that fires the caller's sigevent exactly once,
 * when its last request finishes (a canceled request counts as
 * finished, so a batch can never be left pending forever).  If a worker
 * thread cannot be started at all, the submitting thread processes the
 * queue itself rather than leaving requests stuck.
 *
 * Notifications: SIGEV_NONE does nothing; SIGEV_THREAD runs the callback
 * on a new detached thread; SIGEV_SIGNAL is delivered with sigqueue()
 * to the process (glibc 2.41's own __gai_sigqueue is an ENOSYS stub, so
 * this is a deliberate improvement, not a compatibility claim).
 * sigev_notify_attributes is ignored: the gaicb ABI is glibc's, but the
 * shim's pthread objects are musl's, so only the shim's own detached
 * default is known to be valid.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#include "g2m.h"

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifndef GAI_WAIT
#define GAI_WAIT	0
#define GAI_NOWAIT	1
#endif
#ifndef EAI_INPROGRESS
#define EAI_INPROGRESS	(-100)
#endif
#ifndef EAI_CANCELED
#define EAI_CANCELED	(-101)
#endif
#ifndef EAI_NOTCANCELED
#define EAI_NOTCANCELED	(-102)
#endif
#ifndef EAI_ALLDONE
#define EAI_ALLDONE	(-103)
#endif
#ifndef EAI_INTR
#define EAI_INTR	(-104)
#endif

/*
 * glibc's struct gaicb (declared under __USE_GNU); musl does not declare
 * it.  This is glibc's x86-64 layout and a glibc-linked caller passes
 * exactly this object.  If musl ever grows the type, this definition
 * must be replaced by the header's.
 */
struct gaicb {
	const char *ar_name;
	const char *ar_service;
	const struct addrinfo *ar_request;
	struct addrinfo *ar_result;
	int __return;
	int __glibc_reserved[5];
};

#if G2M_WORDSIZE == 64
_Static_assert(offsetof(struct gaicb, ar_result) == 24,
	       "glibc x86-64 gaicb layout changed");
_Static_assert(offsetof(struct gaicb, __return) == 32,
	       "glibc x86-64 gaicb layout changed");
_Static_assert(sizeof(struct gaicb) == 56,
	       "glibc x86-64 gaicb layout changed");

/* The fields used here sit at the same offsets in glibc's and musl's
   sigevent, and both objects are 64 bytes; the whole struct is copied. */
_Static_assert(offsetof(struct sigevent, sigev_value) == 0,
	       "x86-64 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_signo) == 8,
	       "x86-64 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_notify) == 12,
	       "x86-64 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_notify_function) == 16,
	       "x86-64 sigevent ABI mismatch");
_Static_assert(sizeof(struct sigevent) == 64, "x86-64 sigevent ABI mismatch");
#else
/* i386 (resolv/netdb.h, posix/signal.h): four pointers + int + int[5] =
   40 bytes, ar_result at 12 and __return at 16.

   sigevent is 64 bytes on both libcs, but the 4-byte union sigval puts
   sigev_signo at 4, sigev_notify at 8 and the notify union (function at
   its head) at 12.  glibc's bits/types/sigevent_t.h and musl's
   include/signal.h agree on those offsets, so the whole-struct copy is
   still valid. */
_Static_assert(offsetof(struct gaicb, ar_result) == 12,
	       "glibc i386 gaicb layout changed");
_Static_assert(offsetof(struct gaicb, __return) == 16,
	       "glibc i386 gaicb layout changed");
_Static_assert(sizeof(struct gaicb) == 40,
	       "glibc i386 gaicb layout changed");

_Static_assert(offsetof(struct sigevent, sigev_value) == 0,
	       "i386 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_signo) == 4,
	       "i386 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_notify) == 8,
	       "i386 sigevent ABI mismatch");
_Static_assert(offsetof(struct sigevent, sigev_notify_function) == 12,
	       "i386 sigevent ABI mismatch");
_Static_assert(sizeof(struct sigevent) == 64, "i386 sigevent ABI mismatch");
#endif

/*
 * gai_suspend is a glibc-only interface, so TIMEOUT always points at a
 * glibc struct timespec.  On i386 time32 that is two 32-bit words
 * ({ time_t tv_sec; long tv_nsec; }, 8 bytes total); on i386 time64 it is
 * { 64-bit tv_sec; 32-bit tv_nsec; 32-bit pad; }.  musl's timespec is 16
 * bytes in both cases but keeps tv_nsec at offset 12, so read the glibc
 * fields explicitly.  On x86-64 the layouts coincide.
 */
static struct timespec g2m_caller_timespec(const struct timespec *ts)
{
	struct timespec out;

#if G2M_WORDSIZE == 64
	out = *ts;
#elif G2M_TIME_BITS == 32
	{
		int32_t w[2];

		memcpy(w, ts, sizeof w);
		out.tv_sec = w[0];
		out.tv_nsec = w[1];
	}
#else
	{
		int64_t sec;
		int32_t nsec;

		memcpy(&sec, (const char *)ts, sizeof sec);
		memcpy(&nsec, (const char *)ts + 8, sizeof nsec);
		out.tv_sec = sec;
		out.tv_nsec = nsec;
	}
#endif
	return out;
}

/* A request is queued until a worker pops it, then running until done. */
enum gai_request_state {
	GAI_REQ_QUEUED,
	GAI_REQ_RUNNING
};

/*
 * A batch counts the requests of one getaddrinfo_a() call.  For
 * GAI_NOWAIT it is heap allocated and owns the sigevent; whoever drops
 * the count to zero fires it.  For GAI_WAIT it lives on the caller's
 * stack and only the count is used.
 */
struct gai_batch {
	unsigned int pending;
	int notify;
	struct sigevent sigev;
};

struct gai_request {
	struct gai_request *next;	/* global list of live requests */
	struct gai_request *qnext;	/* pending queue link */
	struct gaicb *cb;
	struct gai_batch *batch;
	enum gai_request_state state;
};

#define GAI_MAX_WORKERS	8
#define GAI_IDLE_SECONDS 1

static pthread_once_t gai_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t gai_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gai_work;	/* workers wait for queued requests */
static pthread_cond_t gai_done;	/* completion broadcast */

static struct gai_request *gai_requests;	/* queued + running */
static struct gai_request *gai_queue_head;
static struct gai_request *gai_queue_tail;
static int gai_workers;		/* live worker threads */
static int gai_idle;		/* workers waiting for work */

/* __return is read by callers polling from other threads. */
static int gai_return_get(const struct gaicb *cb)
{
	return __atomic_load_n(&cb->__return, __ATOMIC_ACQUIRE);
}

static void gai_return_set(struct gaicb *cb, int value)
{
	__atomic_store_n(&cb->__return, value, __ATOMIC_RELEASE);
}

static void gai_deadline_in(struct timespec *ts, const struct timespec *rel)
{
	clock_gettime(CLOCK_MONOTONIC, ts);
	if (!rel)
		return;
	ts->tv_sec += rel->tv_sec;
	ts->tv_nsec += rel->tv_nsec;
	while (ts->tv_nsec >= 1000000000L) {
		ts->tv_nsec -= 1000000000L;
		ts->tv_sec++;
	}
	while (ts->tv_nsec < 0) {
		ts->tv_nsec += 1000000000L;
		ts->tv_sec--;
	}
}

static void gai_deadline_after(struct timespec *ts, long seconds)
{
	clock_gettime(CLOCK_MONOTONIC, ts);
	ts->tv_sec += seconds;
}

/*
 * Fork handling: the request mutex may be held by a thread that does not
 * survive fork(), which would deadlock the child on its next resolver
 * call.  Locking around fork keeps the child's copy consistent; worker
 * bookkeeping is reset because worker threads do not survive either.
 */
static void gai_atfork_prepare(void)
{
	pthread_mutex_lock(&gai_lock);
}

static void gai_atfork_parent(void)
{
	pthread_mutex_unlock(&gai_lock);
}

static void gai_atfork_child(void)
{
	gai_workers = 0;
	gai_idle = 0;
	pthread_mutex_unlock(&gai_lock);
}

static void gai_init(void)
{
	pthread_condattr_t attr;

	pthread_condattr_init(&attr);
	pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
	pthread_cond_init(&gai_work, &attr);
	pthread_cond_init(&gai_done, &attr);
	pthread_condattr_destroy(&attr);

	pthread_atfork(gai_atfork_prepare, gai_atfork_parent,
		       gai_atfork_child);
}

static void gai_queue_push(struct gai_request *req)
{
	req->qnext = NULL;
	if (gai_queue_tail)
		gai_queue_tail->qnext = req;
	else
		gai_queue_head = req;
	gai_queue_tail = req;
}

static struct gai_request *gai_queue_pop(void)
{
	struct gai_request *req = gai_queue_head;

	if (!req)
		return NULL;
	gai_queue_head = req->qnext;
	if (!gai_queue_head)
		gai_queue_tail = NULL;
	req->qnext = NULL;
	return req;
}

static void gai_queue_remove(struct gai_request *req)
{
	struct gai_request **p = &gai_queue_head;

	while (*p && *p != req)
		p = &(*p)->qnext;
	if (!*p)
		return;
	*p = req->qnext;
	if (gai_queue_tail == req) {
		gai_queue_tail = NULL;
		for (struct gai_request *r = gai_queue_head; r; r = r->qnext)
			gai_queue_tail = r;
	}
	req->qnext = NULL;
}

static struct gai_request *gai_find_request(const struct gaicb *cb)
{
	for (struct gai_request *r = gai_requests; r; r = r->next)
		if (r->cb == cb)
			return r;
	return NULL;
}

static void gai_unlink_request(struct gai_request *req)
{
	struct gai_request **p = &gai_requests;

	while (*p && *p != req)
		p = &(*p)->next;
	if (*p)
		*p = req->next;
}

struct gai_notify_arg {
	void (*fn)(union sigval);
	union sigval value;
};

static void *gai_notify_thread(void *arg)
{
	struct gai_notify_arg *n = arg;
	void (*fn)(union sigval) = n->fn;
	union sigval value = n->value;

	free(n);
	fn(value);
	return NULL;
}

/*
 * Deliver the sigevent of a finished batch.  Called without the mutex:
 * the callback is user code and may call back into this API.
 */
static void gai_batch_fire(struct gai_batch *batch)
{
	if (!batch)
		return;

	switch (batch->sigev.sigev_notify) {
	case SIGEV_THREAD: {
		void (*fn)(union sigval) = batch->sigev.sigev_notify_function;
		struct gai_notify_arg *n;
		pthread_attr_t attr;
		pthread_t tid;
		int started = -1;

		if (!fn)
			break;
		n = malloc(sizeof *n);
		if (n) {
			n->fn = fn;
			n->value = batch->sigev.sigev_value;
			pthread_attr_init(&attr);
			pthread_attr_setdetachstate(&attr,
						   PTHREAD_CREATE_DETACHED);
			started = pthread_create(&tid, &attr,
						 gai_notify_thread, n);
			pthread_attr_destroy(&attr);
			if (started)
				free(n);
		}
		if (started)
			/* Out of memory or threads: run the callback here
			   instead of losing the notification. */
			fn(batch->sigev.sigev_value);
		break;
	}
	case SIGEV_SIGNAL:
		sigqueue(getpid(), batch->sigev.sigev_signo,
			 batch->sigev.sigev_value);
		break;
	default:
		/* SIGEV_NONE, and SIGEV_THREAD_ID which glibc ignores too. */
		break;
	}

	free(batch);
}

/*
 * Complete a request: publish the result, unlink and free the node,
 * wake every waiter, and detach the batch when it was the last request.
 * Must be called with gai_lock held.  The batch to fire, if any, is
 * returned through *fire and must be delivered after unlocking.
 */
static void gai_finish_locked(struct gai_request *req, int result,
			     struct gai_batch **fire)
{
	struct gai_batch *batch = req->batch;

	gai_return_set(req->cb, result);
	gai_unlink_request(req);
	if (req->state == GAI_REQ_QUEUED)
		gai_queue_remove(req);
	free(req);

	pthread_cond_broadcast(&gai_done);

	if (batch && --batch->pending == 0 && batch->notify)
		*fire = batch;
}

/* Must be called with gai_lock held. */
static struct gai_request *gai_enqueue_locked(struct gaicb *cb,
					      struct gai_batch *batch)
{
	struct gai_request *req = malloc(sizeof *req);

	if (!req) {
		errno = EAGAIN;
		return NULL;
	}
	req->cb = cb;
	req->batch = batch;
	req->state = GAI_REQ_QUEUED;
	req->qnext = NULL;
	req->next = gai_requests;
	gai_requests = req;
	gai_queue_push(req);
	if (batch)
		batch->pending++;
	gai_return_set(cb, EAI_INPROGRESS);
	if (gai_idle > 0)
		pthread_cond_signal(&gai_work);
	return req;
}

static void *gai_worker_main(void *arg);

/* Start one worker if nobody is idle and the pool is not full. */
static void gai_ensure_worker_locked(void)
{
	pthread_attr_t attr;
	pthread_t tid;

	if (gai_idle > 0 || gai_workers >= GAI_MAX_WORKERS)
		return;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&tid, &attr, gai_worker_main, NULL) == 0)
		gai_workers++;
	pthread_attr_destroy(&attr);
}

/*
 * Run one request outside the lock and publish its result.  req is
 * consumed and is not touched again afterwards.
 */
static void gai_process_request(struct gai_request *req)
{
	struct gaicb *cb = req->cb;
	struct addrinfo *res = NULL;
	struct gai_batch *fire = NULL;
	int result = getaddrinfo(cb->ar_name, cb->ar_service,
				 cb->ar_request, &res);

	if (result != 0 && res != NULL) {
		/* Not a successful lookup: report nothing rather than a
		   partial list the caller would have to guess about. */
		freeaddrinfo(res);
		res = NULL;
	}

	pthread_mutex_lock(&gai_lock);
	cb->ar_result = res;
	gai_finish_locked(req, result, &fire);
	pthread_mutex_unlock(&gai_lock);

	gai_batch_fire(fire);
}

static void *gai_worker_main(void *arg)
{
	(void)arg;

	pthread_mutex_lock(&gai_lock);
	for (;;) {
		struct gai_request *req = gai_queue_pop();
		struct timespec ts;

		if (req) {
			req->state = GAI_REQ_RUNNING;
			/* Backlog and no idle helper: grow the pool. */
			if (gai_queue_head)
				gai_ensure_worker_locked();
			pthread_mutex_unlock(&gai_lock);
			gai_process_request(req);
			pthread_mutex_lock(&gai_lock);
			continue;
		}

		gai_idle++;
		gai_deadline_after(&ts, GAI_IDLE_SECONDS);
		pthread_cond_timedwait(&gai_work, &gai_lock, &ts);
		gai_idle--;

		if (!gai_queue_head) {
			gai_workers--;
			break;
		}
	}
	pthread_mutex_unlock(&gai_lock);
	return NULL;
}

/*
 * Last-resort progress: if no worker thread exists, the caller drains
 * the queue itself.  This blocks a GAI_NOWAIT caller, but a request that
 * silently never completes would be worse.
 */
static void gai_drain_queue_sync(void)
{
	for (;;) {
		struct gai_request *req;

		pthread_mutex_lock(&gai_lock);
		req = gai_queue_pop();
		if (!req) {
			pthread_mutex_unlock(&gai_lock);
			return;
		}
		req->state = GAI_REQ_RUNNING;
		pthread_mutex_unlock(&gai_lock);
		gai_process_request(req);
	}
}

/* Wait until every request of BATCH finished.  Not a cancellation point. */
static void gai_wait_batch(struct gai_batch *batch)
{
	int oldstate;

	pthread_mutex_lock(&gai_lock);
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &oldstate);
	while (batch->pending > 0)
		pthread_cond_wait(&gai_done, &gai_lock);
	pthread_setcancelstate(oldstate, NULL);
	pthread_mutex_unlock(&gai_lock);
}

G2M_EXPORT int getaddrinfo_a(int mode, struct gaicb *list[], int ent,
			     struct sigevent *sig)
{
	struct sigevent defaultsig;
	struct gai_batch waitbatch;
	struct gai_batch *batch;
	int result = 0;
	int enqueued = 0;
	int stuck;
	int i;

	if (mode != GAI_WAIT && mode != GAI_NOWAIT) {
		errno = EINVAL;
		return EAI_SYSTEM;
	}

	pthread_once(&gai_once, gai_init);

	if (!sig) {
		memset(&defaultsig, 0, sizeof defaultsig);
		defaultsig.sigev_notify = SIGEV_NONE;
		sig = &defaultsig;
	}

	if (mode == GAI_NOWAIT) {
		batch = malloc(sizeof *batch);
		if (!batch) {
			errno = EAGAIN;
			return EAI_AGAIN;
		}
		batch->pending = 0;
		batch->notify = 1;
		batch->sigev = *sig;
	} else {
		memset(&waitbatch, 0, sizeof waitbatch);
		waitbatch.pending = 0;
		waitbatch.notify = 0;
		waitbatch.sigev.sigev_notify = SIGEV_NONE;
		batch = &waitbatch;
	}

	pthread_mutex_lock(&gai_lock);
	if (ent > 0 && list) {
		for (i = 0; i < ent; i++) {
			if (!list[i])
				continue;
			if (!gai_enqueue_locked(list[i], batch)) {
				result = EAI_SYSTEM;
				continue;
			}
			enqueued++;
			gai_ensure_worker_locked();
		}
	}
	stuck = (gai_queue_head != NULL && gai_workers == 0);
	pthread_mutex_unlock(&gai_lock);

	if (stuck)
		gai_drain_queue_sync();

	if (mode == GAI_WAIT) {
		gai_wait_batch(&waitbatch);
	} else if (enqueued == 0) {
		/* Nothing to count down: notify exactly like glibc does for
		   an all-NULL list. */
		gai_batch_fire(batch);
	}

	return result;
}

G2M_EXPORT int gai_error(struct gaicb *req)
{
	return gai_return_get(req);
}

G2M_EXPORT int gai_cancel(struct gaicb *cb)
{
	struct gai_batch *fire = NULL;
	struct gai_request *req;
	int result;

	if (!cb)
		return EAI_ALLDONE;

	pthread_mutex_lock(&gai_lock);
	req = gai_find_request(cb);
	if (!req)
		result = EAI_ALLDONE;
	else if (req->state == GAI_REQ_RUNNING)
		result = EAI_NOTCANCELED;
	else {
		gai_finish_locked(req, EAI_CANCELED, &fire);
		result = EAI_CANCELED;
	}
	pthread_mutex_unlock(&gai_lock);

	gai_batch_fire(fire);
	return result;
}

G2M_EXPORT int gai_suspend(const struct gaicb *const list[], int ent,
			   const struct timespec *timeout)
{
	struct timespec deadline;
	struct timespec rel;
	int registered = 0;
	int registered_count = 0;
	int result;
	int oldstate;
	int i;

	pthread_once(&gai_once, gai_init);
	if (timeout) {
		rel = g2m_caller_timespec(timeout);
		gai_deadline_in(&deadline, &rel);
	}

	pthread_mutex_lock(&gai_lock);
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &oldstate);

	/*
	 * glibc only returns 0 when a request that was in progress when
	 * gai_suspend started finishes; entries that were already finished
	 * do not make it return early.  With nothing in progress it reports
	 * EAI_ALLDONE.  Count the live in-progress entries and compare after
	 * each wakeup instead of keeping per-request waiter nodes.
	 */
	for (;;) {
		int in_progress = 0;

		if (ent > 0 && list) {
			for (i = 0; i < ent; i++) {
				const struct gaicb *cb = list[i];

				if (cb && gai_return_get(cb) == EAI_INPROGRESS
				    && gai_find_request(cb))
					in_progress++;
			}
		}

		if (registered && in_progress < registered_count) {
			result = 0;
			break;
		}
		if (in_progress == 0) {
			result = EAI_ALLDONE;
			break;
		}

		registered = 1;
		registered_count = in_progress;

		int rc = pthread_cond_timedwait(&gai_done, &gai_lock,
					       timeout ? &deadline : NULL);
		if (rc == ETIMEDOUT) {
			result = EAI_AGAIN;
			break;
		}
		if (rc == EINTR) {
			result = EAI_INTR;
			break;
		}
		if (rc != 0) {
			result = EAI_SYSTEM;
			break;
		}
	}

	pthread_setcancelstate(oldstate, NULL);
	pthread_mutex_unlock(&gai_lock);
	return result;
}
