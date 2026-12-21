/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 unkernel contributors */
/* Auto-reset event. Latch a notify even if it precedes the idle wait. */
#pragma once
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <errno.h>
#include <pthread.h>
#include <time.h>
#endif

#ifdef _WIN32
typedef HANDLE thread_t;
typedef HANDLE event_t;
#define THREAD_FN DWORD WINAPI
static void init_event(event_t *e) { *e = CreateEventW(NULL, FALSE, FALSE, NULL); CHECK(*e); }
static void signal_event(event_t *e) { CHECK(SetEvent(*e)); }
static void finish(event_t *e) { CloseHandle(*e); }
static int wait_for(event_t *e, int ms)
{
    DWORD rc = WaitForSingleObject(*e, ms < 0 ? INFINITE : (DWORD)ms);
    CHECK(rc == WAIT_OBJECT_0 || rc == WAIT_TIMEOUT);
    return rc == WAIT_OBJECT_0;
}
#else
typedef pthread_t thread_t;
typedef struct { pthread_mutex_t lock; pthread_cond_t cv; int pending; } event_t;
#define THREAD_FN void *
static void init_event(event_t *e)
{
    CHECK(!pthread_mutex_init(&e->lock, NULL));
    CHECK(!pthread_cond_init(&e->cv, NULL));
    e->pending = 0;
}
static void signal_event(event_t *e)
{
    pthread_mutex_lock(&e->lock);
    e->pending = 1;
    pthread_cond_signal(&e->cv);
    pthread_mutex_unlock(&e->lock);
}
static void finish(event_t *e)
{
    pthread_cond_destroy(&e->cv);
    pthread_mutex_destroy(&e->lock);
}
static int wait_for(event_t *e, int ms)
{
    struct timespec until;
    if (ms >= 0) {
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += (ms % 1000) * 1000000L;
        until.tv_sec += ms / 1000 + until.tv_nsec / 1000000000L;
        until.tv_nsec %= 1000000000L;
    }
    pthread_mutex_lock(&e->lock);
    while (!e->pending && ms) {
        int rc = ms < 0 ? pthread_cond_wait(&e->cv, &e->lock) :
                         pthread_cond_timedwait(&e->cv, &e->lock, &until);
        if (rc == ETIMEDOUT)
            break;
        CHECK(!rc);
    }
    int ready = e->pending;
    e->pending = 0;
    pthread_mutex_unlock(&e->lock);
    return ready;
}
#endif
