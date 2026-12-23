/* recwin.h - a read window for recognise functions (arc-recmem, 12-23). A recognise decides from a bounded part of its
 * container and never allocates in proportion to the container's size before it has said yes: it reads the structure it
 * walks through a window of a fixed size (the bytes at an offset, refilled from the reader when they are not in it), not
 * the file or a whole table read into memory. Header-only (static inline), plain C, no global state, any thread. */
#ifndef VG_RECWIN_H
#define VG_RECWIN_H

#include "vgplugin.h"

#include <stdlib.h>

#define RECWIN_DEFAULT (64u << 10)

typedef struct recwin { const vg_reader *r; uint64_t base; size_t n, cap; unsigned char *b; } recwin;

/* 0, or -1 (out of memory) */
static inline int recwin_open(recwin *w, const vg_reader *r, size_t cap)
{
    w->r = r; w->base = 0; w->n = 0; w->cap = cap;
    w->b = (unsigned char *)malloc(cap ? cap : 1);
    return w->b ? 0 : -1;
}

static inline void recwin_close(recwin *w) { free(w->b); w->b = NULL; }

/* the n bytes at `at` (n at most the window's size), or NULL when they are past the container's end or do not read */
static inline const unsigned char *recwin_at(recwin *w, uint64_t at, size_t n)
{
    const uint64_t size = w->r->size;
    if (n > w->cap || at > size || n > size - at) return NULL;
    if (at < w->base || at - w->base > w->n || n > w->n - (size_t)(at - w->base)) {
        const size_t k = size - at < w->cap ? (size_t)(size - at) : w->cap;
        if (w->r->read(w->r->ctx, at, w->b, k) != VG_OK) { w->n = 0; return NULL; }
        w->base = at;
        w->n = k;
    }
    return w->b + (size_t)(at - w->base);
}

#endif /* VG_RECWIN_H */
