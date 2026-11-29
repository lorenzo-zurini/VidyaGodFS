/* ptest.h - what a plugin's C test needs: checks, and the host's readers and writers over memory and files. */
#ifndef PTEST_H
#define PTEST_H

#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ptest_checks = 0, ptest_failed = 0;
#define CHECK(c) do { ++ptest_checks; if (!(c)) { ++ptest_failed; fprintf(stderr, "  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)
#define PTEST_DONE() (fprintf(stderr, "%s %d checks, %d failures\n", ptest_failed ? "FAILED" : "PASSED", ptest_checks, ptest_failed), ptest_failed ? 1 : 0)

/* bytes in memory */
typedef struct { const unsigned char *p; } ptest_mem;
static int ptest_mem_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((ptest_mem *)ctx)->p + at, n); return VG_OK; }
static vg_reader ptest_reader(ptest_mem *m, const void *p, uint64_t size)
{
    m->p = (const unsigned char *)p;
    vg_reader r = { m, size, ptest_mem_read };
    return r;
}

/* a growing buffer */
typedef struct { unsigned char *p; size_t n, cap; } ptest_buf;
static int ptest_buf_write(void *ctx, const void *b, size_t n)
{
    ptest_buf *B = (ptest_buf *)ctx;
    if (B->n + n > B->cap) { size_t c = B->cap ? B->cap * 2 : 4096; while (c < B->n + n) c *= 2; unsigned char *q = realloc(B->p, c); if (!q) return VG_ERR; B->p = q; B->cap = c; }
    memcpy(B->p + B->n, b, n); B->n += n; return VG_OK;
}
static vg_writer ptest_writer(ptest_buf *B) { vg_writer w = { B, ptest_buf_write }; return w; }

/* a whole file in memory (NULL when it does not read) */
static unsigned char *ptest_slurp(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *p = malloc(l > 0 ? (size_t)l : 1);
    if (p && l > 0 && fread(p, 1, (size_t)l, f) != (size_t)l) { free(p); p = NULL; }
    fclose(f); if (p) *n = (size_t)l; return p;
}

#endif
