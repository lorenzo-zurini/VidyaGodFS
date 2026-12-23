/* recmem_alloc.c (arc-recmem, 12-23): an allocator that counts, linked only into recprobe (plugprobe built with RECMEM).
 * malloc, calloc, realloc, free and the aligned forms go to glibc's own (__libc_*) and keep two numbers: the bytes the
 * program holds now and the most it held since the last reset, so recprobe can say how much heap one plugin's recognise
 * took at its peak. Single-threaded use only (recprobe is). */
#define _GNU_SOURCE
#include <errno.h>
#include <malloc.h>
#include <stddef.h>
#include <stdint.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);
extern void *__libc_memalign(size_t, size_t);

size_t recmem_live, recmem_peak;

static void *count(void *p)
{
    if (p) {
        recmem_live += malloc_usable_size(p);
        if (recmem_live > recmem_peak) recmem_peak = recmem_live;
    }
    return p;
}

void *malloc(size_t n) { return count(__libc_malloc(n)); }
void *calloc(size_t a, size_t b) { return count(__libc_calloc(a, b)); }
void free(void *p)
{
    if (p) recmem_live -= malloc_usable_size(p);
    __libc_free(p);
}
void *realloc(void *p, size_t n)
{
    size_t old = p ? malloc_usable_size(p) : 0;
    void *q = __libc_realloc(p, n);
    if (q || n == 0) recmem_live -= old;
    return q ? count(q) : q;
}
void *memalign(size_t al, size_t n) { return count(__libc_memalign(al, n)); }
void *aligned_alloc(size_t al, size_t n) { return count(__libc_memalign(al, n)); }
int posix_memalign(void **out, size_t al, size_t n)
{
    void *p = count(__libc_memalign(al, n));
    if (!p) return ENOMEM;
    *out = p;
    return 0;
}
