/* test_recmem.c (arc-recmem, 12-23): every plugin's recognise decides in bounded memory and bounded reads. A heap profile
 * of a package build found XCOMPCK's recognise reading a 121 MB file into one allocation to decide; recognise is called
 * for every candidate file, so it must never allocate in proportion to the file's size before it has said yes, nor read
 * the file in one piece.
 *
 * Each plugin's recognise is run over large containers made on the fly, never held (the reader makes each byte from its
 * offset): 15, 60 and 200 MiB (under the 16 MiB, 64 MiB and 256 MiB caps the plugins keep), each as zeros, 0xFF, noise,
 * X-COM sprites back to back, a first word of 4 then a counted run, a first word pointing near the end, and a first
 * word of 65,536 then zeros. Then one real-shaped file of a format that decoded to decide (a RollerCoaster Tycoon 2
 * object of 2 MiB, its chunk RLE-coded). Every call
 * must keep its peak heap under HEAP_MAX, hold nothing once it returns, make no read over READ_MAX and read at most
 * TOTAL_MAX in all (but for the walks may_walk names). The heap is measured by tools/recmem_alloc.c (included here: an
 * allocator that counts), the reads by the reader; under a sanitizer build (its own allocator) the heap is not
 * measured, the reads still are. */
#include "ptest.h"

#if defined(__SANITIZE_ADDRESS__)
#define RECMEM_HEAP 0
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define RECMEM_HEAP 0
#endif
#endif
#ifndef RECMEM_HEAP
#define RECMEM_HEAP 1
#include "../../tools/recmem_alloc.c"
#endif

static const uint64_t SIZES[3] = { 15ull << 20, 60ull << 20, 200ull << 20 };
static uint64_t BIG;
#define HEAP_MAX (4u << 20)
#define READ_MAX (4u << 20)
#define TOTAL_MAX (8u << 20)   /* all its reads together, on a container that is not its format's */

/* The recognises that still walk a whole file of these shapes (bounded memory, reads in fixed pieces), named so a new
 * one is caught: Elf Bowling's records walk steps over "bare records" (a name field and no size) to the end; NWN2's
 * water packet is found by a scan for its one DDS; and the X-COM sprite shape is X-COM's own (container 3). */
static int may_walk(const vg_plugin *p, int kind)
{
    if (!strcmp(p->name, "ELFGFX") || !strcmp(p->name, "NWN2TEX")) return 1;
    return kind == 3 && !strcmp(p->name, "XCOMPCK");
}

typedef struct gen { int kind; uint64_t maxread, total; } gen;

static unsigned char byte_of(int kind, uint64_t at)
{
    switch (kind) {
    case 0: return 0;
    case 1: return 0xFF;
    case 2: { uint64_t x = at * 0x9E3779B97F4A7C15ull; x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull; return (unsigned char)(x >> 56); }
    case 3: { /* X-COM sprites back to back: 0x10 rows, 1,040 pixel bytes (0x01), 0xFF: a sprite each 1,042 bytes */
        const uint64_t k = at % 1042;
        return k == 0 ? 0x10 : k == 1041 ? 0xFF : 0x01;
    }
    case 4: /* a small first word (4: an index or header "at 4"), then a counted run */
        if (at < 4) return (unsigned char)(at == 0 ? 4 : 0);
        return (unsigned char)(at & 0x7F);
    case 5: /* the first word near the end: a header or index the file says is huge */
        if (at < 8) return (unsigned char)((at < 4 ? (BIG - 16) >> (8 * at) : 0x10ull >> (8 * (at - 4))) & 0xFF);
        return 0x20;
    default: /* a first word of 65,536 (the most entries many tables allow), then zeros */
        return (unsigned char)(at == 2 ? 1 : 0);
    }
}

static int g_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    gen *g = ctx;
    if (n > g->maxread) g->maxread = n;
    g->total += n;
    unsigned char *o = buf;
    if (g->kind <= 1) { memset(o, byte_of(g->kind, 0), n); return VG_OK; }
    for (size_t i = 0; i < n; ++i) o[i] = byte_of(g->kind, at + i);
    return VG_OK;
}

int main(void)
{
    int nplug = 0;
    for (const vg_plugin *const *p = vg_plugins; *p; ++p) {
        if (!(*p)->recognise) continue;
        ++nplug;
        for (int z = 0; z < 3; ++z)
        for (int kind = 0; kind < 7; ++kind) {
            BIG = SIZES[z];
            gen g = { kind, 0, 0 };
            vg_reader r = { &g, BIG, g_read };
#if RECMEM_HEAP
            const size_t base = recmem_live;
            recmem_peak = recmem_live;
#endif
            (void)(*p)->recognise(&r);
#if RECMEM_HEAP
            const size_t heap = recmem_peak - base;
            if (heap > HEAP_MAX) fprintf(stderr, "  %s %u, container %d of %llu: %zu bytes of heap\n", (*p)->name, (*p)->version, kind, (unsigned long long)BIG, heap);
            CHECK(heap <= HEAP_MAX);
            CHECK(recmem_live == base);   /* (nothing kept) */
#endif
            if (g.maxread > READ_MAX) fprintf(stderr, "  %s %u, container %d of %llu: a read of %llu bytes\n", (*p)->name, (*p)->version, kind, (unsigned long long)BIG, (unsigned long long)g.maxread);
            CHECK(g.maxread <= READ_MAX);
            if (g.total > TOTAL_MAX && !may_walk(*p, kind))
                fprintf(stderr, "  %s %u, container %d of %llu: %llu bytes read in all\n", (*p)->name, (*p)->version, kind, (unsigned long long)BIG, (unsigned long long)g.total);
            CHECK(g.total <= TOTAL_MAX || may_walk(*p, kind));
            if (getenv("RECMEM_TOTALS") && g.total > (1u << 20))
                fprintf(stderr, "  total %s %u, container %d of %llu: %llu bytes read\n", (*p)->name, (*p)->version, kind, (unsigned long long)BIG, (unsigned long long)g.total);
        }
    }
    CHECK(nplug > 300);
    /* (a format's own file) a RollerCoaster Tycoon 2 object: SAWYER decoded every chunk into two 64 MiB buffers */
    {
        const size_t n = (2u << 20) + 1;   /* (the chunk's n - 21 bytes: runs of two bytes) */
        unsigned char *o = malloc(n);
        memset(o, 0, n);
        o[0] = 0x01;                                                   /* (flags) */
        memcpy(o + 4, "RCTTEST ", 8);                                  /* (its name: 8 printable characters) */
        o[16] = 1;                                                     /* (the chunk RLE-coded, to the end) */
        const uint32_t cl = (uint32_t)(n - 21);
        for (int i = 0; i < 4; ++i) o[17 + i] = (unsigned char)(cl >> (8 * i));
        for (size_t at = 21; at + 2 <= n; at += 2) { o[at] = 0xFF; o[at + 1] = 0x20; }   /* (runs of 2 spaces: 2 MiB made) */
        const vg_plugin *sw = vg_plugin_find("SAWYER", 1);
        CHECK(sw != NULL);
        if (sw) {
            ptest_mem m;
            vg_reader r = ptest_reader(&m, o, n);
#if RECMEM_HEAP
            const size_t base = recmem_live;
            recmem_peak = recmem_live;
#endif
            const int yes = sw->recognise(&r);
#if RECMEM_HEAP
            const size_t heap = recmem_peak - base;
            if (heap > HEAP_MAX) fprintf(stderr, "  SAWYER 1, a 2 MiB object: %zu bytes of heap\n", heap);
            CHECK(heap <= HEAP_MAX);
#endif
            if (!yes) fprintf(stderr, "  SAWYER 1 did not take the 2 MiB object\n");
            CHECK(yes);
        }
        free(o);
    }
    return PTEST_DONE();
}
