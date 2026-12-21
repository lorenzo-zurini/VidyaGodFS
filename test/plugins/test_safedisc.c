/* test_safedisc.c - the SAFEDISC plugin, version 1: SafeDisc-protected Windows programs made here (a PE32 with the
 * SafeDisc sections stxt774 and stxt371 among its sections and an encrypted payload after them). The plugin lists each
 * non-empty section and the overlay as ranges of the file, in path order; the sections' and the overlay's ranges are
 * disjoint and, with the header/padding gaps the converter keeps, cover the whole file (so it rebuilds bit for bit).
 * Programs without both SafeDisc sections, or with no overlay, a section past the end, or overlapping sections, are not
 * this plugin's; random damage never crashes it.
 *
 * Extra arguments are real files to list (read only): their members are printed.
 */
#include "psimple.h"

static const vg_plugin *P;

/* a PE32 program: 512 bytes of headers (MZ, PE, COFF, a 224-byte optional header, the section table), then `nsec`
 * sections whose raw data is contiguous from 512 on (section i is `raw[i]` bytes), then `overlay` bytes.
 * Section i is named names[i]; a raw[i] of 0 is a section with no raw data. */
static void sdpe(ptest_buf *b, unsigned nsec, const char *const *names, const uint32_t *raw, size_t overlay)
{
    const unsigned opt = 224;
    b_put(b, "MZ", 2); b_zeros(b, 58); b_u32(b, 64);
    b_put(b, "PE\0\0", 4);
    b_u16(b, 0x14c); b_u16(b, nsec); b_zeros(b, 12); b_u16(b, opt); b_u16(b, 0x102);
    b_u16(b, 0x10b); b_zeros(b, opt - 2);
    uint32_t off = 512, va = 0x1000;
    for (unsigned i = 0; i < nsec; ++i) {
        b_name(b, names[i], 8);
        b_u32(b, raw[i] ? raw[i] : 0x100);   /* VirtualSize */
        b_u32(b, va);                          /* VirtualAddress */
        b_u32(b, raw[i]);                      /* SizeOfRawData */
        b_u32(b, raw[i] ? off : 0);            /* PointerToRawData (0 when no raw data) */
        b_zeros(b, 16);
        if (raw[i]) off += raw[i];
        va += 0x1000;
    }
    b_zeros(b, 512 - b->n);
    for (unsigned i = 0; i < nsec; ++i)
        for (uint32_t k = 0; k < raw[i]; ++k) b_u8(b, (unsigned)(i * 37 + k * 5 + 1));
    for (size_t k = 0; k < overlay; ++k) b_u8(b, (unsigned)(0xA7 ^ (k * 11)));   /* stands in for the encrypted payload */
}

/* a member is an in-bounds range of the file (VG_IN_CONTAINER, one extent) whose bytes are the file's */
static int range_is(const listing *l, size_t n, const char *path, uint64_t at, uint64_t sz)
{
    const lmember *m = ps_find(l, path);
    if (!m) { fprintf(stderr, "  no member %s\n", path); return 0; }
    if (m->where != VG_IN_CONTAINER || m->kind != VG_FILE || m->at != at || m->size != sz || m->nx != (sz ? 1u : 0u) || at + sz > n) {
        fprintf(stderr, "  %s at %llu+%llu, want %llu+%llu\n", path, (unsigned long long)m->at, (unsigned long long)m->size, (unsigned long long)at, (unsigned long long)sz);
        return 0;
    }
    return 1;
}

/* the members' ranges are pairwise disjoint and each in bounds: with the gaps kept verbatim the file rebuilds exactly */
static int ranges_disjoint(const listing *l, size_t n)
{
    for (size_t i = 0; i < l->n; ++i) {
        uint64_t a0 = l->m[i].at, a1 = a0 + l->m[i].size;
        if (a1 > n) return 0;
        for (size_t j = i + 1; j < l->n; ++j) {
            uint64_t b0 = l->m[j].at, b1 = b0 + l->m[j].size;
            if (a0 < b1 && b0 < a1) { fprintf(stderr, "  overlap %s %s\n", l->m[i].path, l->m[j].path); return 0; }
        }
    }
    return 1;
}

static void case_basic(void)
{
    const char *names[4] = { ".text", "stxt774", "stxt371", ".rdata" };
    const uint32_t raw[4] = { 4096, 0x2000, 0x3000, 0x400 };
    ptest_buf b = { 0 };
    sdpe(&b, 4, names, raw, 300000);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 5 && l.order_ok && l.parents_ok);
    uint32_t o = 512;
    CHECK(range_is(&l, b.n, "00_.text", o, 4096));       o += 4096;
    CHECK(range_is(&l, b.n, "01_stxt774", o, 0x2000));   o += 0x2000;
    CHECK(range_is(&l, b.n, "02_stxt371", o, 0x3000));   o += 0x3000;
    CHECK(range_is(&l, b.n, "03_.rdata", o, 0x400));     o += 0x400;
    CHECK(range_is(&l, b.n, "overlay", o, 300000));      o += 300000;
    CHECK(o == b.n);                       /* the last section's end + the overlay reaches EOF */
    CHECK(ranges_disjoint(&l, b.n));
    /* path order: sections (by their index prefix) before "overlay" */
    CHECK(strcmp(l.m[0].path, "00_.text") == 0 && strcmp(l.m[4].path, "overlay") == 0);
    ps_free_listing(&l);
    ps_hostile_container(P, b.p, b.n, 600, 400);
    free(b.p);
}

/* a BSS-like section with no raw data produces no member; recognise still holds and the overlay is right */
static void case_bss(void)
{
    const char *names[4] = { ".text", ".bss", "stxt774", "stxt371" };
    const uint32_t raw[4] = { 0x1000, 0, 0x1000, 0x1000 };
    ptest_buf b = { 0 };
    sdpe(&b, 4, names, raw, 1000);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK);
    CHECK(l.n == 4 && l.order_ok);          /* 3 raw sections + overlay, the .bss dropped */
    CHECK(ps_find(&l, "01_.bss") == NULL);
    CHECK(range_is(&l, b.n, "overlay", 512 + 0x3000, 1000));
    CHECK(ranges_disjoint(&l, b.n));
    ps_free_listing(&l);
    free(b.p);
}

static void case_refused(void)
{
    char err[256];
    listing l;
    /* a plain PE (no SafeDisc sections): not this plugin's */
    {
        const char *names[2] = { ".text", ".rdata" };
        const uint32_t raw[2] = { 0x1000, 0x200 };
        ptest_buf b = { 0 };
        sdpe(&b, 2, names, raw, 500);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        CHECK(ps_list(P, b.p, b.n, &l, err) == VG_ERR && strstr(err, "safedisc"));
        ps_free_listing(&l);
        free(b.p);
    }
    /* a lone stxt371 (SafeDisc 1.x / the C-Dilla CDAC21BA.DLL) is SafeDisc too, and a lone stxt774: both accepted */
    {
        const char *n1[2] = { "stxt371", ".rdata" };
        const char *n2[2] = { ".text", "stxt774" };
        const uint32_t raw[2] = { 0x1000, 0x200 };
        ptest_buf b = { 0 };
        sdpe(&b, 2, n1, raw, 500);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        listing l2;
        CHECK(ps_list(P, b.p, b.n, &l2, err) == VG_OK && ps_find(&l2, "overlay") != NULL);
        ps_free_listing(&l2);
        free(b.p);
        b.p = NULL; b.n = b.cap = 0;
        sdpe(&b, 2, n2, raw, 500);
        CHECK(ps_recognise(P, b.p, b.n) == 1);
        free(b.p);
    }
    /* both SafeDisc sections but no overlay (the last section reaches EOF) */
    {
        const char *names[2] = { "stxt774", "stxt371" };
        const uint32_t raw[2] = { 0x1000, 0x200 };
        ptest_buf b = { 0 };
        sdpe(&b, 2, names, raw, 0);
        CHECK(ps_recognise(P, b.p, b.n) == 0);
        free(b.p);
    }
    /* a section whose raw data runs past the end of the file: refused, no crash */
    {
        const char *names[2] = { "stxt774", "stxt371" };
        const uint32_t raw[2] = { 0x1000, 0x1000 };
        ptest_buf b = { 0 };
        sdpe(&b, 2, names, raw, 400);
        unsigned char *x = malloc(b.n);
        memcpy(x, b.p, b.n);
        /* grow stxt371's SizeOfRawData far past EOF. The section table is at e_lfanew(64) + 4 (PE sig) + 20 (COFF
         * header) + 224 (optional header) = 312; entry 1 (stxt371) is at +40, its SizeOfRawData field at +16. */
        size_t tbl = 312 + 40 + 16;
        x[tbl] = 0; x[tbl + 1] = 0; x[tbl + 2] = 0x10; x[tbl + 3] = 0;   /* 0x100000 */
        CHECK(ps_recognise(P, x, b.n) == 0);
        CHECK(ps_list(P, x, b.n, &l, err) == VG_ERR);
        ps_free_listing(&l);
        free(x);
        free(b.p);
    }
    /* non-PE garbage */
    {
        unsigned char *j = ps_bytes(2000, 1);
        CHECK(ps_recognise(P, j, 2000) == 0);
        CHECK(ps_list(P, j, 2000, &l, err) == VG_ERR);
        ps_free_listing(&l);
        free(j);
    }
}

static int show(void *u, const vg_member *m)
{
    (void)u;
    fprintf(stderr, "    %s  %llu bytes at %llu\n", m->path, (unsigned long long)m->size, (unsigned long long)(m->nextents ? m->extents[0].at : 0));
    return VG_OK;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("SAFEDISC", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open && !P->encoded_size);
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n;
            unsigned char *a = ptest_slurp(argv[i], &n);
            if (!a) { CHECK(0); continue; }
            ptest_mem m;
            vg_reader r = ptest_reader(&m, a, n);
            char err[256] = "";
            fprintf(stderr, "  %s (%zu bytes):\n", argv[i], n);
            int ok = P->recognise(&r) == 1 && P->list(&r, show, NULL, err, sizeof err) == VG_OK;
            CHECK(ok);
            if (!ok) fprintf(stderr, "    refused: %s\n", err);
            free(a);
        }
        return PTEST_DONE();
    }
    fprintf(stderr, "basic SafeDisc program\n");
    case_basic();
    fprintf(stderr, "section with no raw data\n");
    case_bss();
    fprintf(stderr, "refused\n");
    case_refused();
    return PTEST_DONE();
}
