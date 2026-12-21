/* pxseg.h - what the tests of the plugins over xseg.h share (test_rsdk.c, test_eessa.c, test_wolfvga.c, …): pconsole.h's
 * calls, round trip and hostile inputs, and a runner over real files that prints xseg's record stats. Real files on the
 * command line: "file", or for a plugin with side inputs "container=side1,side2". */
#ifndef PXSEG_H
#define PXSEG_H

#include "pconsole.h"
#include "xseg.h"

static const char *XMAGIC;

static xs_stats xrec_stats(const ptest_buf *record)
{
    xs_stats st;
    memset(&st, 0, sizeof st);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, record->p, record->n);
    char err[256];
    CHECK(xs_record_stats(XMAGIC, &r, &st, err, sizeof err) == VG_OK);
    return st;
}

static void xreal_file(const char *path, const char *sides_spec)
{
    mapped f, s[4];
    int ns = 0;
    if (map_file(path, &f)) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    vg_reader sides[4];
    ptest_mem sm[4], fm;
    char spec[4096];
    if (sides_spec) {
        snprintf(spec, sizeof spec, "%s", sides_spec);
        for (char *t = strtok(spec, ","); t && ns < 4; t = strtok(NULL, ",")) {
            if (map_file(t, &s[ns])) { fprintf(stderr, "  %s: does not open\n", t); CHECK(0); goto out; }
            sides[ns] = ptest_reader(&sm[ns], s[ns].p, s[ns].n);
            ++ns;
        }
    }
    {
        const vg_reader *SD = ns ? sides : NULL;
        vg_reader cr0 = ptest_reader(&fm, f.p, f.n);
        char err[256] = "";
        listing l;
        int recog = P->nsides ? 1 : P->recognise(&cr0);
        int lok = do_list_r(&cr0, SD, &l, err) == VG_OK;
        if (!lok) fprintf(stderr, "  %s: list: %s\n", path, err);
        CHECK(recog && lok && l.order_ok && l.parents_ok);
        size_t files = 0;
        for (size_t i = 0; i < l.n; ++i) files += l.m[i].kind == VG_FILE;
        if (!P->decode && !P->decode_sides) {
            printf("REAL LISTED %s | %zu bytes | %zu files\n", path, f.n, files);
            free_listing(&l);
            goto out;
        }
        ptest_buf content, record;
        double t0 = now();
        int dok = do_decode_r(&cr0, SD, &content, &record, err) == VG_OK;
        double t1 = now();
        CHECK(dok);
        if (!dok) { fprintf(stderr, "  %s: decode: %s\n", path, err); free_listing(&l); goto out; }
        int ext_ok = 1;
        for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE && l.m[i].nx && l.m[i].end > content.n) ext_ok = 0;
        CHECK(ext_ok);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content.p, content.n), rr = ptest_reader(&rm, record.p, record.n);
        void *e = enc_open(&cr, &rr, SD, err);
        CHECK(e != NULL);
        int same = 0;
        double t2 = now(), t3 = t2;
        if (e) {
            unsigned char *buf = malloc(1u << 20);
            same = enc_size(&cr, &rr, SD, err) == f.n;
            for (size_t at = 0; at < f.n && same; at += 1u << 20) {
                size_t k = f.n - at < (1u << 20) ? f.n - at : (1u << 20);
                same = enc_range(e, at, buf, k) == VG_OK && memcmp(buf, f.p + at, k) == 0;
            }
            t3 = now();
            for (int i = 0; i < 64 && same && f.n; ++i) {
                uint64_t at = rnd() % f.n;
                size_t k = (size_t)(rnd() % 70000) + 1;
                if (k > f.n - at) k = (size_t)(f.n - at);
                same = enc_range(e, at, buf, k) == VG_OK && memcmp(buf, f.p + at, k) == 0;
            }
            free(buf);
            P->encoder_close(e);
        }
        CHECK(same);
        xs_stats st;
        memset(&st, 0, sizeof st);
        if (XMAGIC) st = xrec_stats(&record);
        double mb = f.n / 1048576.0;
        printf("REAL %s | %s | %zu bytes | %zu files | pieces %llu: stored %llu, coded %llu, RAW %llu (decoded %llu) | record %zu (%.4f%%) | decode %.1f MB/s, rebuild %.1f MB/s\n",
               same ? "EXACT" : "DIFFERS", path, f.n, files, (unsigned long long)st.pieces, (unsigned long long)st.stored,
               (unsigned long long)st.coded, (unsigned long long)st.raw, (unsigned long long)st.raw_decoded, record.n,
               f.n ? 100.0 * record.n / f.n : 0.0, mb / (t1 - t0 + 1e-9), mb / (t3 - t2 + 1e-9));
        fflush(stdout);
        free(content.p);
        free(record.p);
        free_listing(&l);
    }
out:
    for (int i = 0; i < ns; ++i) unmap_file(&s[i]);
    unmap_file(&f);
}

__attribute__((unused)) static void xreal_files(int argc, char **argv)
{
    for (int i = 1; i < argc; ++i) {
        char *eq = strchr(argv[i], '=');
        if (eq && P->nsides) { *eq = 0; xreal_file(argv[i], eq + 1); *eq = '='; }
        else xreal_file(argv[i], NULL);
    }
}


/* a record damaged one byte at a time (its index and trailer, and some of its body): refused, or the container made
 * again; a change in the index or the trailer that is not refused must still make the very container (a body byte is
 * kept data: it may change the bytes made) */
__attribute__((unused)) static void xdamaged_records(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record, const vg_reader *sides)
{
    unsigned char *r = malloc(record->n), *o = malloc(n ? n : 1);
    const uint64_t ix_at = record->n >= XS_TRAILER ? (uint64_t)record->p[record->n - 24] | (uint64_t)record->p[record->n - 23] << 8 |
                                                         (uint64_t)record->p[record->n - 22] << 16 | (uint64_t)record->p[record->n - 21] << 24 : 0;
    size_t from = record->n > 600 ? record->n - 600 : 0;
    int silent_wrong = 0, refused = 0;
    for (size_t i = from; i < record->n; i += 1 + (size_t)(rnd() % 2)) {
        memcpy(r, record->p, record->n);
        r[i] ^= (unsigned char)(1 + rnd() % 255);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
        char err[256];
        void *e = enc_open(&cr, &rr, sides, err);
        if (!e) { ++refused; continue; }
        uint64_t sz = enc_size(&cr, &rr, sides, err);
        if (sz == n && enc_range(e, 0, o, n) == VG_OK && memcmp(o, a, n) != 0 && i >= ix_at) silent_wrong++;
        P->encoder_close(e);
    }
    CHECK(silent_wrong == 0);
    CHECK(refused > 0);
    free(r);
    free(o);
}

/* random damage (pconsole.h's fuzz), for a listed-only plugin too: list only when it has no decode */
__attribute__((unused)) static void xfuzz(const unsigned char *a, size_t n, const vg_reader *sides, int rounds)
{
    if (P->decode || P->decode_sides) { fuzz(a, n, sides, rounds); return; }
    unsigned char *b = malloc(n ? n : 1);
    for (int r = 0; r < rounds; ++r) {
        memcpy(b, a, n);
        int hits = 1 + (int)(rnd() % 4);
        for (int k = 0; k < hits && n; ++k) b[(size_t)(rnd() % (r % 2 ? n : (n < 256 ? n : 256)))] = (unsigned char)rnd();
        size_t m = r % 7 == 0 && n ? (size_t)(rnd() % n) : n;
        ptest_mem mm;
        vg_reader rr = ptest_reader(&mm, b, m);
        if (!P->nsides) (void)P->recognise(&rr);
        listing l;
        char err[256];
        if (do_list(b, m, sides, &l, err) == VG_OK)
            for (size_t i = 0; i < l.n; ++i) CHECK(l.m[i].where != VG_IN_CONTAINER || l.m[i].nx == 0 || l.m[i].end <= m);
        free_listing(&l);
    }
    free(b);
}

#endif /* PXSEG_H */
