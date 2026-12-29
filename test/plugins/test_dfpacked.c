/* test_dfpacked.c - the DFPACKED plugin, version 1: packs made here as Daggerfall's installer made PACKED.DAT (two
 * files, cut into 256 KiB chunks, each imploded by dcl.c in binary and ASCII modes and every dictionary size, a
 * directory and a folder table at the end) list their files, decode to them and are made again bit for bit (whole, in
 * pieces, at random places); a chunk whose stream implode does not make (its last byte's unused bits changed) is kept
 * in the record and made again; packs whose chunks do not end at the directory, whose file lies in another folder or
 * whose chunk sizes are not the file's are refused; damaged records are refused; damaged packs never crash it.
 *
 * VERSION 2 (arc-implode, 12-29): the same packs with every chunk made decode with version 1's record layout under the
 * magic VGDFPAK2 (record_kept 0) and are made again; the pack with a chunk implode does not make is refused, naming the
 * chunk and its file; version 1's record with that kept chunk, under version 2's magic, is refused by version 2's encoder
 * and its record_kept; damaged version 2 records are refused.
 *
 * Extra arguments are real PACKED.DAT files (read only): each must list, decode and be made again, by both versions.
 */
#include "psimple.h"
#include "dcl.h"

static const vg_plugin *P;

/* the files' bytes: text-like, so implode has work to do */
static unsigned char *body(size_t n)
{
    unsigned char *p = malloc(n ? n : 1);
    static const char *W[] = { "Daggerfall ", "Iliac Bay ", "Mantellan Crux ", "\x01\x02\x03\x04", "Wayrest ", "\n" };
    size_t i = 0;
    while (i < n) {
        const char *w = W[ps_rnd() % 6];
        for (size_t j = 0; w[j] && i < n; ++j) p[i++] = (unsigned char)w[j];
        if (ps_rnd() % 7 == 0 && i < n) p[i++] = (unsigned char)ps_rnd();
    }
    return p;
}

typedef struct pf { const char *name; size_t size; } pf;

/* damage: 1 a file in folder 1, 2 a chunk header's size wrong, 3 a byte between the chunks and the directory;
 * odd: change the last byte's unused bits of the first chunk's stream (a stream implode does not make) */
static unsigned char *pack(const pf *fs, unsigned nf, size_t *outn, unsigned char ***bodies, int damage, int odd)
{
    ptest_buf v = { 0 };
    b_u32(&v, 0); b_u32(&v, 0);
    dcl *w = dcl_new();
    uint32_t *first = malloc(sizeof *first * nf);
    *bodies = malloc(sizeof **bodies * nf);
    unsigned k = 0;
    for (unsigned i = 0; i < nf; ++i) {
        first[i] = (uint32_t)v.n;
        unsigned char *b = body(fs[i].size);
        (*bodies)[i] = b;
        for (size_t at = 0; at < fs[i].size || (at == 0 && fs[i].size == 0); at += 0x40000, ++k) {
            size_t n = fs[i].size - at < 0x40000 ? fs[i].size - at : 0x40000;
            unsigned char *z = malloc(2 * n + 64);
            size_t len;
            CHECK(dcl_implode(w, b + at, n, k % 2, 4 + k % 3, z, 2 * n + 64, &len) == 0);
            if (odd && k == 0) {                       /* (an end marker leaves unused bits in the last byte: set them) */
                size_t got;
                unsigned char *t = malloc(n + 1);
                for (unsigned bit = 0; bit < 8; ++bit) {
                    z[len - 1] ^= (unsigned char)(0x80 >> bit);
                    if (dcl_explode(w, z, len, t, n + 1, &got) == 0 && got == n) break;
                    z[len - 1] ^= (unsigned char)(0x80 >> bit);
                }
                free(t);
            }
            uint32_t crc = 0xFFFFFFFFu;
            for (size_t j = 0; j < n; ++j) {
                crc ^= b[at + j];
                for (int q = 0; q < 8; ++q) crc = crc >> 1 ^ (0xEDB88320u & (0u - (crc & 1)));
            }
            b_u32(&v, 0x491038); b_u32(&v, 0x4D2038); b_u32(&v, (uint32_t)n + (damage == 2 && k == 1));
            b_u32(&v, (uint32_t)len); b_u32(&v, (uint32_t)len); b_u32(&v, (uint32_t)n); b_u32(&v, 0x80000); b_u32(&v, crc); b_u32(&v, 0x549754);
            b_put(&v, z, len);
            free(z);
            if (fs[i].size == 0) break;
        }
    }
    if (damage == 3) b_u8(&v, 0);
    uint32_t D = (uint32_t)v.n;
    for (unsigned i = 0; i < nf; ++i) {
        b_u32(&v, (uint32_t)fs[i].size);
        b_u32(&v, damage == 1 && i == 1);
        b_name(&v, fs[i].name, 13);
        b_u32(&v, first[i]);
    }
    uint32_t F = (uint32_t)v.n;
    b_put(&v, "ARENA2", 7);
    b_zeros(&v, 53);
    p32(v.p, D);
    p32(v.p + 4, F);
    free(first);
    dcl_free(w);
    *outn = v.n;
    return v.p;
}

static void case_made(void)
{
    pf fs[] = { { "ARCH3D.BSA", 0x40000 * 2 + 777 }, { "DAGGER.SND", 0x40000 }, { "TINY.DAT", 5 } };
    for (int odd = 0; odd < 2; ++odd) {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = pack(fs, 3, &n, &bodies, 0, odd);
        CHECK(ps_recognise(P, a, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == 4 && L.order_ok && L.parents_ok);
        ptest_buf c, r;
        int ok = ps_round_trip(P, odd ? "a stream kept" : "made again", a, n, &c, &r, 60);
        CHECK(ok);
        for (unsigned i = 0; ok && i < 3; ++i) {
            char path[64];
            snprintf(path, sizeof path, "ARENA2/%s", fs[i].name);
            const lmember *m = ps_find(&L, path);
            CHECK(m && m->size == fs[i].size && memcmp(c.p + m->at, bodies[i], fs[i].size) == 0);
        }
        /* every chunk imploded again: the record is the head, the chunk headers, 3 bytes per chunk and the tail */
        size_t tail = n - (size_t)(a[0] | a[1] << 8 | a[2] << 16 | (size_t)a[3] << 24);
        if (ok && !odd) CHECK(r.n == 20 + 5 * (36 + 3) + tail);
        if (ok && odd) CHECK(r.n > 20 + 5 * (36 + 3) + tail && r.p[20 + 36] == 1);
        if (ok && odd) {
            ps_hostile_container(P, a, n, 200, 40);
            ps_hostile_record(P, &c, &r, n, 200, 60);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, r.p, 20 + 36 + 1 + 10);
            CHECK(P->encoded_size(&cr, &rd, err, sizeof err) == UINT64_MAX);     /* (cut inside its chunks) */
            cr = ptest_reader(&cm, c.p, c.n - 1);
            rd = ptest_reader(&rm, r.p, r.n);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            unsigned char *rr = malloc(r.n);
            memcpy(rr, r.p, r.n);
            rr[0] = 'X';
            rd = ptest_reader(&rm, rr, r.n);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            free(rr);
        }
        ps_free_listing(&L);
        free(c.p);
        free(r.p);
        for (unsigned i = 0; i < 3; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
}

static void case_refused(void)
{
    pf fs[] = { { "A.BSA", 70000 }, { "B.SND", 300000 } };
    char err[256] = "";
    for (int damage = 1; damage <= 3; ++damage) {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = pack(fs, 2, &n, &bodies, damage, 0);
        listing L;
        CHECK(ps_list(P, a, n, &L, err) == VG_ERR);
        ps_free_listing(&L);
        free(bodies[0]);
        free(bodies[1]);
        free(bodies);
        free(a);
    }
    unsigned char z[100] = { 0 };
    CHECK(ps_recognise(P, z, 100) == 0);
}

static uint64_t kept(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

static void case_v2(void)
{
    const vg_plugin *P2 = vg_plugin_find("DFPACKED", 2);
    CHECK(P2 != NULL && P2->record_kept != NULL);
    if (!P2) return;
    pf fs[] = { { "ARCH3D.BSA", 0x40000 * 2 + 777 }, { "DAGGER.SND", 0x40000 }, { "TINY.DAT", 5 } };
    for (int odd = 0; odd < 2; ++odd) {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = pack(fs, 3, &n, &bodies, 0, odd);
        char err[256] = "";
        ptest_buf c, r;
        size_t tail = n - (size_t)(a[0] | a[1] << 8 | a[2] << 16 | (size_t)a[3] << 24);
        if (!odd) {
            listing L;
            CHECK(ps_list(P2, a, n, &L, err) == VG_OK && L.n == 4);
            if (ps_round_trip(P2, "version 2", a, n, &c, &r, 60)) {
                for (unsigned i = 0; i < 3; ++i) {
                    char path[64];
                    snprintf(path, sizeof path, "ARENA2/%s", fs[i].name);
                    const lmember *m = ps_find(&L, path);
                    CHECK(m && m->size == fs[i].size && memcmp(c.p + m->at, bodies[i], fs[i].size) == 0);
                }
                CHECK(r.n == 20 + 5 * (36 + 3) + tail && memcmp(r.p, "VGDFPAK2", 8) == 0);   /* version 1's exact path, inherited */
                CHECK(kept(P2, &r) == 0);
                ps_hostile_record(P2, &c, &r, n, 200, 60);
                ptest_buf r1 = r;
                r1.p = malloc(r.n); memcpy(r1.p, r.p, r.n);
                r1.p[20 + 36] = 1;                                        /* a flag that says "kept" */
                CHECK(kept(P2, &r1) == UINT64_MAX);
                memcpy(r1.p, "VGDFPAK1", 8); r1.p[20 + 36] = 0;                /* version 1's magic over a record with no kept chunk */
                CHECK(kept(P2, &r1) == UINT64_MAX);
                r1.n = 30;
                CHECK(kept(P2, &r1) == UINT64_MAX);
                free(r1.p);
                free(c.p); free(r.p);
            }
            ps_free_listing(&L);
        } else {
            ptest_mem m;
            vg_reader rd = ptest_reader(&m, a, n);
            ptest_buf cw = { 0 }, rw = { 0 };
            vg_writer W = ptest_writer(&cw), R = ptest_writer(&rw);
            err[0] = 0;
            CHECK(P2->decode(&rd, &W, &R, err, sizeof err) == VG_ERR && strstr(err, "chunk 0 of ARCH3D.BSA") && strstr(err, "plugin gap"));
            free(cw.p); free(rw.p);
            if (ps_round_trip(P, "version 1 keeps", a, n, &c, &r, 10)) {
                CHECK(kept(P2, &r) == UINT64_MAX);                         /* version 1's own record is not version 2's */
                memcpy(r.p, "VGDFPAK2", 8);
                CHECK(kept(P2, &r) == UINT64_MAX);
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
                void *e = P2->encoder_open(&cr, &rr, err, sizeof err);
                CHECK(e == NULL && strstr(err, "keeps no bytes"));
                if (e) P2->encoder_close(e);
                CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
                free(c.p); free(r.p);
            }
        }
        for (unsigned i = 0; i < 3; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 40);
    fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu bytes, record %zu bytes, made again: %s\n", path, n, L.n, c.n, r.n, ok ? "yes" : "NO");
    const vg_plugin *P2 = vg_plugin_find("DFPACKED", 2);
    if (P2) {
        ptest_buf c2, r2;
        int ok2 = ps_round_trip(P2, path, a, n, &c2, &r2, 40);
        CHECK(ok2);
        if (ok2) {
            CHECK(c2.n == c.n && memcmp(c2.p, c.p, c.n) == 0);
            fprintf(stderr, "  version 2: record %zu bytes, record_kept %llu\n", r2.n, (unsigned long long)kept(P2, &r2));
            free(c2.p); free(r2.p);
        }
    }
    for (size_t i = 0; i < L.n; ++i) fprintf(stderr, "    %s %llu\n", L.m[i].path, (unsigned long long)L.m[i].size);
    ps_free_listing(&L);
    free(c.p);
    free(r.p);
    free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("DFPACKED", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "packs made here\n");
    case_made();
    fprintf(stderr, "refused\n");
    case_refused();
    fprintf(stderr, "version 2\n");
    case_v2();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
