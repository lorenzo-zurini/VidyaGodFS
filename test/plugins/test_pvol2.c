/* test_pvol2.c - PVOL version 2 (src/plugins/pvol.c): Darkstar volumes with their LZH files decoded.
 *
 * A synthetic volume as the demo's scripts.vol: a stored file, an LZH file (an LZHUF stream at the start of its block,
 * the block as long as the decoded file, bytes after the stream), an empty file, an LZH file whose stream decodes but is
 * not made again (the fallback: kept in the record, decoded in the content), an LZH file of one byte that does not decode
 * (a stored file then), the index after the blocks out of their order. Members, their
 * content (the LZH file decoded), decode + encode bit for bit and a read from the middle; version 1 still lists the
 * same volume as before. Refused: two blocks overlapping. A damaged record: refused or made again, never a crash. */
#include "ptest.h"

#include "lzhuf.h"

extern const vg_plugin vg_plugin_pvol, vg_plugin_pvol2;
static const vg_plugin *P = &vg_plugin_pvol2;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[64]; uint64_t size, at; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16 || m->kind != VG_FILE) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const vg_plugin *Q, const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return Q->list(&r, on_member, L, err, errlen);
}

static unsigned char A[65536], TXT[6000];
static size_t AN, B_STORED, B_LZH, B_EMPTY, B_BAD, B_SHORT, U, VOLI;
static const size_t NTXT = sizeof TXT;

static size_t blk(size_t p, const unsigned char *b, size_t n) { memcpy(A + p, "VBLK", 4); w32(A + p + 4, (uint32_t)n | 0x80000000u); memcpy(A + p + 8, b, n); return p + 8 + n; }

static void make(void)
{
    memset(A, 0, sizeof A);
    memcpy(A, "PVOL", 4);
    size_t p = 8;
    unsigned char st[50];
    for (int i = 0; i < 50; ++i) st[i] = (unsigned char)(i * 5 + 1);
    /* the LZH file first, then the stored one, an empty one and the bad one */
    B_LZH = p;
    {
        static unsigned char z[sizeof TXT * 2], b[sizeof TXT];
        lzhuf *w = lzhuf_new();
        U = lzhuf_encode(w, &lzhuf_okumura, TXT, NTXT, z, sizeof z);
        lzhuf_free(w);
        memcpy(b, z, U);
        for (size_t i = U; i < NTXT; ++i) b[i] = (unsigned char)(0xED ^ (i & 0x13));   /* (what the tool left in its buffer) */
        p = blk(p, b, NTXT);
    }
    B_STORED = p; p = blk(p, st, 50);
    B_EMPTY = p; p = blk(p, st, 0);
    B_BAD = p;
    {
        unsigned char b[40];
        memset(b, 0xFF, sizeof b);   /* (all ones: decodes to 40 bytes, but not the encoder's stream for them) */
        p = blk(p, b, 40);
    }
    B_SHORT = p;
    {
        const unsigned char b[1] = { 0x8C };   /* (a code of 9 bits: one byte does not decode one symbol) */
        p = blk(p, b, 1);
    }
    const size_t I = p;
    w32(A + 4, (uint32_t)I);
    memcpy(A + p, "vols", 4);
    const char names[] = "a.cs\0b.dat\0e.txt\0bad.cs\0short.cs\0";
    w32(A + p + 4, sizeof names - 1);
    memcpy(A + p + 8, names, sizeof names - 1);
    p += 8 + sizeof names - 1;
    p += (p - I) & 1;   /* (padded to an even offset from the index) */
    VOLI = p;
    memcpy(A + p, "voli", 4); w32(A + p + 4, 5 * 17);
    /* (the index in another order than the blocks: stored, LZH, bad, empty) */
    const uint32_t no[5] = { 5, 0, 17, 11, 24 }, bo[5] = { (uint32_t)B_STORED, (uint32_t)B_LZH, (uint32_t)B_BAD, (uint32_t)B_EMPTY, (uint32_t)B_SHORT };
    const uint32_t sz[5] = { 50, (uint32_t)NTXT, 40, 0, 1 };
    const unsigned char cm[5] = { 0, 3, 3, 0, 3 };
    for (int i = 0; i < 5; ++i) {
        unsigned char *e = A + p + 8 + 17 * i;
        w32(e + 4, no[i]); w32(e + 8, bo[i]); w32(e + 12, sz[i]); e[16] = cm[i];
    }
    AN = p + 8 + 5 * 17;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    for (size_t i = 0; i < NTXT; ++i) TXT[i] = "IDACTION_FIRE = 00500001, \"Fire Weapon\";\r\n"[(i * 7 + i / 50) % 42];
    make();
    ptest_mem pm; vg_reader r = ptest_reader(&pm, A, AN);
    CHECK(P->recognise(&r) == 1 && U > 10 && U < NTXT / 2);
    CHECK(list(P, A, AN, &L, err, sizeof err) == VG_OK && L.n == 5);
    CHECK((m = find(&L, "short.cs")) && m->at == NTXT + 50 + 40 && m->size == 1);
    CHECK((m = find(&L, "a.cs")) && m->at == 0 && m->size == NTXT);
    CHECK((m = find(&L, "b.dat")) && m->at == NTXT && m->size == 50);
    CHECK((m = find(&L, "e.txt")) && m->size == 0);
    CHECK((m = find(&L, "bad.cs")) && m->at == NTXT + 50 && m->size == 40);
    /* decode, encode */
    ptest_buf ct = { 0 }, rec = { 0 };
    vg_writer wc = ptest_writer(&ct), wr = ptest_writer(&rec);
    CHECK(P->decode(&r, &wc, &wr, err, sizeof err) == VG_OK && strstr(err, "1 LZH made again, 1 kept, 2 stored"));
    CHECK(ct.n == NTXT + 50 + 40 + 1 && !memcmp(ct.p, TXT, NTXT) && !memcmp(ct.p + NTXT, A + B_STORED + 8, 50) && ct.p[NTXT + 90] == 0x8C);
    {
        unsigned char g[40]; lzhuf *w = lzhuf_new();
        CHECK(lzhuf_decode(w, &lzhuf_okumura, A + B_BAD + 8, 40, g, 40) != SIZE_MAX && !memcmp(ct.p + NTXT + 50, g, 40));   /* (kept: decoded in the content) */
        lzhuf_free(w);
    }
    CHECK(rec.n >= NTXT - U && rec.n < NTXT - U + 700);   /* (the bytes after the stream, the heads and the index) */
    {
        ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, ct.p, ct.n), rr = ptest_reader(&m2, rec.p, rec.n);
        unsigned char *o = malloc(AN);
        CHECK(P->encoded_size(&rc, &rr, err, sizeof err) == AN);
        void *e = P->encoder_open(&rc, &rr, err, sizeof err);
        CHECK(e && P->encode(e, 0, o, AN, err, sizeof err) == VG_OK && !memcmp(o, A, AN));
        CHECK(e && P->encode(e, B_LZH + 20, o, 300, err, sizeof err) == VG_OK && !memcmp(o, A + B_LZH + 20, 300));
        if (e) P->encoder_close(e);
        /* a damaged record */
        uint64_t s = 0x9E3779B97F4A7C15ull;
        unsigned char *y = malloc(rec.n);
        int made = 0, refused = 0;
        for (int it = 0; it < 500; ++it) {
            memcpy(y, rec.p, rec.n);
            s ^= s << 13; s ^= s >> 7; s ^= s << 17; y[(s >> 8) % rec.n] ^= (unsigned char)(1u << (s % 8));
            ptest_mem m3; vg_reader ry = ptest_reader(&m3, y, rec.n);
            char e2[256];
            void *q = P->encoded_size(&rc, &ry, e2, sizeof e2) == AN ? P->encoder_open(&rc, &ry, e2, sizeof e2) : NULL;
            if (q && P->encode(q, 0, o, AN, e2, sizeof e2) == VG_OK) made++; else refused++;
            if (q) P->encoder_close(q);
        }
        fprintf(stderr, "damaged record: %d made, %d refused (no crash)\n", made, refused);
        free(y); free(o);
    }
    free(ct.p); free(rec.p);
    /* version 1 lists the same volume as it always did: the blocks as they are */
    CHECK(list(&vg_plugin_pvol, A, AN, &L, err, sizeof err) == VG_OK && L.n == 5 && (m = find(&L, "a.cs")) && m->at == B_LZH + 8 && m->size == NTXT);
    /* two blocks overlapping */
    {
        static unsigned char x[sizeof A];
        memcpy(x, A, sizeof A);
        w32(x + VOLI + 8 + 17 * 2 + 8, (uint32_t)(B_STORED));   /* (the bad file's block at the stored one's: the VBLK there is 50 bytes, not 40) */
        ptest_mem m4; vg_reader rx = ptest_reader(&m4, x, AN);
        CHECK(P->recognise(&rx) == 0);
        memcpy(x, A, sizeof A);
        w32(x + VOLI + 8 + 17 * 0 + 8, (uint32_t)(B_LZH)); w32(x + VOLI + 8 + 12, (uint32_t)NTXT);   /* (the stored entry names the LZH block) */
        CHECK(list(P, x, AN, &L, err, sizeof err) == VG_ERR && strstr(err, "overlap"));
    }
    return PTEST_DONE();
}
