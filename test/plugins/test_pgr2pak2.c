/* test_pgr2pak2.c - PGR2PAK version 2 (src/plugins/pgr2pak.c): the packs without a table and the .pak_stream files,
 * and a table pack read as version 1 reads it.
 *
 * A CHAINED pack (a stored "TIME", a compressed "WMSH": a rounded-up size, then a level-9 zlib stream left open by a
 * sync flush; a stored "MAT" of an odd size, so the next head is not aligned; the "END" head): members, their bytes,
 * decode + encode bit for bit, a read across the stream. A STREAM file (three runs of 512-byte sectors, each a zero run and
 * a level-1 zlib stream left open whose sync flush ends the run's last sector): members named by their runs' offsets,
 * their bytes inflated, decode + encode bit for bit. A small table pack: listed as version 1 lists it. Refused or not
 * recognised: a chained pack cut before its END, a byte after its END, END first, a tag of other bytes, a chunk past the
 * end, a compressed chunk with no zlib head; a stream file of a size not a whole number of sectors, a run of zeros alone,
 * a stream finished (not left open), a stream whose flush does not end a sector. A damaged record: refused or made
 * again, never a crash. */
#include "ptest.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_pgr2pak2;
static const vg_plugin *P = &vg_plugin_pgr2pak2;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[32]; uint64_t size, at; } mem;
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
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

/* decode, then encode the whole and a part from the middle: 1 when both are the container's bytes */
static int roundtrip(const unsigned char *a, size_t n, ptest_buf *ct, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    ptest_buf rec = { 0 };
    memset(ct, 0, sizeof *ct);
    vg_writer wc = ptest_writer(ct), wr = ptest_writer(&rec);
    int ok = P->decode(&r, &wc, &wr, err, errlen) == VG_OK;
    ptest_mem m1, m2;
    vg_reader rc = ptest_reader(&m1, ct->p, ct->n), rr = ptest_reader(&m2, rec.p, rec.n);
    ok = ok && P->encoded_size(&rc, &rr, err, errlen) == n;
    void *e = ok ? P->encoder_open(&rc, &rr, err, errlen) : NULL;
    unsigned char *o = malloc(n);
    ok = ok && e && o && P->encode(e, 0, o, n, err, errlen) == VG_OK && !memcmp(o, a, n);
    ok = ok && P->encode(e, n / 3, o, n / 3, err, errlen) == VG_OK && !memcmp(o, a + n / 3, n / 3);
    if (e) P->encoder_close(e);
    free(o); free(rec.p);
    return ok;
}

static unsigned char RAWD[30000];
/* a zlib stream of src at `level`, left open by a sync flush (finish: closed by Z_FINISH instead); its length */
static size_t zopen(const unsigned char *src, size_t n, int level, int finish, unsigned char *out, size_t cap)
{
    z_stream z; memset(&z, 0, sizeof z);
    deflateInit(&z, level);
    z.next_in = (unsigned char *)src; z.avail_in = (uInt)n; z.next_out = out; z.avail_out = (uInt)cap;
    deflate(&z, finish ? Z_FINISH : Z_SYNC_FLUSH);
    size_t k = cap - z.avail_out;
    deflateEnd(&z);
    return k;
}

/* the chained pack */
static unsigned char C[65536];
static size_t CN, C_WMSH, C_MAT, C_END, C_ZLEN;
static void head(size_t at, const char *tag, uint32_t ver, uint32_t sz) { memcpy(C + at, tag, 4); w32(C + at + 4, ver); w32(C + at + 8, sz); }
static void make_chain(int finish)
{
    memset(C, 0, sizeof C);
    size_t p = 0;
    head(p, "TIME", 0, 16); for (int i = 0; i < 16; ++i) C[p + 12 + i] = (unsigned char)(i + 1); p += 28;
    C_WMSH = p;
    w32(C + p + 12, (uint32_t)(sizeof RAWD + 6));   /* (the decoded size rounded up) */
    C_ZLEN = zopen(RAWD, sizeof RAWD, 9, finish, C + p + 16, sizeof C - p - 16);
    head(p, "WMSH", 0, (uint32_t)(4 + C_ZLEN) | 0xC0000000u); p += 12 + 4 + C_ZLEN;
    C_MAT = p;
    head(p, "MAT\0", 2, 29); for (int i = 0; i < 29; ++i) C[p + 12 + i] = (unsigned char)(0xF0 ^ i); p += 12 + 29;
    C_END = p;
    head(p, "END\0", 0, 0); p += 12;
    CN = p;
}

/* the stream file: three runs */
static unsigned char S[65536];
static size_t SN, S_RUN[3], S_LEN[3], S_DN[3];
static void make_stream(int finish_second)
{
    memset(S, 0, sizeof S);
    size_t p = 0;
    for (int r = 0; r < 3; ++r) {
        unsigned char z[40000];
        const size_t dn = r == 0 ? 4000 : r == 1 ? sizeof RAWD - 7 : 1000;
        size_t k = zopen(RAWD + r * 7, dn, 1, r == 1 && finish_second, z, sizeof z);
        size_t run = (k + 511) / 512 * 512;
        if (run - k < 3) run += 512;   /* (at least a few zeros before every stream here) */
        S_RUN[r] = p; S_LEN[r] = k; S_DN[r] = dn;
        memcpy(S + p + run - k, z, k);
        p += run;
    }
    SN = p;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    ptest_buf ct;
    for (size_t i = 0; i < sizeof RAWD; ++i) RAWD[i] = (unsigned char)((i * 2654435761u) >> 13 & 0x1F) + (unsigned char)(i % 3 ? 'a' : 'A');
    /* chained */
    make_chain(0);
    CHECK(recog(C, CN) == 1 && list(C, CN, &L, err, sizeof err) == VG_OK && L.n == 3);
    CHECK((m = find(&L, "TIME")) && m->at == 0 && m->size == 16);
    CHECK((m = find(&L, "WMSH")) && m->at == 16 && m->size == sizeof RAWD);
    CHECK((m = find(&L, "MAT")) && m->at == 16 + sizeof RAWD && m->size == 29);
    CHECK(roundtrip(C, CN, &ct, err, sizeof err) && ct.n == 16 + sizeof RAWD + 29 && !memcmp(ct.p + 16, RAWD, sizeof RAWD) && ct.p[16 + sizeof RAWD] == 0xF0);
    free(ct.p);
    CHECK(recog(C, CN - 12) == 0 && recog(C, CN + 1) == 0 && recog(C, CN - 1) == 0);
    {
        static unsigned char x[sizeof C];
        memcpy(x, C, sizeof C); memcpy(x, "END\0", 4); w32(x + 8, 0);   CHECK(recog(x, CN) == 0);
        memcpy(x, C, sizeof C); x[C_MAT + 1] = '#';                       CHECK(recog(x, CN) == 0 && list(x, CN, &L, err, sizeof err) == VG_ERR);
        memcpy(x, C, sizeof C); w32(x + C_MAT + 8, 30);                   CHECK(recog(x, CN) == 0);
        memcpy(x, C, sizeof C); w32(x + C_MAT + 8, 0x3FFFFFFFu);          CHECK(recog(x, CN) == 0);
        memcpy(x, C, sizeof C); x[C_WMSH + 16] = 0x79;                    CHECK(recog(x, CN) == 0);   /* (no zlib head) */
    }
    make_chain(1);   /* (a finished stream: not the game's) */
    CHECK(list(C, CN, &L, err, sizeof err) == VG_ERR);
    make_chain(0);
    /* stream */
    make_stream(0);
    CHECK(recog(S, SN) == 1 && list(S, SN, &L, err, sizeof err) == VG_OK && L.n == 3);
    {
        char nm[32];
        uint64_t at = 0;
        for (int r = 0; r < 3; ++r) {
            snprintf(nm, sizeof nm, "%08llx.bin", (unsigned long long)S_RUN[r]);
            CHECK((m = find(&L, nm)) && m->at == at && m->size == S_DN[r]);
            at += S_DN[r];
        }
    }
    { int rt = roundtrip(S, SN, &ct, err, sizeof err); if (!rt) fprintf(stderr, "  stream roundtrip: %s\n", err);
    CHECK(rt && ct.n == 4000 + sizeof RAWD - 7 + 1000 && !memcmp(ct.p, RAWD, 4000) && !memcmp(ct.p + 4000, RAWD + 7, sizeof RAWD - 7)); }
    free(ct.p);
    CHECK(recog(S, SN + 1) == 0);
    CHECK(S_RUN[2] - S_RUN[1] > 1024 && recog(S, S_RUN[2] - 512) == 1 && list(S, S_RUN[2] - 512, &L, err, sizeof err) == VG_ERR);   /* (the second stream cut) */
    CHECK(list(S, S_RUN[2], &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK(recog(S, SN + 512) == 1 && list(S, SN + 512, &L, err, sizeof err) == VG_ERR);   /* (a run of zeros alone) */
    {
        static unsigned char x[sizeof S];
        memcpy(x, S, sizeof S); memmove(x + S_RUN[1] - 1, x + S_RUN[1], SN - S_RUN[1]);   /* (the first stream no longer ends a sector) */
        CHECK(recog(x, SN) == 0);
    }
    {
        static unsigned char x[sizeof S];
        memcpy(x, S, sizeof S); memmove(x, x + 1, SN - 1); x[SN - 1] = 0;   /* (every stream a byte earlier: its flush intact, not ending a sector) */
        CHECK(recog(x, SN) == 0);
        /* a stream that ends a sector with a whole block that is not a flush: a stored block of 100 bytes, left open */
        memset(x, 0, 512);
        const size_t n = 100, st = 512 - 7 - n;
        x[st] = 0x78; x[st + 1] = 0x01; x[st + 2] = 0; x[st + 3] = (unsigned char)n; x[st + 4] = 0; x[st + 5] = (unsigned char)~n; x[st + 6] = 0xFF;
        for (size_t i = 0; i < n; ++i) x[st + 7 + i] = (unsigned char)(i + 1);
        CHECK(recog(x, 512) == 0);
        x[512 - 4] = 0; x[512 - 3] = 0; x[512 - 2] = 0xFF; x[512 - 1] = 0xFF;   /* (the same, its last 4 bytes those of a flush: taken) */
        CHECK(recog(x, 512) == 1);
    }
    make_stream(1);
    CHECK(recog(S, SN) == 1 && list(S, SN, &L, err, sizeof err) == VG_ERR);
    make_stream(0);
    /* a table pack, as version 1 */
    {
        static unsigned char T[128];
        memset(T, 0, sizeof T);
        memcpy(T, "INDX", 4); w32(T + 8, 44); w32(T + 12, 2);
        memcpy(T + 16, "SKY\0", 4); w32(T + 24, 8); w32(T + 28, 36);
        memcpy(T + 32, "END\0", 4); w32(T + 40, 0); w32(T + 44, 44);
        for (int i = 0; i < 8; ++i) T[48 + i] = (unsigned char)(i + 1);
        memcpy(T + 56, "END\0", 4);
        CHECK(recog(T, 68) == 1 && list(T, 68, &L, err, sizeof err) == VG_OK && L.n == 1 && (m = find(&L, "SKY")) && m->size == 8);
        CHECK(roundtrip(T, 68, &ct, err, sizeof err)); free(ct.p);
    }
    /* a damaged record: refused or made again */
    {
        ptest_mem mm; vg_reader r = ptest_reader(&mm, C, CN);
        ptest_buf cb = { 0 }, rb = { 0 };
        vg_writer wc = ptest_writer(&cb), wr = ptest_writer(&rb);
        CHECK(P->decode(&r, &wc, &wr, err, sizeof err) == VG_OK);
        uint64_t s = 0x9E3779B97F4A7C15ull;
        unsigned char *o = malloc(CN), *y = malloc(rb.n);
        int made = 0, refused = 0;
        for (int it = 0; it < 400; ++it) {
            memcpy(y, rb.p, rb.n);
            s ^= s << 13; s ^= s >> 7; s ^= s << 17; y[(s >> 8) % rb.n] ^= (unsigned char)(1u << (s % 8));
            ptest_mem m1, m2; vg_reader rc = ptest_reader(&m1, cb.p, cb.n), rr = ptest_reader(&m2, y, rb.n);
            char e2[256];
            const uint64_t es = P->encoded_size(&rc, &rr, e2, sizeof e2);
            void *e = es == CN ? P->encoder_open(&rc, &rr, e2, sizeof e2) : NULL;
            if (e && P->encode(e, 0, o, CN, e2, sizeof e2) == VG_OK) made++; else refused++;
            if (e) P->encoder_close(e);
        }
        fprintf(stderr, "damaged record: %d made, %d refused (no crash)\n", made, refused);
        free(o); free(y); free(cb.p); free(rb.p);
    }
    return PTEST_DONE();
}
