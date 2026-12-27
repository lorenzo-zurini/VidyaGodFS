/* test_vagwad.c - the VAGWAD plugin (src/plugins/vagwad.c): the Jak games' VAGWAD voice-stream files.
 *
 * Synthetic files as the games': big-endian "VAGp" mono streams (Jak and Daxter), little-endian "pGAV" mono and stereo
 * streams (Jak II, Jak 3: a stereo stream's channels in 8 KiB blocks, its right header at 8,192), zero padding to
 * 2,048-byte boundaries and whole zero sectors between streams and at the end. Every stream's name and exact range.
 * Refused or not recognised: a lone stream, a sector of non-zero bytes between streams, a stream past the end, a bad
 * rate, a stereo stream with no right header. Random damage: refused or listed, never a crash. VGFS_VAGWAD: a file
 * (path, optional offset and size) listed, its stream count printed. */
#define _FILE_OFFSET_BITS 64
#define _POSIX_C_SOURCE 200809L
#include "ptest.h"

extern const vg_plugin vg_plugin_vagwad;
static const vg_plugin *P = &vg_plugin_vagwad;

static void be32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }
static void le32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[32]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 64) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[256 * 1024];

typedef struct rfile { FILE *f; unsigned long long off; } rfile;
static int rfile_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    rfile *F = ctx;
    return fseeko(F->f, (off_t)(F->off + at), SEEK_SET) == 0 && fread(buf, 1, n, F->f) == n ? VG_OK : VG_ERR;
}

/* a mono stream of s data bytes at `at`: big-endian VAGp (le 0) or little-endian pGAV (le 1); returns its length */
static uint32_t mono(size_t at, uint32_t s, int le, uint32_t rate)
{
    unsigned char *h = A + at;
    memcpy(h, le ? "pGAV" : "VAGp", 4);
    if (le) { le32(h + 4, 0x20); le32(h + 12, s); le32(h + 16, rate); memcpy(h + 32, "Mono", 4); }
    else { be32(h + 4, 0x20); be32(h + 12, s); be32(h + 16, rate); memcpy(h + 32, "Z:\\next\\sound\\FT", 16); }
    for (uint32_t k = 0; k < s; ++k) h[48 + k] = (unsigned char)(k * 7 + 3);
    h[48 + s - 15] = 7;   /* (the end flag of the last ADPCM frame) */
    return 48 + s;
}
/* a stereo pGAV stream of s data bytes (both channels) at `at`; returns its length (2 x blocks x 8192) */
static uint32_t stereo(size_t at, uint32_t s, uint32_t rate)
{
    const uint32_t ch = 48 + s / 2, k = (ch + 8191) / 8192;
    unsigned char h[48] = { 0 };
    memcpy(h, "pGAV", 4); le32(h + 4, 0x20); le32(h + 12, s); le32(h + 16, rate); memcpy(h + 32, "Stereo", 6);
    for (int c = 0; c < 2; ++c) {
        uint32_t done = 0;
        for (uint32_t b = 0; b < k; ++b) {
            unsigned char *blk = A + at + (2 * b + (uint32_t)c) * 8192;
            uint32_t from = 0;
            if (b == 0) { memcpy(blk, h, 48); from = 48; }
            for (uint32_t i = from; i < 8192 && done < s / 2; ++i, ++done) blk[i] = (unsigned char)(c * 100 + i + b);
        }
    }
    return 2 * k * 8192;
}

int main(void)
{
    char err[256];
    lst L;

    /* Jak and Daxter: three VAGp streams, padding to 2,048 and one whole zero sector after the second, 80 bytes after */
    memset(A, 0, sizeof A);
    uint32_t n0 = mono(0, 3008, 0, 48000);          /* 3056 -> next at 4096 */
    uint32_t n1 = mono(4096, 1600, 0, 48000);       /* 1648 -> 6144; a zero sector; next at 8192 */
    uint32_t n2 = mono(8192, 4000, 0, 22050);       /* 4048 -> 12240 */
    size_t len = 8192 + n2 + 80;
    CHECK(recog(A, len) == 1);
    err[0] = 0;
    CHECK(list(A, len, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 3);
    const mem *m = find(&L, "0000.vag");
    CHECK(m && m->at == 0 && m->size == n0 && m->nx == 1);
    m = find(&L, "0001.vag");
    CHECK(m && m->at == 4096 && m->size == n1);
    m = find(&L, "0002.vag");
    CHECK(m && m->at == 8192 && m->size == n2);

    /* Jak II / Jak 3: a stereo stream (s = 20000: 10048 bytes a channel, 2 blocks each, 32 KiB), a zero block pair, a mono */
    memset(A, 0, sizeof A);
    uint32_t s0 = stereo(0, 20000, 44100);
    CHECK(s0 == 32768);
    uint32_t s1 = mono(s0 + 16384, 5008, 1, 22050);
    uint32_t s2 = stereo(s0 + 16384 + 6144, 100000, 48000);   /* 50048 a channel: 7 blocks each */
    len = s0 + 16384 + 6144 + s2 + 2048 * 3;
    CHECK(recog(A, len) == 1);
    err[0] = 0;
    CHECK(list(A, len, &L, err, sizeof err) == VG_OK);
    CHECK(L.n == 3);
    m = find(&L, "0000.vag");
    CHECK(m && m->at == 0 && m->size == 32768);
    m = find(&L, "0001.vag");
    CHECK(m && m->at == s0 + 16384 && m->size == s1);
    m = find(&L, "0002.vag");
    CHECK(m && m->at == s0 + 16384 + 6144 && m->size == 2u * 7 * 8192 && s2 == 2u * 7 * 8192);

    /* a stereo stream whose right channel's header is missing: refused */
    unsigned char keep = A[8192];
    A[8192] = 'X';
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR && strstr(err, "right channel"));
    CHECK(recog(A, len) == 0);
    A[8192] = keep;

    /* a non-zero byte in a padding sector between streams: refused */
    A[s0 + 4000] = 1;
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR && strstr(err, "neither zeros"));
    A[s0 + 4000] = 0;
    /* a non-zero byte in the last sector's padding after a stream (inside its sector): still listed */
    A[s0 + 16384 + s1 + 10] = 9;
    CHECK(list(A, len, &L, err, sizeof err) == VG_OK && L.n == 3);
    A[s0 + 16384 + s1 + 10] = 0;
    /* trailing non-zero sector at the end: refused */
    A[len - 100] = 5;
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR);
    A[len - 100] = 0;
    CHECK(list(A, len, &L, err, sizeof err) == VG_OK);

    /* the last stream cut short: refused */
    CHECK(list(A, s0 + 16384 + 6144 + s2 - 1, &L, err, sizeof err) == VG_ERR && strstr(err, "past the file"));
    /* a lone stream: not recognised, refused */
    CHECK(recog(A, s0 + 2048) == 0);
    CHECK(list(A, s0 + 2048, &L, err, sizeof err) == VG_ERR && strstr(err, "alone"));
    /* a bad rate in the second stream's header: refused */
    le32(A + s0 + 16384 + 16, 200000);
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR && strstr(err, "bad header"));
    le32(A + s0 + 16384 + 16, 22050);
    /* a size not a multiple of 16: refused */
    le32(A + s0 + 16384 + 12, 5000);
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR);
    le32(A + s0 + 16384 + 12, 5008);
    /* another magic: not recognised */
    A[0] = 'q';
    CHECK(recog(A, len) == 0);
    CHECK(list(A, len, &L, err, sizeof err) == VG_ERR);
    A[0] = 'p';
    /* the second stream more than 64 KiB of zeros after the first: not recognised (still listed) */
    memset(A, 0, sizeof A);
    mono(0, 3008, 0, 48000);
    mono(4096 + 65536, 3008, 0, 48000);
    CHECK(recog(A, 4096 + 65536 + 3056) == 0);
    CHECK(list(A, 4096 + 65536 + 3056, &L, err, sizeof err) == VG_OK && L.n == 2);

    /* random damage: refused or listed, never a crash */
    memset(A, 0, sizeof A);
    s0 = stereo(0, 20000, 44100);
    s1 = mono(s0, 5008, 1, 22050);
    len = s0 + 6144;
    unsigned seed = 12345;
    for (int t = 0; t < 3000; ++t) {
        static unsigned char B[sizeof A];
        memcpy(B, A, len);
        for (int k = 0; k < 4; ++k) { seed = seed * 1103515245u + 12345u; size_t at = (seed >> 8) % 96; if (k & 1) at += s0; B[at] = (unsigned char)(seed >> 3); }
        ptest_mem pm; vg_reader r = ptest_reader(&pm, B, len);
        (void)P->recognise(&r);
        lst L2;
        if (list(B, len, &L2, err, sizeof err) == VG_OK) CHECK(L2.n >= 2);
    }

    /* a real file: VGFS_VAGWAD="path [offset size]", read in place */
    const char *real = getenv("VGFS_VAGWAD");
    if (real) {
        char path[4096]; unsigned long long off = 0, size = 0;
        int k = sscanf(real, "%4095s %llu %llu", path, &off, &size);
        rfile F = { fopen(path, "rb"), 0 };
        CHECK(F.f != NULL);
        if (F.f) {
            if (k < 3) { fseeko(F.f, 0, SEEK_END); size = (unsigned long long)ftello(F.f); }
            F.off = off;
            vg_reader r = { &F, size, rfile_read };
            static lst R;
            err[0] = 0;
            CHECK(P->recognise(&r) == 1);
            int rc = P->list(&r, on_member, &R, err, sizeof err);
            CHECK(rc == VG_OK);
            fprintf(stderr, "  real file: %s %s\n", rc == VG_OK ? "listed" : "refused", err);
            fclose(F.f);
        }
    }
    return PTEST_DONE();
}
