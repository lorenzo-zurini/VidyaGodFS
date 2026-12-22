/* test_ampvtc.c - the AMPVTC plugin (src/plugins/ampvtc.c): Amplify Texture caches (Disco Elysium's .vtc), listed.
 *
 * A synthetic cache as the game's: a GUID, a 1,024-byte index whose last 8 bytes the first record's head covers, three
 * page records (four small JFIF files and four zlib streams each; the third five and three), a dead stretch between the second and the third
 * holding a whole JPEG file left by the baker, a broken one and junk. Every member's name and range; the dead stretch's
 * whole JPEG listed under stale/, the broken one not. Not recognised or refused: no record, a first record away from
 * 16 + 2^k, a JPEG part that does not end FF D9, a plane that is not zlib; a record damaged in a walk is dead bytes
 * (its whole JPEG files listed as stale). Random damage never crashes it.
 * Extra arguments: real caches, "<file>" or "<file>@@<offset>:<length>" (a stretch of a file read in place, as a stored
 * zip member): each must be recognised and list; every .jpg member must start FF D8 FF and end FF D9 and every .zlib member
 * must inflate to its end exactly; the count, the members' bytes and the stale ones are printed. */
#include "ptest.h"

#include <fcntl.h>
#include <unistd.h>
#include <zlib.h>

extern const vg_plugin vg_plugin_ampvtc;
static const vg_plugin *P = &vg_plugin_ampvtc;

static void wbe(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

typedef struct mem { char path[48]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[64]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (m->kind != VG_FILE || L->n >= 64) return VG_OK;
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

/* a small JFIF file: SOI, APP0, a DQT-like segment, SOS, entropy bytes (with FF 00 and a restart marker), EOI */
static size_t jpeg(unsigned char *p, int seed)
{
    size_t n = 0;
    static const unsigned char app0[] = { 0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0 };
    memcpy(p, app0, sizeof app0); n = sizeof app0;
    p[n++] = 0xFF; p[n++] = 0xDB; p[n++] = 0; p[n++] = 6; for (int k = 0; k < 4; ++k) p[n++] = (unsigned char)(seed + k);
    p[n++] = 0xFF; p[n++] = 0xDA; p[n++] = 0; p[n++] = 8; p[n++] = 1; p[n++] = 1; p[n++] = 0; p[n++] = 0; p[n++] = 0x3F; p[n++] = 0;
    for (int k = 0; k < 30 + seed % 7; ++k) p[n++] = (unsigned char)(0x11 * (k + seed) % 0xFE);
    p[n++] = 0xFF; p[n++] = 0x00; p[n++] = 0x42; p[n++] = 0xFF; p[n++] = 0xD3; p[n++] = 0x17;
    p[n++] = 0xFF; p[n++] = 0xD9;
    return n;
}

/* a page record at p: its number, nj JPEG files, 8 - nj zlib planes. Returns its size; the parts' offsets and sizes */
static size_t record(unsigned char *p, uint32_t num, int seed, int nj, size_t jat[8], size_t jn[8])
{
    p[0] = (unsigned char)num; p[1] = (unsigned char)(num >> 8); p[2] = (unsigned char)(num >> 16); p[3] = (unsigned char)(num >> 24);
    size_t q = 36;
    for (int k = 0; k < 8; ++k) {
        size_t n;
        if (k < nj) n = jpeg(p + q, seed * 4 + k);
        else {
            unsigned char plane[300];
            memset(plane, k == 6 ? 0x7F : 0xFF, sizeof plane);
            plane[seed % 300] = (unsigned char)seed;
            uLongf zn = 400;
            compress2(p + q, &zn, plane, sizeof plane, 1);
            n = zn;
        }
        wbe(p + 4 + 4 * k, (uint32_t)n);
        jat[k] = q; jn[k] = n;
        q += n;
    }
    return q;
}

static unsigned char A[8192];
static size_t R[3], RJ[3][8], RN[3][8], STALE_AT, STALE_N, BROKEN_AT, NOSCAN_AT;
static size_t make(void)
{
    memset(A, 0xFF, sizeof A);
    for (int k = 0; k < 16; ++k) A[k] = (unsigned char)(0x40 + k * 3);
    for (int k = 16; k < 200; k += 4) memset(A + k, 0, 4);       /* (index entries: page 0) */
    size_t p = 16 + 1024 - 8;                                       /* (as the real ones: the first head covers the index's end) */
    R[0] = p; p += record(A + p, 0x535, 1, 4, RJ[0], RN[0]);
    R[1] = p; p += record(A + p, 0x535, 2, 4, RJ[1], RN[1]);
    /* the dead stretch: junk, a broken JPEG (no EOI before the next whole one), a whole JPEG, junk */
    for (int k = 0; k < 9; ++k) A[p++] = (unsigned char)(0x31 * k);
    BROKEN_AT = p;
    size_t bn = jpeg(A + p, 9); p += bn - 12;                       /* (cut inside its scan) */
    STALE_AT = p; STALE_N = jpeg(A + p, 5); p += STALE_N;
    for (int k = 0; k < 13; ++k) A[p++] = (unsigned char)(0x2B * k + 1);
    /* a JFIF head and an EOI with no scan between: no JPEG file */
    static const unsigned char noscan[] = { 0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0xFF, 0xD9 };
    NOSCAN_AT = p; memcpy(A + p, noscan, sizeof noscan); p += sizeof noscan;
    for (int k = 0; k < 5; ++k) A[p++] = (unsigned char)(0x13 * k + 2);
    R[2] = p; p += record(A + p, 0x9A1, 3, 5, RJ[2], RN[2]);   /* (five JPEG files, three planes) */
    return p;
}

/* ---- real files, read in place ---- */
typedef struct { int fd; uint64_t base; } fctx;
static int fread_at(void *ctx, uint64_t at, void *buf, size_t n)
{
    fctx *f = ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(f->fd, (char *)buf + got, n - got, (off_t)(f->base + at + got));
        if (r <= 0) return VG_ERR;
        got += (size_t)r;
    }
    return VG_OK;
}
typedef struct { vg_reader r; uint64_t members, bytes, stale, stale_bytes, bad, planes, plane_bytes; } realc;
/* a zlib stream of n bytes at `at` inflates and ends exactly at its last byte */
static int zlib_exact(const vg_reader *r, uint64_t at, uint64_t n)
{
    if (n > (64u << 20)) return 0;
    unsigned char *in = malloc((size_t)n), out[65536];
    if (!in || r->read(r->ctx, at, in, (size_t)n) != VG_OK) { free(in); return 0; }
    z_stream z;
    memset(&z, 0, sizeof z);
    int ok = inflateInit(&z) == Z_OK, rc = Z_OK;
    z.next_in = in; z.avail_in = (uInt)n;
    while (ok && rc == Z_OK) { z.next_out = out; z.avail_out = sizeof out; rc = inflate(&z, Z_NO_FLUSH); }
    ok = ok && rc == Z_STREAM_END && z.avail_in == 0;
    inflateEnd(&z);
    free(in);
    return ok;
}
static int on_real(void *u, const vg_member *m)
{
    realc *R = u;
    if (m->kind != VG_FILE) return VG_OK;
    unsigned char a[3], b[2];
    size_t pl = strlen(m->path);
    if (pl > 5 && !strcmp(m->path + pl - 5, ".zlib")) {
        if (m->nextents != 1 || !zlib_exact(&R->r, m->extents[0].at, m->size)) R->bad++;
        R->planes++; R->plane_bytes += m->size;
    } else if (m->nextents != 1 || R->r.read(R->r.ctx, m->extents[0].at, a, 3) != VG_OK ||
        R->r.read(R->r.ctx, m->extents[0].at + m->size - 2, b, 2) != VG_OK || a[0] != 0xFF || a[1] != 0xD8 || a[2] != 0xFF ||
        b[0] != 0xFF || b[1] != 0xD9) R->bad++;
    R->members++; R->bytes += m->size;
    if (!strncmp(m->path, "stale/", 6)) { R->stale++; R->stale_bytes += m->size; }
    return VG_OK;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            char path[4096];
            snprintf(path, sizeof path, "%s", argv[i]);
            unsigned long long off = 0, len = 0;
            char *at = strstr(path, "@@");
            if (at) { *at = 0; sscanf(at + 2, "%llu:%llu", &off, &len); }
            fctx f = { open(path, O_RDONLY), off };
            CHECK(f.fd >= 0);
            if (f.fd < 0) continue;
            if (!at) len = (unsigned long long)lseek(f.fd, 0, SEEK_END);
            realc R;
            memset(&R, 0, sizeof R);
            R.r.ctx = &f; R.r.size = len; R.r.read = fread_at;
            char err[256] = "";
            int rec = P->recognise(&R.r);
            int ok = rec == 1 && P->list(&R.r, on_real, &R, err, sizeof err) == VG_OK && R.bad == 0;
            CHECK(ok);
            fprintf(stderr, "  %s: %s %llu members, %llu bytes of %llu (%.1f%%), %llu planes (%llu bytes), %llu stale (%llu bytes), %llu bad %s\n",
                    argv[i], ok ? "ok" : "FAILED", (unsigned long long)R.members, (unsigned long long)R.bytes, len,
                    len ? 100.0 * (double)R.bytes / (double)len : 0.0, (unsigned long long)R.planes,
                    (unsigned long long)R.plane_bytes, (unsigned long long)R.stale, (unsigned long long)R.stale_bytes,
                    (unsigned long long)R.bad, err);
            close(f.fd);
        }
        return PTEST_DONE();
    }
    size_t n = make();
    lst L;
    char err[256] = "";
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 25);
    const mem *m;
    char nm[48];
    for (int r = 0; r < 3; ++r)
        for (int k = 0; k < 8; ++k) {
            snprintf(nm, sizeof nm, "%06d_%d.%s", r, k, k < (r == 2 ? 5 : 4) ? "jpg" : "zlib");
            CHECK((m = find(&L, nm)) && m->at == R[r] + RJ[r][k] && m->size == RN[r][k] && m->nx == 1);
        }
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", STALE_AT);
    CHECK((m = find(&L, nm)) && m->at == STALE_AT && m->size == STALE_N);
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", BROKEN_AT);
    CHECK(find(&L, nm) == NULL);
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", NOSCAN_AT);
    CHECK(find(&L, nm) == NULL);
    /* the last record ending at the file's end, or a record after it: both recognised; a file cut inside it is not */
    CHECK(recog(A, R[2]) == 1);
    unsigned char *x = malloc(sizeof A);
    /* no record: the first one's JPEG damaged and nothing else */
    memcpy(x, A, sizeof A); CHECK(recog(x, R[1]) == 1);
    memcpy(x, A, sizeof A); x[R[0] + RJ[0][0] + RN[0][0] - 1] = 0xD8;   /* (its first JPEG does not end FF D9) */
    CHECK(recog(x, R[1]) == 0 && list(x, R[1], &L, err, sizeof err) == VG_ERR && strstr(err, "no page record"));
    /* the first record's damage leaves it in a dead stretch (its three whole JPEG files listed as stale); the walk finds
     * the second */
    CHECK(recog(x, R[1] + (R[2] - R[1]) / 2) == 0);
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", R[0] + RJ[0][1]);
    CHECK(list(x, n, &L, err, sizeof err) == VG_OK && L.n == 16 + 3 + 1 && !find(&L, "000002_0.jpg") && find(&L, "000001_3.jpg") && find(&L, "000001_7.zlib") && find(&L, "000001_4.jpg") && find(&L, nm));
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", R[0] + RJ[0][0]);
    CHECK(find(&L, nm) == NULL);
    /* a plane that is not zlib */
    memcpy(x, A, sizeof A); x[R[0] + RJ[0][4]] = 0x79;
    CHECK(recog(x, R[1] + 40) == 0);
    /* a first record away from 16 + 2^k: listed from a walk, but not recognised */
    memset(x, 0xFF, sizeof A);
    memcpy(x + 400, A + R[0], n - R[0]);
    CHECK(recog(x, 400 + n - R[0]) == 0 && list(x, 400 + n - R[0], &L, err, sizeof err) == VG_OK && L.n == 25);
    /* a size past the end */
    memcpy(x, A, sizeof A); wbe(x + R[2] + 4 + 28, 5000);
    snprintf(nm, sizeof nm, "stale/%012zu.jpg", R[2] + 36);
    CHECK(list(x, n, &L, err, sizeof err) == VG_OK && L.n == 16 + 1 + 5 && !find(&L, "000002_0.jpg") && find(&L, nm));
    CHECK(recog(A, 1000) == 0 && recog(A, 16) == 0);
    uint64_t s = 0x9E3779B97F4A7C15ull;
    int ok = 0, bad = 0;
    for (int it = 0; it < 3000; it++) {
        memcpy(x, A, sizeof A);
        for (int j = 0; j < 1 + it % 6; j++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; x[1000 + (s >> 8) % (n - 1000)] ^= (unsigned char)(1u << (s % 8)); }
        if (list(x, n, &L, err, sizeof err) == VG_OK) ok++; else bad++;
        recog(x, n);
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    return PTEST_DONE();
}
