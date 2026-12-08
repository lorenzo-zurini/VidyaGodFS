/* test_razip.c - the RAZIP plugin (Reflexive Arcade's zips: a PKZIP archive whose end record is signed "RE"): archives
 * made here (stored and deflated members, a folder, a comment) list as ZIP 2 lists the same archive signed "PK" and are
 * made again bit for bit (whole, in pieces, at random places); the record is ZIP 2's plus a 37-byte trailer; a true
 * PKZIP archive (even one whose comment is an "RE" end record) and a file merely ending "RE" 05 06 are not this format's; a record whose patch does not match its
 * bytes is refused; damaged archives and records are refused or read without a crash.
 *
 * Extra arguments are real Reflexive zips (Arcade.dat) to round-trip too (read only).
 */
#include "psimple.h"

#include <zlib.h>

static const vg_plugin *P, *Z;

typedef struct zm { const char *name; const unsigned char *d; size_t n; int deflate; } zm;

static void u16le(ptest_buf *b, unsigned v) { b_u16(b, v); }

/* a PKZIP archive of members m[0, k) and a comment; sig: the end record's first two bytes */
static unsigned char *make_zip(const zm *m, int k, const char *comment, const char *sig, size_t *n)
{
    ptest_buf b = { 0 }, cd = { 0 };
    for (int i = 0; i < k; ++i) {
        const uint32_t crc = (uint32_t)crc32(0, m[i].d, (uInt)m[i].n), at = (uint32_t)b.n;
        unsigned char *z = NULL;
        size_t zn = m[i].n;
        if (m[i].deflate) {
            z_stream s;
            memset(&s, 0, sizeof s);
            deflateInit2(&s, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY);
            zn = deflateBound(&s, (uLong)m[i].n);
            z = malloc(zn);
            s.next_in = (Bytef *)m[i].d; s.avail_in = (uInt)m[i].n; s.next_out = z; s.avail_out = (uInt)zn;
            deflate(&s, Z_FINISH);
            zn = s.total_out;
            deflateEnd(&s);
        }
        const size_t nl = strlen(m[i].name);
        b_u32(&b, 0x04034b50); u16le(&b, 20); u16le(&b, 0); u16le(&b, m[i].deflate ? 8 : 0); u16le(&b, 0x608A); u16le(&b, 0x3385);
        b_u32(&b, crc); b_u32(&b, (uint32_t)zn); b_u32(&b, (uint32_t)m[i].n); u16le(&b, (unsigned)nl); u16le(&b, 0);
        b_put(&b, m[i].name, nl);
        b_put(&b, z ? z : m[i].d, zn);
        b_u32(&cd, 0x02014b50); u16le(&cd, 42); u16le(&cd, 20); u16le(&cd, 0); u16le(&cd, m[i].deflate ? 8 : 0); u16le(&cd, 0x608A); u16le(&cd, 0x3385);
        b_u32(&cd, crc); b_u32(&cd, (uint32_t)zn); b_u32(&cd, (uint32_t)m[i].n); u16le(&cd, (unsigned)nl); u16le(&cd, 0); u16le(&cd, 0);
        u16le(&cd, 0); u16le(&cd, 0); b_u32(&cd, 0); b_u32(&cd, at);
        b_put(&cd, m[i].name, nl);
        free(z);
    }
    const uint32_t cd_at = (uint32_t)b.n;
    b_put(&b, cd.p, cd.n);
    b_u8(&b, (unsigned char)sig[0]); b_u8(&b, (unsigned char)sig[1]); b_u8(&b, 5); b_u8(&b, 6);
    u16le(&b, 0); u16le(&b, 0); u16le(&b, (unsigned)k); u16le(&b, (unsigned)k); b_u32(&b, (uint32_t)cd.n); b_u32(&b, cd_at);
    u16le(&b, (unsigned)strlen(comment)); b_put(&b, comment, strlen(comment));
    free(cd.p);
    *n = b.n;
    return b.p;
}

static void case_archive(void)
{
    unsigned char *t = ps_bytes(40000, 0), *r = ps_bytes(3000, 1);
    const zm m[] = { { "Cache/Resources/!None.Frame", t, 46, 0 }, { "Cache/Resources/Editor UI/File Icon.Frame", t + 100, 30000, 1 },
                     { "Cache/", t, 0, 0 }, { "Noise.bin", r, 3000, 0 }, { "Big.txt", t, 40000, 1 } };
    size_t n, pn;
    unsigned char *a = make_zip(m, 5, "reflexive", "RE", &n), *pk = make_zip(m, 5, "reflexive", "PK", &pn);
    CHECK(n == pn && memcmp(a + n - 22 - 9, "RE\x05\x06", 4) == 0);
    CHECK(ps_recognise(P, a, n) == 1 && ps_recognise(Z, a, n) == 0);
    CHECK(ps_recognise(P, pk, pn) == 0 && ps_recognise(Z, pk, pn) == 1);
    listing L, LZ;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    CHECK(ps_list(Z, pk, pn, &LZ, err) == VG_OK);
    CHECK(L.n == LZ.n && L.n == 7);   /* four files and three folders (one named) */
    for (size_t i = 0; i < L.n && i < LZ.n; ++i)
        CHECK(strcmp(L.m[i].path, LZ.m[i].path) == 0 && L.m[i].size == LZ.m[i].size && L.m[i].at == LZ.m[i].at && L.m[i].where == LZ.m[i].where);
    ptest_buf c, rec, cz, rz;
    CHECK(ps_round_trip(P, "razip", a, n, &c, &rec, 200));
    CHECK(ps_decode(Z, pk, pn, &cz, &rz, err) == VG_OK);
    CHECK(c.n == cz.n && memcmp(c.p, cz.p, c.n) == 0);
    CHECK(rec.n == rz.n + 25 + 12 && memcmp(rec.p, rz.p, rz.n) == 0);
    const lmember *big = ps_find(&L, "Big.txt");
    CHECK(big && big->where == VG_IN_CONTENT && memcmp(c.p + big->at, t, 40000) == 0);
    ps_hostile_record(P, &c, &rec, n, rec.n, 300);
    ps_hostile_container(P, a, n, n, 300);
    /* the patch's bytes must be where the encoder makes them: a record naming another place is refused */
    {
        unsigned char *x = malloc(rec.n);
        memcpy(x, rec.p, rec.n);
        x[rec.n - 12 - 25] ^= 4;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, x, rec.n);
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL);
        if (e) P->encoder_close(e);
        free(x);
    }
    /* a true PKZIP archive whose comment is its own end record signed "RE" (both kinds end the file) stays ZIP's */
    {
        unsigned char rec[22];
        memcpy(rec, pk + pn - 22 - 9, 22);
        rec[0] = 'R'; rec[1] = 'E';
        rec[20] = rec[21] = 0;
        unsigned char *x = malloc(pn + 22);
        memcpy(x, pk, pn - 9);
        x[pn - 9 - 2] = 22; x[pn - 9 - 1] = 0;        /* the real record's comment: the fake record */
        memcpy(x + pn - 9, rec, 22);
        CHECK(ps_recognise(Z, x, pn - 9 + 22) == 1);
        CHECK(ps_recognise(P, x, pn - 9 + 22) == 0);
        free(x);
    }
    /* a file that merely ends in an "RE" record is not a zip */
    {
        unsigned char junk[64];
        memset(junk, 0x33, sizeof junk);
        memcpy(junk + 42, "RE\x05\x06", 4);
        memset(junk + 46, 0, 18);
        CHECK(ps_recognise(P, junk, sizeof junk) == 0);
    }
    ps_free_listing(&L);
    ps_free_listing(&LZ);
    free(c.p); free(rec.p); free(cz.p); free(rz.p);
    free(a); free(pk); free(t); free(r);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 50));
    fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", path, n, L.n, c.n, r.n);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RAZIP", 1);
    Z = vg_plugin_find("ZIP", 2);
    CHECK(P && Z);
    if (!P || !Z) return PTEST_DONE();
    fprintf(stderr, "Reflexive Arcade zips\n");
    case_archive();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
