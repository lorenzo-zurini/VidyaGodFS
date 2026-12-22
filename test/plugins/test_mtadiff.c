/* test_mtadiff.c - the MTADIFF plugin (Multi Theft Auto's gta_sa_diff.dat: a RAR archive XORed with GTA San Andreas's
 * audio/CONFIG/PakFiles.dat, repeating every 468 bytes): archives made here, RAR 5 and RAR 4 signatures, of sizes around
 * the key's length, decode to the archive ("archive.rar") and are made again bit for bit (whole, in pieces, at random
 * places); the key it builds is PakFiles.dat byte for byte (known answers at its records' names, the 0xCD fill and the
 * zeros); the encoder takes its key from the record alone (a record with another key makes that key's container); a
 * plain RAR, other bytes and a short file are not recognised; damaged records are refused and damaged files never crash.
 *
 * Extra arguments are real files: each must decode to a RAR archive and be made again bit for bit; when its decoded
 * archive's SHA-256 is the one MTA 1.6's loader checks (e24d0543...), that is said.
 */
#include "psimple.h"
#include "sha256.h"

static const vg_plugin *P;

/* PakFiles.dat as GTA San Andreas ships it, written out here apart from the plugin */
static void pakfiles(unsigned char k[468])
{
    static const char *const N[9] = { "FEET", "GENRL", "PAIN_A", "SCRIPT", "SPC_EA", "SPC_FA", "SPC_GA", "SPC_NA", "SPC_PA" };
    memset(k, 0, 468);
    for (int i = 0; i < 9; ++i) {
        size_t n = strlen(N[i]);
        memcpy(k + 52 * i, N[i], n);
        for (size_t j = n + 1; j < 12; ++j) k[52 * i + j] = 0xCD;
    }
}

static unsigned char *hide(const unsigned char *a, size_t n, const unsigned char *k, size_t kn)
{
    unsigned char *x = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i) x[i] = a[i] ^ k[i % kn];
    return x;
}

static void case_made(void)
{
    unsigned char K[468];
    pakfiles(K);
    /* known answers: the file's bytes, every one but these zeros */
    CHECK(K[0] == 'F' && K[3] == 'T' && K[4] == 0 && K[5] == 0xCD && K[11] == 0xCD && K[12] == 0 && K[51] == 0);
    CHECK(K[52] == 'G' && K[57] == 0 && K[58] == 0xCD && K[63] == 0xCD && K[64] == 0);
    CHECK(K[416] == 'S' && K[421] == 'A' && K[422] == 0 && K[423] == 0xCD && K[427] == 0xCD && K[428] == 0 && K[467] == 0);
    static const size_t sizes[] = { 8, 9, 467, 468, 469, 936, 1000, 70001, 200003 };
    for (size_t s = 0; s < sizeof sizes / sizeof sizes[0]; ++s) {
        size_t n = sizes[s];
        unsigned char *a = ps_bytes(n, (int)(s % 3));
        memcpy(a, s % 2 ? "Rar!\x1a\x07\x01\x00" : "Rar!\x1a\x07\x00\x7f", 8);
        unsigned char *x = hide(a, n, K, 468);
        CHECK(ps_recognise(P, x, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, x, n, &L, err) == VG_OK && L.n == 1 && L.m[0].size == n && L.m[0].where == VG_IN_CONTENT && !strcmp(L.m[0].path, "archive.rar"));
        ps_free_listing(&L);
        ptest_buf c, r;
        char label[64];
        snprintf(label, sizeof label, "%zu bytes", n);
        if (ps_round_trip(P, label, x, n, &c, &r, 60)) {
            CHECK(c.n == n && memcmp(c.p, a, n) == 0);
            CHECK(r.n == 12 + 468 && memcmp(r.p, "VGMTAD1", 8) == 0 && memcmp(r.p + 12, K, 468) == 0);
            if (s == 6) {
                /* the encoder reads the key from the record: another key makes another container */
                ptest_buf r2 = { 0 };
                b_put(&r2, "VGMTAD1\0", 8);
                b_u32(&r2, 3);
                b_put(&r2, "abc", 3);
                ptest_mem cm, rm;
                vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r2.p, r2.n);
                void *e = P->encoder_open(&cr, &rr, err, sizeof err);
                CHECK(e != NULL);
                if (e) {
                    unsigned char *o = malloc(n);
                    CHECK(P->encode(e, 0, o, n, err, sizeof err) == VG_OK);
                    unsigned char *want = hide(a, n, (const unsigned char *)"abc", 3);
                    CHECK(memcmp(o, want, n) == 0);
                    CHECK(P->encode(e, 5, o, 7, err, sizeof err) == VG_OK && memcmp(o, want + 5, 7) == 0);
                    free(want);
                    free(o);
                    P->encoder_close(e);
                }
                /* damaged records: another magic, a key of 0 bytes, a length that is not the record's */
                r2.p[0] = 'X';
                CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
                r2.p[0] = 'V';
                p32(r2.p + 8, 0);
                CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
                p32(r2.p + 8, 4);
                CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX && P->encoder_open(&cr, &rr, err, sizeof err) == NULL);
                p32(r2.p + 8, 2);
                CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
                free(r2.p);
                ps_hostile_record(P, &c, &r, n, r.n, 300);
                ps_hostile_container(P, x, n, 16, 300);
            }
            free(c.p);
            free(r.p);
        }
        /* not recognised: the archive as it is, the XOR one byte off, another eighth byte for RAR 5 */
        CHECK(ps_recognise(P, a, n) == 0);
        unsigned char *y = hide(a, n, K + 1, 467);
        CHECK(ps_recognise(P, y, n) == 0);
        free(y);
        if (s % 2) {
            x[7] ^= 1;
            CHECK(ps_recognise(P, x, n) == 0);
            CHECK(ps_list(P, x, n, &L, err) == VG_ERR);
            ps_free_listing(&L);
            ptest_buf c2, r2;
            CHECK(ps_decode(P, x, n, &c2, &r2, err) == VG_ERR);
            free(c2.p);
            free(r2.p);
        }
        free(x);
        free(a);
    }
    unsigned char seven[7] = { 0 };
    for (int i = 0; i < 7; ++i) seven[i] = (unsigned char)("Rar!\x1a\x07\x01"[i] ^ K[i]);
    CHECK(ps_recognise(P, seven, 7) == 0);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    CHECK(ps_recognise(P, a, n) == 1);
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 200)) {
        unsigned char d[32];
        vg_sha256_of(c.p, c.n, d);
        static const unsigned char MTA16[8] = { 0xe2, 0x4d, 0x05, 0x43, 0x35, 0xef, 0x80, 0xd2 };
        CHECK(c.n >= 8 && memcmp(c.p, "Rar!\x1a\x07", 6) == 0);
        fprintf(stderr, "  %s: %zu bytes, record %zu, the archive%s MTA 1.6's\n", path, n, r.n, memcmp(d, MTA16, 8) ? " is not" : " is");
        free(c.p);
        free(r.p);
    }
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MTADIFF", 1);
    CHECK(P && !P->nsides && P->decode && P->list);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "MTADIFF: files made here\n");
    case_made();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
