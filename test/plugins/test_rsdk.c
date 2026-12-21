/* test_rsdk.c - the RSDK3 plugin (src/plugins/rsdk.c): the Retro Engine v3's data file.
 *
 * Synthetic data files built here as the engine lays them out (the header with obfuscated folder names, then per file
 * its obfuscated name, its size and its bytes obfuscated by the key schedule): every file a member under its folder,
 * deobfuscated, made again bit for bit with a record of only the headers; the key schedule against bytes taken from
 * Sonic CD's Data.rsdk (its 1Up.wav and R1B.ogg begin "RIFF" and "OggS"); an empty folder at the end; refused: a
 * folder table that does not add up, a file past the end, a folder starting inside a file; random damage and damaged
 * records never crash.
 *
 *   vgfs_ptest_rsdk                the synthetic tests
 *   vgfs_ptest_rsdk FILE…          real data files: listed, decoded and made again bit for bit
 */
#include "pxseg.h"

void rsdk3_deobfuscate(const unsigned char *src, uint64_t n, unsigned char *dst);
void rsdk3_obfuscate(const unsigned char *src, uint64_t n, unsigned char *dst);

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct rf { int folder; const char *name; const unsigned char *d; size_t n; } rf;

/* folders[nf]; files in folder order. bad: 1 the header size one too many, 2 the last file's size one too many,
 * 3 the second folder starting one byte later */
static ptest_buf make_rsdk(const char **folders, int nf, const rf *f, int n, int bad)
{
    /* folder starts: the bytes of the folders' files before them */
    uint32_t start[8] = { 0 };
    for (int k = 1; k <= nf; ++k) {
        start[k] = start[k - 1];
        for (int i = 0; i < n; ++i) if (f[i].folder == k - 1) start[k] += 5 + (uint32_t)strlen(f[i].name) + (uint32_t)f[i].n;
    }
    uint32_t hs = 6;
    for (int k = 0; k < nf; ++k) hs += 5 + (uint32_t)strlen(folders[k]);
    ptest_buf b = { 0 };
    w32(&b, hs + (bad == 1));
    w16(&b, (unsigned)nf);
    for (int k = 0; k < nf; ++k) {
        const unsigned l = (unsigned)strlen(folders[k]);
        w8(&b, l);
        for (unsigned j = 0; j < l; ++j) w8(&b, (unsigned char)folders[k][j] ^ (0xFF - l));
        w32(&b, start[k] + (bad == 3 && k == 1));
    }
    for (int i = 0; i < n; ++i) {
        const unsigned l = (unsigned)strlen(f[i].name);
        w8(&b, l);
        for (unsigned j = 0; j < l; ++j) w8(&b, (unsigned char)f[i].name[j] ^ 0xFF);
        w32(&b, (uint32_t)f[i].n + (bad == 2 && i == n - 1));
        unsigned char *o = malloc(f[i].n ? f[i].n : 1);
        rsdk3_obfuscate(f[i].d, f[i].n, o);
        ptest_buf_write(&b, o, f[i].n);
        free(o);
    }
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "sonic tails amy metal palmtree panic collision chaos tidal tempest quartz quadrant ";
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)words[(i * 7 + (size_t)seed + i / 61) % (sizeof words - 1)];
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RSDK3", 1);
    XMAGIC = "VGRSDK31";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }

    /* the key schedule against Sonic CD's own bytes: 1Up.wav (18,483 bytes) begins with these 22 obfuscated bytes (its
     * RIFF header, past the schedule's first counter step at byte 18), R1B.ogg (844,331 bytes) with these 14 ("OggS") */
    {
        static const unsigned char wav[22] = { 0x59, 0x5c, 0x55, 0x1e, 0x26, 0x12, 0x14, 0x03, 0x59, 0x6c, 0x8f, 0x3b,
                                               0x15, 0xb5, 0xd0, 0x18, 0x4b, 0x3c, 0x25, 0x2b, 0x28, 0x29 };
        unsigned char want[22] = "RIFF";
        const uint32_t sz = 18483 - 8;
        memcpy(want + 4, &sz, 4);
        memcpy(want + 8, "WAVEfmt ", 8);
        memcpy(want + 16, "\x10\0\0\0\x01\0", 6);
        /* (the schedule starts from the file's size: deobfuscate a file of 1Up.wav's size whose first bytes are its) */
        unsigned char *big = calloc(18483, 1), *dec = malloc(18483);
        memcpy(big, wav, 22);
        rsdk3_deobfuscate(big, 18483, dec);
        CHECK(memcmp(dec, want, 22) == 0);
        unsigned char *again = malloc(18483);
        rsdk3_obfuscate(dec, 18483, again);
        CHECK(memcmp(again, big, 18483) == 0);
        free(big); free(dec); free(again);
        static const unsigned char ogg[14] = { 0x45, 0x6d, 0x6b, 0x18, 0x02, 0x52, 0x04, 0x0a, 0x1c, 0x06, 0xf9, 0x6e, 0x6c, 0x7c };
        big = calloc(844331, 1); dec = malloc(844331);
        memcpy(big, ogg, 14);
        rsdk3_deobfuscate(big, 844331, dec);
        CHECK(memcmp(dec, "OggS\0\x02\0\0\0\0\0\0\0\0", 14) == 0);
        free(big); free(dec);
    }
    /* a long file round-trips through every branch of the schedule (both counter steps, many times) */
    {
        size_t n = 300000;
        unsigned char *a = sample(n, 3), *o = malloc(n), *b = malloc(n);
        rsdk3_obfuscate(a, n, o);
        rsdk3_deobfuscate(o, n, b);
        CHECK(memcmp(a, b, n) == 0);
        size_t same = 0;
        for (size_t i = 0; i < n; ++i) same += o[i] == a[i];
        CHECK(same < n / 50);
        free(a); free(o); free(b);
    }

    unsigned char *a = sample(30000, 1), *b = sample(5000, 2), *c0 = sample(70001, 5);
    const char *folders[3] = { "Data/Game/", "Data/Music/", "Data/Empty/" };
    const rf files[4] = { { 0, "GameConfig.bin", a, 30000 }, { 0, "Credits.txt", b, 5000 }, { 1, "R1B.ogg", c0, 70001 },
                          { 1, "Zero.bin", a, 0 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_rsdk(folders, 3, files, 4, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("rsdk", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "Data/Game/GameConfig.bin", a, 30000));
        CHECK(member_is(&l, &cont, "Data/Game/Credits.txt", b, 5000));
        CHECK(member_is(&l, &cont, "Data/Music/R1B.ogg", c0, 70001));
        CHECK(member_is(&l, &cont, "Data/Music/Zero.bin", a, 0));
        CHECK(cont.n == 105001);
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 3 && st.raw == 0 && st.stored == 0);
        CHECK(rec.n < 200);
        xdamaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    /* refused: the header's size, a file past the end, a folder inside a file */
    for (int bad = 1; bad <= 3; ++bad) {
        ptest_buf x = make_rsdk(folders, 3, files, 4, bad);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        CHECK(bad != 2 || strstr(err, "past the end"));
        CHECK(bad != 3 || strstr(err, "inside a file"));
        free_listing(&l); free(x.p);
    }
    /* not ours: a zip's first bytes */
    {
        static const unsigned char zip[32] = "PK\3\4";
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, zip, sizeof zip);
        CHECK(!P->recognise(&rr));
    }
    free(a); free(b); free(c0);
    return PTEST_DONE();
}
