/* test_rsdk4.c - the RSDK4 plugin (src/plugins/rsdk.c): the Retro Engine v4's data file ("RSDKvB").
 *
 * Synthetic data files built here as the engine lays them out (the head, the table of path MD5s with their words' bytes
 * reversed, offsets and sizes with the encrypted bit, then the files, encrypted by the size-derived keys): every file a
 * member, decrypted, made again bit for bit with a record of only the head; the names found again from the strings in
 * other files (a stage's files from its folder's name, a sprite sheet from its path), a file no string names under
 * "unnamed/" with the extension its first bytes give; the key schedule against bytes taken from Sonic 1's data.rsdk (a
 * bitmap font's text and a PNG's head); refused: a table past the end, a file over another or over the table, a file
 * past the end; random damage and damaged records never crash.
 *
 *   vgfs_ptest_rsdk4               the synthetic tests
 *   vgfs_ptest_rsdk4 FILE…         real data files: listed, decoded and made again bit for bit
 */
#include "pxseg.h"
#include "md5.h"

void rsdk4_decrypt(const unsigned char *src, uint64_t n, unsigned char *dst);
void rsdk4_encrypt(const unsigned char *src, uint64_t n, unsigned char *dst);

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct rf { const char *path; const unsigned char *d; size_t n; int enc; } rf;

/* files laid out in the order given; the table lists them in reverse. bad: 1 the count one too many (the table past
 * the end), 2 the second file's offset 3 bytes early (over the first), 3 the last file's size one too many, 4 the first
 * file's offset inside the table */
static ptest_buf make_rsdk4(const rf *f, int n, int bad)
{
    const uint32_t head = 8 + 24u * (uint32_t)n;
    uint32_t at[8];
    uint32_t p = head;
    for (int i = 0; i < n; ++i) { at[i] = p; p += (uint32_t)f[i].n; }
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "RSDKvB", 6);
    w16(&b, (unsigned)n + (bad == 1 ? 2000 : 0));
    for (int i = n - 1; i >= 0; --i) {
        char low[256];
        size_t l = strlen(f[i].path);
        for (size_t j = 0; j < l; ++j) low[j] = (char)(f[i].path[j] >= 'A' && f[i].path[j] <= 'Z' ? f[i].path[j] + 32 : f[i].path[j]);
        unsigned char d[16];
        vg_md5_of(low, l, d);
        for (int k = 0; k < 16; k += 4) { w8(&b, d[k + 3]); w8(&b, d[k + 2]); w8(&b, d[k + 1]); w8(&b, d[k]); }
        w32(&b, at[i] - (bad == 2 && i == 1 ? 3 : 0) - (bad == 4 && i == 0 ? 10 : 0));
        w32(&b, ((uint32_t)f[i].n + (bad == 3 && i == n - 1)) | (f[i].enc ? 0x80000000u : 0));
    }
    for (int i = 0; i < n; ++i) {
        unsigned char *o = malloc(f[i].n ? f[i].n : 1);
        if (f[i].enc) rsdk4_encrypt(f[i].d, f[i].n, o);
        else memcpy(o, f[i].d, f[i].n);
        ptest_buf_write(&b, o, f[i].n);
        free(o);
    }
    return b;
}

static unsigned char *sample(size_t n, int seed, const char *head)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b";
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)(words[(i * 7 + (size_t)seed + i / 61) % (sizeof words - 1)] * 13 + i / 300);
    if (head) memcpy(d, head, strlen(head) < n ? strlen(head) : n);
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("RSDK4", 1);
    XMAGIC = "VGRSDK41";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }

    /* the key schedule against Sonic 1's own bytes: a bitmap font's text (12,683 bytes, encrypted) begins with these 96
     * bytes; they read as its "info face=" line only when the schedule's steps (bytes 4, 16, 17, 30, … on) are right */
    {
        static const unsigned char fnt[96] = {
            0x6b, 0x6a, 0x60, 0xd9, 0x88, 0x09, 0x74, 0x60, 0x6d, 0xd0, 0xb4, 0x3f, 0xd4, 0x94, 0xcd, 0x1f, 0x96, 0x3b, 0xe3, 0x88,
            0xe4, 0xa2, 0x70, 0xfc, 0xcd, 0x24, 0x0a, 0x5d, 0x6e, 0x9d, 0xa9, 0xf3, 0xb7, 0xb9, 0x9b, 0x67, 0xf0, 0xa5, 0xab, 0x68,
            0x55, 0xe9, 0x00, 0x2a, 0xa6, 0x7e, 0xe0, 0x90, 0xf9, 0xb1, 0x72, 0xcf, 0xce, 0xa7, 0x5d, 0x9f, 0x0c, 0x6f, 0xa0, 0xa8,
            0xe0, 0xa6, 0xc0, 0x31, 0xd3, 0x26, 0x18, 0x0a, 0xc3, 0xde, 0x86, 0x9a, 0xf1, 0x79, 0xa2, 0xfb, 0x61, 0xd4, 0x34, 0x5d,
            0xf2, 0x30, 0x12, 0x84, 0xf0, 0xe2, 0xea, 0xf4, 0xc3, 0x2e, 0xe8, 0x68, 0x27, 0x14, 0xcc, 0x70 };
        const size_t n = 12683;
        unsigned char *big = calloc(n, 1), *dec = malloc(n), *again = malloc(n);
        memcpy(big, fnt, sizeof fnt);
        rsdk4_decrypt(big, n, dec);
        static const char want[] = "info face=\"Intro\" size=128 bold=0 italic=0 charset=\"\" unicode=0 stretchH=100 smo";
        CHECK(memcmp(dec, want, sizeof want - 1) == 0);
        rsdk4_encrypt(dec, n, again);
        CHECK(memcmp(again, big, n) == 0);
        free(big); free(dec); free(again);
        /* a PNG of 11,014 bytes: its signature and IHDR head */
        static const unsigned char png[16] = { 0xc0, 0x44, 0x5e, 0x3f, 0x31, 0xff, 0x30, 0x7c, 0x5f, 0x4a, 0x7e, 0x09, 0x76, 0x75, 0xc8, 0x3d };
        big = calloc(11014, 1); dec = malloc(11014);
        memcpy(big, png, 16);
        rsdk4_decrypt(big, 11014, dec);
        CHECK(memcmp(dec, "\x89PNG\r\n\x1a\n\0\0\0\rIHDR", 16) == 0);
        free(big); free(dec);
    }
    /* a long file round-trips through every branch of the schedule */
    {
        size_t n = 300001;
        unsigned char *a = sample(n, 3, NULL), *o = malloc(n), *b = malloc(n);
        rsdk4_encrypt(a, n, o);
        rsdk4_decrypt(o, n, b);
        CHECK(memcmp(a, b, n) == 0);
        size_t same = 0;
        for (size_t i = 0; i < n; ++i) same += o[i] == a[i];
        CHECK(same < n / 50);
        free(a); free(o); free(b);
    }

    /* GameConfig.bin names a stage folder and a sprite sheet; an Ogg no string names; a plain (unencrypted) file */
    static const char gc_text[] = "\x07Game\x00Zone01\x00Players/Sonic1.gif\x01\x0bStage Setup\x00";
    unsigned char *gc = sample(3000, 1, NULL);
    memcpy(gc + 100, gc_text, sizeof gc_text);
    unsigned char *act = sample(5000, 2, NULL), *gif = sample(7000, 4, "GIF89a"), *ogg = sample(9001, 5, "OggS"),
                  *plain = sample(1234, 6, NULL);
    const rf files[5] = { { "Data/Game/GameConfig.bin", gc, 3000, 1 }, { "Data/Stages/Zone01/Act1.bin", act, 5000, 1 },
                          { "Data/Sprites/Players/Sonic1.gif", gif, 7000, 1 }, { "Data/Music/Unknown.ogg", ogg, 9001, 1 },
                          { "Data/Stages/Zone01/StageConfig.bin", plain, 1234, 0 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_rsdk4(files, 5, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("rsdk4", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "Data/Game/GameConfig.bin", gc, 3000));
        CHECK(member_is(&l, &cont, "Data/Stages/Zone01/Act1.bin", act, 5000));
        CHECK(member_is(&l, &cont, "Data/Sprites/Players/Sonic1.gif", gif, 7000));
        CHECK(member_is(&l, &cont, "Data/Stages/Zone01/StageConfig.bin", plain, 1234));
        /* md5("data/music/unknown.ogg") */
        {
            unsigned char d[16];
            vg_md5_of("data/music/unknown.ogg", 22, d);
            char path[64];
            int k = snprintf(path, sizeof path, "unnamed/");
            for (int j = 0; j < 16; ++j) k += snprintf(path + k, sizeof path - (size_t)k, "%02x", d[j]);
            snprintf(path + k, sizeof path - (size_t)k, ".ogg");
            CHECK(member_is(&l, &cont, path, ogg, 9001));
        }
        CHECK(cont.n == 3000 + 5000 + 7000 + 9001 + 1234);
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 4 && st.stored == 1 && st.raw == 0);
        CHECK(rec.n < 8 + 24 * 5 + 120);
        xdamaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    /* without GameConfig.bin's strings, the stage files and the sprite sheet are unnamed too (the names come only from
     * the data file) */
    {
        ptest_buf x = make_rsdk4(files + 1, 4, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        size_t unnamed = 0, files_n = 0;
        for (size_t i = 0; i < l.n; ++i) if (l.m[i].kind == VG_FILE) { ++files_n; unnamed += strncmp(l.m[i].path, "unnamed/", 8) == 0; }
        CHECK(files_n == 4 && unnamed == 4);
        free_listing(&l); free(x.p);
    }
    /* refused: the table past the end, a file over another, a file past the end, a file over the table */
    for (int bad = 1; bad <= 4; ++bad) {
        ptest_buf x = make_rsdk4(files, 5, bad);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        CHECK(bad != 1 || strstr(err, "table runs past"));
        CHECK(bad != 3 || strstr(err, "past the end"));
        CHECK((bad != 2 && bad != 4) || strstr(err, "over the table or another"));
        free_listing(&l); free(x.p);
    }
    /* not ours: RSDK3's and a zip's first bytes, an empty data file is ours (no files) */
    {
        static const unsigned char zip[32] = "PK\3\4", v3[16] = "RSDKvA";
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, zip, sizeof zip);
        CHECK(!P->recognise(&rr));
        rr = ptest_reader(&m, v3, sizeof v3);
        CHECK(!P->recognise(&rr));
        ptest_buf x = make_rsdk4(files, 0, 0);
        CHECK(round_trip("rsdk4-empty", x.p, x.n, NULL, &cont, &rec, 100));
        free(cont.p); free(rec.p); free(x.p);
    }
    free(gc); free(act); free(gif); free(ogg); free(plain);
    return PTEST_DONE();
}
