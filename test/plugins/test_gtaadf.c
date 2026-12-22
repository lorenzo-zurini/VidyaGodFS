/* test_gtaadf.c - the GTAADF plugin (src/plugins/gtaadf.c): Vice City's .adf radio stations, MP3 files XORed with 0x22.
 * Synthetic files: MPEG 1 and MPEG 2 layer III frames masked (with and without an ID3v2 tag), one frame to the end, more
 * than one 1 MiB piece; the member is the MP3; the record is its 16-byte trailer. Refused: a plain MP3, a masked frame
 * whose next header is not one (or another sample rate), layer II, a bitrate index of 15, random bytes, a short file;
 * damaged files and records. Then real files given on the command line. */
#include "ppc.h"

/* n frames of MPEG version ver (3: MPEG 1, 2: MPEG 2), layer III, bitrate index br, 44.1 / 22.05 kHz, no padding;
 * payload random; tag: an ID3v2 tag of 300 bytes first */
static ptest_buf mp3(int n, int ver, int br, int tag)
{
    static const uint16_t R1[15] = { 0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320 };
    static const uint16_t R2[15] = { 0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160 };
    ptest_buf o = { 0 };
    if (tag) {
        wbytes(&o, "ID3\x03\x00\x00", 6);
        w8(&o, 0); w8(&o, 0); w8(&o, 2); w8(&o, 300 - 256);   /* syncsafe 300 */
        for (int i = 0; i < 300; ++i) w8(&o, (unsigned char)rnd());
    }
    uint32_t len = ver == 3 ? 144000u * R1[br] / 44100 : 72000u * R2[br] / 22050;
    for (int f = 0; f < n; ++f) {
        w8(&o, 0xFF);
        w8(&o, (unsigned)(0xE0 | ver << 3 | 1 << 1 | 1));
        w8(&o, (unsigned)(br << 4));
        w8(&o, 0x44);
        for (uint32_t i = 4; i < len; ++i) w8(&o, (unsigned char)rnd());
    }
    return o;
}

static ptest_buf masked(const ptest_buf *m)
{
    ptest_buf o = { 0 };
    wbytes(&o, m->p, m->n);
    for (size_t i = 0; i < o.n; ++i) o.p[i] ^= 0x22;
    return o;
}

static int recognised(const ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    return P->recognise(&r);
}

static void one(const char *label, ptest_buf m)
{
    ptest_buf a = masked(&m), c, rec;
    CHECK(recognised(&a));
    listing l;
    char err[256], stats[256] = "";
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 1);
    CHECK(round_trip(label, a.p, a.n, &c, &rec, 40, stats) && strstr(stats, "unmasked"));
    check_member(&l, &c, "data", m.p, m.n);
    CHECK(rec.n == 16 && memcmp(rec.p, "VGGTADF1", 8) == 0);
    free_listing(&l);
    free(c.p); free(rec.p); free(a.p); free(m.p);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GTAADF", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_file(argv[i], NULL); return PTEST_DONE(); }
    fprintf(stderr, "GTAADF\n");
    one("mpeg1", mp3(40, 3, 9, 0));
    one("mpeg2", mp3(40, 2, 8, 0));
    one("id3", mp3(10, 3, 11, 1));
    one("one frame", mp3(1, 3, 9, 0));
    one("big", mp3(3000, 3, 14, 0));          /* past one 1 MiB piece */
    {
        ptest_buf m = mp3(30, 3, 9, 0), a = masked(&m);
        fuzz_archive("gtaadf", a.p, a.n, 60);
        fuzz_record("gtaadf", a.p, a.n, 120);
        {   /* a record whose size is not its content's: refused */
            ptest_buf c, rec;
            char err[256];
            CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_OK && rec.n == 16);
            rec.p[8] ^= 1;
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
            CHECK(do_size(&cr, &rr, err) == UINT64_MAX && do_open(&cr, &rr, err) == NULL);
            free(c.p); free(rec.p);
        }
        CHECK(!recognised(&m));                 /* a plain MP3 */
        ptest_buf b = masked(&m);
        b.p[417 + 1] ^= 0x10;                   /* the second frame's header: another version */
        CHECK(!recognised(&b));
        free(b.p);
        b = masked(&m);
        b.p[417 + 2] ^= 0x04;                   /* the second frame's sample rate */
        CHECK(!recognised(&b));
        free(b.p);
        b = masked(&m);
        b.p[1] ^= 0x06;                         /* layer I */
        CHECK(!recognised(&b));
        free(b.p);
        b = masked(&m);
        b.p[2] = (unsigned char)(0xF0 ^ 0x22);  /* bitrate index 15 */
        CHECK(!recognised(&b));
        free(b.p);
        b = masked(&m);
        b.n = 6;
        CHECK(!recognised(&b));
        free(b.p);
        for (size_t i = 0; i < a.n; ++i) a.p[i] = (unsigned char)rnd();
        CHECK(!recognised(&a));
        free(a.p); free(m.p);
    }
    return PTEST_DONE();
}
