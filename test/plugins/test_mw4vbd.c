/* test_mw4vbd.c - the MW4VBD plugin (src/plugins/mw4vbd.c): MechWarrior 4's resource files.
 *
 * Synthetic resource files built here as the games' are ("#VBD", version 4, the data's start, the count twice, the
 * directory of FILETIMEs, sizes, offsets, numbers and names, then the data): stored files listed as ranges, a compressed
 * one (stored size below its size) listed whole as "<path>.vbdz", an empty file; refused: counts that differ, a file
 * past the data, a file stored larger than it is, bytes between the directory and the data; random damage never
 * crashes it.
 *
 *   vgfs_ptest_mw4vbd                the synthetic tests
 *   vgfs_ptest_mw4vbd FILE…          real resource files: listed (version 1)
 *   vgfs_ptest_mw4vbd -2 FILE…       real resource files: decoded and made again bit for bit (version 2)
 *
 * Version 2: the same layout with files compressed by the game's LZW (mw4lzw.h, 60,000 bytes of text filling the
 * dictionary several times; noise, which LZW makes larger, is stored) and 3 bytes after each stream: every file decoded under its own path, made
 * again exactly; a stream with a damaged end kept RAW.
 */
#include "pxseg.h"
#include "mw4lzw.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct vf { const char *name; const unsigned char *d; size_t n; uint32_t us; } vf;   /* us: its size (n: stored) */

/* bad: 1 the second count one more, 2 the last file past the data, 3 a stored size above the size, 4 a byte of gap */
static ptest_buf make_vbd(const vf *f, int n, int bad)
{
    ptest_buf dir = { 0 }, data = { 0 }, b = { 0 };
    for (int i = 0; i < n; ++i) {
        w32(&dir, 0x6c68c6cb); w32(&dir, 0x01c268c6);
        w32(&dir, bad == 3 && i == 0 ? (uint32_t)f[i].n - 1 : f[i].us);
        w32(&dir, (uint32_t)f[i].n + (bad == 2 && i == n - 1 ? 5 : 0));
        w32(&dir, (uint32_t)data.n);
        w16(&dir, (unsigned)i);
        w8(&dir, (unsigned)strlen(f[i].name));
        ptest_buf_write(&dir, f[i].name, strlen(f[i].name));
        ptest_buf_write(&data, f[i].d, f[i].n);
    }
    if (bad == 4) w8(&dir, 0);
    ptest_buf_write(&b, "#VBD", 4);
    w32(&b, 4); w32(&b, 0x3f); w32(&b, 20 + (uint32_t)dir.n); w16(&b, (unsigned)n); w16(&b, (unsigned)n + (bad == 1));
    ptest_buf_write(&b, dir.p, dir.n);
    ptest_buf_write(&b, data.p, data.n);
    free(dir.p); free(data.p);
    return b;
}

/* version 2: files compressed with the game's LZW (and 3 bytes after each stream) decoded */
static void version2(void)
{
    P = vg_plugin_find("MW4VBD", 2);
    XMAGIC = "VGMW4VB2";
    CHECK(P != NULL && P->decode != NULL);
    if (!P) return;
    unsigned char text[60000], noise[3000], *z1 = malloc(70000), *z2 = malloc(5000);
    for (int i = 0; i < 60000; ++i) text[i] = (unsigned char)("missions\\factory\\factory.lights dropzone nav "[(i * 7 + i / 333) % 46]);
    uint64_t s = 99;
    for (int i = 0; i < 3000; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; noise[i] = (unsigned char)s; }
    /* (60,000 bytes of text fill the 4,096-entry dictionary several times: the clears) */
    size_t n1 = mw4lzw_encode(text, 60000, z1, 70000), n2 = mw4lzw_encode(noise, 3000, z2, 5000);
    CHECK(n1 < 30000 && n2 > 3000 && n2 < 5000);
    memcpy(z1 + n1, "\0--", 3); n1 += 3;
    memcpy(z2 + n2, "\0\0\0", 3); n2 += 3;
    unsigned char back[60000];
    size_t used;
    CHECK(mw4lzw_decode(z1, n1, back, 60000, &used) == 0 && used == n1 - 3 && memcmp(back, text, 60000) == 0);
    const vf files[4] = { { "resource\\missions\\factory.mw4", text, 25, 25 }, { "missions\\factory\\factory.lights", z1, n1, 60000 },
                          { "audio\\noise.bin", noise, 3000, 3000 }, { "missions\\factory\\empty.txt", text, 0, 0 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    ptest_buf x = make_vbd(files, 4, 0);
    CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    CHECK(round_trip("mw4vbd2", x.p, x.n, NULL, &cont, &rec, 150));
    CHECK(member_is(&l, &cont, "missions/factory/factory.lights", text, 60000));
    CHECK(member_is(&l, &cont, "audio/noise.bin", noise, 3000));
    CHECK(member_is(&l, &cont, "resource/missions/factory.mw4", text, 25));
    CHECK(find_member(&l, "missions/factory/factory.lights.vbdz") == NULL);
    xs_stats st = xrec_stats(&rec);
    CHECK(st.coded == 1 && st.stored == 2 && st.raw == 0);
    CHECK(rec.n < 400);
    xdamaged_records(x.p, x.n, &cont, &rec, NULL);
    fuzz(x.p, x.n, NULL, 100);
    free_listing(&l); free(cont.p); free(rec.p);
    /* a stream with its end code damaged: RAW, still made again */
    const uint32_t base = (uint32_t)x.p[12] | (uint32_t)x.p[13] << 8 | (uint32_t)x.p[14] << 16 | (uint32_t)x.p[15] << 24;
    x.p[base + 25 + n1 - 4] ^= 0x55;   /* (the stream's last byte: its end code) */
    CHECK(round_trip("mw4vbd2-damaged", x.p, x.n, NULL, &cont, &rec, 30));
    CHECK(xrec_stats(&rec).raw == 1);
    free(cont.p); free(rec.p); free(x.p); free(z1); free(z2);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "-2")) { P = vg_plugin_find("MW4VBD", 2); XMAGIC = "VGMW4VB2"; xreal_files(argc - 1, argv + 1); return PTEST_DONE(); }
    P = vg_plugin_find("MW4VBD", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    unsigned char a[300], w[5000], z[120];
    for (int i = 0; i < 300; ++i) a[i] = (unsigned char)("resource\\maps\\factory.mw4 "[i % 26]);
    for (int i = 0; i < 5000; ++i) w[i] = (unsigned char)(i * 7 + i / 300);
    for (int i = 0; i < 120; ++i) z[i] = (unsigned char)(0x47 ^ i);
    const vf files[4] = { { "resource\\missions\\factory.mw4", a, 25, 25 }, { "audio\\vox\\caution_man.wav", w, 5000, 5000 },
                          { "missions\\factory\\factory.lights", z, 120, 33042 }, { "missions\\factory\\empty.txt", a, 0, 0 } };
    listing l;
    char err[256];
    {
        ptest_buf x = make_vbd(files, 4, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *m0 = find_member(&l, "resource/missions/factory.mw4"), *m1 = find_member(&l, "audio/vox/caution_man.wav"),
                      *m2 = find_member(&l, "missions/factory/factory.lights.vbdz"), *m3 = find_member(&l, "missions/factory/empty.txt");
        CHECK(m0 && m0->size == 25 && memcmp(x.p + m0->at, a, 25) == 0);
        CHECK(m1 && m1->size == 5000 && memcmp(x.p + m1->at, w, 5000) == 0);
        CHECK(m2 && m2->size == 120 && memcmp(x.p + m2->at, z, 120) == 0);
        CHECK(m3 && m3->size == 0);
        CHECK(find_member(&l, "missions/factory/factory.lights") == NULL);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        free(x.p);
    }
    for (int bad = 1; bad <= 4; ++bad) {
        static const char *why[5] = { "", "does not add up", "outside the data", "larger than it is", "between the directory" };
        ptest_buf x = make_vbd(files, 4, bad);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        free_listing(&l); free(x.p);
    }
    version2();
    return PTEST_DONE();
}
