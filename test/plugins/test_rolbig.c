/* test_rolbig.c - the ROLBIG plugin (src/plugins/rolbig.c): Rise of Nations: Rise of Legends .big.
 *
 * Archives built here as WAR-BUILDER writes them (the head, kind 0 with its two counts or kind 1 with its source, the
 * entries of UTF-16 paths, offsets, sizes, times, types and flags, each file's compressed size and zlib stream): every
 * file a member at its path (folders from '\', "." dropped), made again by the zlib family (levels 6 and 9), a stored
 * file (no zlib header, its compressed size its size), a stream cut short kept RAW and still made again; refused: a kind
 * not seen, two counts that differ, a file's data outside the archive, a file neither zlib nor stored; random damage and
 * damaged records never crash.
 *
 * Version 2 (a head with any number of sources: the eye candy cache): an archive with 21 sources and the same object
 * twice is refused by version 1 and listed by version 2; every archive above lists the same under both; refused by
 * version 2: counts that differ after the sources, no FF FF 00 after the sources' word, a source path too long, a head
 * cut short inside the sources.
 *
 *   vgfs_ptest_rolbig                the synthetic tests
 *   vgfs_ptest_rolbig FILE…          real archives: listed, decoded and made again bit for bit (version 2 when
 *                                    VGFS_ROLBIG_VERSION=2)
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; i++) w8(b, (v >> (8 * i)) & 255); }
static void wstr(ptest_buf *b, const char *s) { w32(b, (uint32_t)strlen(s)); for (; *s; ++s) { w8(b, (unsigned char)*s); w8(b, 0); } }

typedef struct rf { const char *path, *type; const unsigned char *d; size_t n; int level; } rf;   /* level -1: stored */

static int g_kind2, g_counts_differ, g_bad_off;
static int g_sources, g_src_marker_bad;   /* (version 2) kind 0 written with this many sources first (32 before them) */

/* the head and the entries, each file's data at base + the data before it */
static void write_dir(ptest_buf *d, const rf *f, int nf, int kind, const size_t *zn, size_t base)
{
    w32(d, 11); w8(d, 1); wstr(d, "WAR-BUILDER");
    if (kind == 0 && g_sources) {
        static const char *const src[] = { ".\\art\\terrain\\tilesets\\tilesets.xml", ".\\data\\underlays.xml", ".\\audio\\audio.xml" };
        w32(d, (uint32_t)g_sources); w32(d, 32); ptest_buf_write(d, g_src_marker_bad ? "\xff\xfe\x00" : "\xff\xff\x00", 3);
        for (int i = 0; i < g_sources; i++) { wstr(d, src[i % 3]); w32(d, 0x443b01b5u + (uint32_t)i); }
        w32(d, (uint32_t)nf); w32(d, (uint32_t)nf + (g_counts_differ ? 1 : 0));
    } else if (kind == 0) { w32(d, g_kind2 ? 2 : 0); w32(d, (uint32_t)nf); w32(d, (uint32_t)nf + (g_counts_differ ? 1 : 0)); }
    else { w32(d, 1); w32(d, 4); ptest_buf_write(d, "\xff\xff\x00", 3); wstr(d, ".\\data\\rules.xml"); w32(d, 0x461bab86); w32(d, 1); w32(d, 1); }
    ptest_buf_write(d, "\xff\xff\x00", 3);
    size_t o = base;
    for (int i = 0; i < nf; i++) {
        wstr(d, f[i].path);
        w32(d, 0); w32(d, 0);
        w32(d, g_bad_off && i == 1 ? 0x7fffff00u : (uint32_t)o);
        w32(d, (uint32_t)f[i].n); w32(d, 0); w32(d, kind ? 0xffffffffu : 0x44c1213au);
        wstr(d, f[i].type);
        w8(d, kind ? 4 : 0); w8(d, kind ? 1 : 0);
        o += 4 + zn[i];
    }
}

static ptest_buf make_big(const rf *f, int nf, int kind)
{
    ptest_buf b = { 0 }, probe = { 0 };
    unsigned char **z = calloc((size_t)nf + 1, sizeof *z);
    size_t *zn = calloc((size_t)nf + 1, sizeof *zn);
    for (int i = 0; i < nf; i++) {
        if (f[i].level < 0) { z[i] = malloc(f[i].n + 1); memcpy(z[i], f[i].d, f[i].n); zn[i] = f[i].n; continue; }
        uLongf cap = compressBound((uLong)f[i].n);
        z[i] = malloc(cap);
        compress2(z[i], &cap, f[i].d, (uLong)f[i].n, f[i].level);
        zn[i] = cap;
    }
    write_dir(&probe, f, nf, kind, zn, 0);
    write_dir(&b, f, nf, kind, zn, probe.n);
    for (int i = 0; i < nf; i++) { w32(&b, (uint32_t)zn[i]); ptest_buf_write(&b, z[i], zn[i]); free(z[i]); }
    free(probe.p); free(z); free(zn);
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "alin cuotl vinci miners warlord glider doomsayer timonium energy ";
    uint64_t s = 0x3333ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 5 + seed + i / 89) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("ROLBIG", 1);
    PMAGIC = "VGROLBG1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') {
        const char *v = getenv("VGFS_ROLBIG_VERSION");
        if (v && atoi(v) == 2) P = vg_plugin_find("ROLBIG", 2);
        real_files(argc, argv);
        return PTEST_DONE();
    }
    unsigned char *a = sample(40000, 1, 0), *b = sample(3000, 2, 1), *c0 = sample(150000, 3, 0), *s = sample(49, 4, 0);
    s[0] = 0x3c; s[1] = 0x3f;   /* "<?": no zlib header */
    const rf files[4] = { { ".\\data\\ammo.xml", "bxml", a, 40000, 6 }, { ".\\art\\buildings\\tower.xml", "", b, 3000, 9 },
                          { ".\\data\\strings.xml", "string_lookup", c0, 150000, 6 }, { ".\\data\\texture_cache.xml", "", s, 49, -1 } };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_big(files, 4, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("rolbig", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "data/ammo.xml", a, 40000));
        CHECK(member_is(&l, &cont, "art/buildings/tower.xml", b, 3000));
        CHECK(member_is(&l, &cont, "data/strings.xml", c0, 150000));
        CHECK(member_is(&l, &cont, "data/texture_cache.xml", s, 49));
        CHECK(find_member(&l, "art") && find_member(&l, "art/buildings") && find_member(&l, "data"));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 3 && st.stored == 1 && st.raw == 0);
        CHECK(rec.n < x.n - 190000);   /* (the head, entries and sizes: no stream's bytes) */
        fprintf(stderr, "  rolbig: %zu bytes, record %zu\n", x.n, rec.n);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p);
        /* a stream cut short (its zlib header kept, its last bytes zeros): RAW, still made again */
        {
            ptest_buf y = { 0 };
            ptest_buf_write(&y, x.p, x.n);
            memset(y.p + y.n - 49 - 4 - 20, 0, 12);   /* (inside the third file's stream, before the stored one) */
            CHECK(round_trip("rolbig-damaged", y.p, y.n, NULL, &cont, &rec, 50));
            CHECK(rec_stats(&rec).raw >= 1);
            free(cont.p); free(rec.p); free(y.p);
        }
        /* a file neither zlib nor stored: its stored size not its size */
        {
            rf f2[1] = { { ".\\a.xml", "", s, 49, -1 } };
            ptest_buf y = make_big(f2, 1, 0);
            const size_t ent = y.n - 4 - 49 - 2 - 4 - 4 - 4 - 4;   /* (its entry's decoded size: the size before the d, ts, empty type, flags) */
            y.p[ent] = 50;
            CHECK(do_list(y.p, y.n, NULL, &l, err) == VG_ERR && strstr(err, "neither"));
            free_listing(&l); free(y.p);
        }
        free(x.p);
    }
    /* a stream cut short whose compressed size is its decoded size (Rise of Legends' texture_cache.xml): STORED, its
     * bytes the member's */
    {
        uLongf cap = compressBound(40000);
        unsigned char *z = malloc(cap);
        compress2(z, &cap, a, 40000, 6);
        rf f2[2] = { { ".\\data\\texture_cache.xml", "", z, 49, -1 }, { ".\\data\\ammo.xml", "bxml", a, 40000, 6 } };
        ptest_buf x = make_big(f2, 2, 0);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 3);
        CHECK(round_trip("rolbig-cut", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l, &cont, "data/texture_cache.xml", z, 49));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.stored == 1 && st.zfamily == 1 && st.raw == 0);
        free_listing(&l); free(cont.p); free(rec.p); free(x.p); free(z);
    }
    /* kind 1: one object compiled from one source */
    {
        rf one[1] = { { "game_constants", "game_constants", a, 6356, 6 } };
        ptest_buf x = make_big(one, 1, 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("rolbig-object", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l, &cont, "game_constants", a, 6356));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    /* refused: a kind not seen, two counts that differ, a file's data outside the archive; not recognised: the head */
    {
        g_kind2 = 1;
        ptest_buf x = make_big(files, 4, 0);
        g_kind2 = 0;
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr) && do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "kind"));
        free_listing(&l); free(x.p);
        g_counts_differ = 1;
        x = make_big(files, 4, 0);
        g_counts_differ = 0;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "differ"));
        free_listing(&l); free(x.p);
        g_bad_off = 1;
        x = make_big(files, 4, 0);
        g_bad_off = 0;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "outside"));
        free_listing(&l); free(x.p);
        x = make_big(files, 4, 0);
        rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        x.p[0] = 12;
        CHECK(!P->recognise(&rr));
        x.p[0] = 11; x.p[4] = 0;
        CHECK(!P->recognise(&rr));
        x.p[4] = 1;
        x.p[9 + 22 + 12] = 0xfe;   /* (the FF FF 00 after kind 0's counts) */
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    /* VERSION 2 */
    {
        const vg_plugin *v1 = P, *v2 = vg_plugin_find("ROLBIG", 2);
        CHECK(v2 != NULL && v2 != v1);
        if (!v2) return PTEST_DONE();
        /* every archive version 1 lists, version 2 lists alike */
        ptest_buf x = make_big(files, 4, 0);
        listing l1, l2;
        P = v1; CHECK(do_list(x.p, x.n, NULL, &l1, err) == VG_OK);
        P = v2; CHECK(do_list(x.p, x.n, NULL, &l2, err) == VG_OK && l2.n == l1.n);
        free_listing(&l1); free_listing(&l2); free(x.p);
        rf one[1] = { { "game_constants", "game_constants", a, 6356, 6 } };
        x = make_big(one, 1, 1);
        P = v1; CHECK(do_list(x.p, x.n, NULL, &l1, err) == VG_OK);
        P = v2; CHECK(do_list(x.p, x.n, NULL, &l2, err) == VG_OK && l2.n == 1 && l1.n == 1);
        CHECK(round_trip("rolbig2-object", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l2, &cont, "game_constants", a, 6356));
        free_listing(&l1); free_listing(&l2); free(cont.p); free(rec.p); free(x.p);
        /* the eye candy cache: 21 sources, then the same object twice */
        g_sources = 21;
        rf dish[2] = { { "default", "game_eye_candy_dish", c0, 150000, 6 }, { "E3 demo", "game_eye_candy_dish", c0, 150000, 6 } };
        x = make_big(dish, 2, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(memmem(x.p, x.n, "d\0e\0f\0a\0u\0l\0t\0", 14) > (void *)(x.p + 1200));   /* (a head past version 1's 1200-byte peek) */
        CHECK(!v1->recognise(&rr) && v2->recognise(&rr));
        P = v1; CHECK(do_list(x.p, x.n, NULL, &l1, err) == VG_ERR);
        free_listing(&l1);
        P = v2;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 2);
        CHECK(round_trip("rolbig2-dish", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "default", c0, 150000) && member_is(&l, &cont, "E3 demo", c0, 150000));
        CHECK(rec_stats(&rec).zfamily == 2 && rec_stats(&rec).raw == 0);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p);
        /* refused: a head cut short inside the sources */
        rr = ptest_reader(&m, x.p, 300);
        CHECK(!v2->recognise(&rr));
        CHECK(do_list(x.p, 300, NULL, &l, err) == VG_ERR && strstr(err, "cut short"));
        free_listing(&l);
        /* a source path too long */
        {
            const size_t at = 9 + 22 + 4 + 4 + 3;   /* (the first source's length) */
            unsigned char keep[4];
            memcpy(keep, x.p + at, 4);
            x.p[at] = 0x01; x.p[at + 1] = 0x08; x.p[at + 2] = 0; x.p[at + 3] = 0;   /* (2049 units) */
            CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "source 0"));
            free_listing(&l);
            memcpy(x.p + at, keep, 4);
            rr = ptest_reader(&m, x.p, x.n);
            CHECK(v2->recognise(&rr));
        }
        free(x.p);
        g_counts_differ = 1;
        x = make_big(dish, 2, 0);
        g_counts_differ = 0;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "differ"));
        free_listing(&l); free(x.p);
        g_src_marker_bad = 1;
        x = make_big(dish, 2, 0);
        g_src_marker_bad = 0;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "FF FF 00"));
        free_listing(&l); free(x.p);
        g_sources = 0;
        P = v1;
    }
    free(a); free(b); free(c0); free(s);
    return PTEST_DONE();
}
