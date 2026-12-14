/* test_gitpack.c - the GITPACK plugin (src/plugins/gitpack.c): git packfiles.
 *
 * Packs built here as git writes them ("PACK", version 2, the count; objects with their type-and-size headers, an
 * offset delta's varint, a ref delta's base hash, each one's zlib stream at level 6 or 1; the trailing hash): every
 * object a member named by its offset and type, made again by the zlib family; an empty blob, an object of a size
 * needing several header bytes, a SHA-256 pack's 32-byte trailer; refused: an object of type 5, a stream that does not
 * inflate to its stated size, bytes after the last object that are no hash; random damage and damaged records never
 * crash.
 *
 *   vgfs_ptest_gitpack                the synthetic tests
 *   vgfs_ptest_gitpack FILE…          real packs: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void wbe32(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; i--) w8(b, (v >> (8 * i)) & 255); }

typedef struct go { unsigned type; const unsigned char *d; size_t n; int level; } go;

/* the objects' offsets in *at (room: n) */
static ptest_buf make_pack(const go *o, int n, size_t trailer, int size_lie, size_t *at)
{
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "PACK", 4); wbe32(&b, 2); wbe32(&b, (uint32_t)n);
    for (int i = 0; i < n; i++) {
        at[i] = b.n;
        uint64_t sz = o[i].n + (size_lie && i == n - 1 ? 1 : 0);
        unsigned c = (o[i].type << 4) | (unsigned)(sz & 15);
        sz >>= 4;
        while (sz) { w8(&b, c | 0x80); c = (unsigned)(sz & 0x7f); sz >>= 7; }
        w8(&b, c);
        if (o[i].type == 6) {   /* git's offset varint: the distance back to the first object */
            uint64_t ofs = at[i] - at[0];
            unsigned char v[10];
            int k = 9;
            v[k] = (unsigned char)(ofs & 0x7f);
            while (ofs >>= 7) v[--k] = (unsigned char)(0x80 | (--ofs & 0x7f));
            ptest_buf_write(&b, v + k, (size_t)(10 - k));
        } else if (o[i].type == 7) {
            for (int k = 0; k < 20; k++) w8(&b, (unsigned)(0x11 * k));
        }
        uLongf cap = compressBound((uLong)o[i].n);
        unsigned char *z = malloc(cap);
        compress2(z, &cap, o[i].d, (uLong)o[i].n, o[i].level);
        ptest_buf_write(&b, z, cap);
        free(z);
    }
    for (size_t k = 0; k < trailer; k++) w8(&b, (unsigned)(k * 7));
    return b;
}

static unsigned char *sample(size_t n, int seed, int random)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "def fix(env): protonfixes util set_environment winedll override game ";
    uint64_t s = 0x4444ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = random ? (unsigned char)s : (unsigned char)words[(i * 3 + seed + i / 71) % (sizeof words - 1)]; }
    return d;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("GITPACK", 1);
    PMAGIC = "VGGITPK1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
    unsigned char *blob = sample(70000, 1, 0), *tree = sample(300, 2, 1), *commit = sample(250, 3, 0), *delta = sample(40, 4, 1), *big = sample(5000, 5, 1);
    const go objs[6] = { { 3, blob, 70000, 6 }, { 2, tree, 300, 6 }, { 1, commit, 250, 1 }, { 6, delta, 40, 6 }, { 7, delta, 40, 1 }, { 3, big, 0, 6 } };
    size_t at[8];
    ptest_buf cont, rec;
    listing l;
    char err[256];
    char nm[48];
    {
        ptest_buf x = make_pack(objs, 6, 20, 0, at);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 6);
        CHECK(round_trip("gitpack", x.p, x.n, NULL, &cont, &rec, 200));
        static const char *const ty[8] = { 0, "commit", "tree", "blob", "tag", 0, "ofs-delta", "ref-delta" };
        for (int i = 0; i < 6; i++) {
            snprintf(nm, sizeof nm, "%08zx.%s", at[i], ty[objs[i].type]);
            CHECK(member_is(&l, &cont, nm, objs[i].d, objs[i].n));
        }
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 6 && st.raw == 0);
        CHECK(rec.n < 700);
        fprintf(stderr, "  gitpack: %zu bytes, record %zu\n", x.n, rec.n);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 150);
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
    }
    /* a SHA-256 pack's 32-byte trailer; any other length refused */
    {
        ptest_buf x = make_pack(objs, 3, 32, 0, at);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 3);
        CHECK(round_trip("gitpack-sha256", x.p, x.n, NULL, &cont, &rec, 50));
        free_listing(&l); free(cont.p); free(rec.p); free(x.p);
        x = make_pack(objs, 3, 21, 0, at);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "after the last object"));
        free_listing(&l); free(x.p);
    }
    /* a stated size one more than the stream inflates to: refused */
    {
        ptest_buf x = make_pack(objs, 3, 20, 1, at);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "inflate"));
        free_listing(&l); free(x.p);
    }
    /* an object of type 5; not recognised: the magic, a version not 2 or 3, a count too large */
    {
        ptest_buf x = make_pack(objs, 3, 20, 0, at);
        x.p[at[1]] = (unsigned char)((x.p[at[1]] & 0x8f) | 0x50);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "type 5"));
        free_listing(&l);
        x.p[at[1]] = (unsigned char)((x.p[at[1]] & 0x8f) | 0x20);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr) && do_list(x.p, x.n, NULL, &l, err) == VG_OK);
        free_listing(&l);
        x.p[7] = 4;
        CHECK(!P->recognise(&rr));
        x.p[7] = 3;
        CHECK(P->recognise(&rr));
        x.p[7] = 2;
        x.p[8] = 0x7f;
        CHECK(!P->recognise(&rr));
        x.p[8] = 0;
        x.p[0] = 'p';
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    free(blob); free(tree); free(commit); free(delta); free(big);
    return PTEST_DONE();
}
