/* test_dk2sdt.c - the DK2SDT plugin (src/plugins/dk2sdt.c): Dungeon Keeper 2's sound banks.
 *
 * A synthetic bank built here as the game's are (the count, the offsets, per clip its 40-byte header and its data):
 * clips listed by name as ranges, an empty clip, a name of 16 characters with no NUL, two clips of one name ("~2");
 * refused: a first clip not right after the table, a clip whose data runs into the next, a header length other than
 * 40; random damage never crashes it.
 *
 *   vgfs_ptest_dk2sdt                the synthetic tests
 *   vgfs_ptest_dk2sdt FILE…          real banks: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

typedef struct clip { const char *name; size_t n; } clip;

/* bad: 1 the first offset 4 more, 2 the second clip's data length one more, 3 a header length of 44 */
static ptest_buf make_sdt(const clip *c, int n, int bad)
{
    ptest_buf b = { 0 };
    w32(&b, (uint32_t)n);
    uint32_t at = 4 + 4 * (uint32_t)n + (bad == 4 ? 4 : 0);   /* (4: four bytes between the table and the first clip) */
    for (int i = 0; i < n; ++i) { w32(&b, at + (bad == 1 && i == 0 ? 4 : 0)); at += 40 + (uint32_t)c[i].n; }
    if (bad == 4) w32(&b, 0);
    for (int i = 0; i < n; ++i) {
        w32(&b, bad == 3 && i == 1 ? 44 : 40);
        w32(&b, (uint32_t)c[i].n + (bad == 2 && i == 1));
        for (int k = 0; k < 16; ++k) w8(&b, k < (int)strlen(c[i].name) ? (unsigned char)c[i].name[k] : 0);
        w32(&b, 0x24105622); w32(&b, 0); w32(&b, (uint32_t)c[i].n * 5); w32(&b, 0);
        for (size_t k = 0; k < c[i].n; ++k) w8(&b, k < 2 ? (k ? 0xF7 : 0xFF) : (unsigned)(k * 31 + (size_t)i));
    }
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DK2SDT", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    const clip c[5] = { { "large_door.mp2", 1800 }, { "DOOR_STEEL1op.mp2", 900 }, { "silence", 0 }, { "large_door.mp2", 300 }, { "FE FIREWORKS 1.", 77 } };
    listing l;
    char err[256];
    {
        ptest_buf x = make_sdt(c, 5, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.n == 5);
        const lmember *a = find_member(&l, "large_door.mp2"), *b = find_member(&l, "DOOR_STEEL1op.mp"), *s = find_member(&l, "silence"),
                      *d = find_member(&l, "large_door.mp2~2"), *f = find_member(&l, "FE FIREWORKS 1.");
        CHECK(a && a->size == 1800 && a->at == 4 + 20 + 40 && x.p[a->at] == 0xFF);
        CHECK(b && b->size == 900 && b->at == a->at + 1800 + 40);
        CHECK(s && s->size == 0);
        CHECK(d && d->size == 300 && f && f->size == 77 && f->at + 77 == x.n);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 300);
        rr.size = x.n - 1;
        CHECK(!P->recognise(&rr));
        free(x.p);
    }
    for (int bad = 1; bad <= 4; ++bad) {
        ptest_buf x = make_sdt(c, 5, bad);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, bad == 1 || bad == 4 ? "right after the table" : "exactly"));
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));   /* (arc-recmem: recognise refuses them too, 4 with every clip in place) */
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
