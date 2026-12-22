/* test_sc3bld.c - the SC3BLD plugin (src/plugins/sc3bld.c): SimCity 3000's building packages (.bld).
 *
 * A synthetic package as the Building Architect Tool's: the magic, 8 slots of 20 bytes (three used, out of place
 * order, five empty), the resources back to back. Every resource by its type, group and instance at its range. Not
 * recognised: another magic, slot 0 not ending the index, a resource past the end, two overlapping, the index's end no
 * resource's place. Random damage never crashes it. */
#include "psimple.h"

extern const vg_plugin vg_plugin_sc3bld;
static const vg_plugin *P = &vg_plugin_sc3bld;

int main(void)
{
    ptest_buf b = { 0 };
    const uint32_t first = 4 + 20 * 8, sz[3] = { 93, 1113, 40 };
    const uint32_t at[3] = { first, first + 93 + 40, first + 93 };   /* slot 1's resource after slot 2's */
    b_u8(&b, 0xD7); b_u8(&b, 0x81); b_u8(&b, 0xC3); b_u8(&b, 0x80);
    for (int k = 0; k < 8; ++k) {
        if (k < 3) { b_u32(&b, 0xc3f8d4a9); b_u32(&b, (uint32_t)k); b_u32(&b, 0xe3f87b0d + (uint32_t)k); b_u32(&b, at[k]); b_u32(&b, sz[k]); }
        else b_zeros(&b, 20);
    }
    for (uint32_t k = 0; k < 93 + 1113 + 40; ++k) b_u8(&b, (unsigned)(k * 7));
    char err[256] = "";
    listing l;
    CHECK(P->decode == NULL && ps_recognise(P, b.p, b.n) == 1);
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && l.n == 4 && l.order_ok && l.parents_ok);
    const lmember *m;
    CHECK((m = ps_find(&l, "c3f8d4a9/00000000-e3f87b0d")) && m->at == at[0] && m->size == sz[0]);
    CHECK((m = ps_find(&l, "c3f8d4a9/00000001-e3f87b0e")) && m->at == at[1] && m->size == sz[1]);
    CHECK((m = ps_find(&l, "c3f8d4a9/00000002-e3f87b0f")) && m->at == at[2] && m->size == sz[2]);
    ps_free_listing(&l);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); x[0] = 0xD6;                         CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + 4 + 12, first + 20);         CHECK(ps_recognise(P, x, b.n) == 0);   /* (slot 0 no longer ends the index) */
    memcpy(x, b.p, b.n); p32(x + 4 + 20 + 16, sz[1] + 1);     CHECK(ps_recognise(P, x, b.n) == 0 && ps_list(P, x, b.n, &l, err) == VG_ERR && strstr(err, "slot 1")); ps_free_listing(&l);
    memcpy(x, b.p, b.n); p32(x + 4 + 40 + 16, 94);            CHECK(ps_recognise(P, x, b.n) == 0 && ps_list(P, x, b.n, &l, err) == VG_ERR && strstr(err, "overlap")); ps_free_listing(&l);
    memcpy(x, b.p, b.n); p32(x + 4 + 12, first + 1);          CHECK(ps_recognise(P, x, b.n) == 0);
    ps_hostile_container(P, b.p, b.n, first, 3000);
    free(x); free(b.p);
    return PTEST_DONE();
}
