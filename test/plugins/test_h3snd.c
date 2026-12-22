/* test_h3snd.c - the H3SND and H3VID plugins, version 1 (listed only): archives made here list each member at its bytes
 * by its table's name (a sound's ".wav" added when its data is RIFF and its name has none; a video running to the next
 * one, the last to the end, whatever order the table gives them); a member past the end, inside the table, or a name
 * that is not text is refused, and neither kind is taken for the other; damaged archives never crash.
 *
 * Extra arguments are real .snd or .vid files to list too (read only): their members are printed.
 */
#include "psimple.h"

static const vg_plugin *SND, *VID;

static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) b_u8(b, (v >> (8 * i)) & 255); }
static void put32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void name40(ptest_buf *b, const char *n, const char *after)
{
    unsigned char e[40] = { 0 };
    memcpy(e, n, strlen(n));
    if (after) memcpy(e + strlen(n) + 1, after, strlen(after));
    b_put(b, e, 40);
}

static ptest_buf make_snd(size_t *at, size_t *sz)
{
    static const char *const names[] = { "AAGLATTK", "AAGLDFND", "music.mp3" };
    ptest_buf b = { 0 };
    w32(&b, 3);
    size_t tab = b.n;
    for (int i = 0; i < 3; ++i) { name40(&b, names[i], i == 1 ? "wav" : NULL); w32(&b, 0); w32(&b, 0); }
    for (int i = 0; i < 3; ++i) {
        at[i] = b.n;
        if (i < 2) b_put(&b, "RIFF", 4); else b_put(&b, "ID3\3", 4);
        for (int k = 0; k < 700 + 100 * i; ++k) b_u8(&b, (unsigned)(k * 7 + i));
        sz[i] = b.n - at[i];
        put32(b.p + tab + (size_t)i * 48 + 40, (uint32_t)at[i]);
        put32(b.p + tab + (size_t)i * 48 + 44, (uint32_t)sz[i]);
    }
    return b;
}

static ptest_buf make_vid(size_t *at)
{
    static const char *const names[] = { "3DOLOGO.SMK", "Birth.bik", "CEVIL1.BIK" };
    ptest_buf b = { 0 };
    w32(&b, 3);
    size_t tab = b.n;
    for (int i = 0; i < 3; ++i) { name40(&b, names[i], NULL); w32(&b, 0); }
    size_t a[3];
    for (int i = 0; i < 3; ++i) { a[i] = b.n; b_put(&b, i ? "BIKi" : "SMK2", 4); for (int k = 0; k < 900 + 50 * i; ++k) b_u8(&b, (unsigned)(k * 3 + i)); }
    /* the table out of order: entry 0 is the last video, 2 the first */
    put32(b.p + tab + 0 * 44 + 40, (uint32_t)a[2]); at[0] = a[2];
    put32(b.p + tab + 1 * 44 + 40, (uint32_t)a[1]); at[1] = a[1];
    put32(b.p + tab + 2 * 44 + 40, (uint32_t)a[0]); at[2] = a[0];
    return b;
}

static void case_snd(void)
{
    size_t at[3], sz[3];
    ptest_buf b = make_snd(at, sz);
    CHECK(ps_recognise(SND, b.p, b.n) == 1 && ps_recognise(VID, b.p, b.n) == 0);
    listing L;
    char err[256] = "";
    CHECK(ps_list(SND, b.p, b.n, &L, err) == VG_OK);
    const lmember *a = ps_find(&L, "AAGLATTK.wav"), *d = ps_find(&L, "AAGLDFND.wav"), *m = ps_find(&L, "music.mp3");
    CHECK(a && a->at == at[0] && a->size == sz[0] && a->kind == VG_FILE && a->where == VG_IN_CONTAINER);
    CHECK(d && d->at == at[1] && d->size == sz[1]);                 /* (an extension after the NUL: not part of the name) */
    CHECK(m && m->at == at[2] && m->size == sz[2]);                 /* its own extension, not RIFF: as it is */
    CHECK(L.n == 3 && L.order_ok);
    ps_free_listing(&L);
    ps_hostile_container(SND, b.p, b.n, b.n, 300);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); put32(x + 4 + 44, (uint32_t)b.n);         /* sound 0's size past the end */
    CHECK(ps_list(SND, x, b.n, &L, err) == VG_ERR && ps_recognise(SND, x, b.n) == 0);
    memcpy(x, b.p, b.n); put32(x + 4 + 40, 8);                      /* an offset inside the table */
    CHECK(ps_list(SND, x, b.n, &L, err) == VG_ERR);
    memcpy(x, b.p, b.n); x[4 + 3] = 0x01;                           /* a name that is not text */
    CHECK(ps_recognise(SND, x, b.n) == 0);
    free(x);
    free(b.p);
}

static void case_vid(void)
{
    size_t at[3];
    ptest_buf b = make_vid(at);
    CHECK(ps_recognise(VID, b.p, b.n) == 1 && ps_recognise(SND, b.p, b.n) == 0);
    listing L;
    char err[256] = "";
    CHECK(ps_list(VID, b.p, b.n, &L, err) == VG_OK);
    const lmember *s = ps_find(&L, "3DOLOGO.SMK"), *bi = ps_find(&L, "Birth.bik"), *c = ps_find(&L, "CEVIL1.BIK");
    CHECK(s && s->at == at[0] && s->at + s->size == b.n);           /* the last video runs to the end */
    CHECK(bi && bi->at == at[1] && bi->at + bi->size == at[0]);     /* to the next video, whatever the table's order */
    CHECK(c && c->at == at[2] && c->at + c->size == at[1]);
    CHECK(L.n == 3 && L.order_ok);
    ps_free_listing(&L);
    ps_hostile_container(VID, b.p, b.n, b.n, 300);
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n); put32(x + 4 + 40, (uint32_t)b.n + 5);     /* an offset past the end */
    CHECK(ps_list(VID, x, b.n, &L, err) == VG_ERR);
    /* (arc-recognise) every video must begin as Smacker or Bink: one that does not (Resident Evil 3's R40F.SLD read as a
     * one-entry table) is refused; "KB2" (Bink 2) and "SMK4" are videos too */
    memcpy(x, b.p, b.n);
    memcpy(x + at[1], "RIFF", 4);
    CHECK(ps_recognise(VID, x, b.n) == 0 && ps_list(VID, x, b.n, &L, err) == VG_ERR);
    memcpy(x + at[1], "KB2j", 4);
    memcpy(x + at[2], "SMK4", 4);
    CHECK(ps_recognise(VID, x, b.n) == 1);
    memcpy(x + at[0], "SMQ2", 4);
    CHECK(ps_recognise(VID, x, b.n) == 0);
    memcpy(x + at[0], "BIK", 3);
    CHECK(ps_recognise(VID, x, b.n) == 1);
    free(x);
    free(b.p);
    CHECK(ps_recognise(VID, (const unsigned char *)"\0\0\0\0 not an archive, padding padding padding padding", 52) == 0);
}

static void real(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "%s: cannot be read\n", path); return; }
    ptest_buf b = { 0 };
    unsigned char t[65536];
    size_t k;
    while ((k = fread(t, 1, sizeof t, f)) > 0) b_put(&b, t, k);
    fclose(f);
    const vg_plugin *P = ps_recognise(SND, b.p, b.n) ? SND : VID;
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, b.p, b.n) == 1 && ps_list(P, b.p, b.n, &L, err) == VG_OK);
    uint64_t sum = 0;
    for (size_t i = 0; i < L.n; ++i) sum += L.m[i].size;
    fprintf(stderr, "%s: %s, %zu members, %llu of %zu bytes; first %s at %llu (%llu bytes)\n", path, P->name, L.n,
            (unsigned long long)sum, b.n, L.n ? L.m[0].path : "-", L.n ? (unsigned long long)L.m[0].at : 0ull, L.n ? (unsigned long long)L.m[0].size : 0ull);
    ps_free_listing(&L);
    free(b.p);
}

int main(int argc, char **argv)
{
    SND = vg_plugin_find("H3SND", 1);
    VID = vg_plugin_find("H3VID", 1);
    CHECK(SND != NULL && VID != NULL);
    if (!SND || !VID) return PTEST_DONE();
    CHECK(SND->nsides == 0 && !SND->decode && SND->list && VID->nsides == 0 && !VID->decode && VID->list);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    case_snd();
    case_vid();
    return PTEST_DONE();
}
