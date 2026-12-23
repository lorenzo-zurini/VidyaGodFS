/* test_macbin.c - the MACBIN plugin (src/plugins/macbin.c): MacBinary II. A file with both forks (its name in Mac OS
 * Roman, a secondary header) lists the data fork under its name (UTF-8) and the resource fork under the name and
 * ".rsrc", both ranges of the file; a data fork alone; a bad CRC, a wrong field, a fork past the end, MacBinary I
 * refused; damaged files never crash; then real files given on the command line (listed: their forks must lie in the
 * file). */
#include "plist.h"

extern const vg_plugin vg_plugin_macbin;

static unsigned crc16x(const unsigned char *p, size_t n)
{
    unsigned c = 0;
    for (size_t i = 0; i < n; ++i) { c ^= (unsigned)p[i] << 8; for (int k = 0; k < 8; ++k) c = (c & 0x8000) ? ((c << 1) ^ 0x1021) & 0xFFFF : (c << 1) & 0xFFFF; }
    return c;
}

static size_t make(unsigned char *f, const char *name, size_t dl, size_t rl, unsigned sec, int pad_last)
{
    memset(f, 0, 128);
    f[1] = (unsigned char)strlen(name);
    memcpy(f + 2, name, strlen(name));
    memcpy(f + 65, "APPLBNu2", 8);
    f[83] = (unsigned char)(dl >> 24); f[84] = (unsigned char)(dl >> 16); f[85] = (unsigned char)(dl >> 8); f[86] = (unsigned char)dl;
    f[87] = (unsigned char)(rl >> 24); f[88] = (unsigned char)(rl >> 16); f[89] = (unsigned char)(rl >> 8); f[90] = (unsigned char)rl;
    f[120] = (unsigned char)(sec >> 8); f[121] = (unsigned char)sec;
    f[122] = 130; f[123] = 129;
    unsigned c = crc16x(f, 124);
    f[124] = (unsigned char)(c >> 8); f[125] = (unsigned char)c;
    size_t at = 128 + ((sec + 127) & ~127u);
    for (size_t i = 128; i < at; ++i) f[i] = 0xEE;
    for (size_t i = 0; i < dl; ++i) f[at + i] = (unsigned char)('D' + i % 7);
    at += (dl + 127) & ~(size_t)127;
    for (size_t i = 0; i < rl; ++i) f[at + i] = (unsigned char)('R' + i % 5);
    return at + (pad_last ? ((rl + 127) & ~(size_t)127) : rl);
}

int main(int argc, char **argv)
{
    const vg_plugin *P = &vg_plugin_macbin;
    (void)ps_bytes;
    static unsigned char f[8192];
    char err[256];
    /* both forks; the name "ROC Patcher \x8A/1" (0x8A: a-diaeresis in Mac OS Roman), a secondary header of 10 bytes */
    size_t n = make(f, "ROC Patcher \x8A/1", 1000, 300, 10, 1);
    listing l;
    CHECK(ps_recognise(P, f, n));
    CHECK(ps_list(P, f, n, &l, err) == VG_OK && l.n == 2 && l.order_ok);
    const lmember *d = ps_find(&l, "ROC Patcher \xC3\xA4%2F1"), *r = ps_find(&l, "ROC Patcher \xC3\xA4%2F1.rsrc");
    CHECK(d && d->where == VG_IN_CONTAINER && d->size == 1000 && d->at == 256 && f[d->at] == 'D');
    CHECK(r && r->size == 300 && r->at == 256 + 1024 && f[r->at] == 'R');
    ps_free_listing(&l);
    /* the last fork's padding missing */
    n = make(f, "x.pdf", 1000, 300, 0, 0);
    CHECK(ps_list(P, f, n, &l, err) == VG_OK && l.n == 2 && ps_find(&l, "x.pdf") && ps_find(&l, "x.pdf")->at == 128);
    ps_free_listing(&l);
    /* a data fork alone */
    n = make(f, "Heroes III Initiation.pdf", 777, 0, 0, 1);
    CHECK(ps_list(P, f, n, &l, err) == VG_OK && l.n == 1 && ps_find(&l, "Heroes III Initiation.pdf"));
    ps_free_listing(&l);
    ps_hostile_container(P, f, n, 128, 400);
    /* refused */
    n = make(f, "a", 100, 100, 0, 1);
    f[124] ^= 1;                                   CHECK(!ps_recognise(P, f, n) && ps_list(P, f, n, &l, err) == VG_ERR); ps_free_listing(&l);
    n = make(f, "a", 100, 100, 0, 1); f[74] = 1;   CHECK(!ps_recognise(P, f, n));
    n = make(f, "a", 100, 100, 0, 1);              CHECK(!ps_recognise(P, f, n - 129));   /* the resource fork past the end */
    n = make(f, "a", 100, 100, 0, 1); f[123] = 0;   /* MacBinary I's version byte, even under a CRC that holds */
    { unsigned c = crc16x(f, 124); f[124] = (unsigned char)(c >> 8); f[125] = (unsigned char)c; }
    CHECK(!ps_recognise(P, f, n));
    memset(f, 0, 300);                             CHECK(!ps_recognise(P, f, 300));       /* zeros: no name */
    for (int i = 1; i < argc; ++i) pl_real(P, argv[i]);
    return PTEST_DONE();
}
