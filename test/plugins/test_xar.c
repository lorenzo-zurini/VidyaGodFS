/* test_xar.c - the XAR plugin: archives made here (a zlib TOC of nested <file> elements: a folder, a stored file, a
 * gzip (zlib) one, one of no data, one whose name is in base64, one with XML entities in its name, an extended
 * attribute whose <name> and <offset> must not be taken for the file's, a bzip2 one kept and unlisted, a symlink not
 * listed): members by path with their bytes, every archive made again bit for bit; a TOC that does not inflate to its
 * size is refused; damaged archives and records never crash.
 *
 * Extra arguments are real .xar files to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_xar;
static const vg_plugin *P = &vg_plugin_xar;

static void be(ptest_buf *b, uint64_t v, int n) { for (int i = n - 1; i >= 0; --i) b_u8(b, (unsigned)(v >> (8 * i)) & 255); }

static ptest_buf archive(const unsigned char *t, int bad_toc_size)
{
    /* the heap: the checksum (20), a.txt stored (500), b.bin zlib, c.bz2 (some bytes), an attribute's 7 bytes */
    ptest_buf heap = { 0 };
    b_zeros(&heap, 20);
    const size_t a_off = heap.n;
    b_put(&heap, t, 500);
    uLongf zn = compressBound(3000);
    unsigned char *z = malloc(zn);
    compress2(z, &zn, t + 1000, 3000, 9);
    const size_t b_off = heap.n;
    b_put(&heap, z, zn);
    free(z);
    const size_t c_off = heap.n;
    b_put(&heap, "BZh91AY&SY", 10);
    const size_t ea_off = heap.n;
    b_put(&heap, "attrval", 7);
    char toc[4096];
    snprintf(toc, sizeof toc,
             "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n <toc>\n  <checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>\n"
             "  <file id=\"1\"><name>dir</name><type>directory</type>\n"
             "   <file id=\"2\"><ea id=\"0\"><name enctype=\"base64\">Y29tLmFwcGxlLng=</name><offset>%zu</offset><length>7</length><size>7</size>"
             "<encoding style=\"application/octet-stream\"/></ea>\n"
             "    <data><length>500</length><offset>%zu</offset><size>500</size><encoding style=\"application/octet-stream\"/></data>"
             "<type>file</type><name>a.txt</name></file>\n"
             "   <file id=\"3\"><name enctype=\"base64\">Yi5iaW4=</name><type>file</type><data><offset>%zu</offset><size>3000</size>"
             "<length>%lu</length><encoding style=\"application/x-gzip\"/></data></file>\n"
             "  </file>\n"
             "  <file id=\"4\"><name>c.bz2</name><type>file</type><data><offset>%zu</offset><length>10</length><size>99</size>"
             "<encoding style=\"application/x-bzip2\"/></data></file>\n"
             "  <file id=\"5\"><name>empty &amp; &#233;</name><type>file</type></file>\n"
             "  <file id=\"6\"><name>link</name><type>symlink</type><link type=\"file\">dir/a.txt</link></file>\n"
             " </toc>\n</xar>\n",
             ea_off, a_off, b_off, (unsigned long)zn, c_off);
    const size_t tl = strlen(toc);
    uLongf tz = compressBound((uLong)tl);
    unsigned char *tc = malloc(tz);
    compress2(tc, &tz, (const unsigned char *)toc, (uLong)tl, 6);
    ptest_buf f = { 0 };
    b_put(&f, "xar!", 4); be(&f, 28, 2); be(&f, 1, 2); be(&f, tz, 8); be(&f, tl + (size_t)bad_toc_size, 8); be(&f, 1, 4);
    b_put(&f, tc, tz);
    b_put(&f, heap.p, heap.n);
    free(tc); free(heap.p);
    return f;
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &l, err) == VG_OK);
    if (ps_round_trip(P, path, a, n, &c, &r, 20)) {
        fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", path, n, l.n, c.n, r.n);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    unsigned char *t = ps_bytes(5000, 0);
    ptest_buf f = archive(t, 0), c, r;
    CHECK(ps_recognise(P, f.p, f.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, f.p, f.n, &l, err) == VG_OK);
    if (*err) fprintf(stderr, "  %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    if (ps_round_trip(P, "an archive", f.p, f.n, &c, &r, 60)) {
        CHECK(ps_member_is(&l, "dir/a.txt", c.p, t, 500));
        CHECK(ps_member_is(&l, "dir/b.bin", c.p, t + 1000, 3000));
        CHECK(ps_member_is(&l, "empty & \xc3\xa9", c.p, "", 0));
        CHECK(ps_find(&l, "c.bz2") == NULL && ps_find(&l, "link") == NULL && ps_find(&l, "dir/com.apple.x") == NULL);
        CHECK(l.n == 4);   /* dir, dir/a.txt, dir/b.bin, empty & é */
        fprintf(stderr, "  an archive: %zu bytes, content %zu, record %zu\n", f.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, f.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, f.p, f.n, f.n, 300);
    free(f.p);
    /* a TOC whose stated size is not its own: refused */
    f = archive(t, 1);
    CHECK(ps_list(P, f.p, f.n, &l, err) != VG_OK);
    ps_free_listing(&l);
    f.p[0] = 'X';
    CHECK(ps_recognise(P, f.p, f.n) == 0);
    free(f.p);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    free(t);
    return PTEST_DONE();
}
