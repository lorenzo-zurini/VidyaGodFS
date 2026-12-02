/* test_tar.c - the TAR plugin, version 1: archives made here by hand (v7, ustar with a prefix, GNU long names and links,
 * pax path/linkpath/size records, hard links, symlinks clean and not, folders named and implied, devices, a sparse
 * entry, data cut by the archive's end, a header whose checksum does not hold, base-256 sizes) and by GNU tar and
 * Python's tarfile when they are there (every format they write) list their files as ranges of the archive holding
 * exactly the files' bytes. Damaged archives are refused or listed without a crash.
 *
 * Extra arguments are real tar files to list too (read only): their members are counted and checked to lie inside.
 */
#include "psimple.h"

#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>

static const vg_plugin *P;
static char dir[1024];

/* ---- a tar writer ----------------------------------------------------------------------------------------------- */

typedef struct th { char name[100], link[100], prefix[155]; char type; uint64_t size; int b256, gnu, v7, signed_sum; } th;

static void octal_field(unsigned char *f, size_t n, uint64_t v) { snprintf((char *)f, n, "%0*llo", (int)n - 1, (unsigned long long)v); }

static void put_header(ptest_buf *b, const th *t)
{
    unsigned char h[512];
    memset(h, 0, 512);
    memcpy(h, t->name, strnlen(t->name, 100));
    octal_field(h + 100, 8, 0644);
    octal_field(h + 108, 8, 1000);
    octal_field(h + 116, 8, 1000);
    if (t->b256) { h[124] = 0x80; for (int i = 0; i < 8; ++i) h[135 - i] = (unsigned char)(t->size >> (8 * i)); }
    else octal_field(h + 124, 12, t->size);
    octal_field(h + 136, 12, 1700000000);
    h[156] = (unsigned char)t->type;
    memcpy(h + 157, t->link, strnlen(t->link, 100));
    if (!t->v7) {
        memcpy(h + 257, t->gnu ? "ustar  " : "ustar", t->gnu ? 8 : 6);
        if (!t->gnu) memcpy(h + 263, "00", 2);
        memcpy(h + 265, "user", 4);
        memcpy(h + 297, "group", 5);
        if (!t->gnu) memcpy(h + 345, t->prefix, strnlen(t->prefix, 155));
    }
    memset(h + 148, ' ', 8);
    unsigned long sum = 0;
    long ssum = 0;
    for (int i = 0; i < 512; ++i) { sum += h[i]; ssum += (signed char)h[i]; }
    snprintf((char *)h + 148, 8, "%06lo", t->signed_sum ? (unsigned long)ssum : sum);
    h[155] = ' ';
    b_put(b, h, 512);
}

static void pad(ptest_buf *b) { while (b->n % 512) b_u8(b, 0); }

/* an entry: header, data, padding; returns where its data begins */
static size_t entry(ptest_buf *b, const char *name, char type, const void *d, size_t n, const char *link)
{
    th t;
    memset(&t, 0, sizeof t);
    strncpy(t.name, name, 100);
    if (link) strncpy(t.link, link, 100);
    t.type = type;
    t.size = n;
    put_header(b, &t);
    size_t at = b->n;
    b_put(b, d, n);
    pad(b);
    return at;
}

static void pax_entry(ptest_buf *b, const char *records)
{
    entry(b, "PaxHeaders/x", 'x', records, strlen(records), NULL);
}

static void end(ptest_buf *b) { b_zeros(b, 1024); }

/* ---- checks ------------------------------------------------------------------------------------------------------- */

static int has(const listing *l, const char *path, uint32_t kind) { const lmember *m = ps_find(l, path); return m && m->kind == kind; }

typedef struct lk { const char *path, *target; int ok; } lk;
static int lk_collect(void *u, const vg_member *mm)
{
    lk *q = u;
    if (strcmp(mm->path, q->path) == 0) q->ok = mm->kind == VG_LINK && mm->link && strcmp(mm->link, q->target) == 0 && mm->size == 0;
    return VG_OK;
}

/* the member at path is a link to target */
static int link_is(const vg_plugin *p, const unsigned char *a, size_t n, const char *path, const char *target)
{
    lk k = { path, target, 0 };
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    char err[256];
    if (p->list(&r, lk_collect, &k, err, sizeof err) != VG_OK) return 0;
    return k.ok;
}

static void case_hand(void)
{
    ptest_buf b = { 0 };
    unsigned char *d1 = ps_bytes(1000, 0), *d2 = ps_bytes(513, 1), *d3 = ps_bytes(70000, 1);
    size_t a1 = entry(&b, "./top.txt", '0', d1, 1000, NULL);
    entry(&b, "emptydir/", '5', NULL, 0, NULL);
    size_t a2 = entry(&b, "deep/er/file.bin", 0, d2, 513, NULL);
    entry(&b, "deep/link", '2', NULL, 0, "er/file.bin");
    entry(&b, "deep/abs", '2', NULL, 0, "/etc/passwd");
    entry(&b, "hard", '1', NULL, 0, "./deep/er/file.bin");
    entry(&b, "hard_to_nothing", '1', NULL, 0, "no/such/file");
    entry(&b, "dev/null", '3', NULL, 0, NULL);
    entry(&b, "fifo", '6', NULL, 0, NULL);
    entry(&b, "../escape", '0', d1, 10, NULL);
    entry(&b, "zero", '0', NULL, 0, NULL);
    entry(&b, "contig", '7', d1, 7, NULL);
    entry(&b, "dup", '0', d1, 3, NULL);
    entry(&b, "dup", '0', d1 + 3, 4, NULL);
    /* GNU long name and long link */
    char longname[300];
    memset(longname, 'n', 250);
    strcpy(longname + 250, "/long.txt");
    entry(&b, "././@LongLink", 'L', longname, strlen(longname) + 1, NULL);
    size_t a3 = entry(&b, "truncated-name", '0', d3, 70000, NULL);
    entry(&b, "././@LongLink", 'K', "deep/er/file.bin", 17, NULL);
    entry(&b, "longlink", '2', NULL, 0, "cut");
    /* pax: path, linkpath, size (the header's size says otherwise) */
    pax_entry(&b, "30 path=pax/name/from/pax.txt\n13 size=1000\n");
    th t;
    memset(&t, 0, sizeof t);
    strcpy(t.name, "pax/short");
    t.type = '0';
    t.size = 5;   /* wrong on purpose: the pax size is the real one */
    put_header(&b, &t);
    size_t a4 = b.n;
    b_put(&b, d1, 1000);
    pad(&b);
    pax_entry(&b, "18 linkpath=../up\n");
    entry(&b, "pax/link", '2', NULL, 0, "ignored");
    /* sparse: not listed */
    entry(&b, "sparse", 'S', d1, 512, NULL);
    pax_entry(&b, "22 GNU.sparse.major=1\n");
    entry(&b, "sparse1", '0', d1, 512, NULL);
    /* a ustar prefix */
    memset(&t, 0, sizeof t);
    strcpy(t.name, "name.txt");
    strcpy(t.prefix, "the/prefix");
    t.type = '0';
    t.size = 100;
    put_header(&b, &t);
    size_t a5 = b.n;
    b_put(&b, d2, 100);
    pad(&b);
    /* base-256 size, signed checksum */
    memset(&t, 0, sizeof t);
    strcpy(t.name, "b256");
    t.type = '0';
    t.size = 600;
    t.b256 = 1;
    t.signed_sum = 1;
    t.gnu = 1;
    put_header(&b, &t);
    size_t a6 = b.n;
    b_put(&b, d3, 600);
    pad(&b);
    end(&b);
    b_zeros(&b, 4096);   /* the tape's blocking factor */

    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256] = "";
    int ok = ps_list(P, b.p, b.n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  list: %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    CHECK(ps_member_is(&l, "top.txt", b.p, d1, 1000) && ps_find(&l, "top.txt")->at == a1);
    CHECK(has(&l, "emptydir", VG_DIR));
    CHECK(ps_member_is(&l, "deep/er/file.bin", b.p, d2, 513) && ps_find(&l, "deep/er/file.bin")->at == a2);
    CHECK(has(&l, "deep", VG_DIR) && has(&l, "deep/er", VG_DIR));
    CHECK(link_is(P, b.p, b.n, "deep/link", "er/file.bin"));
    CHECK(ps_find(&l, "deep/abs") == NULL);
    CHECK(ps_member_is(&l, "hard", b.p, d2, 513) && ps_find(&l, "hard")->at == a2);
    CHECK(ps_find(&l, "hard_to_nothing") == NULL && ps_find(&l, "dev/null") == NULL && ps_find(&l, "fifo") == NULL);
    CHECK(ps_member_is(&l, "%2E%2E/escape", b.p, d1, 10));
    CHECK(ps_member_is(&l, "zero", b.p, d1, 0));
    CHECK(ps_member_is(&l, "contig", b.p, d1, 7));
    CHECK(ps_member_is(&l, "dup", b.p, d1, 3) && ps_member_is(&l, "dup~2", b.p, d1 + 3, 4));
    char lp[300];
    snprintf(lp, sizeof lp, "%s", longname);
    CHECK(ps_member_is(&l, lp, b.p, d3, 70000) && ps_find(&l, lp)->at == a3);
    CHECK(ps_find(&l, "truncated-name") == NULL);
    CHECK(link_is(P, b.p, b.n, "longlink", "deep/er/file.bin"));
    CHECK(ps_member_is(&l, "pax/name/from/pax.txt", b.p, d1, 1000) && ps_find(&l, "pax/name/from/pax.txt")->at == a4);
    CHECK(ps_find(&l, "pax/short") == NULL);
    CHECK(link_is(P, b.p, b.n, "pax/link", "../up"));
    CHECK(ps_find(&l, "sparse") == NULL && ps_find(&l, "sparse1") == NULL);
    CHECK(ps_member_is(&l, "the/prefix/name.txt", b.p, d2, 100) && ps_find(&l, "the/prefix/name.txt")->at == a5);
    CHECK(ps_member_is(&l, "b256", b.p, d3, 600) && ps_find(&l, "b256")->at == a6);
    ps_free_listing(&l);

    /* data cut by the archive's end: cut there, and the listing stops */
    size_t cut = a3 + 1000;
    CHECK(ps_list(P, b.p, cut, &l, err) == VG_OK);
    const lmember *m = ps_find(&l, lp);
    CHECK(m && m->size == 1000 && m->at == a3);
    CHECK(ps_find(&l, "the/prefix/name.txt") == NULL);
    ps_free_listing(&l);
    /* a header whose checksum does not hold: the listing stops before it */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[a5 - 512 + 1] ^= 1;
    CHECK(ps_list(P, x, b.n, &l, err) == VG_OK && ps_find(&l, "the/prefix/name.txt") == NULL && ps_find(&l, "top.txt"));
    ps_free_listing(&l);
    /* the first one's: refused, not recognised */
    memcpy(x, b.p, b.n);
    x[3] ^= 1;
    CHECK(ps_recognise(P, x, b.n) == 0);
    ps_hostile_container(P, b.p, b.n, b.n, 400);
    free(x); free(b.p); free(d1); free(d2); free(d3);
}

static void case_v7(void)
{
    ptest_buf b = { 0 };
    unsigned char *d = ps_bytes(3000, 0);
    th t;
    memset(&t, 0, sizeof t);
    strcpy(t.name, "old/file");
    t.type = '0';
    t.size = 3000;
    t.v7 = 1;
    put_header(&b, &t);
    size_t at = b.n;
    b_put(&b, d, 3000);
    pad(&b);
    end(&b);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    listing l;
    char err[256];
    CHECK(ps_list(P, b.p, b.n, &l, err) == VG_OK && ps_member_is(&l, "old/file", b.p, d, 3000) && ps_find(&l, "old/file")->at == at);
    ps_free_listing(&l);
    /* v7 with a signed sum is not taken (strict), nor text that happens to be 512 bytes */
    unsigned char *x = malloc(b.n);
    memcpy(x, b.p, b.n);
    x[50] = 0xe9;   /* a high byte: the signed and unsigned sums now differ */
    unsigned long sum = 0;
    long ssum = 0;
    memset(x + 148, ' ', 8);
    for (int i = 0; i < 512; ++i) { sum += x[i]; ssum += (signed char)x[i]; }
    snprintf((char *)x + 148, 8, "%06lo", (unsigned long)ssum);
    x[155] = ' ';
    CHECK(ps_recognise(P, x, b.n) == 0);
    snprintf((char *)x + 148, 8, "%06lo", sum);
    x[155] = ' ';
    CHECK(ps_recognise(P, x, b.n) == 1);
    memset(x, 'a', 512);
    CHECK(ps_recognise(P, x, b.n) == 0);
    memset(x, 0, 512);
    CHECK(ps_recognise(P, x, b.n) == 0);
    CHECK(ps_recognise(P, b.p, 511) == 0);
    free(x); free(b.p); free(d);
}

/* ---- archives other tools make ------------------------------------------------------------------------------------ */

static int sh(const char *fmt, ...)
{
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    return system(cmd);
}

/* every listed file of the archive at path is the same bytes as the file under src */
static void check_against(const char *label, const char *path, const char *src, size_t want_files)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: no archive\n", label); CHECK(0); return; }
    listing l;
    char err[256] = "";
    int ok = ps_list(P, a, n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: %s\n", label, err); free(a); return; }
    CHECK(l.order_ok && l.parents_ok);
    size_t files = 0, same = 0;
    for (size_t i = 0; i < l.n; ++i) {
        if (l.m[i].kind != VG_FILE) continue;
        ++files;
        char fp[4096];
        snprintf(fp, sizeof fp, "%s/%s", src, l.m[i].path);
        size_t fn;
        unsigned char *f = ptest_slurp(fp, &fn);
        if (f && fn == l.m[i].size && (fn == 0 || memcmp(f, a + l.m[i].at, fn) == 0)) ++same;
        else fprintf(stderr, "  %s: %s differs\n", label, l.m[i].path);
        free(f);
    }
    CHECK(files == want_files && same == files);
    fprintf(stderr, "  %s: %zu members, %zu files, all bytes the files'\n", label, l.n, files);
    ps_free_listing(&l);
    free(a);
}

static void case_tools(void)
{
    char src[1100];
    snprintf(src, sizeof src, "%s/src", dir);
    sh("mkdir -p '%s/a/b' '%s/empty' && cd '%s' && printf 'hello\\n' > a/b/h.txt && head -c 100000 /dev/urandom > a/r.bin && "
       ": > zero && ln -s b/h.txt a/sym && ln a/r.bin hardlink.bin && mkdir -p %s && printf x > %s/f", src, src, src,
       "d123456789012345678901234567890123456789012345678901234567890123456789/e123456789012345678901234567890123456789012345678901234567890",
       "d123456789012345678901234567890123456789012345678901234567890123456789/e123456789012345678901234567890123456789012345678901234567890");
    size_t want = 5;   /* h.txt, r.bin, zero, hardlink.bin, the long one's f */
    if (sh("tar --version >/dev/null 2>&1") == 0) {
        const char *fmts[] = { "gnu", "oldgnu", "ustar", "posix", "v7" };
        for (int i = 0; i < 5; ++i) {
            char out[1200];
            snprintf(out, sizeof out, "%s/t-%s.tar", dir, fmts[i]);
            if (sh("cd '%s' && tar --format=%s -cf '%s' . 2>/dev/null", src, fmts[i], out) != 0) {
                fprintf(stderr, "  GNU tar --format=%s: not made (names too long for it): skipped\n", fmts[i]);
                continue;
            }
            check_against(fmts[i], out, src, want);
        }
        /* v7 (no long names: the short ones alone) */
        char v7[1200];
        snprintf(v7, sizeof v7, "%s/t-v7.tar", dir);
        if (sh("cd '%s' && tar --format=v7 -cf '%s' a zero 2>/dev/null", src, v7) == 0) check_against("v7 (short names)", v7, src, 3);
        else { fprintf(stderr, "  GNU tar --format=v7: not made\n"); CHECK(0); }
        /* sparse: GNU tar's own (not listed: the others are) */
        char out[1200];
        snprintf(out, sizeof out, "%s/t-sparse.tar", dir);
        if (sh("cd '%s' && truncate -s 3M holes && printf data >> holes && tar --format=gnu --sparse -cf '%s' . && rm holes", src, out) == 0)
            check_against("gnu sparse", out, src, want);
    } else fprintf(stderr, "  no GNU tar: skipped\n");
    if (sh("python3 -c '' 2>/dev/null") == 0) {
        const char *fmts[] = { "USTAR_FORMAT", "GNU_FORMAT", "PAX_FORMAT" };
        for (int i = 0; i < 3; ++i) {
            char out[1200];
            snprintf(out, sizeof out, "%s/p-%d.tar", dir, i);
            if (sh("cd '%s' && python3 -I -c 'import tarfile,sys; t=tarfile.open(sys.argv[1],\"w\",format=tarfile.%s); t.add(\".\"); t.close()' '%s' 2>/dev/null",
                   src, fmts[i], out) != 0) { fprintf(stderr, "  python %s: not made: skipped\n", fmts[i]); continue; }
            check_against(fmts[i], out, src, want);
        }
    }
}

static void real_tar(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing l;
    char err[256] = "";
    int ok = ps_recognise(P, a, n) == 1 && ps_list(P, a, n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: %s\n", path, err); free(a); return; }
    size_t files = 0, dirs = 0, links = 0, inside = 1;
    uint64_t bytes = 0;
    for (size_t i = 0; i < l.n; ++i) {
        if (l.m[i].kind == VG_FILE) { ++files; bytes += l.m[i].size; if (l.m[i].at + l.m[i].size > n) inside = 0; }
        else if (l.m[i].kind == VG_DIR) ++dirs;
        else ++links;
    }
    CHECK(inside && l.order_ok && l.parents_ok);
    fprintf(stderr, "  %s: %zu bytes: %zu files (%llu bytes, %.2f%%), %zu folders, %zu links\n", path, n, files,
            (unsigned long long)bytes, 100.0 * (double)bytes / (double)n, dirs, links);
    ps_free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("TAR", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && !P->decode && !P->encoder_open);
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_tar(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "by hand\n");
    case_hand();
    fprintf(stderr, "v7\n");
    case_v7();
    const char *tmp = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/vgfs_ptest_tar.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (mkdtemp(dir)) {
        fprintf(stderr, "other tools' archives\n");
        case_tools();
        if (!getenv("TAR_KEEP")) sh("rm -rf '%s'", dir);
    }
    return PTEST_DONE();
}
