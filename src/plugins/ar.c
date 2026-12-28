/* ar.c - the AR format plugin, version 1 (vgplugin.h): Unix ar archives, the static libraries of every toolchain (GNU
 * and BSD/macOS .a, Microsoft's .lib, Go's package archives) and Debian's .deb. It is a listed-only format: every member
 * is one range of the archive, so list gives VG_IN_CONTAINER extents and there is no decode and no encoder. It reads no
 * side inputs.
 *
 * THE FORMAT. "!<arch>\n", then members back to back, each a 60-byte header (its name in 16 bytes, its date in 12, its
 * owner and group in 6 each, its mode in 8, its size in 10, decimal or octal ASCII padded with spaces, then "`\n") and
 * its data, followed by a "\n" when its size is odd. Names, by dialect:
 *   GNU / System V: "name/" (the '/' ends it); "/123" a name at byte 123 of the long-name table "//" (each name ending in
 *     "/\n"); "/" (and "/SYM64/") the symbol table.
 *   BSD / macOS: "#1/<n>": the name is the first n bytes of the data (the member's size counts them); "__.SYMDEF" and
 *     "__.SYMDEF SORTED" (and their _64 forms) are the symbol table; other names end at the first space.
 *   Microsoft: as GNU, two symbol tables named "/", long names ending in a NUL.
 *
 * MEMBERS: every member that is not a symbol table or the long-name table, in archive order, named by its name as one
 * path part (arcnames.h, VGARC_FLAT: a Microsoft name holding a path stays one part), at its data (after a BSD name).
 * Two members of one name (common in static libraries): the later gets "~2", "~3", …
 *
 * Recognised: "!<arch>\n" and either nothing more or a first header that ends in "`\n". Thin archives ("!<thin>\n")
 * hold no data and are not this format's.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LONGNAMES_MAX (64u << 20)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

static int ar_recognise(const vg_reader *c)
{
    unsigned char h[68];
    if (c->size < 8 || rd(c, 0, h, 8) != VG_OK || memcmp(h, "!<arch>\n", 8)) return 0;
    if (c->size == 8) return 1;
    return c->size >= 68 && rd(c, 8, h, 60) == VG_OK && h[58] == '`' && h[59] == '\n';
}

/* a decimal field of n bytes (spaces after); -1 when it is not one */
static int64_t num(const unsigned char *p, size_t n)
{
    int64_t v = 0;
    size_t i = 0;
    while (i < n && p[i] == ' ') ++i;
    if (i == n || p[i] < '0' || p[i] > '9') return -1;
    for (; i < n && p[i] >= '0' && p[i] <= '9'; ++i) {
        if (v > (INT64_MAX - 9) / 10) return -1;
        v = v * 10 + (p[i] - '0');
    }
    for (; i < n; ++i) if (p[i] != ' ') return -1;
    return v;
}

typedef struct names { unsigned char *p; size_t n, cap; } names;

static int keep_name(names *s, const unsigned char *p, size_t n, size_t *at)
{
    if (s->n + n > s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 4096;
        while (cap < s->n + n) cap *= 2;
        unsigned char *q = realloc(s->p, cap);
        if (!q) return -1;
        s->p = q;
        s->cap = cap;
    }
    memcpy(s->p + s->n, p, n);
    *at = s->n;
    s->n += n;
    return 0;
}

static int symtab(const unsigned char *nm, size_t k)
{
    static const char *const T[] = { "__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED" };
    for (size_t i = 0; i < sizeof T / sizeof *T; ++i)
        if (strlen(T[i]) == k && !memcmp(nm, T[i], k)) return 1;
    return 0;
}

static int ar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!ar_recognise(c)) { seterr(err, errlen, "ar: not an ar archive (\"!<arch>\\n\" and a member header)"); return VG_ERR; }
    vgarc_entry *e = NULL;
    size_t ne = 0, cap = 0;
    size_t *name_at = NULL;
    names nm = { 0 };
    unsigned char *longn = NULL;
    size_t longn_n = 0;
    int rc = VG_ERR;
    uint64_t at = 8;
    while (at < c->size) {
        unsigned char h[60];
        if (c->size - at == 1) {   /* (a lone '\n' of padding at the end) */
            unsigned char b;
            if (rd(c, at, &b, 1) == VG_OK && b == '\n') break;
        }
        if (rd(c, at, h, 60) != VG_OK || h[58] != '`' || h[59] != '\n') { seterr(err, errlen, "ar: no member header at %llu", (unsigned long long)at); goto done; }
        int64_t size = num(h + 48, 10);
        if (size < 0 || (uint64_t)size > c->size - at - 60) { seterr(err, errlen, "ar: the member at %llu runs past the archive's end", (unsigned long long)at); goto done; }
        uint64_t data = at + 60, n = (uint64_t)size;
        size_t k = 16;
        while (k > 0 && h[k - 1] == ' ') --k;
        const unsigned char *name = h;
        unsigned char bsd[4096 + 1];
        int skip = 0;
        if (k == 1 && h[0] == '/') skip = 1;                                     /* the symbol table */
        else if (k == 7 && !memcmp(h, "/SYM64/", 7)) skip = 1;
        else if (k == 2 && !memcmp(h, "//", 2)) {                                 /* the long names */
            if (n > LONGNAMES_MAX) { seterr(err, errlen, "ar: a long-name table of %llu bytes", (unsigned long long)n); goto done; }
            free(longn);
            longn = malloc(n ? (size_t)n : 1);
            if (!longn || rd(c, data, longn, (size_t)n) != VG_OK) { seterr(err, errlen, "ar: the long-name table does not read"); goto done; }
            longn_n = (size_t)n;
            skip = 1;
        } else if (k > 3 && !memcmp(h, "#1/", 3)) {                               /* BSD: the name begins the data */
            int64_t ln = num(h + 3, k - 3);
            if (ln < 0 || (uint64_t)ln > n || ln > 4096) { seterr(err, errlen, "ar: a BSD name at %llu does not fit its member", (unsigned long long)at); goto done; }
            if (rd(c, data, bsd, (size_t)ln) != VG_OK) { seterr(err, errlen, "ar: a BSD name does not read"); goto done; }
            size_t q = (size_t)ln;
            while (q > 0 && bsd[q - 1] == 0) --q;                                 /* (padded with NULs) */
            name = bsd;
            k = q;
            data += (uint64_t)ln;
            n -= (uint64_t)ln;
            if (symtab(name, k)) skip = 1;
        } else if (h[0] == '/' && k > 1 && h[1] >= '0' && h[1] <= '9') {         /* GNU / Microsoft: a long name */
            int64_t o = num(h + 1, k - 1);
            if (o < 0 || (uint64_t)o >= longn_n) { seterr(err, errlen, "ar: a long name at %llu is not in the table", (unsigned long long)at); goto done; }
            size_t q = (size_t)o;
            while (q < longn_n && longn[q] != 0 && longn[q] != '\n' && !(longn[q] == '/' && q + 1 < longn_n && longn[q + 1] == '\n')) ++q;
            if (q > (size_t)o && q == longn_n && longn[q - 1] == '/') --q;
            name = longn + o;
            k = q - (size_t)o;
            if (k > 4096) { seterr(err, errlen, "ar: a long name is too long"); goto done; }
            memcpy(bsd, name, k);
            name = bsd;
        } else {
            if (k > 1 && h[k - 1] == '/') --k;                                    /* GNU: "name/" */
            if (symtab(name, k)) skip = 1;
        }
        if (!skip) {
            if (ne >= VG_MAX_MEMBERS) { seterr(err, errlen, "ar: more than %u members", VG_MAX_MEMBERS); goto done; }
            if (ne == cap) {
                cap = cap ? cap * 2 : 256;
                vgarc_entry *q = realloc(e, cap * sizeof *e);
                size_t *qa = realloc(name_at, cap * sizeof *qa);
                if (q) e = q;
                if (qa) name_at = qa;
                if (!q || !qa) { seterr(err, errlen, "ar: out of memory"); goto done; }
            }
            if (keep_name(&nm, name, k, &name_at[ne])) { seterr(err, errlen, "ar: out of memory"); goto done; }
            memset(&e[ne], 0, sizeof e[ne]);
            e[ne].name_n = k;
            e[ne].at = n ? data : 0;
            e[ne].n = n;
            ++ne;
        }
        at += 60 + (uint64_t)size + ((uint64_t)size & 1);
    }
    for (size_t i = 0; i < ne; ++i) e[i].name = nm.p + name_at[i];
    rc = vgarc_emit(e, ne, VGARC_FLAT, VG_IN_CONTAINER, "ar", fn, user, err, errlen);
done:
    free(e);
    free(name_at);
    free(nm.p);
    free(longn);
    return rc;
}

/* ---- stage2-archives (12-16): static libraries and .deb ---- */
const vg_plugin vg_plugin_ar = {
    VG_PLUGIN_ABI, "AR", 1,
    "Unix ar archive (\"!<arch>\": GNU, BSD and Microsoft static libraries .a .lib, Go archives, Debian .deb): every member a range of the archive",
    ar_recognise, ar_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
