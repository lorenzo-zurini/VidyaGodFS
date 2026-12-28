/* pftw.c - the PFTW format plugin, version 1 (vgplugin.h): InstallShield PackageForTheWeb self-extractors, a Windows
 * program (the stub) with the files of an InstallShield setup after its sections. A listed-only format: the stub and
 * every file are ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It reads no
 * side inputs. The files are themselves containers (data1.cab with data1.hdr: ISCAB; engine32.cab and the old kind's
 * cabinet: CAB), read by their own plugins.
 *
 * THE FORMAT. Where the stub's sections end (E), one of two layouts, each running exactly to the end (below):
 *   - InstallShield 11 and later (Fallout 3's G.E.C.K., F.E.A.R.'s public tools and server): entries back to back, each
 *     four NUL-terminated texts, the file's name, its path in the setup ("Disk1\data1.cab"), a version ("0.0.0.0",
 *     "11.50.0.42618") and its size in decimal digits, then that many bytes of the file. Members: each file by its path
 *     ('\' separating folders).
 *   - the older stub32i kind (Contract J.A.C.K's public tools, Adobe Acrobat Reader 4.05 and 5.1 on game discs): u32 n,
 *     n bytes of the package's settings (kept as they are: member "settings.bin"), then a Microsoft cabinet ("MSCF": member
 *     "package.cab").
 * "The end" is the Authenticode signature when there is one (up to 7 zero bytes may come before it), else the file's end.
 * Every program also has the member "stub.exe": bytes 0 to E.
 *
 * RECORD: none (listed only; layout PFTW/1 names this listing, which never changes within this version).
 *
 * Recognised: a PE whose overlay is one of the two layouts, walked to the file's exact end (names and paths of 1 to 259
 * printable bytes, a version of digits and dots, a size of 1 to 19 digits). At most VG_MAX_MEMBERS files.
 */
#include "vgplugin.h"
#include "arcnames.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "pftw"
#define TEXT_MAX 260u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

typedef struct ent { uint64_t at, n; size_t name_at, name_n; } ent;
typedef struct pf {
    uint64_t stub;
    uint64_t end;                /* where the files must end: the signature's start, else the file's end */
    int old;
    ent *e;
    size_t ne, cap;
    char *names;
    size_t names_n, names_cap;
} pf;

static void pf_free(pf *p) { free(p->e); free(p->names); memset(p, 0, sizeof *p); }

static int add(pf *p, uint64_t at, uint64_t n, const char *name, size_t nn)
{
    if (p->ne == p->cap) {
        size_t c = p->cap ? p->cap * 2 : 16;
        ent *q = realloc(p->e, c * sizeof *q);
        if (!q) return VG_ERR;
        p->e = q; p->cap = c;
    }
    if (p->names_n + nn > p->names_cap) {
        size_t c = p->names_cap ? p->names_cap * 2 : 1024;
        while (c < p->names_n + nn) c *= 2;
        char *q = realloc(p->names, c);
        if (!q) return VG_ERR;
        p->names = q; p->names_cap = c;
    }
    memcpy(p->names + p->names_n, name, nn);
    ent x = { at, n, p->names_n, nn };
    p->e[p->ne++] = x;
    p->names_n += nn;
    return VG_OK;
}

/* the next NUL-terminated text of b[*i, n): printable, 1..TEXT_MAX-1 bytes; its length, or 0 */
static size_t text(const unsigned char *b, size_t n, size_t *i)
{
    size_t s = *i;
    while (*i < n && b[*i] != 0) {
        if (b[*i] < 0x20 || b[*i] == 0x7f) return 0;
        ++*i;
    }
    if (*i >= n || *i == s || *i - s >= TEXT_MAX) return 0;
    size_t len = *i - s;
    ++*i;
    return len;
}

static int read_new(const vg_reader *c, pf *p)
{
    unsigned char b[4 * TEXT_MAX + 8];
    uint64_t at = p->stub;
    while (at < p->end) {
        if (p->ne && p->end < c->size && p->end - at <= 7) {                /* zero padding before the signature */
            unsigned char z[8];
            if (peh_rd(c, at, z, (size_t)(p->end - at)) != VG_OK) return VG_ERR;
            for (size_t q = 0; q < p->end - at; ++q) if (z[q]) return VG_ERR;
            break;
        }
        size_t k = p->end - at < sizeof b ? (size_t)(p->end - at) : sizeof b, i = 0;
        if (peh_rd(c, at, b, k) != VG_OK) return VG_ERR;
        size_t n0 = i, nl = text(b, k, &i), p0 = i, pl = nl ? text(b, k, &i) : 0, v0 = i, vl = pl ? text(b, k, &i) : 0,
               s0 = i, sl = vl ? text(b, k, &i) : 0;
        (void)n0;
        if (!sl || sl > 19) return VG_ERR;
        for (size_t q = 0; q < vl; ++q) if (!((b[v0 + q] >= '0' && b[v0 + q] <= '9') || b[v0 + q] == '.')) return VG_ERR;
        uint64_t n = 0;
        for (size_t q = 0; q < sl; ++q) {
            if (b[s0 + q] < '0' || b[s0 + q] > '9') return VG_ERR;
            n = n * 10 + (uint64_t)(b[s0 + q] - '0');
        }
        uint64_t data = at + i;
        if (data > p->end || n > p->end - data || p->ne >= VG_MAX_MEMBERS) return VG_ERR;
        if (add(p, data, n, (const char *)b + p0, pl) != VG_OK) return VG_ERR;
        at = data + n;
    }
    return p->ne ? VG_OK : VG_ERR;
}

static int read_old(const vg_reader *c, pf *p)
{
    unsigned char h[4], m[12];
    if (c->size - p->stub < 4 + 36 || peh_rd(c, p->stub, h, 4) != VG_OK) return VG_ERR;
    uint64_t n = peh_le32(h), cab = p->stub + 4 + n;
    if (n == 0 || n > c->size - p->stub - 4 - 36 || peh_rd(c, cab, m, 12) != VG_OK || memcmp(m, "MSCF", 4) != 0) return VG_ERR;
    uint64_t cn = peh_le32(m + 8);
    if (cn < 36 || cn > p->end - cab || p->end - cab - cn > (p->end < c->size ? 7u : 0u)) return VG_ERR;
    unsigned char z[8];
    size_t zn = (size_t)(p->end - cab - cn);
    if (zn && peh_rd(c, cab + cn, z, zn) != VG_OK) return VG_ERR;
    for (size_t i = 0; i < zn; ++i) if (z[i]) return VG_ERR;
    p->old = 1;
    if (add(p, cab, cn, "package.cab", 11) != VG_OK || add(p, p->stub + 4, n, "settings.bin", 12) != VG_OK) return VG_ERR;
    return VG_OK;
}

static int read_pf(const vg_reader *c, pf *p)
{
    memset(p, 0, sizeof *p);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK && pi->end < c->size;
    p->stub = ok ? pi->end : 0;
    p->end = ok && pi->cert_n && pi->cert_at >= pi->end ? pi->cert_at : c->size;
    free(pi);
    if (!ok) return VG_ERR;
    uint64_t stub = p->stub, end = p->end;
    if (read_new(c, p) == VG_OK) return VG_OK;
    pf_free(p);
    p->stub = stub;
    p->end = end;
    if (read_old(c, p) == VG_OK) return VG_OK;
    pf_free(p);
    return VG_ERR;
}

static int pftw_recognise(const vg_reader *c)
{
    pf p;
    if (read_pf(c, &p) != VG_OK) return 0;
    pf_free(&p);
    return 1;
}

static int pftw_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pf p;
    if (read_pf(c, &p) != VG_OK) { seterr(err, errlen, WHO ": not an InstallShield PackageForTheWeb self-extractor"); return VG_ERR; }
    vgarc_entry *ve = calloc(p.ne + 1, sizeof *ve);
    if (!ve) { pf_free(&p); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    ve[0].name = (const unsigned char *)"stub.exe"; ve[0].name_n = 8; ve[0].at = 0; ve[0].n = p.stub;
    for (size_t i = 0; i < p.ne; ++i) {
        ve[i + 1].name = (const unsigned char *)p.names + p.e[i].name_at;
        ve[i + 1].name_n = p.e[i].name_n;
        ve[i + 1].at = p.e[i].at;
        ve[i + 1].n = p.e[i].n;
    }
    int rc = vgarc_emit(ve, p.ne + 1, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    free(ve);
    pf_free(&p);
    return rc;
}

const vg_plugin vg_plugin_pftw = {
    VG_PLUGIN_ABI, "PFTW", 1,
    "InstallShield PackageForTheWeb self-extractor: the stub and the setup's files (data1.cab, data1.hdr, setup.exe, …; "
    "the older kind: its settings and its cabinet) as ranges of the file",
    pftw_recognise, pftw_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
