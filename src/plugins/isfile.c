/* isfile.c - the ISFILE format plugin, version 1 (vgplugin.h): InstallShield 3's 32-bit setup launchers that carry
 * the setup's files as resources of the type "FILE" (Adobe Acrobat 3.0J's AR32J30A.EXE on the Japanese Age of Empires
 * discs: ARCHIVE.Z, SETUP.EXE, SETUP.INS, _INST32I.EX_, _SETUP.LIB, ...; the launcher enumerates the type's names,
 * writes each one to the temporary folder and runs SETUP.EXE). A listed-only format: every file and the program around
 * them are ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It reads no side
 * inputs. The files are themselves containers (ARCHIVE.Z and _SETUP.LIB: IS3Z; _INST32I.EX_: IS3EX), read by their own
 * plugins.
 *
 * THE FORMAT (read from the real file). A PE program whose resource directory has a type named "FILE"; under it, each
 * name has one language, and that leaf's data is u32 n, then the file's n bytes (n = the leaf's size - 4).
 *
 * MEMBERS, in bytewise path order: each file by its resource's name (one path part; the names are what the launcher
 * writes; a file called "stub.exe" is "stub.exe~2"), and "stub.exe": every byte of the program that is in no file (the 4-byte lengths among them), in as many
 * extents as it takes.
 *
 * RECORD: none (listed only; layout ISFILE/1 names this listing, which never changes within this version).
 *
 * Recognised: a PE file (pehdr.h) with a "FILE" type of 1 to ISF_MAX files, every name 1 to 64 UTF-16 units of
 * printable ASCII that a path part can take (no '/', '\', ':', '*', '?', '"', '<', '>', '|', not "." or ".."), one
 * language per name, every leaf inside a section's raw data and its length word exactly its size less 4, no two files
 * overlapping, no file named "stub.exe~2" (the name a file called "stub.exe" is listed under). Bounds: a resource tree of 3 levels, at most ISF_MAX names under "FILE".
 */
#include "vgplugin.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ISF_MAX 4096u
#define ISF_NAME 64u

typedef struct ifile { char name[ISF_NAME + 1]; uint64_t at, n; } ifile;
typedef struct iscan { ifile *f; unsigned n; } iscan;

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint64_t rva_off(const peh_info *pi, uint32_t rva, uint64_t n)
{
    for (uint32_t i = 0; i < pi->nsec; ++i) {
        const peh_section *s = &pi->sec[i];
        if (rva >= s->va && rva - s->va < s->raw_n && n <= s->raw_n - (rva - s->va)) return (uint64_t)s->raw_at + (rva - s->va);
    }
    return UINT64_MAX;
}

static uint32_t rsrc_rva(const vg_reader *c)
{
    unsigned char h[64], o[2], t[4];
    if (peh_rd(c, 0, h, 64) != VG_OK) return 0;
    const uint64_t pe = peh_le32(h + 60);
    if (peh_rd(c, pe + 24, o, 2) != VG_OK) return 0;
    const size_t dd = peh_le16(o) == 0x10b ? 96 : 112;
    if (peh_rd(c, pe + 24 + dd - 4, t, 4) != VG_OK || peh_le32(t) < 3) return 0;   /* NumberOfRvaAndSizes */
    if (peh_rd(c, pe + 24 + dd + 16, t, 4) != VG_OK) return 0;
    return peh_le32(t);
}

/* a directory's entry count (at `o` of the resource section) */
static int dir_count(const vg_reader *c, uint64_t base, uint64_t rsz, uint64_t o, uint32_t *n)
{
    unsigned char h[16];
    if (o + 16 > rsz || peh_rd(c, base + o, h, 16) != VG_OK) return VG_ERR;
    *n = peh_le16(h + 12) + peh_le16(h + 14);
    return o + 16 + 8ull * *n <= rsz ? VG_OK : VG_ERR;
}

/* a named entry's name, when it is `want` (want NULL: any name a path part can take) into out; 1 yes, 0 no, -1 bad */
static int entry_name(const vg_reader *c, uint64_t base, uint64_t rsz, uint32_t id, const char *want, char *out)
{
    if (!(id & 0x80000000u)) return 0;
    const uint64_t o = id & 0x7FFFFFFFu;
    unsigned char b[2 + 2 * ISF_NAME];
    if (o + 2 > rsz || peh_rd(c, base + o, b, 2) != VG_OK) return -1;
    const uint32_t n = peh_le16(b);
    if (n == 0 || n > ISF_NAME || o + 2 + 2ull * n > rsz || peh_rd(c, base + o + 2, b + 2, 2 * n) != VG_OK) return -1;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t u = peh_le16(b + 2 + 2 * i);
        if (u < 0x20 || u > 0x7E || strchr("/\\:*?\"<>|", (int)u)) return want ? 0 : -1;
        out[i] = (char)u;
    }
    out[n] = 0;
    if (want) return strcmp(out, want) == 0;
    if (!strcmp(out, ".") || !strcmp(out, "..")) return -1;
    return 1;
}

static int cmp_at(const void *a, const void *b)
{
    const ifile *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}
static int cmp_name(const void *a, const void *b) { return strcmp(((const ifile *)a)->name, ((const ifile *)b)->name); }

static void scan_free(iscan *S) { free(S->f); memset(S, 0, sizeof *S); }

static int scan(const vg_reader *c, iscan *S, char *err, size_t errlen)
{
    memset(S, 0, sizeof *S);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) { seterr(err, errlen, "isfile: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    const char *why = "isfile: not a PE program with a \"FILE\" resource type";
    if (peh_read(c, pi) != VG_OK) goto out;
    const uint32_t rva = rsrc_rva(c);
    const peh_section *rs = NULL;
    for (uint32_t i = 0; rva && i < pi->nsec; ++i)
        if (rva >= pi->sec[i].va && rva - pi->sec[i].va < pi->sec[i].raw_n) rs = &pi->sec[i];
    if (!rs) goto out;
    const uint64_t base = (uint64_t)rs->raw_at + (rva - rs->va), rsz = rs->raw_n - (rva - rs->va);
    uint32_t nt;
    if (dir_count(c, base, rsz, 0, &nt) != VG_OK) goto out;
    char nm[ISF_NAME + 1];
    for (uint32_t t = 0; t < nt; ++t) {
        unsigned char e[8];
        if (peh_rd(c, base + 16 + 8ull * t, e, 8) != VG_OK) goto out;
        if (entry_name(c, base, rsz, peh_le32(e), "FILE", nm) != 1 || !(peh_le32(e + 4) & 0x80000000u)) continue;
        const uint64_t d1 = peh_le32(e + 4) & 0x7FFFFFFFu;
        uint32_t nn;
        why = "isfile: the \"FILE\" resources do not read (a name a path cannot take, two languages, a length that is not its size less 4, or overlapping files)";
        if (dir_count(c, base, rsz, d1, &nn) != VG_OK || nn == 0 || nn > ISF_MAX) goto out;
        S->f = calloc(nn, sizeof *S->f);
        if (!S->f) { why = "isfile: out of memory"; goto out; }
        for (uint32_t k = 0; k < nn; ++k) {
            unsigned char f[8], g[8], de[16], ln[4];
            uint32_t nl;
            if (peh_rd(c, base + d1 + 16 + 8ull * k, f, 8) != VG_OK) goto out;
            if (entry_name(c, base, rsz, peh_le32(f), NULL, S->f[k].name) != 1 || !(peh_le32(f + 4) & 0x80000000u)) goto out;
            const uint64_t d2 = peh_le32(f + 4) & 0x7FFFFFFFu;
            if (dir_count(c, base, rsz, d2, &nl) != VG_OK || nl != 1 || peh_rd(c, base + d2 + 16, g, 8) != VG_OK) goto out;
            const uint64_t lo = peh_le32(g + 4);
            if ((lo & 0x80000000u) || lo + 16 > rsz || peh_rd(c, base + lo, de, 16) != VG_OK) goto out;
            const uint32_t drva = peh_le32(de), dn = peh_le32(de + 4);
            const uint64_t at = rva_off(pi, drva, dn);
            if (at == UINT64_MAX || dn < 4 || peh_rd(c, at, ln, 4) != VG_OK || peh_le32(ln) != dn - 4) goto out;
            S->f[k].at = at + 4;
            S->f[k].n = dn - 4;
            S->n++;
        }
        break;
    }
    if (!S->n) goto out;
    for (unsigned i = 0; i < S->n; ++i) if (!strcmp(S->f[i].name, "stub.exe~2")) goto out;   /* (the name a file "stub.exe" takes) */
    qsort(S->f, S->n, sizeof *S->f, cmp_at);
    for (unsigned i = 1; i < S->n; ++i)
        if (S->f[i].at < S->f[i - 1].at + S->f[i - 1].n) goto out;
    rc = VG_OK;
out:
    free(pi);
    if (rc != VG_OK) { scan_free(S); seterr(err, errlen, "%s", why); }
    return rc;
}

static int isfile_recognise(const vg_reader *c)
{
    iscan S;
    if (scan(c, &S, NULL, 0) != VG_OK) return 0;
    scan_free(&S);
    return 1;
}

static int isfile_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    iscan S;
    if (scan(c, &S, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_OK;
    /* the stub: every byte in no file, in file order (S is in file order here) */
    vg_extent *sx = calloc(S.n + 1, sizeof *sx);
    if (!sx) { scan_free(&S); seterr(err, errlen, "isfile: out of memory"); return VG_ERR; }
    size_t ns = 0;
    uint64_t at = 0, stub = 0;
    for (unsigned i = 0; i < S.n; ++i) {
        if (S.f[i].at > at) { sx[ns].at = at; sx[ns].n = S.f[i].at - at; stub += sx[ns].n; ns++; }
        at = S.f[i].at + S.f[i].n;
    }
    if (c->size > at) { sx[ns].at = at; sx[ns].n = c->size - at; stub += sx[ns].n; ns++; }
    /* the members in bytewise path order: the files by name, "stub.exe" among them (a file of that name: "stub.exe~2") */
    qsort(S.f, S.n, sizeof *S.f, cmp_name);
    int stub_done = 0;
    for (unsigned i = 0; i <= S.n && rc == VG_OK; ++i) {
        if (i == S.n && stub_done) break;
        vg_member M;
        memset(&M, 0, sizeof M);
        M.kind = VG_FILE; M.where = VG_IN_CONTAINER;
        if (!stub_done && (i == S.n || strcmp("stub.exe", S.f[i].name) <= 0)) {
            M.path = "stub.exe"; M.size = stub; M.nextents = ns; M.extents = sx;
            stub_done = 1;
            const int r0 = fn(user, &M);
            if (r0 == VG_STOP) break;
            if (r0 != VG_OK) { seterr(err, errlen, "isfile: the member callback refused stub.exe"); rc = VG_ERR; break; }
            if (i == S.n) break;
        }
        char p[ISF_NAME + 8];
        snprintf(p, sizeof p, "%s%s", S.f[i].name, strcmp(S.f[i].name, "stub.exe") ? "" : "~2");
        vg_extent x = { S.f[i].at, S.f[i].n };
        memset(&M, 0, sizeof M);
        M.kind = VG_FILE; M.where = VG_IN_CONTAINER;
        M.path = p; M.size = x.n; M.nextents = x.n ? 1 : 0; M.extents = x.n ? &x : NULL;
        const int r = fn(user, &M);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "isfile: the member callback refused %s", p); rc = VG_ERR; }
    }
    free(sx);
    scan_free(&S);
    return rc;
}

const vg_plugin vg_plugin_isfile = {
    VG_PLUGIN_ABI, "ISFILE", 1,
    "InstallShield 3 setup launcher carrying the setup's files as \"FILE\" resources (Acrobat 3.0J's AR32J30A.EXE: "
    "ARCHIVE.Z, SETUP.EXE, _INST32I.EX_, ...); listed: the files and stub.exe",
    isfile_recognise, isfile_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
