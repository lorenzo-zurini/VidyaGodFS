/* pecab.c - the PECAB format plugin, version 1 (vgplugin.h): Windows programs that carry a Microsoft cabinet INSIDE
 * their sections (self-extractors of Microsoft's own tools), as the cabinet's bytes, stored. A listed-only format: the
 * cabinets and the program around them are ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder
 * and no record; each cabinet is then read by the CAB plugin. It reads no side inputs. Two kinds, each read from real
 * files:
 *
 *   - IEXPRESS (wextract.exe's stub: Windows Installer 2.0's instmsia.exe and instmsiw.exe, the .NET Framework 1.1's
 *     dotnetfx.exe): the cabinet is an RT_RCDATA resource (type 10), named "CABINET", whose data begins "MSCF" and is
 *     exactly the cabinet (its cbCabinet equals the resource's size). Beside it IExpress's small settings resources
 *     (TITLE, RUNPROGRAM, FILESIZES, ...), which stay in the program. Member: "<name>.cab" ("CABINET.cab"): any RCDATA
 *     resource that is exactly one cabinet is listed so, a numbered one as "<id>.cab", and when one name has resources
 *     in two languages each gets ".<language>" before ".cab".
 *   - the Visual Studio 2008 self-extractor (the Visual C++ 2008 redistributables vcredist_x86.exe and vcredist_x64.exe,
 *     Unreal Engine 3's UDKNET35.exe): the cabinet lies in a section's raw data past its virtual size (the resource
 *     section: its resources, then filler, "PADDINGXXPADDING..." and zeros, then the cabinet at a 512-byte boundary,
 *     then zeros to the section's end). Read as: the first "MSCF" 0 0 0 0 header (format 1.x) that begins at a multiple
 *     of 8 after the section's virtual size, within 64 KiB of it, whose cabinet ends inside the section's raw data.
 *     Member: "payload.cab".
 *
 * Members, in bytewise path order: every cabinet, and "stub.exe": the program, every byte of the file that is in no
 * cabinet (one extent before the first cabinet, one between two, one after the last; its Authenticode signature
 * included), so that every stub of one self-extractor is one file whatever it carries.
 *
 * RECORD: none (listed only; layout PECAB/1 names this listing, which never changes within this version).
 *
 * Recognised: a PE file (pehdr.h) with at least one such cabinet; cabinets never overlap. Bounds: a resource tree of at
 * most 3 levels and PECAB_MAX_LEAVES leaves, names at most 64 UTF-16 units, every offset checked against the file.
 */
#include "vgplugin.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PECAB_MAX_LEAVES 4096u
#define PECAB_MAX_CABS 64u
#define PECAB_SCAN 65536u
#define PECAB_NAME 64u

typedef struct pcab {
    char name[PECAB_NAME + 32];
    uint64_t at, n;
} pcab;

typedef struct pscan {
    pcab cab[PECAB_MAX_CABS];
    unsigned ncab;
} pscan;

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

/* a cabinet header at `at` (format 1.x) whose cbCabinet is *n: 1, else 0 */
static int cab_at(const vg_reader *c, uint64_t at, uint64_t *n)
{
    unsigned char h[36];
    if (peh_rd(c, at, h, 36) != VG_OK) return 0;
    if (memcmp(h, "MSCF\0\0\0\0", 8) != 0 || h[25] != 1) return 0;
    uint32_t cb = peh_le32(h + 8), files = peh_le32(h + 16);
    if (cb < 36 || files < 36 || files > cb) return 0;
    *n = cb;
    return 1;
}

/* the file offset of an RVA inside a section's raw data (and n bytes from it inside it too), or UINT64_MAX */
static uint64_t rva_off(const peh_info *pi, uint32_t rva, uint64_t n)
{
    for (uint32_t i = 0; i < pi->nsec; ++i) {
        const peh_section *s = &pi->sec[i];
        if (rva >= s->va && rva - s->va < s->raw_n && n <= s->raw_n - (rva - s->va)) return (uint64_t)s->raw_at + (rva - s->va);
    }
    return UINT64_MAX;
}

/* the resource directory's RVA (data directory 2), or 0 */
static uint32_t rsrc_rva(const vg_reader *c)
{
    unsigned char h[64], o[128];
    if (peh_rd(c, 0, h, 64) != VG_OK) return 0;
    uint64_t pe = peh_le32(h + 60);
    if (peh_rd(c, pe + 24, o, 2) != VG_OK) return 0;
    size_t dd = peh_le16(o) == 0x10b ? 96 : 112;
    unsigned char t[4];
    if (peh_rd(c, pe + 24 + 92 + (dd == 112 ? 16 : 0), t, 4) != VG_OK || peh_le32(t) < 3) return 0;   /* NumberOfRvaAndSizes */
    if (peh_rd(c, pe + 24 + dd + 16, t, 4) != VG_OK) return 0;
    return peh_le32(t);
}

static int add_cab(pscan *S, const char *name, uint64_t at, uint64_t n)
{
    if (S->ncab >= PECAB_MAX_CABS) return VG_ERR;
    for (unsigned i = 0; i < S->ncab; ++i) {
        if (at < S->cab[i].at + S->cab[i].n && S->cab[i].at < at + n) return VG_ERR;   /* overlapping */
        if (strcmp(S->cab[i].name, name) == 0) return VG_ERR;
    }
    snprintf(S->cab[S->ncab].name, sizeof S->cab[S->ncab].name, "%s", name);
    S->cab[S->ncab].at = at; S->cab[S->ncab].n = n;
    S->ncab++;
    return VG_OK;
}

/* a directory entry's name: a string (UTF-16, kept when it is printable ASCII and safe in a path) or a number */
static int entry_name(const vg_reader *c, uint64_t base, uint64_t rsz, uint32_t id, char *out, size_t on)
{
    if (!(id & 0x80000000u)) { snprintf(out, on, "%u", id); return VG_OK; }
    uint64_t o = id & 0x7FFFFFFFu;
    unsigned char b[2 + 2 * PECAB_NAME];
    if (o + 2 > rsz || peh_rd(c, base + o, b, 2) != VG_OK) return VG_ERR;
    uint32_t n = peh_le16(b);
    if (n == 0 || n > PECAB_NAME || o + 2 + 2ull * n > rsz || peh_rd(c, base + o + 2, b + 2, 2 * n) != VG_OK) return VG_ERR;
    if (on <= n) return VG_ERR;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t u = peh_le16(b + 2 + 2 * i);
        int ok = (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') || (u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.';
        if (!ok || (i == 0 && u == '.')) return VG_ERR;
        out[i] = (char)u;
    }
    out[n] = 0;
    return VG_OK;
}

/* one directory (count entries at `o`, relative to the resource section) */
static int dir_count(const vg_reader *c, uint64_t base, uint64_t rsz, uint64_t o, uint32_t *n)
{
    unsigned char h[16];
    if (o + 16 > rsz || peh_rd(c, base + o, h, 16) != VG_OK) return VG_ERR;
    *n = peh_le16(h + 12) + peh_le16(h + 14);
    if (o + 16 + 8ull * *n > rsz) return VG_ERR;
    return VG_OK;
}

/* the IExpress kind: every RT_RCDATA leaf that is exactly one cabinet; (version 2) and every leaf of a NAMED type
 * ("CABFILE") that is exactly one cabinet */
static int scan_rcdata(const vg_reader *c, const peh_info *pi, pscan *S, int v2)
{
    uint32_t rva = rsrc_rva(c);
    if (!rva) return VG_OK;
    const peh_section *rs = NULL;
    for (uint32_t i = 0; i < pi->nsec; ++i)
        if (rva >= pi->sec[i].va && rva - pi->sec[i].va < pi->sec[i].raw_n) rs = &pi->sec[i];
    if (!rs) return VG_OK;
    const uint64_t base = (uint64_t)rs->raw_at + (rva - rs->va), rsz = rs->raw_n - (rva - rs->va);
    uint32_t nt, leaves = 0;
    if (dir_count(c, base, rsz, 0, &nt) != VG_OK) return VG_OK;
    for (uint32_t t = 0; t < nt; ++t) {
        unsigned char e[8];
        if (peh_rd(c, base + 16 + 8ull * t, e, 8) != VG_OK) return VG_ERR;
        const int rcdata = peh_le32(e) == 10, named_type = (peh_le32(e) & 0x80000000u) != 0;
        if ((!rcdata && !(v2 && named_type)) || !(peh_le32(e + 4) & 0x80000000u)) continue;   /* RT_RCDATA (version 2: or a named type), a directory */
        uint64_t d1 = peh_le32(e + 4) & 0x7FFFFFFFu;
        uint32_t nn;
        if (dir_count(c, base, rsz, d1, &nn) != VG_OK) return VG_ERR;
        for (uint32_t k = 0; k < nn; ++k) {
            unsigned char f[8];
            if (peh_rd(c, base + d1 + 16 + 8ull * k, f, 8) != VG_OK) return VG_ERR;
            char name[PECAB_NAME + 1];
            if (!(peh_le32(f + 4) & 0x80000000u)) continue;
            uint64_t d2 = peh_le32(f + 4) & 0x7FFFFFFFu;
            uint32_t nl;
            if (dir_count(c, base, rsz, d2, &nl) != VG_OK) return VG_ERR;
            int named = entry_name(c, base, rsz, peh_le32(f), name, sizeof name) == VG_OK;
            for (uint32_t l = 0; l < nl; ++l) {
                unsigned char g[8], de[16];
                if (++leaves > PECAB_MAX_LEAVES) return VG_ERR;
                if (peh_rd(c, base + d2 + 16 + 8ull * l, g, 8) != VG_OK) return VG_ERR;
                uint64_t lo = peh_le32(g + 4);
                if (lo & 0x80000000u || lo + 16 > rsz || peh_rd(c, base + lo, de, 16) != VG_OK) continue;
                uint32_t drva = peh_le32(de), dn = peh_le32(de + 4);
                uint64_t at = rva_off(pi, drva, dn), cb;
                if (at == UINT64_MAX || dn < 36 || !cab_at(c, at, &cb) || cb != dn) continue;
                if (!named) return VG_ERR;   /* a cabinet whose name is not one a path can take */
                char p[PECAB_NAME + 32];
                const size_t nn_ = strlen(name);
                /* (version 2) a cabinet of another type whose name ends ".cab" keeps its name ("GAME.CAB") */
                const int keep = !rcdata && nn_ > 4 && name[nn_ - 4] == '.' && (name[nn_ - 3] | 32) == 'c' && (name[nn_ - 2] | 32) == 'a' && (name[nn_ - 1] | 32) == 'b';
                if (keep && nl > 1) snprintf(p, sizeof p, "%.*s.%u%s", (int)(nn_ - 4), name, peh_le32(g) & 0xFFFFu, name + nn_ - 4);
                else if (keep) snprintf(p, sizeof p, "%s", name);
                else if (nl > 1) snprintf(p, sizeof p, "%s.%u.cab", name, peh_le32(g) & 0xFFFFu);
                else snprintf(p, sizeof p, "%s.cab", name);
                if (add_cab(S, p, at, cb) != VG_OK) return VG_ERR;
            }
        }
    }
    return VG_OK;
}

/* the Visual Studio 2008 kind: a cabinet in a section's raw data past its virtual size */
static int scan_tail(const vg_reader *c, const peh_info *pi, pscan *S)
{
    unsigned char *buf = NULL;
    int rc = VG_OK;
    for (uint32_t i = 0; i < pi->nsec; ++i) {
        const peh_section *s = &pi->sec[i];
        if (s->vsize == 0 || s->raw_n <= s->vsize || s->raw_n - s->vsize < 36) continue;
        uint64_t from = (uint64_t)s->raw_at + s->vsize, end = (uint64_t)s->raw_at + s->raw_n;
        from = (from + 7) & ~(uint64_t)7;
        uint64_t to = from + PECAB_SCAN < end ? from + PECAB_SCAN : end;
        if (to <= from) continue;
        if (!buf && !(buf = malloc(PECAB_SCAN + 8))) return VG_ERR;
        size_t k = (size_t)(to - from);
        if (peh_rd(c, from, buf, k) != VG_OK) { rc = VG_ERR; break; }
        for (size_t j = 0; j + 8 <= k; j += 8) {
            uint64_t cb;
            if (buf[j] != 'M' || memcmp(buf + j, "MSCF\0\0\0\0", 8) != 0) continue;
            if (!cab_at(c, from + j, &cb) || cb > end - (from + j)) continue;
            if (add_cab(S, "payload.cab", from + j, cb) != VG_OK) { rc = VG_ERR; goto out; }
            break;
        }
    }
out:
    free(buf);
    return rc;
}

static int scan(const vg_reader *c, pscan *S, int v2, char *err, size_t errlen)
{
    peh_info pi;
    memset(S, 0, sizeof *S);
    if (peh_read(c, &pi) != VG_OK) { seterr(err, errlen, "pecab: not a PE file"); return VG_ERR; }
    if (scan_rcdata(c, &pi, S, v2) != VG_OK) { seterr(err, errlen, "pecab: the resources do not read (a cabinet without a name, two of one name, or overlapping)"); return VG_ERR; }
    if (S->ncab == 0 && scan_tail(c, &pi, S) != VG_OK) { seterr(err, errlen, "pecab: out of memory"); return VG_ERR; }
    if (S->ncab == 0) { seterr(err, errlen, "pecab: no cabinet in its resources or past a section's virtual size"); return VG_ERR; }
    /* in file order */
    for (unsigned i = 1; i < S->ncab; ++i)
        for (unsigned j = i; j > 0 && S->cab[j - 1].at > S->cab[j].at; --j) { pcab t = S->cab[j]; S->cab[j] = S->cab[j - 1]; S->cab[j - 1] = t; }
    return VG_OK;
}

static int recognise_v(const vg_reader *c, int v2)
{
    pscan *S = malloc(sizeof *S);
    if (!S) return 0;
    int ok = scan(c, S, v2, NULL, 0) == VG_OK;
    free(S);
    return ok;
}
static int pecab_recognise(const vg_reader *c) { return recognise_v(c, 0); }

static int list_v(const vg_reader *c, int v2, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    pscan *S = malloc(sizeof *S);
    if (!S) { seterr(err, errlen, "pecab: out of memory"); return VG_ERR; }
    int rc = scan(c, S, v2, err, errlen);
    if (rc != VG_OK) { free(S); return rc; }
    /* the stub: every byte in no cabinet */
    vg_extent sx[PECAB_MAX_CABS + 1];
    size_t ns = 0;
    uint64_t at = 0, stub = 0;
    for (unsigned i = 0; i < S->ncab; ++i) {
        if (S->cab[i].at > at) { sx[ns].at = at; sx[ns].n = S->cab[i].at - at; stub += sx[ns].n; ns++; }
        at = S->cab[i].at + S->cab[i].n;
    }
    if (c->size > at) { sx[ns].at = at; sx[ns].n = c->size - at; stub += sx[ns].n; ns++; }
    /* in bytewise path order: the cabinets by name, then (or among them) "stub.exe" */
    unsigned ord[PECAB_MAX_CABS];
    for (unsigned i = 0; i < S->ncab; ++i) ord[i] = i;
    for (unsigned i = 1; i < S->ncab; ++i)
        for (unsigned j = i; j > 0 && strcmp(S->cab[ord[j - 1]].name, S->cab[ord[j]].name) > 0; --j) { unsigned t = ord[j]; ord[j] = ord[j - 1]; ord[j - 1] = t; }
    int stub_done = 0;
    for (unsigned i = 0; i <= S->ncab && rc == VG_OK; ++i) {
        if (i == S->ncab && stub_done) break;   /* (arc-src1: the stub given before a cabinet named after it, the loop ends here) */
        vg_member M;
        memset(&M, 0, sizeof M);
        M.kind = VG_FILE; M.where = VG_IN_CONTAINER;
        if (!stub_done && (i == S->ncab || strcmp("stub.exe", S->cab[ord[i]].name) < 0)) {
            M.path = "stub.exe"; M.size = stub; M.nextents = ns; M.extents = sx;
            stub_done = 1;
            int r0 = fn(user, &M);
            if (r0 == VG_STOP) break;
            if (r0 != VG_OK) { seterr(err, errlen, "pecab: the member callback refused stub.exe"); rc = VG_ERR; break; }
            if (i == S->ncab) break;
            M.extents = NULL; M.nextents = 0;
        }
        vg_extent x = { S->cab[ord[i]].at, S->cab[ord[i]].n };
        M.path = S->cab[ord[i]].name; M.size = x.n; M.nextents = 1; M.extents = &x;
        int r = fn(user, &M);
        if (r == VG_STOP) break;
        if (r != VG_OK) { seterr(err, errlen, "pecab: the member callback refused %s", M.path); rc = VG_ERR; }
    }
    free(S);
    return rc;
}

static int pecab_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 0, fn, user, err, errlen); }

const vg_plugin vg_plugin_pecab = {
    VG_PLUGIN_ABI, "PECAB", 1,
    "Windows programs carrying a Microsoft cabinet in their sections: IExpress's RCDATA \"CABINET\" (instmsia.exe, "
    ".NET 1.1's dotnetfx.exe) and the Visual Studio 2008 self-extractor (vcredist 2008); listed: the cabinets and stub.exe",
    pecab_recognise, pecab_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* VERSION 2 (arc-src1, 12-24) lists as version 1, and also takes a cabinet that is exactly a resource of ANY other
 * type, named or numbered: Microsoft Game Studios' setup programs keep their game's cabinet as a resource of type
 * "CABFILE" (Age of Mythology: Zlota Edycja's Patch/aom_gg/AOM_GoldenGift.exe: "CABFILE/GAME.CAB", 10,363,342 bytes,
 * beside its "SETUPBINARY/SETUPDATA" settings). Such a cabinet's member is its resource's name when that ends ".cab" (any
 * case: "GAME.CAB"), else "<name>.cab" as for RCDATA; with more than one language, the language before the ".cab". Every
 * program version 1 lists, version 2 lists the same (RCDATA is named as before, and the other types add members only
 * where a resource of a named type is exactly a cabinet). Layout PECAB/2 names this listing. */
static int pecab2_recognise(const vg_reader *c) { return recognise_v(c, 1); }
static int pecab2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 1, fn, user, err, errlen); }

const vg_plugin vg_plugin_pecab2 = {
    VG_PLUGIN_ABI, "PECAB", 2,
    "Windows programs carrying a Microsoft cabinet in their sections, as version 1, and a cabinet that is a resource of a "
    "named type (Microsoft Game Studios' \"CABFILE/GAME.CAB\"); listed: the cabinets and stub.exe",
    pecab2_recognise, pecab2_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
