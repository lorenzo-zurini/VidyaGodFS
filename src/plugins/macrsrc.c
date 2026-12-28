/* macrsrc.c - the MACRSRC format plugin, version 1 (vgplugin.h): a classic Mac OS resource fork carried after the
 * sections of a Windows program, as QuickTime for Windows' components do (.qtr, .qtx, .qts: a resource-only PE whose
 * overlay is the component's resource fork). A listed-only format: the program and every resource's data are ranges of
 * the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record. It reads no side inputs.
 *
 * THE FORMAT (big-endian; Inside Macintosh: More Macintosh Toolbox, "Resource Manager"). Where the sections end, or (in
 * QuickTime.qts) after a CodeView record lying there, at most 4096 bytes on (F; a fork found later than the sections' end
 * must have its data at 256, as every real one has):
 * the fork's header, u32 the data's offset, the map's offset, the data's length, the map's length (offsets from F);
 * every resource's data in the data area as u32 length then its bytes; the map: 16 bytes (a copy of the header, or
 * zeros), 4 + 2 + 2 bytes, u16 the type list's offset and u16 the name list's offset (from the map's start); the type
 * list: u16 the number of types minus 1, then per type 4 bytes (its code), u16 its number of resources minus 1, u16
 * its reference list's offset (from the type list's start); a reference: u16 the resource's id, u16 its name's offset
 * in the name list (FFFFh: none), a byte of attributes, u24 its data's offset (from the data area's start), 4 bytes.
 * A name: a length byte and that many bytes. What follows the map (the real files pad the program to a multiple of 512
 * bytes with whatever was in memory) is in no member.
 *
 * A DATA FORK may come first (QuickTimeMusicalInstruments.qtx: a RIFF file, a DLS sound bank, the fork right after
 * it): member "datafork.dls" (form "DLS ") or "datafork.riff".
 *
 * MEMBERS: "program.dll" (bytes 0 to the sections' end), and per resource "<type>/<id>" (the id signed, in decimal; the type's four
 * bytes as a folder name, Windows-1252 read as arcnames.h reads names, a '/' or '\' in it as %2F or %5C), with " " and
 * its name after the id when it has one. Two references to the same data are two members over the same range.
 *
 * RECORD: none (listed only; layout MACRSRC/1 names this listing, which never changes within this version).
 *
 * Recognised: a PE whose overlay begins with a header whose data and map lie inside the file, the data area before
 * the map, the map at least 30 bytes, every type list, reference and name inside the map and every resource's data
 * inside the data area. At most 4096 types and VG_MAX_MEMBERS resources.
 */
#include "vgplugin.h"
#include "arcnames.h"
#include "pehdr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WHO "macrsrc"
#define MAP_MAX (16u << 20)
#define SCAN_MAX 4096u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t be16(const unsigned char *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint32_t be24(const unsigned char *p) { return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]; }
static uint32_t be32(const unsigned char *p) { return be16(p) << 16 | be16(p + 2); }

typedef struct rs {
    uint64_t f;                      /* the fork's start (the sections' end) */
    vgarc_entry *e;
    size_t n;
    char *names;                     /* the members' names, back to back */
    size_t *name_at;
} rs;

static void rs_free(rs *r) { free(r->e); free(r->names); free(r->name_at); memset(r, 0, sizeof *r); }

static int read_rs(const vg_reader *c, rs *r)
{
    memset(r, 0, sizeof *r);
    peh_info *pi = malloc(sizeof *pi);
    if (!pi) return VG_ERR;
    int ok = peh_read(c, pi) == VG_OK;
    uint64_t e = pi->end, f = 0;
    free(pi);
    if (!ok || e > c->size - 16) return VG_ERR;
    /* the fork right after the sections, or after the debug directory's data that lies there (a CodeView record):
       the first offset within SCAN_MAX bytes whose header holds */
    unsigned char sb[SCAN_MAX + 16];
    uint64_t df = 0;                                         /* a data fork before it (a RIFF file): its size */
    {
        unsigned char rh[12];
        if (c->size - e >= 12 + 16 && peh_rd(c, e, rh, 12) == VG_OK && memcmp(rh, "RIFF", 4) == 0) {
            uint64_t rn = (uint64_t)peh_le32(rh + 4) + 8;
            if (rn <= c->size - e - 16) df = rn;
        }
    }
    size_t sn = c->size - e - df < sizeof sb ? (size_t)(c->size - e - df) : sizeof sb;
    if (peh_rd(c, e + df, sb, sn) != VG_OK) return VG_ERR;
    uint64_t doff = 0, moff = 0, dlen = 0, mlen = 0, room = 0;
    int found = 0;
    for (size_t k = 0; k + 16 <= sn && k <= SCAN_MAX && !found; ++k) {
        const unsigned char *h = sb + k;
        f = e + df + k;
        doff = be32(h); moff = be32(h + 4); dlen = be32(h + 8); mlen = be32(h + 12); room = c->size - f;
        found = doff >= 16 && doff <= room && dlen <= room - doff && moff >= doff + dlen && moff <= room && mlen <= room - moff &&
                mlen >= 30 && mlen <= MAP_MAX && (k == 0 || doff == 256) && (df == 0 || k == 0);
    }
    if (!found) return VG_ERR;
    unsigned char *m = malloc((size_t)mlen);
    if (!m) return VG_ERR;
    int rc = VG_ERR;
    if (peh_rd(c, f + moff, m, (size_t)mlen) != VG_OK) goto done;
    uint32_t tl = be16(m + 24), nl = be16(m + 26);
    if (tl + 2 > mlen || nl > mlen) goto done;
    uint32_t ntypes = be16(m + tl) + 1;
    if (ntypes > 4096 || tl + 2 + 8ull * ntypes > mlen) goto done;
    size_t total = 0;
    for (uint32_t t = 0; t < ntypes; ++t) total += be16(m + tl + 2 + 8 * t + 4) + 1;
    if (total + 1 > VG_MAX_MEMBERS) goto done;
    r->e = calloc(total + 2, sizeof *r->e);
    r->name_at = calloc(total + 2, sizeof *r->name_at);
    r->names = malloc((total + 2) * (4 * 3 + 8 + 256 + 2) + 16);
    if (!r->e || !r->name_at || !r->names) goto done;
    size_t nn = 0;
    for (uint32_t t = 0; t < ntypes; ++t) {
        const unsigned char *ty = m + tl + 2 + 8 * t;
        uint32_t cnt = be16(ty + 4) + 1, ref = tl + be16(ty + 6);
        if (ref + 12ull * cnt > mlen) goto done;
        char tn[13];
        size_t tk = 0;
        for (int i = 0; i < 4; ++i) {
            unsigned char b = ty[i];
            if (b == '/' || b == '\\' || b == '%') tk += (size_t)snprintf(tn + tk, sizeof tn - tk, "%%%02X", b);
            else tn[tk++] = (char)b;
        }
        for (uint32_t k = 0; k < cnt; ++k) {
            const unsigned char *x = m + ref + 12 * k;
            int id = (int16_t)be16(x);
            uint32_t no = be16(x + 2), da = be24(x + 5);
            unsigned char lb[4];
            if (da > dlen || dlen - da < 4 || peh_rd(c, f + doff + da, lb, 4) != VG_OK) goto done;
            uint64_t len = be32(lb);
            if (len > dlen - da - 4) goto done;
            char *p = r->names + nn;
            size_t w = 0;
            memcpy(p, tn, tk); w = tk;
            w += (size_t)sprintf(p + w, "/%d", id);
            if (no != 0xFFFF) {
                if (nl + no >= mlen || nl + no + 1ull + m[nl + no] > mlen) goto done;
                uint32_t l = m[nl + no];
                p[w++] = ' ';
                for (uint32_t i = 0; i < l; ++i) {
                    unsigned char b = m[nl + no + 1 + i];
                    p[w++] = (char)(b == '/' || b == '\\' ? '_' : b);
                }
            }
            size_t i = r->n++;
            r->name_at[i] = nn;
            r->e[i].name_n = w;
            r->e[i].at = f + doff + da + 4;
            r->e[i].n = len;
            nn += w;
        }
    }
    size_t i = r->n++;
    memcpy(r->names + nn, "program.dll", 11);
    r->name_at[i] = nn; r->e[i].name_n = 11; r->e[i].at = 0; r->e[i].n = e;
    nn += 11;
    if (df) {
        unsigned char form[4];
        const char *dn = peh_rd(c, e + 8, form, 4) == VG_OK && memcmp(form, "DLS ", 4) == 0 ? "datafork.dls" : "datafork.riff";
        i = r->n++;
        memcpy(r->names + nn, dn, strlen(dn));
        r->name_at[i] = nn; r->e[i].name_n = strlen(dn); r->e[i].at = e; r->e[i].n = df;
        nn += strlen(dn);
    }
    for (size_t k = 0; k < r->n; ++k) r->e[k].name = (const unsigned char *)r->names + r->name_at[k];
    r->f = f;
    rc = VG_OK;
done:
    free(m);
    if (rc != VG_OK) rs_free(r);
    return rc;
}

static int macrsrc_recognise(const vg_reader *c)
{
    rs r;
    if (read_rs(c, &r) != VG_OK) return 0;
    rs_free(&r);
    return 1;
}

static int macrsrc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rs r;
    if (read_rs(c, &r) != VG_OK) { seterr(err, errlen, WHO ": not a program with a Mac resource fork after its sections"); return VG_ERR; }
    int rc = vgarc_emit(r.e, r.n, 0, VG_IN_CONTAINER, WHO, fn, user, err, errlen);
    rs_free(&r);
    return rc;
}

const vg_plugin vg_plugin_macrsrc = {
    VG_PLUGIN_ABI, "MACRSRC", 1,
    "Windows program carrying a classic Mac OS resource fork (QuickTime for Windows' .qtr/.qtx/.qts): the program and every "
    "resource's data by type and id",
    macrsrc_recognise, macrsrc_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
