/* pehdr.h - what the plugins of Windows programs with data after their sections share (arc-installers: gmexe.c,
 * pdbembed.c, isetup.c, pftw.c, macrsrc.c): where a PE file's sections' raw data ends (its OVERLAY begins there), its
 * Authenticode signature (the security directory: a file offset and a size), and its sections. Header reads only, every
 * offset checked against the file's size. Included by each such plugin (static inline: no state, no allocation).
 */
#ifndef VG_PEHDR_H
#define VG_PEHDR_H

#include "vgplugin.h"

#include <stdint.h>
#include <string.h>

#define PEH_MAX_SECTIONS 96u

typedef struct peh_section {
    char name[9];
    uint32_t va, vsize, raw_at, raw_n;
} peh_section;

typedef struct peh_info {
    uint64_t end;                 /* where the sections' raw data ends (the largest raw offset + raw size) */
    uint64_t cert_at, cert_n;     /* the security directory (0, 0 when none, or when it does not lie inside the file) */
    uint32_t nsec;
    peh_section sec[PEH_MAX_SECTIONS];
} peh_info;

static inline uint32_t peh_le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static inline uint32_t peh_le32(const unsigned char *p) { return peh_le16(p) | peh_le16(p + 2) << 16; }

static inline int peh_rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

/* VG_OK and *pi filled when c is a PE file (MZ, "PE\0\0", a PE32 or PE32+ optional header) whose sections all lie in
 * the file, else VG_ERR. */
static inline int peh_read(const vg_reader *c, peh_info *pi)
{
    unsigned char h[64], ph[24], om[256];
    memset(pi, 0, sizeof *pi);
    if (c->size < 512 || peh_rd(c, 0, h, 64) || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    uint64_t pe = peh_le32(h + 60);
    if (pe < 64 || pe > c->size - 24 || peh_rd(c, pe, ph, 24) || memcmp(ph, "PE\0\0", 4) != 0) return VG_ERR;
    uint32_t nsec = peh_le16(ph + 6), opt = peh_le16(ph + 20);
    if (nsec == 0 || nsec > PEH_MAX_SECTIONS || opt < 2 || opt > 4096) return VG_ERR;
    size_t on = opt < sizeof om ? opt : sizeof om;
    if (peh_rd(c, pe + 24, om, on)) return VG_ERR;
    uint32_t magic = peh_le16(om);
    if (magic != 0x10b && magic != 0x20b) return VG_ERR;
    size_t dd = magic == 0x10b ? 96 : 112;              /* the data directories */
    if (on >= dd && peh_le32(om + dd - 4) > 4 && on >= dd + 40) {
        uint64_t ca = peh_le32(om + dd + 32), cn = peh_le32(om + dd + 36);
        if (ca && cn && ca <= c->size && cn <= c->size - ca) { pi->cert_at = ca; pi->cert_n = cn; }
    }
    uint64_t st = pe + 24 + opt, e = 0;
    if (st > c->size || (uint64_t)nsec * 40 > c->size - st) return VG_ERR;
    for (uint32_t i = 0; i < nsec; ++i) {
        unsigned char s[40];
        if (peh_rd(c, st + 40ull * i, s, 40)) return VG_ERR;
        peh_section *q = &pi->sec[i];
        memcpy(q->name, s, 8);
        q->name[8] = 0;
        q->vsize = peh_le32(s + 8);
        q->va = peh_le32(s + 12);
        q->raw_n = peh_le32(s + 16);
        q->raw_at = peh_le32(s + 20);
        if (q->raw_n == 0) continue;
        if (q->raw_at > c->size || q->raw_n > c->size - q->raw_at) return VG_ERR;
        if ((uint64_t)q->raw_at + q->raw_n > e) e = (uint64_t)q->raw_at + q->raw_n;
    }
    if (e == 0) return VG_ERR;
    pi->nsec = nsec;
    pi->end = e;
    return VG_OK;
}

/* the section named `name` (up to 8 bytes), or NULL */
static inline const peh_section *peh_find(const peh_info *pi, const char *name)
{
    for (uint32_t i = 0; i < pi->nsec; ++i)
        if (strncmp(pi->sec[i].name, name, 8) == 0) return &pi->sec[i];
    return NULL;
}

#endif /* VG_PEHDR_H */
