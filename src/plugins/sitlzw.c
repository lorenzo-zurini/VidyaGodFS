/* sitlzw.c - StuffIt's LZW (classic method 2), our own code: sitlzw.h. */
#include "sitlzw.h"

#include <stdlib.h>
#include <string.h>

#define FIRST 257u
#define MAXBITS 14u
#define MAXMAX (1u << MAXBITS)

static unsigned maxcode_of(unsigned nb) { return nb == MAXBITS ? MAXMAX : (1u << nb) - 1u; }

int sitlzw_decode(const uint8_t *src, size_t n, uint8_t *out, size_t outcap, size_t *outlen, sitlzw_info *info)
{
    uint16_t *prefix = malloc(MAXMAX * sizeof *prefix);
    uint8_t *suffix = malloc(MAXMAX), *stack = malloc(MAXMAX + 1);
    if (!prefix || !suffix || !stack) { free(prefix); free(suffix); free(stack); return -1; }
    for (unsigned i = 0; i < 256; ++i) { prefix[i] = 0; suffix[i] = (uint8_t)i; }
    info->nclears = info->npads = 0;
    info->used = 0;
    info->lastbits = 0;
    uint8_t stale[MAXBITS];
    memset(stale, 0, sizeof stale);
    uint64_t gs = 0, total = (uint64_t)n * 8;
    unsigned nb = 9, ci = 0, maxcode = maxcode_of(9), free_ent = FIRST, oldcode = 0, finchar = 0;
    int clear_flg = 0, first = 1, rc = 0;
    size_t o = 0;
    while (o < outcap) {
        /* the next code (compress's getcode) */
        if (clear_flg || ci == 8 || free_ent > maxcode) {
            if (ci > 0) {
                uint64_t touched = ((uint64_t)ci * nb + 7) / 8;
                if (ci < 8) {
                    if (info->npads >= info->maxpads) { rc = -1; break; }
                    sitlzw_pad *P = &info->pads[info->npads++];
                    memset(P, 0, sizeof *P);
                    unsigned used_bits = (ci * nb) & 7;
                    uint64_t lb = gs + touched - 1;
                    P->hi = used_bits && lb < n ? (uint8_t)(src[lb] >> used_bits) : 0;
                    P->n = (uint8_t)(nb - touched);
                    int st = 1, zr = 1;
                    for (unsigned j = (unsigned)touched; j < nb; ++j) {
                        uint8_t v = gs + j < n ? src[gs + j] : 0;
                        if (gs + j >= n) { st = zr = 0; }
                        if (v != stale[j]) st = 0;
                        if (v) zr = 0;
                        P->bytes[j - touched] = v;
                    }
                    P->kind = st ? SITLZW_PAD_STALE : zr ? SITLZW_PAD_ZERO : SITLZW_PAD_BYTES;
                    if (gs + nb > n) { rc = -1; break; }   /* an early end needs its whole group */
                }
                for (unsigned j = 0; j < nb && gs + j < n; ++j) stale[j] = src[gs + j];
                gs += nb;
            }
            if (free_ent > maxcode) { ++nb; maxcode = maxcode_of(nb); }
            if (clear_flg) { nb = 9; maxcode = maxcode_of(9); clear_flg = 0; }
            ci = 0;
        }
        uint64_t bp = gs * 8 + (uint64_t)ci * nb;
        if (bp + nb > total) break;   /* the input ends */
        unsigned code = 0;
        for (unsigned k = 0; k < nb; ++k) code |= (unsigned)(src[(bp + k) >> 3] >> ((bp + k) & 7) & 1) << k;
        ++ci;
        info->used = (bp + nb + 7) / 8;
        unsigned ub = (unsigned)((bp + nb) & 7);
        info->lastbits = ub ? (uint8_t)(src[(bp + nb) >> 3] >> ub) : 0;

        if (first) {
            if (code >= 256) { rc = -1; break; }
            oldcode = finchar = code;
            out[o++] = (uint8_t)code;
            first = 0;
            continue;
        }
        if (code == 256) {
            if (info->nclears >= info->maxclears) { rc = -1; break; }
            info->clears[info->nclears] = o;
            info->clear_src[info->nclears] = gs + nb;   /* the next group: where the code after the clear is */
            /* this group ends early when the next code is read: its padding and buffer, as the restart sees them */
            {
                uint8_t st[MAXBITS];
                memcpy(st, stale, sizeof st);
                for (unsigned j = 0; j < nb && gs + j < n; ++j) st[j] = src[gs + j];
                memcpy(info->clear_stale[info->nclears], st, sizeof st);
                info->clear_pad[info->nclears] = info->npads + (ci < 8 ? 1u : 0u);
            }
            ++info->nclears;
            clear_flg = 1;
            free_ent = FIRST - 1;
            /* compress reads the code after the clear at once; here the loop reads it (it adds the entry at 256) */
            continue;
        }
        unsigned incode = code, sp = 0;
        if (code >= free_ent) {
            if (code > free_ent) { rc = -1; break; }
            stack[sp++] = (uint8_t)finchar;
            code = oldcode;
        }
        while (code >= 256) {
            if (sp >= MAXMAX) { rc = -1; break; }
            stack[sp++] = suffix[code];
            code = prefix[code];
        }
        if (rc) break;
        finchar = suffix[code];
        stack[sp++] = (uint8_t)finchar;
        if (sp > outcap - o) { rc = -1; break; }   /* past the decoded size */
        while (sp) out[o++] = stack[--sp];
        if (free_ent < MAXMAX) { prefix[free_ent] = (uint16_t)oldcode; suffix[free_ent] = (uint8_t)finchar; ++free_ent; }
        oldcode = incode;
    }
    free(prefix); free(suffix); free(stack);
    *outlen = o;
    return rc;
}

/* ---- the encoder ---------------------------------------------------------------------------------------------------- */

#define HBITS 16u
#define HSIZE (1u << HBITS)

typedef struct lzw_w {
    uint8_t *out;
    size_t cap, o;            /* bytes written */
    int bad;
    uint8_t grp[MAXBITS], stale[MAXBITS];
    unsigned nb, ci, maxcode, dfree;
    int clear_flg, first;
    const sitlzw_pad *pads;
    size_t npads, ipad;
} lzw_w;

static void put_bytes(lzw_w *w, const uint8_t *p, size_t n)
{
    if (w->bad || n > w->cap - w->o) { w->bad = 1; return; }
    memcpy(w->out + w->o, p, n);
    w->o += n;
}

/* ends the group being written (ci codes in it) */
static void close_group(lzw_w *w)
{
    unsigned touched = (w->ci * w->nb + 7) / 8;
    if (w->ci < 8) {
        const sitlzw_pad *P = w->ipad < w->npads ? &w->pads[w->ipad] : NULL;
        ++w->ipad;
        unsigned used_bits = (w->ci * w->nb) & 7;
        if (P && used_bits) w->grp[touched - 1] |= (uint8_t)(P->hi << used_bits);
        for (unsigned j = touched; j < w->nb; ++j) {
            if (!P || P->kind == SITLZW_PAD_STALE) w->grp[j] = w->stale[j];
            else if (P->kind == SITLZW_PAD_ZERO) w->grp[j] = 0;
            else w->grp[j] = j - touched < sizeof P->bytes ? P->bytes[j - touched] : 0;
        }
    }
    put_bytes(w, w->grp, w->nb);
    memcpy(w->stale, w->grp, w->nb);
}

static void emit(lzw_w *w, unsigned code)
{
    if (w->clear_flg || w->ci == 8 || w->dfree > w->maxcode) {
        if (w->ci > 0) close_group(w);
        if (w->dfree > w->maxcode) { ++w->nb; w->maxcode = maxcode_of(w->nb); }
        if (w->clear_flg) { w->nb = 9; w->maxcode = maxcode_of(9); w->clear_flg = 0; }
        w->ci = 0;
        memset(w->grp, 0, sizeof w->grp);
    }
    unsigned bp = w->ci * w->nb;
    for (unsigned k = 0; k < w->nb; ++k, ++bp)
        if (code >> k & 1) w->grp[bp >> 3] |= (uint8_t)(1u << (bp & 7));
    ++w->ci;
    if (w->first) w->first = 0;
    else if (code == 256) { w->dfree = FIRST - 1; w->clear_flg = 1; }
    else if (w->dfree < MAXMAX) ++w->dfree;
}

size_t sitlzw_encode(const uint8_t *d, size_t dn, const sitlzw_piece *pc, uint8_t *out, size_t cap)
{
    const uint64_t *clears = pc->clears;
    size_t nclears = pc->nclears;
    for (size_t i = 0; i < nclears; ++i)
        if (clears[i] == 0 || clears[i] > dn || (clears[i] == dn && i + 1 != nclears) || (i && clears[i] <= clears[i - 1]))
            return (size_t)-1;
    if (dn == 0) return (size_t)-1;
    uint32_t *hkey = malloc(HSIZE * sizeof *hkey);
    uint16_t *hval = malloc(HSIZE * sizeof *hval);
    if (!hkey || !hval) { free(hkey); free(hval); return (size_t)-1; }
    memset(hkey, 0, HSIZE * sizeof *hkey);
    lzw_w W;
    memset(&W, 0, sizeof W);
    W.out = out; W.cap = cap; W.nb = 9; W.maxcode = maxcode_of(9);
    if (pc->after_clear) { W.dfree = FIRST - 1; W.first = 0; }
    else { W.dfree = FIRST; W.first = 1; }
    if (pc->stale) memcpy(W.stale, pc->stale, sizeof W.stale);
    W.pads = pc->pads; W.npads = pc->npads;
    unsigned efree = FIRST;
    size_t pos = 0, ic = 0;
    int ended_clear = 0;
    while (pos < dn && !W.bad) {
        size_t limit = ic < nclears ? (size_t)clears[ic] : dn;
        unsigned code = d[pos];
        size_t len = 1;
        while (pos + len < limit) {
            uint32_t key = (uint32_t)code << 8 | d[pos + len];
            uint32_t h = (key * 2654435761u) >> (32 - HBITS);
            while (hkey[h] && hkey[h] != key + 1) h = (h + 1) & (HSIZE - 1);
            if (!hkey[h]) break;
            code = hval[h];
            ++len;
        }
        emit(&W, code);
        if (pos + len < limit && efree < MAXMAX) {
            uint32_t key = (uint32_t)code << 8 | d[pos + len];
            uint32_t h = (key * 2654435761u) >> (32 - HBITS);
            while (hkey[h]) h = (h + 1) & (HSIZE - 1);
            hkey[h] = key + 1;
            hval[h] = (uint16_t)efree++;
        }
        pos += len;
        if (ic < nclears && pos == limit) {
            emit(&W, 256);
            memset(hkey, 0, HSIZE * sizeof *hkey);
            efree = FIRST;
            ++ic;
            if (pos == dn) ended_clear = 1;
        }
    }
    if (W.ci > 0 && !W.bad) {
        if (ended_clear) close_group(&W);   /* the clear's group, closed early as the next code would close it */
        else {
            unsigned touched = (W.ci * W.nb + 7) / 8, ub = (W.ci * W.nb) & 7;
            if (ub) W.grp[touched - 1] |= (uint8_t)(pc->lastbits << ub);
            put_bytes(&W, W.grp, touched);
        }
    }
    free(hkey); free(hval);
    return W.bad ? (size_t)-1 : W.o;
}
