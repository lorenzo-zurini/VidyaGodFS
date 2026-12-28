/* bfsnd.c - the BFSND format plugin, version 1 (vgplugin.h): Bullfrog's sound banks, as Dungeon Keeper (1997) ships
 * them (SOUND/SOUND.DAT: 839 sounds, 23.6 MB; SOUND/SPEECH.DAT in nine languages: 125 speeches each) and KeeperFX
 * carries them on (SOUND.DAT, 1,067 sounds; speech_<language>.dat in fourteen). A listed-only format: every sound is
 * a whole RIFF WAVE file, one range of the bank, so list gives VG_IN_CONTAINER extents and there is no decode, no
 * encoder and no record. It reads no side inputs. (The preflight took the bank for one RIFF file: it begins with one.)
 *
 * THE FORMAT (little-endian; read from the real files). The SOUNDS, RIFF WAVE files from the bank's data base (0 in
 * every file seen), word-aligned (a padding byte after an odd one in SOUND.DAT); then each bank's DIRECTORY, entries of
 * 32 bytes: the sound's name in 18 bytes ("foot1a.wav", NUL-padded), its offset from the data base, a 32-bit word, its
 * length, 2 more bytes; the first entry is a blank one (no name; its length the bank's data size). Then the TABLE: 18
 * bytes, then records of 16 bytes (the directory's place, the data base, the directory's length, the data's length;
 * FF in every byte for an unused slot), cut where the file's last 4 bytes begin: those give the table's place.
 *
 * MEMBERS: every named sound by its name (one path part; "~2" for a name twice); with more than one bank (none seen),
 * under "bank<slot>/". The padding, the directories and the table stay in the container.
 *
 * Recognised: the table's place inside the file with room for its head and a record, at least one used record whose
 * directory (a whole number of entries, at most 65,536) lies after its data base and before the table, and every named
 * entry of every used record a RIFF file inside [data base, directory), no two sounds overlapping (two entries may name
 * one sound: SOUND.DAT names a few twice; each is listed).
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BF_HEAD 18u
#define BF_REC 16u
#define BF_ENT 32u
#define BF_MAXENT 65536u
#define BF_MAXTAB 65536u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "bfsnd: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}

typedef struct bfm { uint64_t at, n; char name[40]; } bfm;
typedef struct bfs { bfm *m; size_t n; unsigned banks; } bfs;

static int by_at(const void *a, const void *b)
{
    const bfm *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int open_bank(const vg_reader *c, bfs *S, char *err, size_t errlen)
{
    memset(S, 0, sizeof *S);
    unsigned char t4[4];
    if (c->size < 4 + BF_HEAD + BF_REC || rd(c, c->size - 4, t4, 4) != VG_OK) { seterr(err, errlen, "too short"); return VG_ERR; }
    const uint64_t tab = rd32(t4);
    if (tab > c->size - 4 || c->size - 4 - tab < BF_HEAD + BF_REC || c->size - 4 - tab > BF_MAXTAB) { seterr(err, errlen, "no table where the last 4 bytes point"); return VG_ERR; }
    const size_t tn = (size_t)(c->size - 4 - tab);
    unsigned char *T = malloc(tn);
    if (!T || rd(c, tab, T, tn) != VG_OK) { free(T); seterr(err, errlen, "the table does not read"); return VG_ERR; }
    size_t cap = 0;
    int rc = VG_ERR;
    unsigned char *D = NULL;
    for (size_t k = BF_HEAD; k + BF_REC <= tn; k += BF_REC) {
        const unsigned char *r = T + k;
        if (rd32(r) == 0xFFFFFFFFu) continue;
        const uint64_t dir = rd32(r), base = rd32(r + 4), dn = rd32(r + 8);
        if (dn == 0) continue;
        if (dn % BF_ENT || dn / BF_ENT > BF_MAXENT || base > dir || dir > tab || dn > tab - dir) { seterr(err, errlen, "slot %zu's directory (%llu bytes at %llu) does not fit", (k - BF_HEAD) / BF_REC, (unsigned long long)dn, (unsigned long long)dir); goto done; }
        free(D);
        if (!(D = malloc((size_t)dn)) || rd(c, dir, D, (size_t)dn) != VG_OK) { seterr(err, errlen, "a directory does not read"); goto done; }
        S->banks++;
        for (size_t i = 0; i < dn / BF_ENT; ++i) {
            const unsigned char *e = D + i * BF_ENT;
            size_t nl = 0;
            while (nl < 18 && e[nl]) ++nl;
            if (!nl) continue;
            const uint64_t at = base + rd32(e + 18), n = rd32(e + 26);
            unsigned char h[4];
            if (at > dir || n > dir - at || n < 12 || rd(c, at, h, 4) != VG_OK || memcmp(h, "RIFF", 4) != 0) {
                seterr(err, errlen, "sound %zu of slot %zu (%llu bytes at %llu) is not a RIFF file inside its data", i, (k - BF_HEAD) / BF_REC, (unsigned long long)n, (unsigned long long)at);
                goto done;
            }
            if (S->n == cap) {
                size_t nc = cap ? cap * 2 : 256;
                bfm *q = realloc(S->m, nc * sizeof *q);
                if (!q) { seterr(err, errlen, "out of memory"); goto done; }
                S->m = q; cap = nc;
            }
            bfm *m = &S->m[S->n++];
            m->at = at; m->n = n;
            snprintf(m->name, sizeof m->name, "%u/", (unsigned)((k - BF_HEAD) / BF_REC));   /* (the slot, for several banks) */
            const size_t pl = strlen(m->name);
            memcpy(m->name + pl, e, nl); m->name[pl + nl] = 0;
        }
    }
    if (!S->n) { seterr(err, errlen, "no sounds"); goto done; }
    {
        bfm *s = malloc(S->n * sizeof *s);
        if (!s) { seterr(err, errlen, "out of memory"); goto done; }
        memcpy(s, S->m, S->n * sizeof *s);
        qsort(s, S->n, sizeof *s, by_at);
        for (size_t i = 1; i < S->n; ++i) if (s[i].at < s[i - 1].at + s[i - 1].n && !(s[i].at == s[i - 1].at && s[i].n == s[i - 1].n)) { seterr(err, errlen, "%s and %s overlap", strchr(s[i - 1].name, '/') + 1, strchr(s[i].name, '/') + 1); free(s); goto done; }
        free(s);
    }
    rc = VG_OK;
done:
    free(D);
    free(T);
    if (rc != VG_OK) { free(S->m); S->m = NULL; S->n = 0; }
    return rc;
}

static int bf_recognise(const vg_reader *c)
{
    bfs S;
    if (open_bank(c, &S, NULL, 0) != VG_OK) return 0;
    free(S.m);
    return 1;
}

static int bf_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    bfs S;
    if (open_bank(c, &S, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(S.n, sizeof *e);
    char *nm = malloc(S.n * 48);
    int rc = VG_ERR;
    if (!e || !nm) { seterr(err, errlen, "out of memory"); goto done; }
    for (size_t i = 0; i < S.n; ++i) {
        /* one bank: the name alone (one path part); several: "bank<slot>/name" */
        const char *slash = strchr(S.m[i].name, '/');
        if (S.banks == 1) snprintf(nm + i * 48, 48, "%s", slash + 1);
        else snprintf(nm + i * 48, 48, "bank%.*s/%s", (int)(slash - S.m[i].name), S.m[i].name, slash + 1);
        e[i].name = (const unsigned char *)(nm + i * 48); e[i].name_n = strlen(nm + i * 48);
        e[i].at = S.m[i].at; e[i].n = S.m[i].n;
    }
    if (S.banks == 1) rc = vgarc_emit(e, S.n, VGARC_FLAT, VG_IN_CONTAINER, "bfsnd", fn, user, err, errlen);
    else rc = vgarc_emit(e, S.n, 0, VG_IN_CONTAINER, "bfsnd", fn, user, err, errlen);
done:
    free(e);
    free(nm);
    free(S.m);
    return rc;
}

const vg_plugin vg_plugin_bfsnd = {
    VG_PLUGIN_ABI, "BFSND", 1,
    "Bullfrog sound bank (Dungeon Keeper's and KeeperFX's SOUND.DAT and SPEECH.DAT: RIFF WAVE files, 32-byte named "
    "directory entries, a bank table its place in the last 4 bytes); listed",
    bf_recognise, bf_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
