/* tvpk.c - the TVPK format plugin, version 1 (vgplugin.h): Troika's VPK packs ("pack000.vpk" … of Vampire: The
 * Masquerade - Bloodlines; not Valve's VPK, which begins with 0x55AA1234). Over the shared engine (vgseg.h): every file
 * is a stored range. It reads no side inputs.
 *
 * THE FORMAT (little-endian). The files' data, then the directory, then a 9-byte footer: the file count, the
 * directory's offset, and a byte (0 a pack of files; 1 the pack of empty folder entries, pack010.vpk). Per file the
 * directory holds its name's length, its name (no NUL; '/' separates folders), its data's offset and size.
 *
 * MEMBERS: every file, by its name as a path. Duplicates get "~2", … Recognised: a footer whose directory fits between
 * its offset and the footer exactly, and that directory read whole (in pieces, however big): every name of printable
 * bytes and no '\', every file's data inside the data before the directory, the entries ending exactly at the footer, and
 * the files covering the data (at most a quarter of it unclaimed, and none for a pack whose directory is all it holds).
 * The footer alone (9 bytes any file may end with) never claims a file: Silent Hill 2's and Halo's maps, Unity objects
 * and FSB samples did before the directory was always read (12-02).
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'T', 'V', 'P', 'K', '1', 0 };
#define WHO "tvpk"
#define DIR_MAX (256u << 20)

/* the directory's place and count from the footer; 0 when it is not one */
static int foot(const vg_reader *c, uint64_t *count, uint64_t *dir, uint64_t *dirn)
{
    unsigned char f[9];
    if (c->size < 9 || rd(c, c->size - 9, f, 9) != VG_OK || f[8] > 1) return 0;
    *count = le32(f);
    *dir = le32(f + 4);
    if (*dir > c->size - 9 || *count > VG_MAX_MEMBERS) return 0;
    *dirn = c->size - 9 - *dir;
    return *dirn >= 12 * *count && *dirn <= DIR_MAX && (*count > 0 || *dirn == 0);
}

static int parse_dir(const unsigned char *d, uint64_t n, uint64_t count, uint64_t size, vgs_parse *P)
{
    uint64_t i = 0;
    for (uint64_t k = 0; k < count; ++k) {
        if (n - i < 4) return 0;
        uint64_t L = le32(d + i);
        i += 4;
        if (L > VG_MAX_PATH || n - i < L + 8) return 0;
        uint64_t off = le32(d + i + L), sz = le32(d + i + L + 4);
        if (off > size || sz > size - off) return 0;
        if (P) {
            vgs_add_file(P, d + i, (size_t)L);
            if (sz) vgs_add_piece(P, off, sz, sz, VGS_STORED);
        }
        i += L + 8;
    }
    return i == n;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    uint64_t count, dir, dirn;
    if (!foot(c, &count, &dir, &dirn)) { seterr(err, errlen, "tvpk: not a Troika VPK (its footer)"); return VG_ERR; }
    unsigned char *d = malloc((size_t)dirn + 1);
    if (!d || rd(c, dir, d, (size_t)dirn) != VG_OK) { free(d); seterr(err, errlen, "tvpk: the directory does not read"); return VG_ERR; }
    int ok = parse_dir(d, dirn, count, dir, P);
    free(d);
    if (!ok || P->oom) { vgs_parse_free(P); seterr(err, errlen, "tvpk: the directory is not consistent"); return VG_ERR; }
    return VG_OK;
}

/* the directory read in pieces of at most 1 MiB and checked as the comment at the top says: 1 when it is one */
static int dir_checked(const vg_reader *c, uint64_t count, uint64_t dir, uint64_t dirn)
{
    enum { WIN = 1u << 20, ENT_MAX = 4 + VG_MAX_PATH + 8 };
    unsigned char *w = malloc(WIN + ENT_MAX);
    if (!w) return 0;
    uint64_t at = 0, have = 0, base = 0, covered = 0;   /* w holds directory bytes [base, base + have) */
    int ok = 1;
    for (uint64_t k = 0; k < count && ok; ++k) {
        if (at - base + ENT_MAX > have && base + have < dirn) {   /* refill: keep the rest, read up to WIN more */
            uint64_t keep = base + have - at;
            memmove(w, w + (at - base), (size_t)keep);
            base = at;
            uint64_t more = dirn - (base + keep);
            if (more > WIN) more = WIN;
            if (rd(c, dir + base + keep, w + keep, (size_t)more) != VG_OK) { ok = 0; break; }
            have = keep + more;
        }
        const unsigned char *e = w + (at - base);
        uint64_t left = base + have - at;
        if (left < 4) { ok = 0; break; }
        uint64_t L = le32(e);
        if (L == 0 || L > VG_MAX_PATH || left < 4 + L + 8) { ok = 0; break; }
        for (uint64_t i = 0; i < L && ok; ++i) if (e[4 + i] < 0x20 || e[4 + i] == 0x7F || e[4 + i] == '\\') ok = 0;
        uint64_t off = le32(e + 4 + L), sz = le32(e + 4 + L + 4);
        if (off > dir || sz > dir - off) ok = 0;
        covered += sz;
        at += 4 + L + 8;
    }
    free(w);
    if (!ok || at != dirn) return 0;
    /* the files cover the data: three quarters of it at least (overlapping entries could count twice: a rough bound) */
    return dir == 0 || (covered <= dir * 4 && covered * 4 >= dir * 3);
}

static int tvpk_recognise(const vg_reader *c)
{
    uint64_t count, dir, dirn;
    if (!foot(c, &count, &dir, &dirn)) return 0;
    return dir_checked(c, count, dir, dirn);
}

VGS_PLUGIN_CALLS(tvpk, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_tvpk = {
    VG_PLUGIN_ABI, "TVPK", 1,
    "Troika VPK pack (Vampire: The Masquerade - Bloodlines' packNNN.vpk; not Valve's VPK): its files stored",
    tvpk_recognise, tvpk_list, tvpk_decode, tvpk_encoded_size, tvpk_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = tvpk_record_kept
};
