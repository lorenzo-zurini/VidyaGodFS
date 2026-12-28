/* rcf.c - the RCF format plugin, version 1 (vgplugin.h): Radical Entertainment's cement libraries ("*.rcf":
 * "ATG CORE CEMENT LIBRARY", version 2.1, of Scarface: The World Is Yours and Prototype). Over the shared engine
 * (vgseg.h): every file is a stored range (cement.rcf holds further .rcf files: each decoded by this plugin again). It
 * reads no side inputs.
 *
 * THE FORMAT (little-endian). 32 bytes of the magic text (NUL-padded), the version (02 01 00 01), the directory's
 * offset and size, the name table's offset and size, 4 bytes, the file count. The directory: per file 12 bytes, its
 * name's hash, its data's offset and size, sorted by hash. The name table: 8 bytes (the alignment, 0), then per file 4
 * bytes (a time), the alignment, 4 zero bytes, its name's length with its NUL, the name, 3 zero bytes. The names come
 * in the order of the files' data (checked on every library of the game: the hash function is Radical's own and not
 * needed), so the k-th name is the file whose data comes k-th.
 *
 * MEMBERS: every file, by its name as a path ('\' separates folders); when the name table does not read as above,
 * every file is its hash ("0x" and 8 hex digits). Duplicates get "~2", … Recognised: the magic, version 2.1 and a
 * directory that fits.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'R', 'C', 'F', '1', 0, 0 };
#define WHO "rcf"
#define TABLE_MAX (256u << 20)

static const char CEMENT[] = "ATG CORE CEMENT LIBRARY";

typedef struct rhead { uint64_t dir, dirn, nt, ntn, count; } rhead;

static int head(const unsigned char *h, uint64_t size, rhead *r)
{
    if (size < 0x3C || memcmp(h, CEMENT, sizeof CEMENT) != 0 || memcmp(h + 0x20, "\x02\x01\x00\x01", 4) != 0) return 0;
    r->dir = le32(h + 0x24);
    r->dirn = le32(h + 0x28);
    r->nt = le32(h + 0x2C);
    r->ntn = le32(h + 0x30);
    r->count = le32(h + 0x38);
    return r->count <= VG_MAX_MEMBERS && r->dirn == 12 * r->count && r->dir <= size && r->dirn <= size - r->dir && r->nt <= size &&
           r->ntn <= size - r->nt && r->dirn <= TABLE_MAX && r->ntn <= TABLE_MAX;
}

typedef struct rent { uint32_t hash; uint64_t off, size; } rent;

static void sort_by_off(rent *e, rent *tmp, size_t n)
{
    if (n < 2) return;
    size_t h = n / 2;
    sort_by_off(e, tmp, h);
    sort_by_off(e + h, tmp, n - h);
    size_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = e[j].off < e[i].off ? e[j++] : e[i++];
    while (i < h) tmp[k++] = e[i++];
    while (j < n) tmp[k++] = e[j++];
    memcpy(e, tmp, n * sizeof *e);
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x3C];
    rhead r;
    if (c->size < 0x3C || rd(c, 0, h, 0x3C) != VG_OK || !head(h, c->size, &r)) { seterr(err, errlen, "rcf: not a cement library (version 2.1) this plugin reads"); return VG_ERR; }
    unsigned char *d = malloc((size_t)r.dirn + 1), *nt = malloc((size_t)r.ntn + 1);
    rent *e = malloc(((size_t)r.count + 1) * sizeof *e), *tmp = malloc(((size_t)r.count + 1) * sizeof *tmp);
    size_t *nat = malloc(((size_t)r.count + 1) * sizeof *nat), *nln = malloc(((size_t)r.count + 1) * sizeof *nln);
    int rc = VG_ERR;
    if (!d || !nt || !e || !tmp || !nat || !nln) { seterr(err, errlen, "rcf: out of memory"); goto done; }
    if (rd(c, r.dir, d, (size_t)r.dirn) != VG_OK || rd(c, r.nt, nt, (size_t)r.ntn) != VG_OK) { seterr(err, errlen, "rcf: its tables do not read"); goto done; }
    for (uint64_t i = 0; i < r.count; ++i) {
        e[i].hash = le32(d + 12 * i);
        e[i].off = le32(d + 12 * i + 4);
        e[i].size = le32(d + 12 * i + 8);
        if (e[i].off > c->size || e[i].size > c->size - e[i].off) { seterr(err, errlen, "rcf: file %llu's data runs past the end", (unsigned long long)i); goto done; }
    }
    sort_by_off(e, tmp, (size_t)r.count);
    /* the names, in data order */
    int named = r.ntn >= 8;
    uint64_t p = 8;
    for (uint64_t i = 0; named && i < r.count; ++i) {
        if (r.ntn - p < 16) { named = 0; break; }
        uint64_t L = le32(nt + p + 12);
        p += 16;
        if (L == 0 || L > VG_MAX_PATH || r.ntn - p < L + 3 || nt[p + L - 1] != 0) { named = 0; break; }
        nat[i] = (size_t)p;
        nln[i] = (size_t)L - 1;
        p += L + 3;
    }
    for (uint64_t i = 0; i < r.count; ++i) {
        char buf[16];
        if (named) vgs_add_file(P, nt + nat[i], nln[i]);
        else vgs_add_file(P, buf, (size_t)snprintf(buf, sizeof buf, "0x%08x", e[i].hash));
        if (e[i].size) vgs_add_piece(P, e[i].off, e[i].size, e[i].size, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "rcf: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(d);
    free(nt);
    free(e);
    free(tmp);
    free(nat);
    free(nln);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int rcf_recognise(const vg_reader *c)
{
    unsigned char h[0x3C];
    rhead r;
    return c->size >= 0x3C && rd(c, 0, h, 0x3C) == VG_OK && head(h, c->size, &r);
}

VGS_PLUGIN_CALLS(rcf, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_rcf = {
    VG_PLUGIN_ABI, "RCF", 1,
    "Radical cement library (RCF 2.1: Scarface, Prototype): its files stored, named in the order of their data",
    rcf_recognise, rcf_list, rcf_decode, rcf_encoded_size, rcf_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rcf_record_kept
};
