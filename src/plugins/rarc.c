/* rarc.c - the RARC format plugin, version 1 (vgplugin.h): Nintendo's GameCube and Wii archives ("*.arc", and the
 * content of a Yaz0 ".szs": Pikmin, Pikmin 2, The Wind Waker, Twilight Princess, Super Mario Galaxy, …). Over the
 * shared engine (vgseg.h): every file is a stored range (a file kept Yaz0-compressed inside is decoded by its own
 * plugin). It reads no side inputs.
 *
 * THE FORMAT (big-endian). "RARC", the file's size, the header's size (0x20), the data's offset and length (from 0x20),
 * three words. The info block at 0x20: the node count and offset, the entry count and offset, the string table's size
 * and offset (offsets from 0x20), the file count (2 bytes), a sync flag, 5 bytes. A NODE (16 bytes, the first the root):
 * a 4-character type, its name's offset, its name's hash (2), its entry count (2), its first entry's index. An ENTRY
 * (20 bytes): an id (0xFFFF for a folder), its name's hash, its type (bit 0x02: a folder), a byte, its name's offset
 * (2), then for a file its data's offset (from the data's start) and size, for a folder its node's index; 4 bytes.
 *
 * MEMBERS: every file, by its path from the root node (the root's own name first: "arc/model/foo.bmd"); "." and ".."
 * are not followed. A node met twice (a loop) is refused. Duplicates get "~2", … Recognised: "RARC", a header size of
 * 0x20 and tables that fit.
 */
#include "vgsegplug.h"

static const char MAGIC[8] = { 'V', 'G', 'R', 'A', 'R', 'C', '1', 0 };
#define WHO "rarc"
#define TABLE_MAX (64u << 20)

static uint32_t be16(const unsigned char *p) { return (uint32_t)p[0] << 8 | p[1]; }

typedef struct rinfo { uint64_t data, nodes, nn, ents, ne, str, strn; } rinfo;

static int head(const unsigned char *h, uint64_t size, rinfo *r)
{
    if (size < 0x40 || memcmp(h, "RARC", 4) != 0 || be32(h + 8) != 0x20) return 0;
    r->data = 0x20ull + be32(h + 12);
    r->nn = be32(h + 0x20);
    r->nodes = 0x20ull + be32(h + 0x24);
    r->ne = be32(h + 0x28);
    r->ents = 0x20ull + be32(h + 0x2C);
    r->strn = be32(h + 0x30);
    r->str = 0x20ull + be32(h + 0x34);
    return r->nn >= 1 && r->nn <= VG_MAX_MEMBERS && r->ne <= VG_MAX_MEMBERS && r->data <= size && r->nodes <= size &&
           16 * r->nn <= size - r->nodes && r->ents <= size && 20 * r->ne <= size - r->ents && r->str <= size &&
           r->strn <= size - r->str && 16 * r->nn + 20 * r->ne + r->strn <= TABLE_MAX;
}

typedef struct walk {
    const vg_reader *c;
    rinfo r;
    unsigned char *nodes, *ents, *str;
    unsigned char *seen;
    vgs_parse *P;
    char *path;
    char *err;
    size_t errlen;
} walk;

/* the name at offset o of the string table: its length, or -1 */
static long name_at(const walk *w, uint64_t o, const char **s)
{
    if (o >= w->r.strn) return -1;
    const unsigned char *z = memchr(w->str + o, 0, (size_t)(w->r.strn - o));
    if (!z) return -1;
    *s = (const char *)w->str + o;
    return (long)(z - (w->str + o));
}

static int visit(walk *w, uint64_t node, size_t plen, int depth)
{
    if (node >= w->r.nn || w->seen[node] || depth > 256) { seterr(w->err, w->errlen, "rarc: node %llu is met twice or does not exist", (unsigned long long)node); return VG_ERR; }
    w->seen[node] = 1;
    const unsigned char *nd = w->nodes + 16 * node;
    uint64_t cnt = be16(nd + 10), first = be32(nd + 12);
    if (first > w->r.ne || cnt > w->r.ne - first) { seterr(w->err, w->errlen, "rarc: node %llu's entries are outside the table", (unsigned long long)node); return VG_ERR; }
    for (uint64_t k = first; k < first + cnt; ++k) {
        const unsigned char *e = w->ents + 20 * k;
        const char *nm;
        long nl = name_at(w, be16(e + 6), &nm);
        if (nl < 0) { seterr(w->err, w->errlen, "rarc: entry %llu's name is outside the string table", (unsigned long long)k); return VG_ERR; }
        if ((nl == 1 && nm[0] == '.') || (nl == 2 && nm[0] == '.' && nm[1] == '.')) continue;
        if (plen + 1 + (size_t)nl > VG_MAX_PATH) { seterr(w->err, w->errlen, "rarc: a path longer than %u bytes", VG_MAX_PATH); return VG_ERR; }
        w->path[plen] = '/';
        memcpy(w->path + plen + 1, nm, (size_t)nl);
        size_t np = plen + 1 + (size_t)nl;
        if (e[4] & 0x02) {
            if (visit(w, be32(e + 8), np, depth + 1) != VG_OK) return VG_ERR;
        } else {
            uint64_t off = be32(e + 8), sz = be32(e + 12);
            if (off > w->c->size - w->r.data || sz > w->c->size - w->r.data - off) { seterr(w->err, w->errlen, "rarc: entry %llu's data runs past the end", (unsigned long long)k); return VG_ERR; }
            vgs_add_file(w->P, w->path, np);
            if (sz) vgs_add_piece(w->P, w->r.data + off, sz, sz, VGS_STORED);
        }
    }
    return VG_OK;
}

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    unsigned char h[0x40];
    walk w;
    memset(&w, 0, sizeof w);
    if (c->size < 0x40 || rd(c, 0, h, 0x40) != VG_OK || !head(h, c->size, &w.r)) { seterr(err, errlen, "rarc: not a RARC this plugin reads"); return VG_ERR; }
    w.c = c;
    w.P = P;
    w.err = err;
    w.errlen = errlen;
    w.nodes = malloc(16 * (size_t)w.r.nn);
    w.ents = malloc(20 * (size_t)w.r.ne + 1);
    w.str = malloc((size_t)w.r.strn + 1);
    w.seen = calloc((size_t)w.r.nn, 1);
    w.path = malloc((size_t)VG_MAX_PATH + 2);
    int rc = VG_ERR;
    if (!w.nodes || !w.ents || !w.str || !w.seen || !w.path) { seterr(err, errlen, "rarc: out of memory"); goto done; }
    if (rd(c, w.r.nodes, w.nodes, 16 * (size_t)w.r.nn) != VG_OK || rd(c, w.r.ents, w.ents, 20 * (size_t)w.r.ne) != VG_OK ||
        rd(c, w.r.str, w.str, (size_t)w.r.strn) != VG_OK) { seterr(err, errlen, "rarc: its tables do not read"); goto done; }
    const char *root;
    long rl = name_at(&w, be32(w.nodes + 4), &root);
    if (rl < 0) { seterr(err, errlen, "rarc: the root's name is outside the string table"); goto done; }
    memcpy(w.path, root, (size_t)rl);
    if (visit(&w, 0, (size_t)rl, 0) != VG_OK) goto done;
    if (P->oom) { seterr(err, errlen, "rarc: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(w.nodes);
    free(w.ents);
    free(w.str);
    free(w.seen);
    free(w.path);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int rarc_recognise(const vg_reader *c)
{
    unsigned char h[0x40];
    rinfo r;
    return c->size >= 0x40 && rd(c, 0, h, 0x40) == VG_OK && head(h, c->size, &r);
}

VGS_PLUGIN_CALLS(rarc, parse, MAGIC, WHO, 0)

const vg_plugin vg_plugin_rarc = {
    VG_PLUGIN_ABI, "RARC", 1,
    "Nintendo GameCube/Wii archive (RARC: .arc, a Yaz0 .szs's content): its files stored",
    rarc_recognise, rarc_list, rarc_decode, rarc_encoded_size, rarc_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = rarc_record_kept
};
