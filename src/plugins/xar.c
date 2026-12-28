/* xar.c - the XAR format plugin, version 1 (vgplugin.h): xar archives (.xar, .pkg's payload containers, .xip, Safari
 * extensions; shared-mime-info's test.xar in TimeSplitters' system sources). It reads no side inputs.
 *
 * THE FORMAT (big-endian). A header: "xar!", its size (28, or more with a checksum name), the version (1), the table of
 * contents' compressed and decoded sizes (64-bit), the checksum algorithm (0 none, 1 SHA-1, 2 MD5, 3 named); then the
 * TOC, a zlib stream of XML (<xar><toc>: the checksum's place in the heap, then <file> elements, nested for folders,
 * each with its <name>, <type> (file, directory, symlink, hardlink) and, for data, <data> holding <offset> and <length>
 * in the heap, the decoded <size> and the <encoding style="..."> (application/octet-stream: stored; application/x-gzip:
 * a zlib stream; bzip2, lzma, xz: others)); then the HEAP, where the offsets count from.
 *
 * Over the shared engine (vgseg.h): the TOC is a ZLIB piece (its XML in the content, no member's), a stored file's data a
 * STORED piece, a gzip one a ZLIB piece. A file is a member by its path (its folders' names, then its own; XML entities
 * read; a name given in base64 is decoded); a folder is listed by the members under it; a file of no data is a member of
 * no bytes. A file whose data is encoded otherwise (bzip2, lzma, xz) is left in the gaps and listed nowhere. Everything
 * else (the header, the checksums, the heap's other bytes) is GAP, kept in the record.
 *
 * RECORD LAYOUT XAR/1: vgseg.h's record (magic "VGXAR001").
 *
 * Bounds: the TOC decoded at most XAR_TOC_MAX bytes; folders at most 256 deep. Recognised: "xar!", a header size of 28
 * or more, version 1, a TOC that fits the file.
 */
#include "vgsegplug.h"

#include <zlib.h>

#define WHO "xar"
#define XAR_TOC_MAX (64u << 20)
#define DEPTH 256
static const char MAGIC[8] = { 'V', 'G', 'X', 'A', 'R', '0', '0', '1' };

static uint64_t be64(const unsigned char *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }
static unsigned be16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }

typedef struct head { uint64_t hsize, tclen, tulen; } head;

static int head_of(const vg_reader *c, head *h)
{
    unsigned char b[28];
    if (c->size < 28 || rd(c, 0, b, 28) != VG_OK || memcmp(b, "xar!", 4) != 0 || be16(b + 6) != 1) return -1;
    h->hsize = be16(b + 4);
    h->tclen = be64(b + 8);
    h->tulen = be64(b + 16);
    if (h->hsize < 28 || h->hsize > c->size || h->tclen > c->size - h->hsize || h->tulen > XAR_TOC_MAX) return -1;
    return 0;
}

/* the TOC inflated (exactly tulen bytes) */
static unsigned char *toc_of(const vg_reader *c, const head *h, char *err, size_t errlen)
{
    unsigned char *in = malloc(h->tclen ? (size_t)h->tclen : 1), *out = malloc((size_t)h->tulen + 1);
    if (!in || !out) { free(in); free(out); seterr(err, errlen, WHO ": out of memory"); return NULL; }
    uLongf on = (uLongf)h->tulen;
    if (rd(c, h->hsize, in, (size_t)h->tclen) != VG_OK || uncompress(out, &on, in, (uLong)h->tclen) != Z_OK || on != h->tulen) {
        free(in); free(out);
        seterr(err, errlen, WHO ": the table of contents does not inflate to its stated size");
        return NULL;
    }
    free(in);
    out[on] = 0;
    return out;
}

/* ---- a small XML reader: elements, attributes, text ---------------------------------------------------------------- */

/* text [a, b) with the five entities and &#N; / &#xN; read, into out (room b - a + 1): its length */
static size_t unescape(const char *a, const char *b, char *out)
{
    size_t o = 0;
    while (a < b) {
        if (*a == '&') {
            const char *semi = memchr(a, ';', (size_t)(b - a));
            if (semi) {
                const size_t n = (size_t)(semi - a);
                unsigned long cp = 0;
                if (n == 4 && !memcmp(a, "&amp", 4)) cp = '&';
                else if (n == 3 && !memcmp(a, "&lt", 3)) cp = '<';
                else if (n == 3 && !memcmp(a, "&gt", 3)) cp = '>';
                else if (n == 5 && !memcmp(a, "&quot", 5)) cp = '"';
                else if (n == 5 && !memcmp(a, "&apos", 5)) cp = '\'';
                else if (n > 2 && a[1] == '#') cp = a[2] == 'x' ? strtoul(a + 3, NULL, 16) : strtoul(a + 2, NULL, 10);
                if (cp && cp < 0x110000 && (cp < 0xD800 || cp > 0xDFFF) && (size_t)(semi + 1 - a) >= 4) {
                    if (cp < 0x80) out[o++] = (char)cp;
                    else if (cp < 0x800) { out[o++] = (char)(0xC0 | cp >> 6); out[o++] = (char)(0x80 | (cp & 63)); }
                    else if (cp < 0x10000) { out[o++] = (char)(0xE0 | cp >> 12); out[o++] = (char)(0x80 | ((cp >> 6) & 63)); out[o++] = (char)(0x80 | (cp & 63)); }
                    else { out[o++] = (char)(0xF0 | cp >> 18); out[o++] = (char)(0x80 | ((cp >> 12) & 63)); out[o++] = (char)(0x80 | ((cp >> 6) & 63)); out[o++] = (char)(0x80 | (cp & 63)); }
                    a = semi + 1;
                    continue;
                }
            }
        }
        out[o++] = *a++;
    }
    return o;
}

static size_t unbase64(const char *a, size_t n, char *out)
{
    size_t o = 0;
    unsigned v = 0;
    int bits = 0;
    for (size_t i = 0; i < n; ++i) {
        const char c = a[i];
        int d = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
        if (d < 0) continue;
        v = v << 6 | (unsigned)d;
        bits += 6;
        if (bits >= 8) { bits -= 8; out[o++] = (char)((v >> bits) & 255); }
    }
    return o;
}

/* an attribute's value in a start tag [a, b) (NULL: none), its length in *n */
static const char *attr(const char *a, const char *b, const char *name, size_t *n)
{
    const size_t nl = strlen(name);
    for (const char *p = a; p + nl + 2 < b; ++p)
        if ((p[-1] == ' ' || p[-1] == '\t' || p[-1] == '\n' || p[-1] == '\r') && !memcmp(p, name, nl) && p[nl] == '=' && (p[nl + 1] == '"' || p[nl + 1] == '\'')) {
            const char q = p[nl + 1];
            const char *v = p + nl + 2, *e = memchr(v, q, (size_t)(b - v));
            if (!e) return NULL;
            *n = (size_t)(e - v);
            return v;
        }
    return NULL;
}

typedef struct xfile {
    char *name;                 /* (malloc'd, unescaped) */
    int parent, is_dir, has_data, ok_kind, b64;
    uint64_t off, len, size;
    int enc;                    /* 0 stored, 1 zlib, 2 other */
} xfile;

typedef struct xtoc { xfile *f; size_t n, cap; } xtoc;

static void xtoc_free(xtoc *T)
{
    for (size_t i = 0; i < T->n; ++i) free(T->f[i].name);
    free(T->f);
    memset(T, 0, sizeof *T);
}

/* the <file> elements of the TOC text t[0, n) */
static int toc_files(const char *t, size_t n, xtoc *T, char *err, size_t errlen)
{
    memset(T, 0, sizeof *T);
    const char *p = t, *end = t + n;
    /* the element stack: names (by pointer and length) and, for <file>, its index */
    const char *sn[64];
    size_t sl[64];
    int sf[64], depth = 0, cur = -1;
    const char *text = NULL;
    int fdepth = 0;
    while (p < end) {
        const char *lt = memchr(p, '<', (size_t)(end - p));
        if (!lt) break;
        const char *gt = memchr(lt, '>', (size_t)(end - lt));
        if (!gt) goto bad;
        if (lt[1] == '?' || lt[1] == '!') { p = gt + 1; continue; }
        if (lt[1] == '/') {   /* an end tag */
            const char *nm = lt + 2;
            size_t nl = 0;
            while (nm + nl < gt && nm[nl] != ' ' && nm[nl] != '>') ++nl;
            if (!depth || sl[depth - 1] != nl || memcmp(sn[depth - 1], nm, nl)) goto bad;
            --depth;
            if (cur >= 0 && text && depth >= 1) {
                /* text of an element of the current file: <name>, <type> (the file's own), or <data>'s children */
                const char *parent = depth >= 1 ? sn[depth - 1] : "";
                const size_t pl = depth >= 1 ? sl[depth - 1] : 0;
                xfile *f = &T->f[cur];
                const size_t tn = (size_t)(lt - text);
                if (pl == 4 && !memcmp(parent, "file", 4) && sf[depth - 1] == cur) {
                    if (nl == 4 && !memcmp(nm, "name", 4) && !f->name) {
                        f->name = malloc(tn * 3 + 2);
                        if (!f->name) goto oom;
                        size_t k = unescape(text, lt, f->name);
                        f->name[k] = 0;
                        if (f->b64) {   /* (base64: decoded once its text is read) */
                            char *d = malloc(k + 1);
                            if (!d) goto oom;
                            const size_t dk = unbase64(f->name, k, d);
                            d[dk] = 0;
                            free(f->name);
                            f->name = d;
                        }
                    } else if (nl == 4 && !memcmp(nm, "type", 4)) {
                        if (tn == 9 && !memcmp(text, "directory", 9)) f->is_dir = 1;
                        else if (!(tn == 4 && !memcmp(text, "file", 4))) f->ok_kind = -1;   /* links, devices: no member */
                    }
                } else if (pl == 4 && !memcmp(parent, "data", 4) && depth >= 2 && sl[depth - 2] == 4 && !memcmp(sn[depth - 2], "file", 4) && sf[depth - 2] == cur) {
                    char num[32];
                    const size_t k = tn < sizeof num - 1 ? tn : sizeof num - 1;
                    memcpy(num, text, k);
                    num[k] = 0;
                    const uint64_t v = strtoull(num, NULL, 10);
                    if (nl == 6 && !memcmp(nm, "offset", 6)) f->off = v;
                    else if (nl == 6 && !memcmp(nm, "length", 6)) f->len = v;
                    else if (nl == 4 && !memcmp(nm, "size", 4)) f->size = v;
                }
            }
            if (nl == 4 && !memcmp(nm, "file", 4)) { cur = T->f[cur].parent; --fdepth; }
            text = NULL;
            p = gt + 1;
            continue;
        }
        /* a start tag (or an empty one) */
        const char *nm = lt + 1;
        size_t nl = 0;
        while (nm + nl < gt && nm[nl] != ' ' && nm[nl] != '>' && nm[nl] != '/' && nm[nl] != '\t' && nm[nl] != '\n' && nm[nl] != '\r') ++nl;
        const int empty = gt[-1] == '/';
        if (nl == 4 && !memcmp(nm, "file", 4) && !empty) {
            if (++fdepth > DEPTH) { seterr(err, errlen, WHO ": folders deeper than %d", DEPTH); goto fail; }
            if (T->n == T->cap) {
                const size_t c2 = T->cap ? T->cap * 2 : 64;
                if (c2 > VG_MAX_MEMBERS) goto bad;
                xfile *nf = realloc(T->f, c2 * sizeof *nf);
                if (!nf) goto oom;
                T->f = nf;
                T->cap = c2;
            }
            memset(&T->f[T->n], 0, sizeof T->f[T->n]);
            T->f[T->n].parent = cur;
            cur = (int)T->n++;
        }
        const int under_file = cur >= 0 && depth >= 1 && sl[depth - 1] == 4 && !memcmp(sn[depth - 1], "file", 4) && sf[depth - 1] == cur;
        if (under_file && nl == 4 && !memcmp(nm, "name", 4)) {
            size_t an;
            const char *v = attr(nm, gt, "enctype", &an);
            if (v && an == 6 && !memcmp(v, "base64", 6)) T->f[cur].b64 = 1;
        }
        if (cur >= 0 && nl == 8 && !memcmp(nm, "encoding", 8) && depth >= 2 && sl[depth - 1] == 4 && !memcmp(sn[depth - 1], "data", 4) && sl[depth - 2] == 4 && !memcmp(sn[depth - 2], "file", 4) && sf[depth - 2] == cur) {
            size_t an;
            const char *v = attr(nm, gt, "style", &an);
            xfile *f = &T->f[cur];
            f->has_data = 1;
            if (v && an == 24 && !memcmp(v, "application/octet-stream", 24)) f->enc = 0;
            else if (v && an == 18 && !memcmp(v, "application/x-gzip", 18)) f->enc = 1;
            else f->enc = 2;
        }
        if (under_file && nl == 4 && !memcmp(nm, "data", 4)) T->f[cur].has_data = 1;
        if (!empty) {
            if (depth == 64) goto bad;
            sn[depth] = nm; sl[depth] = nl;
            sf[depth] = (nl == 4 && !memcmp(nm, "file", 4)) ? cur : (depth ? sf[depth - 1] : -1);
            ++depth;
            text = gt + 1;
        }
        p = gt + 1;
    }
    if (depth) goto bad;
    for (size_t i = 0; i < T->n; ++i) if (!T->f[i].name) goto bad;
    return VG_OK;
oom:
    seterr(err, errlen, WHO ": out of memory");
    goto fail;
bad:
    seterr(err, errlen, WHO ": the table of contents does not read as xar's XML");
fail:
    xtoc_free(T);
    return VG_ERR;
}

/* ---- parse -------------------------------------------------------------------------------------------------------- */

static int parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    head h;
    if (head_of(c, &h) != 0) { seterr(err, errlen, WHO ": not a xar archive"); return VG_ERR; }
    unsigned char *t = toc_of(c, &h, err, errlen);
    if (!t) return VG_ERR;
    xtoc T;
    int rc = toc_files((const char *)t, (size_t)h.tulen, &T, err, errlen);
    free(t);
    if (rc != VG_OK) return VG_ERR;
    const uint64_t heap = h.hsize + h.tclen;
    char *path = malloc(VG_MAX_PATH + 1);
    int *chain = malloc(DEPTH * sizeof *chain);
    if (!path || !chain) { seterr(err, errlen, WHO ": out of memory"); rc = VG_ERR; goto out; }
    for (size_t i = 0; i < T.n; ++i) {
        const xfile *f = &T.f[i];
        if (f->is_dir || f->ok_kind < 0 || (f->has_data && f->enc == 2)) continue;
        /* its path: its folders' names, then its own */
        int k = 0;
        for (int j = (int)i; j >= 0 && k < DEPTH; j = T.f[j].parent) chain[k++] = j;
        size_t pl = 0;
        int too_long = 0;
        for (int j = k - 1; j >= 0; --j) {
            const size_t nl = strlen(T.f[chain[j]].name);
            if (pl + nl + 1 > VG_MAX_PATH) { too_long = 1; break; }
            memcpy(path + pl, T.f[chain[j]].name, nl);
            pl += nl;
            if (j) path[pl++] = '/';
        }
        if (too_long) { seterr(err, errlen, WHO ": a path over %u bytes", VG_MAX_PATH); rc = VG_ERR; goto out; }
        if (f->has_data && (f->off > c->size - heap || f->len > c->size - heap - f->off)) { seterr(err, errlen, WHO ": a file's data lies outside the archive"); rc = VG_ERR; goto out; }
        if (f->has_data && f->enc == 0 && f->size != f->len) continue;   /* (stored, but its sizes disagree: unlisted) */
        vgs_add_file(P, path, pl);
        if (f->has_data && f->len) vgs_add_piece(P, heap + f->off, f->len, f->size, f->enc == 0 ? VGS_STORED : VGS_ZLIB);
    }
    /* the TOC's XML: a piece of no member's (a file of no name, dropped from the listing) */
    vgs_add_file(P, "", 0);
    if (h.tclen) vgs_add_piece(P, h.hsize, h.tclen, h.tulen, VGS_ZLIB);
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); rc = VG_ERR; }
out:
    free(path); free(chain);
    xtoc_free(&T);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int xar_recognise(const vg_reader *c)
{
    head h;
    return head_of(c, &h) == 0;
}

static int xar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    P.nf -= 1;   /* (the TOC's file is no member) */
    int rc = vgs_list_parsed(&P, c->size, 0, WHO, fn, user, err, errlen);
    P.nf += 1;
    vgs_parse_free(&P);
    return rc;
}

static int xar_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, &P, err, errlen) != VG_OK) return VG_ERR;
    vgs_stats st;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, &st, err, errlen);
    vgs_parse_free(&P);
    if (rc == VG_OK && st.raw) { seterr(err, errlen, WHO ": %llu streams do not inflate to their stated sizes", (unsigned long long)st.raw); return VG_ERR; }
    return rc;
}

VGS_ENCODERS(xar, MAGIC, WHO)

const vg_plugin vg_plugin_xar = {
    VG_PLUGIN_ABI, "XAR", 1,
    "xar archive: its stored and gzip (zlib) files by path; its table of contents (zlib XML) in the content, no member's; "
    "files of other encodings kept as they are, unlisted",
    xar_recognise, xar_list, xar_decode, xar_encoded_size, xar_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = xar_record_kept
};
