/* asar.c - the ASAR format plugin, version 1 (arc-quick6, 12-22): Electron's .asar archives, listed only (every file is
 * one range of the container: list gives VG_IN_CONTAINER extents, there is no decode, no encoder and no record; the
 * container is kept as it is). No side inputs.
 *
 * THE FORMAT (Electron's asar, as Paradox's launcher ships it in resources/app.asar of Europa Universalis IV's and
 * Imperator: Rome's launcher installers). Little-endian 32-bit words: 4 (the size of a first Chromium "pickle" that
 * holds one word), the header's size S, then the header, a second pickle: its payload's size (S - 4), the length L of
 * a string, the string's L bytes (a JSON text, UTF-8) and 0 to 3 bytes to the next multiple of 4. The files' bytes
 * follow from 8 + S. The JSON is a tree of nodes from the root object: a folder is {"files": {<name>: <node>, ...}};
 * a file is {"size": <number>, "offset": "<decimal string>", ...} with its bytes at 8 + S + offset (asar writes the
 * offset as a string; a number is taken too), or {"size": ..., "unpacked": true}, a file asar left OUTSIDE the archive
 * (in the folder <archive>.unpacked beside it: not in this container, so not a member); a link is {"link": "<path>"}.
 * Other keys ("executable", "integrity": the SHA-256 of the file and of each 4 MiB block) are skipped.
 *
 * MEMBERS: every file in the archive by its path (the names from the root joined by '/', through arcnames.h's rules),
 * at its bytes; every folder (an empty one too). A link (no real archive holds one) and an unpacked file are not
 * members. Recognised: the four words consistent (4, S inside the file, the payload S - 4, the string inside it with
 * at most 3 bytes after it), the string a JSON object whose root has "files", and every file's bytes inside the file.
 *
 * Hostile input: the header is at most 64 MiB; JSON nesting at most ASAR_DEPTH levels; names at most VG_MAX_PATH bytes;
 * every number checked before it is used; at most VG_MAX_MEMBERS members.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASAR_HEAD_MAX (64u << 20)
#define ASAR_DEPTH 1024

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- the entries being built (names in one arena) ------------------------------------------------------------------ */

typedef struct asar {
    const unsigned char *j;     /* the JSON */
    size_t n, pos;
    uint64_t base, room;        /* the files' start in the container, and the bytes from there to its end */
    char path[VG_MAX_PATH + 1];
    size_t plen;
    vgarc_entry *e;
    size_t ne, cap;
    unsigned char *names;
    size_t names_n, names_cap;
    size_t *name_at;
    int bad;
} asar;

static void asar_free(asar *a) { free(a->e); free(a->names); free(a->name_at); }

static int add(asar *a, uint32_t kind, uint64_t at, uint64_t n)
{
    if (a->ne >= VG_MAX_MEMBERS) return -1;
    if (a->ne == a->cap) {
        size_t cap = a->cap ? a->cap * 2 : 256;
        vgarc_entry *e = realloc(a->e, cap * sizeof *e);
        if (!e) return -1;
        a->e = e;
        size_t *na = realloc(a->name_at, cap * sizeof *na);
        if (!na) return -1;
        a->name_at = na;
        a->cap = cap;
    }
    if (a->names_n + a->plen > a->names_cap) {
        size_t cap = a->names_cap ? a->names_cap * 2 : 65536;
        while (cap < a->names_n + a->plen) cap *= 2;
        unsigned char *q = realloc(a->names, cap);
        if (!q) return -1;
        a->names = q;
        a->names_cap = cap;
    }
    memcpy(a->names + a->names_n, a->path, a->plen);
    memset(&a->e[a->ne], 0, sizeof a->e[a->ne]);
    a->name_at[a->ne] = a->names_n;
    a->e[a->ne].name_n = a->plen;
    a->e[a->ne].kind = kind;
    a->e[a->ne].at = n ? at : 0;
    a->e[a->ne].n = n;
    a->names_n += a->plen;
    a->ne++;
    return 0;
}

/* ---- JSON (RFC 8259), only what the header needs ------------------------------------------------------------------- */

static void ws(asar *a) { while (a->pos < a->n && (a->j[a->pos] == ' ' || a->j[a->pos] == '\t' || a->j[a->pos] == '\n' || a->j[a->pos] == '\r')) ++a->pos; }

static int lit(asar *a, const char *s)
{
    size_t k = strlen(s);
    if (a->n - a->pos < k || memcmp(a->j + a->pos, s, k) != 0) return 0;
    a->pos += k;
    return 1;
}

static int hex4(asar *a, unsigned *v)
{
    if (a->n - a->pos < 4) return 0;
    *v = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = a->j[a->pos++];
        unsigned d = c >= '0' && c <= '9' ? (unsigned)(c - '0') : c >= 'a' && c <= 'f' ? c - 'a' + 10u : c >= 'A' && c <= 'F' ? c - 'A' + 10u : 16u;
        if (d > 15) return 0;
        *v = *v << 4 | d;
    }
    return 1;
}

/* a string at pos: its decoded UTF-8 bytes into out (cap bytes; NULL: only skipped). Returns its length, or -1 */
static long str(asar *a, char *out, size_t cap)
{
    if (a->pos >= a->n || a->j[a->pos] != '"') return -1;
    ++a->pos;
    size_t k = 0;
    for (;;) {
        if (a->pos >= a->n) return -1;
        unsigned char c = a->j[a->pos++];
        unsigned cp;
        unsigned char u[4];
        size_t un = 1;
        if (c == '"') break;
        if (c < 0x20) return -1;
        if (c != '\\') u[0] = c;
        else {
            if (a->pos >= a->n) return -1;
            c = a->j[a->pos++];
            switch (c) {
            case '"': case '\\': case '/': u[0] = c; break;
            case 'b': u[0] = '\b'; break;
            case 'f': u[0] = '\f'; break;
            case 'n': u[0] = '\n'; break;
            case 'r': u[0] = '\r'; break;
            case 't': u[0] = '\t'; break;
            case 'u':
                if (!hex4(a, &cp)) return -1;
                if (cp >= 0xD800 && cp < 0xDC00) {
                    unsigned lo;
                    if (!lit(a, "\\u") || !hex4(a, &lo) || lo < 0xDC00 || lo > 0xDFFF) return -1;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp < 0xE000) return -1;
                if (cp < 0x80) u[0] = (unsigned char)cp;
                else if (cp < 0x800) { u[0] = (unsigned char)(0xC0 | cp >> 6); u[1] = (unsigned char)(0x80 | (cp & 63)); un = 2; }
                else if (cp < 0x10000) { u[0] = (unsigned char)(0xE0 | cp >> 12); u[1] = (unsigned char)(0x80 | (cp >> 6 & 63)); u[2] = (unsigned char)(0x80 | (cp & 63)); un = 3; }
                else { u[0] = (unsigned char)(0xF0 | cp >> 18); u[1] = (unsigned char)(0x80 | (cp >> 12 & 63)); u[2] = (unsigned char)(0x80 | (cp >> 6 & 63)); u[3] = (unsigned char)(0x80 | (cp & 63)); un = 4; }
                break;
            default: return -1;
            }
        }
        if (out) {
            if (cap - k < un) return -1;
            memcpy(out + k, u, un);
        }
        k += un;
    }
    return (long)k;
}

/* a non-negative integer (digits only) at pos, as a number or, with quoted, inside a string */
static int uint_at(asar *a, uint64_t *v, int quoted)
{
    if (quoted && (a->pos >= a->n || a->j[a->pos++] != '"')) return 0;
    size_t from = a->pos;
    *v = 0;
    while (a->pos < a->n && a->j[a->pos] >= '0' && a->j[a->pos] <= '9') {
        unsigned d = a->j[a->pos++] - '0';
        if (*v > (UINT64_MAX - d) / 10) return 0;
        *v = *v * 10 + d;
    }
    if (a->pos == from || (a->pos - from > 1 && a->j[from] == '0')) return 0;
    if (quoted && (a->pos >= a->n || a->j[a->pos++] != '"')) return 0;
    return 1;
}

static int skip(asar *a, int depth)
{
    if (depth > ASAR_DEPTH) return 0;
    ws(a);
    if (a->pos >= a->n) return 0;
    unsigned char c = a->j[a->pos];
    if (c == '"') return str(a, NULL, 0) >= 0;
    if (c == 't') return lit(a, "true");
    if (c == 'f') return lit(a, "false");
    if (c == 'n') return lit(a, "null");
    if (c == '{' || c == '[') {
        unsigned char close = c == '{' ? '}' : ']';
        ++a->pos;
        ws(a);
        if (a->pos < a->n && a->j[a->pos] == close) { ++a->pos; return 1; }
        for (;;) {
            if (c == '{') {
                ws(a);
                if (str(a, NULL, 0) < 0) return 0;
                ws(a);
                if (!lit(a, ":")) return 0;
            }
            if (!skip(a, depth + 1)) return 0;
            ws(a);
            if (lit(a, ",")) continue;
            if (a->pos < a->n && a->j[a->pos] == close) { ++a->pos; return 1; }
            return 0;
        }
    }
    /* a number: -, digits, a fraction, an exponent */
    size_t from = a->pos;
    if (a->j[a->pos] == '-') ++a->pos;
    while (a->pos < a->n && ((a->j[a->pos] >= '0' && a->j[a->pos] <= '9') || a->j[a->pos] == '.' || a->j[a->pos] == 'e' ||
                             a->j[a->pos] == 'E' || a->j[a->pos] == '+' || a->j[a->pos] == '-')) ++a->pos;
    return a->pos > from && a->j[a->pos - 1] >= '0' && a->j[a->pos - 1] <= '9';
}

static int node(asar *a, int depth);

/* the "files" object of a folder whose path is a->path[0, plen) */
static int children(asar *a, int depth)
{
    if (depth > ASAR_DEPTH) return 0;
    ws(a);
    if (!lit(a, "{")) return 0;
    ws(a);
    if (lit(a, "}")) return 1;
    const size_t plen = a->plen;
    for (;;) {
        ws(a);
        size_t sep = plen ? 1 : 0;
        if (plen + sep >= sizeof a->path) return 0;
        long k = str(a, a->path + plen + sep, sizeof a->path - 1 - plen - sep);
        if (k <= 0) return 0;
        if (sep) a->path[plen] = '/';
        a->plen = plen + sep + (size_t)k;
        ws(a);
        if (!lit(a, ":") || !node(a, depth + 1)) return 0;
        a->plen = plen;
        ws(a);
        if (lit(a, ",")) continue;
        return lit(a, "}");
    }
}

/* a node (an object) at a->path */
static int node(asar *a, int depth)
{
    if (depth > ASAR_DEPTH) return 0;
    ws(a);
    if (!lit(a, "{")) return 0;
    int folder = 0, link = 0, unpacked = 0, has_size = 0, has_off = 0;
    uint64_t size = 0, off = 0;
    ws(a);
    if (!lit(a, "}")) for (;;) {
        ws(a);
        char key[16];
        const size_t at = a->pos;
        long k = str(a, key, sizeof key - 1);
        if (k < 0) {   /* (a long key: not one of ours) */
            a->pos = at;
            if (str(a, NULL, 0) < 0) return 0;
            k = 0;
        }
        key[k] = 0;
        ws(a);
        if (!lit(a, ":")) return 0;
        ws(a);
        if (strcmp(key, "files") == 0 && !folder) {
            folder = 1;
            if (a->plen && add(a, VG_DIR, 0, 0)) { a->bad = 1; return 0; }
            if (!children(a, depth + 1)) return 0;
        } else if (strcmp(key, "size") == 0 && !has_size) {
            if (!uint_at(a, &size, 0)) return 0;
            has_size = 1;
        } else if (strcmp(key, "offset") == 0 && !has_off) {
            if (!uint_at(a, &off, a->pos < a->n && a->j[a->pos] == '"')) return 0;
            has_off = 1;
        } else if (strcmp(key, "unpacked") == 0) {
            if (lit(a, "true")) unpacked = 1;
            else if (!lit(a, "false")) return 0;
        } else if (strcmp(key, "link") == 0) {
            if (str(a, NULL, 0) < 0) return 0;
            link = 1;
        } else if (!skip(a, depth + 1)) return 0;
        ws(a);
        if (lit(a, ",")) continue;
        if (lit(a, "}")) break;
        return 0;
    }
    if (folder) return !link && !has_size && !has_off;
    if (!a->plen) return 0;                       /* the root is a folder */
    if (link) return !has_size && !has_off;
    if (!has_size) return 0;
    if (unpacked) return 1;                       /* outside the archive: not a member */
    if (!has_off || off > a->room || size > a->room - off) return 0;
    if (add(a, VG_FILE, a->base + off, size)) { a->bad = 1; return 0; }
    return 1;
}

/* 1: an asar (a filled with its entries), 0: not */
static int asar_walk(const vg_reader *c, asar *a)
{
    unsigned char h[16];
    memset(a, 0, sizeof *a);
    if (c->size < 16 || c->read(c->ctx, 0, h, 16) != VG_OK) return 0;
    const uint64_t s = le32(h + 4), p = le32(h + 8), l = le32(h + 12);
    if (le32(h) != 4 || s < 8 || s > c->size - 8 || s > ASAR_HEAD_MAX || p != s - 4 || l > p - 4 || p - 4 - l > 3 || l < 2) return 0;
    unsigned char *j = malloc((size_t)l);
    if (!j) return 0;
    if (c->read(c->ctx, 16, j, (size_t)l) != VG_OK || j[0] != '{') { free(j); return 0; }
    a->j = j;
    a->n = (size_t)l;
    a->base = 8 + s;
    a->room = c->size - a->base;
    int ok = node(a, 0);
    if (ok) { ws(a); ok = a->pos == a->n; }
    a->j = NULL;
    free(j);
    if (!ok) { asar_free(a); memset(a, 0, sizeof *a); }
    return ok;
}

static int asar_recognise(const vg_reader *c)
{
    asar *a = malloc(sizeof *a);
    if (!a) return 0;
    int ok = asar_walk(c, a);
    if (ok) asar_free(a);
    free(a);
    return ok;
}

static int asar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    asar *a = malloc(sizeof *a);
    if (!a) { seterr(err, errlen, "asar: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    if (!asar_walk(c, a)) seterr(err, errlen, "asar: not an Electron .asar archive (4, the header's size, a JSON tree of files inside the file)");
    else {
        for (size_t i = 0; i < a->ne; ++i) a->e[i].name = a->names + a->name_at[i];
        rc = vgarc_emit(a->e, a->ne, 0, VG_IN_CONTAINER, "asar", fn, user, err, errlen);
        asar_free(a);
    }
    free(a);
    return rc;
}

const vg_plugin vg_plugin_asar = { VG_PLUGIN_ABI, "ASAR", 1,
    "Electron .asar archive (a pickled JSON tree of names, offsets and sizes; the files back to back), stored files",
    asar_recognise, asar_list, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};
