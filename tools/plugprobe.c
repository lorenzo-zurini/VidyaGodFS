/* plugprobe: what the format plugins (src/plugins) make of files, recursively. For a file, or every file under a folder:
 * the first plugin that recognises it and lists it (plugins with side inputs are named, not run), then each of its
 * members, decoded through the plugin when it is a coded format, probed the same way at every depth. One line an item:
 *
 *   <depth> <path> <size> <plugin|none|needs-sides:NAME|...> <first 16 bytes, hex> [hints]
 *
 * A member's path is its container's path, '#', the plugin's name, ':', the member's path. Hints say whether an item that
 * no plugin took looks like a container: "sigs=PK:3,RIFF:12" (known signatures found inside, past the start, in the
 * first --scan bytes), "dense=7.98" (bits a byte over samples of the file, shown at 7.5 and up) and "big" (over 1 MiB).
 * Signatures equal to the item's own first bytes are not counted (Ogg pages, RIFF lists). An item no plugin took is marked
 * "CONTAINER?" when it holds other formats' signatures, or is dense (7.5 bits a byte or more) and big, unless it starts as a
 * media file (Ogg, RIFF, PNG, JPEG, MP3, MP4, Bink, Smacker, DDS, FLAC, Matroska).
 *
 *   plugprobe [--depth N] [--max-decode BYTES] [--scan BYTES] [--quiet-plain] [--every] <file or folder>...
 *     --depth N           recurse at most N levels (default 8)
 *     --max-decode BYTES  do not decode a coded container larger than this (default 4 GiB): its members are listed,
 *                         not probed
 *     --scan BYTES        how much of an item the signature scan reads (default 16 MiB)
 *     --quiet-plain       print only items a plugin took and items marked CONTAINER?
 *     --dump DIR PATTERN  also write a copy of every item (any depth) whose path holds PATTERN into DIR ("" for all),
 *                         streamed, named <count>.<tail of its path>; "#dump" lines name them
 *     --dump-max N        at most N copies (default 50)
 *     --dump-head HEX     only copies of items whose first bytes are these (hex)
 *     --only PATH         probe only the members on the way to PATH and under it (PATH as this tool prints it; compared
 *                         from its first '#'), so one deep member is reached without walking the rest
 *     --every             also name, on each item's line, every other plugin that recognises it ("every=NAME v:L" when
 *                         it lists it, ":R" refuses it, ":S" reads side inputs): a file two formats take shows a
 *                         recognise that is too loose
 *     --recmem            (recprobe only: this file built with RECMEM and tools/recmem_alloc.c) run every plugin's
 *                         recognise on each item alone and print "#rec" lines: path, size, plugin, yes/no, its peak heap,
 *                         the bytes it read, its largest read, its number of reads and its time in ms; for every plugin
 *                         that says yes, and for every one whose heap or reads reach --recmem-min BYTES (1 MiB)
 *     --recmem-only       only the "#rec" lines: no listing, no decoding, no members
 *
 * Decoded content goes to unnamed temporary files ($TMPDIR, else /tmp): point TMPDIR at SSD scratch, and run it under
 * a memory limit when it walks real files. Exit 0; 2 on a usage error. */
#define _GNU_SOURCE
#include "vgplugin.h"

#include <ctype.h>
#include <dirent.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int MAXDEPTH = 8, QUIET = 0, EVERY = 0;
static const char *DUMPDIR = NULL, *DUMPPAT = NULL;   /* --dump DIR PATTERN: write items whose path holds PATTERN */
static unsigned DUMPN = 0, DUMPMAX = 50;
static unsigned char DUMPHEAD[16]; static size_t DUMPHEADN = 0;   /* --dump-head HEX: only items starting so */
static const char *ONLY = NULL;    /* --only PATH: probe only the members on the way to this path (and under it) */
static uint64_t MAXDEC = 4ull << 30, SCAN = 16u << 20;

/* ---- --recmem (recprobe): what each recognise costs ------------------------------------------------------------- */
#ifdef RECMEM
#include <time.h>
extern size_t recmem_live, recmem_peak;    /* tools/recmem_alloc.c */
static int RECMEMON = 0, RECONLY = 0;
static uint64_t RECMIN = 1u << 20;
typedef struct csrc { const vg_reader *base; uint64_t bytes, maxn, reads; } csrc;
static int c_read(void *c, uint64_t at, void *b, size_t n)
{
    csrc *x = c;
    x->bytes += n; x->reads++;
    if (n > x->maxn) x->maxn = n;
    return x->base->read(x->base->ctx, at, b, n);
}
static void recmem_item(const vg_reader *r, const char *path)
{
    for (const vg_plugin *const *p = vg_plugins; *p; ++p) {
        if (!(*p)->recognise) continue;
        csrc cs = { r, 0, 0, 0 };
        vg_reader cr = { &cs, r->size, c_read };
        const size_t base = recmem_live;
        recmem_peak = recmem_live;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        const int yes = (*p)->recognise(&cr);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        const size_t heap = recmem_peak - base;
        const double ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
        if (yes || heap >= RECMIN || cs.bytes >= RECMIN)
            printf("#rec\t%s\t%llu\t%s %u\t%s\t%zu\t%llu\t%llu\t%llu\t%.1f\n", path, (unsigned long long)r->size, (*p)->name,
                   (*p)->version, yes ? "yes" : "no", heap, (unsigned long long)cs.bytes, (unsigned long long)cs.maxn,
                   (unsigned long long)cs.reads, ms);
        if (recmem_live != base) printf("#recleak\t%s\t%s %u\t%lld\n", path, (*p)->name, (*p)->version, (long long)(recmem_live - base));
    }
}
#endif

/* ---- readers: a file, or extents of another reader ---------------------------------------------------------------- */

typedef struct fsrc { FILE *f; } fsrc;
static int f_read(void *c, uint64_t at, void *b, size_t n)
{
    FILE *f = ((fsrc *)c)->f;
    if (fseeko(f, (off_t)at, SEEK_SET)) return VG_ERR;
    return fread(b, 1, n, f) == n ? VG_OK : VG_ERR;
}

typedef struct xsrc { const vg_reader *base; vg_extent *ex; size_t n; } xsrc;
static int x_read(void *c, uint64_t at, void *b, size_t n)
{
    xsrc *x = c;
    unsigned char *o = b;
    uint64_t pos = 0;
    for (size_t i = 0; i < x->n && n; ++i) {
        uint64_t e = x->ex[i].n;
        if (at < pos + e) {
            uint64_t off = at - pos, k = e - off < n ? e - off : n;
            if (x->base->read(x->base->ctx, x->ex[i].at + off, o, (size_t)k) != VG_OK) return VG_ERR;
            o += k; n -= (size_t)k; at += k;
        }
        pos += e;
    }
    return n ? VG_ERR : VG_OK;
}

static int w_write(void *c, const void *b, size_t n) { return fwrite(b, 1, n, (FILE *)c) == n ? VG_OK : VG_ERR; }

/* ---- hints ------------------------------------------------------------------------------------------------------- */

static const struct { const char *name; const char *sig; size_t n; } SIGS[] = {
    { "PK", "PK\x03\x04", 4 }, { "Rar", "Rar!\x1a\x07", 6 }, { "7z", "7z\xbc\xaf\x27\x1c", 6 }, { "gz", "\x1f\x8b\x08\x00", 4 }, { "gz", "\x1f\x8b\x08\x08", 4 },
    { "zstd", "\x28\xb5\x2f\xfd", 4 }, { "xz", "\xfd" "7zXZ", 5 }, { "MSCF", "MSCF\0\0\0\0", 8 }, { "ISc(", "ISc(", 4 },
    { "RIFF", "RIFF", 4 }, { "OggS", "OggS\0", 5 }, { "PNG", "\x89PNG\r\n", 6 }, { "DDS", "DDS |", 5 }, { "JFIF", "\xff\xd8\xff\xe0", 4 },
    { "MZ", "MZ\x90\0", 4 }, { "BZh", "BZh91AY", 7 }, { "FSB5", "FSB5", 4 }, { "BKHD", "BKHD", 4 }, { "UE", "\xc1\x83\x2a\x9e", 4 },
    { "UnityFS", "UnityFS", 7 }, { "Yaz0", "Yaz0", 4 }, { "SARC", "SARC", 4 }, { "BSA", "BSA\0", 4 },
};
#define NSIGS (sizeof SIGS / sizeof SIGS[0])

/* a media file whose own format repeats its signature (Ogg pages, RIFF lists) or is dense by nature */
static int media_head(const unsigned char *h, size_t k)
{
    static const char *const M[] = { "OggS", "RIFF", "\x89PNG", "\xff\xd8\xff", "ID3", "BIK", "KB2", "SMK", "DDS ", "fLaC", "\x1a\x45\xdf\xa3" };
    for (size_t i = 0; i < sizeof M / sizeof M[0]; ++i) if (k >= strlen(M[i]) && memcmp(h, M[i], strlen(M[i])) == 0) return 1;
    if (k >= 8 && memcmp(h + 4, "ftyp", 4) == 0) return 1;
    if (k >= 2 && h[0] == 0xFF && (h[1] & 0xE0) == 0xE0) return 1;   /* (MPEG audio) */
    return 0;
}

static void hints(const vg_reader *r, char *out, size_t cap, int *suspect)
{
    unsigned cnt[NSIGS] = { 0 };
    size_t hist[256] = { 0 }, total = 0;
    const size_t B = 1u << 16;
    unsigned char *buf = malloc(B + 16), head[16] = { 0 };
    *suspect = 0;
    out[0] = 0;
    if (!buf) return;
    size_t hk = r->size < 16 ? (size_t)r->size : 16;
    if (hk) r->read(r->ctx, 0, head, hk);
    int media = media_head(head, hk);
    uint64_t lim = r->size < SCAN ? r->size : SCAN;
    for (uint64_t at = 0; at < lim; at += B) {
        size_t k = lim - at < B + 16 ? (size_t)(lim - at) : B + 16;
        if (r->read(r->ctx, at, buf, k) != VG_OK) break;
        size_t scan = k > B ? B : k;
        for (size_t i = (at == 0 ? 1 : 0); i < scan; ++i)
            for (size_t s = 0; s < NSIGS; ++s)
                if (buf[i] == (unsigned char)SIGS[s].sig[0] && i + SIGS[s].n <= k && memcmp(buf + i, SIGS[s].sig, SIGS[s].n) == 0) cnt[s]++;
        for (size_t i = 0; i < scan; ++i) hist[buf[i]]++;
        total += scan;
    }
    /* (and a sample past the scanned part, for the density) */
    if (r->size > lim) for (int q = 1; q <= 16; ++q) {
        uint64_t at = r->size / 17 * (uint64_t)q;
        size_t k = r->size - at < B ? (size_t)(r->size - at) : B;
        if (at < lim || r->read(r->ctx, at, buf, k) != VG_OK) continue;
        for (size_t i = 0; i < k; ++i) hist[buf[i]]++;
        total += k;
    }
    free(buf);
    size_t o = 0;
    int any = 0;
    for (size_t s = 0; s < NSIGS; ++s) if (cnt[s] && !(hk >= SIGS[s].n && memcmp(head, SIGS[s].sig, SIGS[s].n) == 0)) {
        o += (size_t)snprintf(out + o, cap - o, "%s%s:%u", any ? "," : "sigs=", SIGS[s].name, cnt[s]);
        any = 1;
        if (o >= cap) return;
    }
    double h = 0;
    for (int i = 0; i < 256 && total; ++i) if (hist[i]) { double p = (double)hist[i] / (double)total; h -= p * log2(p); }
    if (h >= 7.5 && o < cap) o += (size_t)snprintf(out + o, cap - o, "%sdense=%.2f", o ? " " : "", h);
    if (r->size > (1u << 20) && o < cap) o += (size_t)snprintf(out + o, cap - o, "%sbig", o ? " " : "");
    *suspect = (any && !media) || (!media && h >= 7.5 && r->size > (1u << 20));
}

/* ---- the walk ---------------------------------------------------------------------------------------------------- */

typedef struct mem { char *path; uint64_t size; uint32_t where; vg_extent *ex; size_t n; } mem;
typedef struct mlist { mem *m; size_t n, cap; } mlist;

static int collect(void *user, const vg_member *m)
{
    mlist *l = user;
    if (m->kind != VG_FILE) return VG_OK;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        mem *q = realloc(l->m, cap * sizeof *q);
        if (!q) return VG_STOP;
        l->m = q;
        l->cap = cap;
    }
    mem *x = &l->m[l->n++];
    x->path = strdup(m->path);
    x->size = m->size;
    x->where = m->where;
    x->n = m->nextents;
    x->ex = malloc((m->nextents ? m->nextents : 1) * sizeof *x->ex);
    if (x->ex && m->nextents) memcpy(x->ex, m->extents, m->nextents * sizeof *x->ex);
    return VG_OK;
}

static void free_list(mlist *l)
{
    for (size_t i = 0; i < l->n; ++i) { free(l->m[i].path); free(l->m[i].ex); }
    free(l->m);
}

static void head_hex(const vg_reader *r, char *out)
{
    unsigned char h[16];
    size_t k = r->size < 16 ? (size_t)r->size : 16;
    out[0] = 0;
    if (k && r->read(r->ctx, 0, h, k) == VG_OK) for (size_t i = 0; i < k; ++i) sprintf(out + 2 * i, "%02x", h[i]);
    if (!k) strcpy(out, "-");
}

static void dump(const vg_reader *r, const char *path)
{
    /* (a copy of one item, streamed in 1 MiB pieces, named by its count and the tail of its path) */
    if (!DUMPDIR || !strstr(path, DUMPPAT) || DUMPN >= DUMPMAX) return;
    if (DUMPHEADN) {
        unsigned char h[16];
        if (r->size < DUMPHEADN || r->read(r->ctx, 0, h, DUMPHEADN) != VG_OK || memcmp(h, DUMPHEAD, DUMPHEADN)) return;
    }
    const char *t = path + (strlen(path) > 60 ? strlen(path) - 60 : 0);
    char fn[4200];
    int o = snprintf(fn, sizeof fn, "%s/%03u.", DUMPDIR, DUMPN++);
    for (; *t && o < (int)sizeof fn - 1; ++t) fn[o++] = (isalnum((unsigned char)*t) || *t == '.' || *t == '-') ? *t : '_';
    fn[o] = 0;
    FILE *w = fopen(fn, "wb");
    if (!w) return;
    unsigned char *b = malloc(1u << 20);
    for (uint64_t at = 0; b && at < r->size; at += 1u << 20) {
        size_t k = r->size - at < (1u << 20) ? (size_t)(r->size - at) : (1u << 20);
        if (r->read(r->ctx, at, b, k) != VG_OK || fwrite(b, 1, k, w) != k) break;
    }
    free(b);
    fclose(w);
    printf("#dump\t%s\t%s\n", fn, path);
}

static void probe(const vg_reader *r, const char *path, int depth)
{
    char hex[40], why[256], hint[256] = "";
#ifdef RECMEM
    if (RECMEMON) recmem_item(r, path);
    if (RECONLY) return;
#endif
    dump(r, path);
    head_hex(r, hex);
    const vg_plugin *took = NULL, *side = NULL;
    mlist l = { 0 };
    char sides[300] = "";
    char refused[600] = "";   /* (census2, local: the plugins that recognised it and refused to list it, and why) */
    for (const vg_plugin *const *p = vg_plugins; *p && !took; ++p) {
        if (!(*p)->recognise || !(*p)->recognise(r)) continue;
        if ((*p)->nsides) {
            if (!side) side = *p;
            size_t o = strlen(sides);
            if (o + 24 < sizeof sides) snprintf(sides + o, sizeof sides - o, "%s%s", o ? "," : "", (*p)->name);
            continue;
        }
        why[0] = 0;
        if ((*p)->list(r, collect, &l, why, sizeof why) == VG_OK) took = *p;
        else {
            size_t o = strlen(refused);
            if (o + 8 < sizeof refused) snprintf(refused + o, sizeof refused - o, "%s%s %u: %s", o ? " | " : "", (*p)->name, (*p)->version, why);
            free_list(&l); memset(&l, 0, sizeof l);
        }
    }
    /* the highest version of the same format that also takes it (the converter uses the newest: ZIP 4 decrypts what
     * ZIP 3 lists as .vgencrypted, SEVENZIP 3 reads what SEVENZIP 1 lists as nothing) */
    for (const vg_plugin *const *p = vg_plugins; took && *p; ++p) {
        if (*p == took || strcmp((*p)->name, took->name) != 0 || (*p)->version <= took->version || (*p)->nsides) continue;
        if (!(*p)->recognise || !(*p)->recognise(r)) continue;
        mlist l2 = { 0 };
        if ((*p)->list(r, collect, &l2, why, sizeof why) == VG_OK) { free_list(&l); l = l2; took = *p; }
        else free_list(&l2);
    }
    for (char *c = refused; *c; ++c) if (*c == '\t' || *c == '\n' || *c == '\r') *c = ' ';
    /* (--every) every other plugin whose recognise is true, with what its list says: "NAME v:L" (lists it), ":R" (refuses
     * it), ":S" (reads side inputs, not run): two formats that both take one file means one of them is too loose */
    char every[1200] = "";
    for (const vg_plugin *const *p = vg_plugins; EVERY && *p; ++p) {
        if (*p == took || !(*p)->recognise || !(*p)->recognise(r)) continue;
        char st = 'S';
        if (!(*p)->nsides) {
            mlist l2 = { 0 };
            st = (*p)->list(r, collect, &l2, why, sizeof why) == VG_OK ? 'L' : 'R';
            free_list(&l2);
        }
        size_t o = strlen(every);
        if (o + 32 < sizeof every) snprintf(every + o, sizeof every - o, "%s%s %u:%c", o ? "," : "every=", (*p)->name, (*p)->version, st);
    }
    int suspect = 0;
    if (!took) {
        hints(r, hint, sizeof hint, &suspect);
        if (!QUIET || suspect || depth == 0 || refused[0] || every[0])
            printf("%d\t%s\t%llu\t%s%s\t%s\t%s%s\t%s%s%s\n", depth, path, (unsigned long long)r->size, side ? "needs-sides:" : "none",
                   side ? sides : "", hex, hint, suspect ? " CONTAINER?" : "", refused, every[0] ? "\t" : "", every);
        return;
    }
    printf("%d\t%s\t%llu\t%s %u (%zu files)\t%s%s%s\n", depth, path, (unsigned long long)r->size, took->name, took->version, l.n, hex,
           every[0] ? "\t" : "", every);
    FILE *ct = NULL;
    vg_reader content = { 0 };
    fsrc cf;
    int have_content = 0;
    if (took->decode && depth < MAXDEPTH) {
        if (r->size > MAXDEC) printf("%d\t%s\t-\t(not decoded: over --max-decode)\n", depth, path);
        else {
            FILE *rc = tmpfile();
            ct = tmpfile();
            vg_writer W = { ct, w_write }, R = { rc, w_write };
            char err[512] = "";
            if (ct && rc && took->decode(r, &W, &R, err, sizeof err) == VG_OK) {
                fflush(ct);
                fseeko(ct, 0, SEEK_END);
                cf.f = ct;
                content = (vg_reader){ &cf, (uint64_t)ftello(ct), f_read };
                have_content = 1;
            } else printf("%d\t%s\t-\t(decode refused: %s)\n", depth, path, err);
            if (rc) fclose(rc);
        }
    }
    if (depth < MAXDEPTH)
        for (size_t i = 0; i < l.n; ++i) {
            mem *m = &l.m[i];
            if (m->where == VG_IN_CONTENT && !have_content) continue;
            xsrc xs = { m->where == VG_IN_CONTENT ? &content : r, m->ex, m->n };
            vg_reader sub = { &xs, m->size, x_read };
            size_t pl = strlen(path) + strlen(took->name) + strlen(m->path) + 4;
            char *sp = malloc(pl);
            if (!sp) break;
            snprintf(sp, pl, "%s#%s:%s", path, took->name, m->path);
            /* (--only: a member neither on the way to that path nor under it is skipped; paths compared from the first
             * '#', so the top file's own name does not matter) */
            const char *a = strchr(sp, '#'), *b = ONLY ? strchr(ONLY, '#') : NULL;
            if (ONLY && a && b && strncmp(a, b, strlen(a) < strlen(b) ? strlen(a) : strlen(b)) != 0) { free(sp); continue; }
            probe(&sub, sp, depth + 1);
            free(sp);
        }
    if (ct) fclose(ct);
    free_list(&l);
}

static void probe_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { printf("0\t%s\t-\t(does not open)\n", path); return; }
    fseeko(f, 0, SEEK_END);
    fsrc s = { f };
    vg_reader r = { &s, (uint64_t)ftello(f), f_read };
    probe(&r, path, 0);
    fclose(f);
}

static void probe_range(const char *arg)
{
    /* (census2, local) <file>@@<offset>:<length>: that stretch of the file, read where it lies */
    const char *at = strstr(arg, "@@");
    char *fn = strndup(arg, (size_t)(at - arg));
    unsigned long long off = 0, len = 0;
    if (!fn || sscanf(at + 2, "%llu:%llu", &off, &len) != 2) { printf("0\t%s\t-\t(bad range)\n", arg); free(fn); return; }
    FILE *f = fopen(fn, "rb");
    free(fn);
    if (!f) { printf("0\t%s\t-\t(does not open)\n", arg); return; }
    fsrc s = { f };
    vg_reader whole = { &s, 0, f_read };
    fseeko(f, 0, SEEK_END);
    whole.size = (uint64_t)ftello(f);
    if (off + len > whole.size) { printf("0\t%s\t-\t(range past the end)\n", arg); fclose(f); return; }
    vg_extent ex = { off, len };
    xsrc xs = { &whole, &ex, 1 };
    vg_reader r = { &xs, len, x_read };
    probe(&r, arg, 0);
    fclose(f);
}

static void walk(const char *path)
{
    struct stat st;
    if (strstr(path, "@@") && lstat(path, &st) != 0) { probe_range(path); return; }
    if (lstat(path, &st) != 0) { printf("0\t%s\t-\t(does not exist)\n", path); return; }
    if (S_ISLNK(st.st_mode) && stat(path, &st) == 0 && S_ISREG(st.st_mode)) { probe_file(path); return; }   /* (a link to a file: its file) */
    if (S_ISREG(st.st_mode)) { probe_file(path); return; }
    if (!S_ISDIR(st.st_mode)) return;
    struct dirent **names;
    int n = scandir(path, &names, NULL, alphasort);
    for (int i = 0; i < n; ++i) {
        if (strcmp(names[i]->d_name, ".") && strcmp(names[i]->d_name, "..")) {
            size_t pl = strlen(path) + strlen(names[i]->d_name) + 2;
            char *sp = malloc(pl);
            if (sp) { snprintf(sp, pl, "%s/%s", path, names[i]->d_name); walk(sp); free(sp); }
        }
        free(names[i]);
    }
    if (n >= 0) free(names);
}

int main(int argc, char **argv)
{
    int k = 1;
    for (; k < argc && argv[k][0] == '-' && argv[k][1] == '-'; ++k) {
        if (!strcmp(argv[k], "--quiet-plain")) QUIET = 1;
        else if (!strcmp(argv[k], "--every")) EVERY = 1;
#ifdef RECMEM
        else if (!strcmp(argv[k], "--recmem")) RECMEMON = 1;
        else if (!strcmp(argv[k], "--recmem-only")) RECMEMON = RECONLY = 1;
        else if (k + 1 < argc && !strcmp(argv[k], "--recmem-min")) RECMIN = strtoull(argv[++k], NULL, 10);
#endif
        else if (k + 1 < argc && !strcmp(argv[k], "--depth")) MAXDEPTH = atoi(argv[++k]);
        else if (k + 1 < argc && !strcmp(argv[k], "--max-decode")) MAXDEC = strtoull(argv[++k], NULL, 10);
        else if (k + 1 < argc && !strcmp(argv[k], "--scan")) SCAN = strtoull(argv[++k], NULL, 10);
        else if (k + 2 < argc && !strcmp(argv[k], "--dump")) { DUMPDIR = argv[++k]; DUMPPAT = argv[++k]; }
        else if (k + 1 < argc && !strcmp(argv[k], "--dump-max")) DUMPMAX = (unsigned)atoi(argv[++k]);
        else if (k + 1 < argc && !strcmp(argv[k], "--only")) ONLY = argv[++k];
        else if (k + 1 < argc && !strcmp(argv[k], "--dump-head")) {
            const char *h = argv[++k];
            for (DUMPHEADN = 0; DUMPHEADN < 16 && h[2 * DUMPHEADN] && h[2 * DUMPHEADN + 1]; ++DUMPHEADN) {
                unsigned v;
                if (sscanf(h + 2 * DUMPHEADN, "%2x", &v) != 1) break;
                DUMPHEAD[DUMPHEADN] = (unsigned char)v;
            }
        }
        else { fprintf(stderr, "plugprobe: unknown option %s\n", argv[k]); return 2; }
    }
    if (k >= argc) {
        fprintf(stderr, "usage: plugprobe [--depth N] [--max-decode BYTES] [--scan BYTES] [--quiet-plain] [--every] [--dump DIR PATTERN] [--dump-max N] <file or folder>...\n"
                        "  each item: depth, path (container#PLUGIN:member), size, the plugin that took it (or none), first 16 bytes, hints\n");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (; k < argc; ++k) walk(argv[k]);
    return 0;
}
