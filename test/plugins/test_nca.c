/* test_nca.c - the NCA plugin, version 1, and the SHA-256 it makes hashes with: plaintext NCAs built here as hactool
 * --plaintext leaves them (a 0xC00 header with "NCA3" at 0x200, FS headers with encryption type 1, their SHA-256 in the
 * header): a program NCA (an ExeFS and a logo PFS0 under HierarchicalSha256, a RomFS under IVFC, laid out as Mario Kart 8
 * Deluxe's: logo first, ExeFS last), a meta NCA whose PFS0 follows its hash table unaligned (as Tears of the Kingdom's),
 * an update stored with its patched RomFS whole (decoded as a base game's), and a patch RomFS (BKTR) section beside a
 * section still encrypted (each kept whole). Members by section, each the PFS0 or RomFS
 * image without its hash levels; round trips bit for bit whole, in odd pieces and at random places; no hash in the
 * record. Damage: a data byte, a level hash, a master hash and an FS header hash that do not match are each kept as
 * literals (counted) and the NCA still comes back; padding that is not zero is kept. Foreign inputs: an encrypted
 * header, a size that is not the file's, overlapping sections, a section past the end or inside the header: refused;
 * broken hash structures make the section a raw member. Records: every byte of a record's tables changed never crashes
 * the encoder, a record asking for more hashing than its NCA, or hashing itself, is refused.
 *
 * Arguments (read only): "-chain FILE" decodes a real plaintext NSP or NCA all the way down (NSP: PFS0 → NCAs: NCA →
 * section images: PFS0 / ROMFS → files), each container by its plugin (each decode checks its own rebuild), then makes
 * FILE again from the leaves alone through every encoder (an ExeFS's NSO: its decompressed segments, kept from its decode) (the leaves read from FILE where the test's own parse of each
 * format says they lie) and compares it byte for byte and by SHA-256 (NSP: … → ExeFS PFS0 → NSO → segments too); it prints each container's members, record size
 * and speeds. Nothing is held whole: contents are hashed as they stream.
 */
#include "pconsole.h"
#include "sha256.h"

static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void p64(unsigned char *p, uint64_t v) { p32(p, (uint32_t)v); p32(p + 4, (uint32_t)(v >> 32)); }
static uint32_t g32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t g64(const unsigned char *p) { return (uint64_t)g32(p) | (uint64_t)g32(p + 4) << 32; }
static uint64_t al(uint64_t x, uint64_t a) { return (x + a - 1) / a * a; }
#define HDR_N 0xC00u
enum { SP_ZERO_K = 0, SP_LIT_K = 1, SP_CONTENT_K = 2, SP_HASH_K = 3 };   /* the record's span kinds */
static void damaged_record_tables(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record);

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    uint64_t s = 0x4242ull * (uint64_t)(seed + 1);
    for (size_t i = 0; i < n; ++i) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; d[i] = (unsigned char)s; }
    return d;
}

/* ---- SHA-256 known answers (FIPS 180-4 examples) ---------------------------------------------------------------- */

static void hex32(const unsigned char *h, char *o) { for (int i = 0; i < 32; ++i) sprintf(o + 2 * i, "%02x", h[i]); }
static void sha_tests(void)
{
    unsigned char h[32];
    char x[65];
    vg_sha256_of("abc", 3, h); hex32(h, x);
    CHECK(strcmp(x, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    vg_sha256_of("", 0, h); hex32(h, x);
    CHECK(strcmp(x, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    vg_sha256_of(m, strlen(m), h); hex32(h, x);
    CHECK(strcmp(x, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    /* a million 'a', fed in odd pieces */
    vg_sha256 s;
    vg_sha256_init(&s);
    unsigned char a[997];
    memset(a, 'a', sizeof a);
    size_t left = 1000000;
    while (left) { size_t k = left < 1 + left % 997 ? left : 1 + left % 997; vg_sha256_update(&s, a, k); left -= k; }
    vg_sha256_final(&s, h); hex32(h, x);
    CHECK(strcmp(x, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);
    /* 55, 56, 63, 64 bytes: the padding's edges, whole and in two pieces */
    for (size_t n = 55; n <= 65; ++n) {
        unsigned char *d = sample(n, (int)n), h2[32];
        vg_sha256_of(d, n, h);
        vg_sha256_init(&s); vg_sha256_update(&s, d, n / 3); vg_sha256_update(&s, d + n / 3, n - n / 3); vg_sha256_final(&s, h2);
        CHECK(memcmp(h, h2, 32) == 0);
        free(d);
    }
    vg_sha256_of("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, h); hex32(h, x);
    CHECK(strcmp(x, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1") == 0);
}

/* ---- building plaintext NCAs ---------------------------------------------------------------------------------- */

enum { K_SHA = 1, K_IVFC = 2, K_PATCH = 3, K_ENC = 4 };
typedef struct sspec {
    int kind;                      /* 0: absent */
    int fs_pfs;                    /* FS type: 1 partition FS, 0 RomFS */
    const unsigned char *data;
    size_t dn;
    uint32_t bs;                   /* SHA: block size; IVFC: log2 */
    uint32_t align;                /* SHA: the data's offset is the table's size rounded up to this */
    int levels;                    /* IVFC: hash levels */
} sspec;

typedef struct built { ptest_buf b; uint64_t data_at[4], s0[4], s1[4]; uint64_t lvl_at[4][6], lvl_n[4][6]; int nlvl[4]; } built;

static void sha_blocks(const unsigned char *d, uint64_t n, uint64_t bs, int pad, unsigned char *out)
{
    for (uint64_t k = 0; k * bs < n; ++k) {
        uint64_t m = n - k * bs < bs ? n - k * bs : bs;
        vg_sha256 s;
        vg_sha256_init(&s);
        vg_sha256_update(&s, d + k * bs, (size_t)m);
        if (pad) for (uint64_t z = m; z < bs; ++z) vg_sha256_update(&s, "", 1);
        vg_sha256_final(&s, out + 32 * k);
    }
}

/* an NCA of the sections spec[0..3], laid out in the order `place` gives (indexes) */
static built build_nca(const sspec *spec, const int *place, int content_type)
{
    built B;
    memset(&B, 0, sizeof B);
    unsigned char *sig = sample(0x200, 77);
    ptest_buf *b = &B.b;
    unsigned char *h = calloc(HDR_N, 1);
    memcpy(h, sig, 0x200);
    memcpy(h + 0x200, "NCA3", 4);
    h[0x205] = (unsigned char)content_type;
    p64(h + 0x210, 0x0100152000022000ull);
    p32(h + 0x21C, 0x000C1000);
    unsigned char *keys = sample(0x40, 5);
    memcpy(h + 0x300, keys, 0x40);
    free(keys); free(sig);
    ptest_buf_write(b, h, HDR_N);
    for (int pi = 0; pi < 4; ++pi) {
        int i = place[pi];
        if (i < 0 || !spec[i].kind) continue;
        const sspec *S = &spec[i];
        while (b->n % 0x200) ptest_buf_write(b, "", 1);
        uint64_t s0 = b->n;
        unsigned char *fs = h + 0x400 + 0x200 * i, *sb = fs + 8;
        fs[0] = 2; fs[2] = (unsigned char)S->fs_pfs; fs[4] = 1;
        if (S->kind == K_SHA) {
            fs[3] = 2;
            uint64_t nh = (S->dn + S->bs - 1) / S->bs, tn = nh * 32, da = al(tn, S->align);
            unsigned char *t = calloc(tn + 1, 1);
            sha_blocks(S->data, S->dn, S->bs, 0, t);
            vg_sha256_of(t, (size_t)tn, sb);
            p32(sb + 0x20, S->bs); p32(sb + 0x24, 2);
            p64(sb + 0x28, 0); p64(sb + 0x30, tn); p64(sb + 0x38, da); p64(sb + 0x40, S->dn);
            ptest_buf_write(b, t, tn);
            while (b->n < s0 + da) ptest_buf_write(b, "", 1);
            B.data_at[i] = b->n;
            ptest_buf_write(b, S->data, S->dn);
            free(t);
        } else if (S->kind == K_IVFC) {
            fs[3] = 3;
            int L = S->levels;
            uint64_t bs = 1ull << S->bs, n[7], at[7];
            n[L] = S->dn;
            for (int k = L - 1; k >= 0; --k) n[k] = al((n[k + 1] + bs - 1) / bs * 32, bs);
            uint64_t o = 0;
            for (int k = 0; k <= L; ++k) { at[k] = o; o = al(o + n[k], bs); }
            unsigned char *sec = calloc(at[L] + n[L] + 1, 1);
            memcpy(sec + at[L], S->data, S->dn);
            for (int k = L - 1; k >= 0; --k) sha_blocks(sec + at[k + 1], n[k + 1], bs, 1, sec + at[k]);
            memcpy(sb, "IVFC", 4); p32(sb + 4, 0x20000); p32(sb + 8, 0x20); p32(sb + 12, (uint32_t)L + 2);
            for (int k = 0; k <= L; ++k) { p64(sb + 16 + 24 * k, at[k]); p64(sb + 24 + 24 * k, n[k]); p32(sb + 32 + 24 * k, S->bs); }
            sha_blocks(sec + at[0], n[0], bs, 1, sb + 0xC0);
            ptest_buf_write(b, sec, at[L] + n[L]);
            B.data_at[i] = s0 + at[L];
            for (int k = 0; k <= L; ++k) { B.lvl_at[i][k] = s0 + at[k]; B.lvl_n[i][k] = n[k]; }
            B.nlvl[i] = L + 1;
            free(sec);
        } else if (S->kind == K_PATCH) {
            fs[3] = 3;
            memcpy(sb, "IVFC", 4); p32(sb + 4, 0x20000); p32(sb + 8, 0x20); p32(sb + 12, 7);
            for (int k = 0; k < 6; ++k) { p64(sb + 16 + 24 * k, 0x4000ull * k); p64(sb + 24 + 24 * k, 0x4000); p32(sb + 32 + 24 * k, 14); }
            unsigned char *mh = sample(32, 9);
            memcpy(sb + 0xC0, mh, 32);
            free(mh);
            unsigned char *tab = sample(0x600, 3);
            p64(fs + 0x100, S->dn); p64(fs + 0x108, 0x400); memcpy(fs + 0x110, "BKTR", 4); p32(fs + 0x114, 1); p32(fs + 0x118, 7);
            p64(fs + 0x120, S->dn + 0x400); p64(fs + 0x128, 0x200); memcpy(fs + 0x130, "BKTR", 4); p32(fs + 0x134, 1); p32(fs + 0x138, 3);
            p32(fs + 0x140, 5); p32(fs + 0x144, 2);
            B.data_at[i] = s0;
            ptest_buf_write(b, S->data, S->dn);
            ptest_buf_write(b, tab, 0x600);
            free(tab);
        } else {   /* still encrypted (AES-CTR): random bytes */
            fs[3] = 3; fs[4] = 3;
            B.data_at[i] = s0;
            ptest_buf_write(b, S->data, S->dn);
        }
        while (b->n % 0x200) ptest_buf_write(b, "", 1);
        B.s0[i] = s0; B.s1[i] = b->n;
        p32(h + 0x240 + 16 * i, (uint32_t)(s0 / 0x200)); p32(h + 0x244 + 16 * i, (uint32_t)(b->n / 0x200)); h[0x248 + 16 * i] = 1;
    }
    p64(h + 0x208, b->n);
    for (int i = 0; i < 4; ++i) if (spec[i].kind) vg_sha256_of(h + 0x400 + 0x200 * i, 0x200, h + 0x280 + 0x20 * i);
    memcpy(b->p, h, HDR_N);
    free(h);
    return B;
}

/* a PFS0 image of a few files (for the ExeFS, the logo, the meta) */
static ptest_buf make_pfs0(int nf, int seed)
{
    ptest_buf b = { 0 }, s = { 0 };
    const char *names[] = { "main", "main.npdm", "rtld", "sdk", "NintendoLogo.png" };
    size_t sz[5];
    unsigned char *d[5];
    for (int i = 0; i < nf; ++i) { sz[i] = 1000 + (size_t)(seed * 7919 + i * 31337) % 90000; d[i] = sample(sz[i], seed * 10 + i); }
    uint32_t no[5];
    for (int i = 0; i < nf; ++i) { no[i] = (uint32_t)s.n; ptest_buf_write(&s, names[i], strlen(names[i]) + 1); }
    while ((0x10 + 0x18 * nf + s.n) % 0x20) ptest_buf_write(&s, "", 1);
    unsigned char hd[16] = { 'P', 'F', 'S', '0' };
    p32(hd + 4, (uint32_t)nf); p32(hd + 8, (uint32_t)s.n);
    ptest_buf_write(&b, hd, 16);
    uint64_t off = 0;
    for (int i = 0; i < nf; ++i) {
        unsigned char e[24] = { 0 };
        p64(e, off); p64(e + 8, sz[i]); p32(e + 16, no[i]);
        ptest_buf_write(&b, e, 24);
        off += sz[i];
    }
    ptest_buf_write(&b, s.p, s.n);
    for (int i = 0; i < nf; ++i) { ptest_buf_write(&b, d[i], sz[i]); free(d[i]); }
    free(s.p);
    return b;
}

/* a RomFS image of three files in a folder (as romfs.c's tests build one) */
static ptest_buf make_romfs(int seed)
{
    const char *fn[3] = { "Common.szs", "Course.bars", "a.txt" };
    size_t fz[3] = { 50000 + (size_t)seed * 13, 123457, 33 };
    unsigned char *fd[3];
    ptest_buf data = { 0 };
    uint64_t off[3];
    for (int i = 0; i < 3; ++i) {
        fd[i] = sample(fz[i], 40 + i + seed);
        while (data.n % 16) ptest_buf_write(&data, "", 1);
        off[i] = data.n;
        ptest_buf_write(&data, fd[i], fz[i]);
        free(fd[i]);
    }
    while (data.n % 4) ptest_buf_write(&data, "", 1);
    ptest_buf dm = { 0 }, fm = { 0 };
    unsigned char e[0x20];
    p32(e, 0); p32(e + 4, 0xFFFFFFFF); p32(e + 8, 0x18); p32(e + 12, 0xFFFFFFFF); p32(e + 16, 0xFFFFFFFF); p32(e + 20, 0);
    ptest_buf_write(&dm, e, 0x18);
    p32(e, 0); p32(e + 4, 0xFFFFFFFF); p32(e + 8, 0xFFFFFFFF); p32(e + 12, 0); p32(e + 16, 0xFFFFFFFF); p32(e + 20, 6);
    ptest_buf_write(&dm, e, 0x18); ptest_buf_write(&dm, "Course", 6); ptest_buf_write(&dm, "\0\0", 2);
    for (int i = 0; i < 3; ++i) {
        uint32_t here = (uint32_t)fm.n, nl = (uint32_t)strlen(fn[i]);
        uint32_t next = i < 2 ? here + 0x20 + ((nl + 3) & ~3u) : 0xFFFFFFFF;
        p32(e, 0x18); p32(e + 4, next); p64(e + 8, off[i]); p64(e + 16, fz[i]); p32(e + 24, 0xFFFFFFFF); p32(e + 28, nl);
        ptest_buf_write(&fm, e, 0x20); ptest_buf_write(&fm, fn[i], nl);
        while (fm.n % 4) ptest_buf_write(&fm, "", 1);
    }
    uint64_t dh = 0x200 + data.n, dmo = dh + 4, fh = dmo + dm.n, fmo = fh + 12;
    ptest_buf b = { 0 };
    unsigned char hd[0x50];
    p64(hd, 0x50); p64(hd + 8, dh); p64(hd + 16, 4); p64(hd + 24, dmo); p64(hd + 32, dm.n); p64(hd + 40, fh); p64(hd + 48, 12);
    p64(hd + 56, fmo); p64(hd + 64, fm.n); p64(hd + 72, 0x200);
    ptest_buf_write(&b, hd, 0x50);
    while (b.n < 0x200) ptest_buf_write(&b, "", 1);
    ptest_buf_write(&b, data.p, data.n);
    unsigned char w[12];
    p32(w, 0); ptest_buf_write(&b, w, 4);
    ptest_buf_write(&b, dm.p, dm.n);
    p32(w, 0); p32(w + 4, 0xFFFFFFFF); p32(w + 8, 0xFFFFFFFF); ptest_buf_write(&b, w, 12);
    ptest_buf_write(&b, fm.p, fm.n);
    free(data.p); free(dm.p); free(fm.p);
    return b;
}

/* ---- the record's parts, as the plugin's header comment lays them out ------------------------------------------- */

typedef struct rinfo { uint64_t size, content, lit; uint32_t nreg, nsp, fallbacks; uint64_t by_kind[4], bytes_kind[4]; } rinfo;
static rinfo rec_info(const ptest_buf *r)
{
    rinfo x;
    memset(&x, 0, sizeof x);
    if (r->n < 64 || memcmp(r->p, "VGNCA01", 8) != 0) { x.nsp = 0xFFFFFFFF; return x; }
    x.size = g64(r->p + 8); x.content = g64(r->p + 16); x.lit = g64(r->p + 24); x.nreg = g32(r->p + 32); x.nsp = g32(r->p + 36); x.fallbacks = g32(r->p + 40);
    for (uint32_t i = 0; i < x.nsp && 64 + x.nreg * 32ull + (i + 1) * 24ull <= r->n; ++i) {
        const unsigned char *q = r->p + 64 + x.nreg * 32 + i * 24;
        uint32_t k = g32(q + 16);
        if (k < 4) { x.by_kind[k]++; x.bytes_kind[k] += g64(q); }
    }
    return x;
}

/* ---- the synthetic cases -------------------------------------------------------------------------------------- */

static void program_nca(void)
{
    ptest_buf exefs = make_pfs0(4, 1), logo = make_pfs0(1, 2), rom = make_romfs(3);
    sspec spec[4] = {
        { K_SHA, 1, exefs.p, exefs.n, 0x1000, 0x1000, 0 },
        { K_IVFC, 0, rom.p, rom.n, 9, 0, 4 },
        { K_SHA, 1, logo.p, logo.n, 0x400, 0x200, 0 },
        { 0 },
    };
    const int place[4] = { 2, 1, 0, -1 };     /* the logo first, the ExeFS last (as Mario Kart 8 Deluxe's program NCA) */
    built B = build_nca(spec, place, 0);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, B.b.p, B.b.n);
    CHECK(P->recognise(&r) == 1);
    listing l;
    char err[256] = "";
    CHECK(do_list(B.b.p, B.b.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 3);
    ptest_buf c, rec;
    CHECK(round_trip("program", B.b.p, B.b.n, NULL, &c, &rec, 300));
    CHECK(member_is(&l, &c, "section0.pfs0", exefs.p, exefs.n));
    CHECK(member_is(&l, &c, "section1.romfs", rom.p, rom.n));
    CHECK(member_is(&l, &c, "section2.pfs0", logo.p, logo.n));
    /* the content is the three images in place order (logo, RomFS, ExeFS): nothing else */
    CHECK(c.n == exefs.n + rom.n + logo.n);
    CHECK(find_member(&l, "section2.pfs0")->at == 0 && find_member(&l, "section1.romfs")->at == logo.n);
    rinfo x = rec_info(&rec);
    /* the record: the header's own bytes (signatures, fields, key area) and the tables, no hash */
    CHECK(x.fallbacks == 0 && x.by_kind[SP_HASH_K] >= 3 + 4 + 2 && x.size == B.b.n && x.content == c.n);
    CHECK(x.lit < 0x300 + 0x40 + 0x60 * 3);
    CHECK(rec.n < 2600);
    fprintf(stderr, "  program NCA: %zu bytes, content %zu, record %zu (literals %llu, %u spans, %u regions)\n", B.b.n, c.n, rec.n,
            (unsigned long long)x.lit, x.nsp, x.nreg);
    /* every hash byte is made: the hash spans cover the levels' hashes, the master hashes and FS header hashes */
    uint64_t hashes = 0;
    for (int k = 0; k < 4; ++k) hashes += B.lvl_n[1][k] ? (B.lvl_n[1][k + 1] + 511) / 512 * 32 : 0;
    CHECK(x.bytes_kind[SP_HASH_K] >= hashes + 3 * 32 + 3 * 32);
    /* the members decode by their own plugins: the ExeFS as a PFS0, the RomFS as a RomFS */
    const vg_plugin *pf = vg_plugin_find("PFS0", 1), *rf = vg_plugin_find("ROMFS", 1);
    ptest_mem m2;
    vg_reader e1 = ptest_reader(&m2, c.p + find_member(&l, "section0.pfs0")->at, exefs.n);
    CHECK(pf && pf->recognise(&e1));
    vg_reader e2 = ptest_reader(&m2, c.p + find_member(&l, "section1.romfs")->at, rom.n);
    CHECK(rf && rf->recognise(&e2));
    damaged_record_tables(B.b.p, B.b.n, &c, &rec);
    fuzz(B.b.p, B.b.n, NULL, 60);
    free_listing(&l); free(c.p); free(rec.p);

    /* DAMAGE, each kept as literals and made again exactly */
    struct { const char *what; uint64_t at; unsigned min_fb; } dmg[] = {
        { "a RomFS data byte (its level hash no longer matches)", B.data_at[1] + 70000, 1 },
        { "a level-3 hash", B.lvl_at[1][3] + 64, 1 },
        { "a level-0 hash (the master hash no longer matches)", B.lvl_at[1][0] + 5, 1 },
        { "the ExeFS hash table", B.s0[0] + 40, 1 },
        { "an FS header's master hash", 0x400 + 0x200 * 2 + 8 + 3, 1 },
        { "an FS header hash", 0x280 + 0x20 + 17, 1 },
        { "an FS header field (its hash no longer matches)", 0x400 + 0x200 * 1 + 0x1F0, 1 },
        { "the padding after a level", B.lvl_at[1][2] + B.lvl_n[1][2] - 1, 0 },
        { "the padding after the header", 0xB00, 0 },
    };
    for (size_t d = 0; d < sizeof dmg / sizeof *dmg; ++d) {
        unsigned char keep = B.b.p[dmg[d].at];
        B.b.p[dmg[d].at] ^= 0x5A;
        int ok = round_trip(dmg[d].what, B.b.p, B.b.n, NULL, &c, &rec, 40);
        rinfo y = rec_info(&rec);
        CHECK(ok && y.fallbacks >= dmg[d].min_fb && y.fallbacks <= 2);
        if (!(y.fallbacks >= dmg[d].min_fb && y.fallbacks <= 2)) fprintf(stderr, "  damaged %s: %u fallbacks\n", dmg[d].what, y.fallbacks);
        CHECK(rec.n < 2700);
        free(c.p); free(rec.p);
        B.b.p[dmg[d].at] = keep;
    }
    /* FOREIGN: a header still encrypted, a size not the file's, sections overlapping, past the end, inside the header */
    {
        unsigned char *x2 = malloc(B.b.n);
        memcpy(x2, B.b.p, B.b.n);
        unsigned char *junk = sample(0xC00, 99);
        memcpy(x2, junk, 0xC00);
        vg_reader rj = ptest_reader(&m, x2, B.b.n);
        CHECK(!P->recognise(&rj));
        CHECK(do_decode(x2, B.b.n, NULL, &c, &rec, err) == VG_ERR); free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        rj = ptest_reader(&m, x2, B.b.n - 0x200);
        CHECK(!P->recognise(&rj));
        CHECK(do_decode(x2, B.b.n - 0x200, NULL, &c, &rec, err) == VG_ERR); free(c.p); free(rec.p);
        p64(x2 + 0x208, B.b.n + 0x200);                           /* the header's size not the file's (all else intact) */
        rj = ptest_reader(&m, x2, B.b.n);
        CHECK(!P->recognise(&rj));
        CHECK(do_decode(x2, B.b.n, NULL, &c, &rec, err) == VG_ERR); free(c.p); free(rec.p);
        p64(x2 + 0x208, B.b.n);
        p32(x2 + 0x240 + 16 * 0, g32(x2 + 0x240 + 16 * 1) + 1);   /* section 0 starts inside section 1 */
        rj = ptest_reader(&m, x2, B.b.n);
        CHECK(!P->recognise(&rj));
        CHECK(do_decode(x2, B.b.n, NULL, &c, &rec, err) == VG_ERR && strstr(err, "overlap")); free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        p32(x2 + 0x244 + 16 * 0, (uint32_t)(B.b.n / 0x200) + 1);
        CHECK(do_decode(x2, B.b.n, NULL, &c, &rec, err) == VG_ERR); free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        p32(x2 + 0x240 + 16 * 2, 5);                              /* the logo would start at 0xA00 */
        CHECK(do_decode(x2, B.b.n, NULL, &c, &rec, err) == VG_ERR); free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        memcpy(x2 + 0x200, "NCA2", 4);
        rj = ptest_reader(&m, x2, B.b.n);
        CHECK(!P->recognise(&rj));
        /* a level past its section, an unknown hash type, a third layer: that section raw, the others as they were */
        memcpy(x2, B.b.p, B.b.n);
        p64(x2 + 0x400 + 0x200 * 1 + 8 + 16 + 24 * 2, B.s1[1]);
        vg_sha256_of(x2 + 0x600, 0x200, x2 + 0x2A0);
        CHECK(do_list(x2, B.b.n, NULL, &l, err) == VG_OK && find_member(&l, "section1.raw") && find_member(&l, "section0.pfs0"));
        CHECK(find_member(&l, "section1.raw") && find_member(&l, "section1.raw")->size == B.s1[1] - B.s0[1]);
        free_listing(&l);
        CHECK(round_trip("a broken IVFC", x2, B.b.n, NULL, &c, &rec, 20));
        free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        x2[0x400 + 3] = 4;                                      /* HierarchicalSha3256: not ours yet */
        vg_sha256_of(x2 + 0x400, 0x200, x2 + 0x280);
        CHECK(do_list(x2, B.b.n, NULL, &l, err) == VG_OK && find_member(&l, "section0.raw"));
        free_listing(&l);
        CHECK(round_trip("a hash type of SHA-3", x2, B.b.n, NULL, &c, &rec, 20));
        free(c.p); free(rec.p);
        memcpy(x2, B.b.p, B.b.n);
        p32(x2 + 0x400 + 0x200 * 2 + 8 + 0x24, 3);
        CHECK(do_list(x2, B.b.n, NULL, &l, err) == VG_OK && find_member(&l, "section2.raw"));
        free_listing(&l);
        CHECK(round_trip("three layers", x2, B.b.n, NULL, &c, &rec, 20));
        free(c.p); free(rec.p);
        free(junk); free(x2);
    }
    /* random bytes are no NCA */
    {
        unsigned char *junk = sample(0x10000, 123);
        vg_reader rj = ptest_reader(&m, junk, 0x10000);
        CHECK(!P->recognise(&rj));
        memcpy(junk + 0x200, "NCA3", 4);
        p64(junk + 0x208, 0x10000);
        rj = ptest_reader(&m, junk, 0x10000);
        CHECK(!P->recognise(&rj));   /* its section table is noise */
        free(junk);
    }
    free(B.b.p); free(exefs.p); free(logo.p); free(rom.p);
}

static void meta_nca(void)
{
    ptest_buf meta = make_pfs0(1, 7);
    sspec spec[4] = { { K_SHA, 1, meta.p, meta.n, 0x1000, 0x20, 0 }, { 0 }, { 0 }, { 0 } };
    const int place[4] = { 0, -1, -1, -1 };
    built B = build_nca(spec, place, 1);
    CHECK(B.data_at[0] == 0xC00 + 0x20 * ((meta.n + 0xFFF) / 0x1000));   /* the PFS0 right after its table */
    ptest_buf c, rec;
    listing l;
    char err[256];
    CHECK(do_list(B.b.p, B.b.n, NULL, &l, err) == VG_OK && l.n == 1);
    CHECK(round_trip("meta", B.b.p, B.b.n, NULL, &c, &rec, 100));
    CHECK(member_is(&l, &c, "section0.pfs0", meta.p, meta.n) && c.n == meta.n);
    rinfo x = rec_info(&rec);
    CHECK(x.fallbacks == 0 && x.by_kind[SP_CONTENT_K] == 1);
    free_listing(&l); free(c.p); free(rec.p); free(B.b.p); free(meta.p);
    /* a PFS0 of no files (16 bytes, one short block) */
    static const unsigned char empty_pfs0[16] = { 'P', 'F', 'S', '0' };
    sspec e0[4] = { { K_SHA, 1, empty_pfs0, 16, 0x1000, 0x200, 0 }, { 0 }, { 0 }, { 0 } };
    B = build_nca(e0, place, 1);
    CHECK(do_list(B.b.p, B.b.n, NULL, &l, err) == VG_OK && l.n == 1 && l.m[0].size == 16);
    CHECK(round_trip("a PFS0 of no files", B.b.p, B.b.n, NULL, &c, &rec, 20));
    CHECK(rec_info(&rec).fallbacks == 0);
    free_listing(&l); free(c.p); free(rec.p); free(B.b.p);
}

static void update_nca(void)
{
    /* an update as it is stored: its ExeFS and its patched RomFS whole, a normal IVFC section (made by the Packagizer
     * from the base + patch), program ID ...800, generation and secure value set: decoded like a base game's */
    ptest_buf exefs = make_pfs0(3, 5), rom = make_romfs(9);
    sspec spec[4] = {
        { K_SHA, 1, exefs.p, exefs.n, 0x10000, 0x8000, 0 },
        { K_IVFC, 0, rom.p, rom.n, 14, 0, 5 },
        { 0 }, { 0 },
    };
    const int place[4] = { 1, 0, -1, -1 };
    built B = build_nca(spec, place, 0);
    p64(B.b.p + 0x210, 0x0100F2C0115B6800ull);
    p32(B.b.p + 0x400 + 0x200 + 0x140, 5); p32(B.b.p + 0x400 + 0x200 + 0x144, 2);
    vg_sha256_of(B.b.p + 0x600, 0x200, B.b.p + 0x2A0);
    ptest_buf c, rec;
    listing l;
    char err[256];
    CHECK(do_list(B.b.p, B.b.n, NULL, &l, err) == VG_OK && l.n == 2);
    CHECK(round_trip("update", B.b.p, B.b.n, NULL, &c, &rec, 200));
    CHECK(member_is(&l, &c, "section1.romfs", rom.p, rom.n));
    CHECK(member_is(&l, &c, "section0.pfs0", exefs.p, exefs.n));
    rinfo x = rec_info(&rec);
    CHECK(x.fallbacks == 0 && x.lit < 0x300 + 0x40 + 0x100 && c.n == rom.n + exefs.n);
    fprintf(stderr, "  update NCA: %zu bytes, content %zu, record %zu (literals %llu)\n", B.b.n, c.n, rec.n, (unsigned long long)x.lit);
    free_listing(&l); free(c.p); free(rec.p);
    fuzz(B.b.p, B.b.n, NULL, 40);
    free(B.b.p); free(exefs.p); free(rom.p);

    /* a patch RomFS (BKTR) section and one still encrypted: not ours, each kept whole as a member, made again exactly */
    unsigned char *patch = sample(300000, 11), *enc = sample(70000, 12);
    ptest_buf ex2 = make_pfs0(2, 6);
    sspec sp2[4] = {
        { K_SHA, 1, ex2.p, ex2.n, 0x1000, 0x1000, 0 },
        { K_PATCH, 0, patch, 300000, 0, 0, 0 },
        { 0 },
        { K_ENC, 0, enc, 70000, 0, 0, 0 },
    };
    const int pl2[4] = { 1, 0, 3, -1 };
    B = build_nca(sp2, pl2, 0);
    CHECK(do_list(B.b.p, B.b.n, NULL, &l, err) == VG_OK && l.n == 3);
    CHECK(round_trip("patch + encrypted", B.b.p, B.b.n, NULL, &c, &rec, 100));
    const lmember *pm = find_member(&l, "section1.raw"), *em = find_member(&l, "section3.raw");
    CHECK(pm && pm->size == B.s1[1] - B.s0[1] && em && em->size == B.s1[3] - B.s0[3]);
    CHECK(member_is(&l, &c, "section0.pfs0", ex2.p, ex2.n));
    CHECK(rec_info(&rec).fallbacks == 0 && rec.n < 2600);
    free_listing(&l); free(c.p); free(rec.p);
    free(B.b.p); free(patch); free(enc); free(ex2.p);
}

/* every byte of a record's header, regions and spans changed: the encoder refuses or makes bytes (never a crash); a
 * change of the header's sizes or counts is always refused or harmless */
static void damaged_record_tables(const unsigned char *a, size_t n, const ptest_buf *content, const ptest_buf *record)
{
    rinfo x = rec_info(record);
    size_t tn = 64 + (size_t)x.nreg * 32 + (size_t)x.nsp * 24;
    unsigned char *r = malloc(record->n), *o = malloc(n);
    int bad_header = 0;
    for (size_t i = 0; i < tn; ++i) {
        for (int v = 0; v < 2; ++v) {
            memcpy(r, record->p, record->n);
            r[i] ^= v ? 0x80 : (unsigned char)(1 + rnd() % 254);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
            char err[256];
            void *e = P->encoder_open(&cr, &rr, err, sizeof err);
            if (!e) continue;
            uint64_t sz = P->encoded_size(&cr, &rr, err, sizeof err);
            unsigned char *oo = sz <= 4 * n ? malloc(sz ? sz : 1) : NULL;
            int okr = oo && P->encode(e, 0, oo, sz, err, sizeof err) == VG_OK;
            if (i < 48 && okr && (sz != n || memcmp(oo, a, n) != 0)) bad_header++;
            free(oo);
            P->encoder_close(e);
        }
    }
    CHECK(bad_header == 0);
    /* hashing beyond the NCA: a region whose blocks are its whole range, hashed once per hash of a long span */
    {
        memcpy(r, record->p, record->n);
        /* every region's block size made 2^40 (each hash costs its whole range) */
        for (uint32_t k = 0; k < x.nreg; ++k) p64(r + 64 + 32 * k + 16, 1ull << 40);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
        char err[256] = "";
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL);   /* (each span asks for hashes past its region's single block) */
        P->encoder_close(e);
    }
    /* a region that hashes its own hashes */
    {
        memcpy(r, record->p, record->n);
        for (uint32_t i = 0; i < x.nsp; ++i) {
            const unsigned char *q = r + 64 + 32 * x.nreg + 24 * i;
            if (g32(q + 16) != 3) continue;
            uint32_t reg = g32(q + 20);
            uint64_t at = 0;
            for (uint32_t j = 0; j < i; ++j) at += g64(r + 64 + 32 * x.nreg + 24 * j);
            p64(r + 64 + 32 * reg, at);          /* the region now starts at its own hash span */
            break;
        }
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n), rr = ptest_reader(&rm, r, record->n);
        char err[256] = "";
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL && strstr(err, "themselves"));
        P->encoder_close(e);
    }
    /* a record whose content size is a byte more than its spans take, given that much content: refused */
    {
        memcpy(r, record->p, record->n);
        p64(r + 16, content->n + 1);
        unsigned char *c2 = calloc(content->n + 1, 1);
        memcpy(c2, content->p, content->n);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c2, content->n + 1), rr = ptest_reader(&rm, r, record->n);
        char err[256];
        void *e = P->encoder_open(&cr, &rr, err, sizeof err);
        CHECK(e == NULL);
        P->encoder_close(e);
        free(c2);
    }
    /* the content a byte short or long: refused */
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, content->p, content->n - 1), rr = ptest_reader(&rm, record->p, record->n);
        char err[256];
        CHECK(P->encoder_open(&cr, &rr, err, sizeof err) == NULL && P->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    }
    free(r); free(o);
}

/* ---- real files: the whole chain, streaming --------------------------------------------------------------------- */

typedef struct src { int fd; uint64_t base; } src;
static int src_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const src *s = ctx;
    size_t got = 0;
    while (got < n) {
        ssize_t r = pread(s->fd, (char *)buf + got, n - got, (off_t)(s->base + at + got));
        if (r <= 0) return VG_ERR;
        got += (size_t)r;
    }
    return VG_OK;
}

typedef struct hashw { vg_sha256 s; uint64_t n; } hashw;
static int hashw_write(void *ctx, const void *b, size_t n) { hashw *h = ctx; vg_sha256_update(&h->s, b, n); h->n += n; return VG_OK; }

typedef struct node node;
typedef struct cmember { char *path; uint64_t cat, n; uint64_t at; node *child; } cmember;   /* at: its place in the container */
struct node {
    const vg_plugin *pl;
    src sr;                    /* its bytes in the file */
    uint64_t size;
    ptest_buf rec;
    unsigned char csha[32];
    uint64_t cn;
    cmember *m;
    size_t nm;
    int depth;
    char name[256];
    /* rebuild */
    vg_reader content, out;
    void *enc;
    ptest_buf mem;             /* an NSO's content (its segments decompressed: no place in the file) */
};

static int collect_cm(void *user, const vg_member *m)
{
    node *d = user;
    if (m->kind != VG_FILE) return VG_OK;
    if (m->nextents > 1) return VG_ERR;
    d->m = realloc(d->m, (d->nm + 1) * sizeof *d->m);
    cmember x = { strdup(m->path), m->nextents ? m->extents[0].at : 0, m->size, UINT64_MAX, NULL };
    d->m[d->nm++] = x;
    return VG_OK;
}

/* where each member lies in its container, by this test's own parse of the format */
static void place_members(node *d)
{
    unsigned char h[0xC00];
    if (strcmp(d->pl->name, "PFS0") == 0) {
        unsigned char hd[16];
        src_read(&d->sr, 0, hd, 16);
        uint32_t n = g32(hd + 4), sn = g32(hd + 8);
        unsigned char *t = malloc(24ull * n + sn + 1);
        src_read(&d->sr, 16, t, 24ull * n + sn);
        for (uint32_t i = 0; i < n; ++i) {
            const char *nm = (const char *)t + 24ull * n + g32(t + 24 * i + 16);
            for (size_t k = 0; k < d->nm; ++k)
                if (strcmp(d->m[k].path, nm) == 0) d->m[k].at = 16 + 24ull * n + sn + g64(t + 24 * i);
        }
        free(t);
    } else if (strcmp(d->pl->name, "NCA") == 0) {
        src_read(&d->sr, 0, h, 0xC00);
        for (size_t k = 0; k < d->nm; ++k) {
            int i = d->m[k].path[7] - '0';
            const unsigned char *fs = h + 0x400 + 0x200 * i, *sb = fs + 8;
            uint64_t s0 = 0x200ull * g32(h + 0x240 + 16 * i);
            if (strstr(d->m[k].path, ".raw") || strstr(d->m[k].path, ".patch")) d->m[k].at = s0;
            else if (fs[3] == 2) d->m[k].at = s0 + g64(sb + 0x38);
            else if (fs[3] == 3) d->m[k].at = s0 + g64(sb + 16 + 24 * (g32(sb + 12) - 2));
        }
    } else if (strcmp(d->pl->name, "ROMFS") == 0) {
        unsigned char rh[0x50];
        src_read(&d->sr, 0, rh, 0x50);
        uint64_t dmo = g64(rh + 24), dmn = g64(rh + 32), fmo = g64(rh + 56), fmn = g64(rh + 64), data = g64(rh + 72);
        unsigned char *dm = malloc(dmn), *fm = malloc(fmn + 1);
        src_read(&d->sr, dmo, dm, dmn);
        src_read(&d->sr, fmo, fm, fmn);
        /* every file's path from its parents' names */
        char path[4096];
        for (uint64_t f = 0; f + 0x20 <= fmn;) {
            uint32_t nl = g32(fm + f + 28);
            char parts[64][256];
            int np = 0;
            uint32_t dir = g32(fm + f);
            while (dir != 0 && np < 64) { uint32_t dl = g32(dm + dir + 20); memcpy(parts[np], dm + dir + 24, dl); parts[np][dl] = 0; np++; dir = g32(dm + dir); }
            size_t pl = 0;
            for (int k = np - 1; k >= 0; --k) pl += (size_t)sprintf(path + pl, "%s/", parts[k]);
            memcpy(path + pl, fm + f + 32, nl); path[pl + nl] = 0;
            uint64_t at = data + g64(fm + f + 8);
            for (size_t k = 0; k < d->nm; ++k) if (d->m[k].at == UINT64_MAX && strcmp(d->m[k].path, path) == 0) { d->m[k].at = at; break; }
            f += 0x20 + ((nl + 3) & ~3u);
        }
        free(dm); free(fm);
    }
}

static const char *CHAIN_PLUGINS[] = { "PFS0", "NCA", "ROMFS", "NSO", NULL };
typedef struct teew { hashw *h; ptest_buf *b; } teew;
static int teew_write(void *ctx, const void *b, size_t n) { teew *t = ctx; hashw_write(t->h, b, n); return ptest_buf_write(t->b, b, n); }
static uint64_t total_members, total_records, total_leaf_bytes;

static node *decode_node(int fd, uint64_t base, uint64_t size, const char *name, int depth)
{
    src sr = { fd, base };
    vg_reader r = { &sr, size, src_read };
    const vg_plugin *pl = NULL;
    for (int i = 0; CHAIN_PLUGINS[i] && !pl; ++i) {
        const vg_plugin *q = vg_plugin_find(CHAIN_PLUGINS[i], 1);
        if (q && q->recognise(&r)) pl = q;
    }
    if (!pl || depth > 6) return NULL;
    node *d = calloc(1, sizeof *d);
    d->pl = pl; d->sr = sr; d->size = size; d->depth = depth;
    snprintf(d->name, sizeof d->name, "%s", name);
    char err[256] = "";
    if (pl->list(&r, collect_cm, d, err, sizeof err) != VG_OK) { fprintf(stderr, "  %s: list: %s\n", name, err); CHECK(0); return d; }
    hashw hw;
    vg_sha256_init(&hw.s); hw.n = 0;
    int keep = strcmp(pl->name, "NSO") == 0;
    teew tw = { &hw, &d->mem };
    vg_writer cw = keep ? (vg_writer){ &tw, teew_write } : (vg_writer){ &hw, hashw_write }, rw = ptest_writer(&d->rec);
    double t0 = now();
    int ok = pl->decode(&r, &cw, &rw, err, sizeof err) == VG_OK;
    double t1 = now();
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s: decode: %s\n", name, err); return d; }
    vg_sha256_final(&hw.s, d->csha);
    d->cn = hw.n;
    total_records += d->rec.n;
    total_members += d->nm;
    printf("%*s%s %s: %llu bytes, %zu members, content %llu, record %zu (%.5f%%), decode %.1f MB/s", depth * 2, "", pl->name, name,
           (unsigned long long)size, d->nm, (unsigned long long)d->cn, d->rec.n, size ? 100.0 * d->rec.n / size : 0, size / 1048576.0 / (t1 - t0 + 1e-9));
    if (strcmp(pl->name, "NCA") == 0) { rinfo x = rec_info(&d->rec); printf(" | literals %llu, hash spans %llu (%llu bytes), fallbacks %u", (unsigned long long)x.lit, (unsigned long long)x.by_kind[SP_HASH_K], (unsigned long long)x.bytes_kind[SP_HASH_K], x.fallbacks); CHECK(x.fallbacks == 0); }
    printf("\n");
    fflush(stdout);
    if (keep) return d;        /* its members are its decompressed segments: leaves, served from its content */
    place_members(d);
    for (size_t k = 0; k < d->nm; ++k) {
        if (d->m[k].at == UINT64_MAX) { fprintf(stderr, "  %s: member %s not placed by the test's own parse\n", name, d->m[k].path); CHECK(0); continue; }
        if (d->m[k].n >= 0x50) {
            char nm[512];
            snprintf(nm, sizeof nm, "%s", d->m[k].path);
            d->m[k].child = decode_node(fd, base + d->m[k].at, d->m[k].n, nm, depth + 1);
        }
        if (!d->m[k].child) total_leaf_bytes += d->m[k].n;
    }
    return d;
}

static int cmp_cat(const void *a, const void *b) { const cmember *x = a, *y = b; return x->cat < y->cat ? -1 : x->cat > y->cat; }

static int out_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    node *d = ctx;
    char err[256];
    if (d->pl->encode(d->enc, at, buf, n, err, sizeof err) != VG_OK) { fprintf(stderr, "  %s: encode: %s\n", d->name, err); return VG_ERR; }
    return VG_OK;
}
/* the content of a node from its members: rebuilt children, leaves from the file */
static int content_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    node *d = ctx;
    if (d->mem.p || (d->cn == 0 && strcmp(d->pl->name, "NSO") == 0)) { if (at > d->mem.n || n > d->mem.n - at) return VG_ERR; memcpy(buf, d->mem.p + at, n); return VG_OK; }
    unsigned char *o = buf;
    size_t lo = 0, hi = d->nm;
    while (hi - lo > 1) { size_t m = lo + (hi - lo) / 2; if (d->m[m].cat <= at) lo = m; else hi = m; }
    while (n) {
        while (lo < d->nm && d->m[lo].cat + d->m[lo].n <= at) ++lo;
        if (lo >= d->nm || d->m[lo].cat > at) return VG_ERR;
        const cmember *m = &d->m[lo];
        size_t k = m->cat + m->n - at < n ? (size_t)(m->cat + m->n - at) : n;
        int r = m->child ? m->child->out.read(m->child, at - m->cat, o, k) : src_read(&d->sr, m->at + (at - m->cat), o, k);
        if (r != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    return VG_OK;
}

static int open_node(node *d)
{
    for (size_t k = 0; k < d->nm; ++k) if (d->m[k].child && !open_node(d->m[k].child)) return 0;
    /* empty members hold no content (and would sit at offset 0 among the real ones): out of the content's map */
    size_t keep_n = 0;
    for (size_t k = 0; k < d->nm; ++k) { if (d->m[k].n) d->m[keep_n++] = d->m[k]; else free(d->m[k].path); }
    d->nm = keep_n;
    qsort(d->m, d->nm, sizeof *d->m, cmp_cat);
    d->content.ctx = d; d->content.size = d->cn; d->content.read = content_read;
    ptest_mem rm;
    static ptest_mem keep[4096];
    static int nkeep;
    ptest_mem *rmp = nkeep < 4096 ? &keep[nkeep++] : &rm;
    vg_reader rr = ptest_reader(rmp, d->rec.p, d->rec.n);
    static vg_reader recs[4096];
    static int nrecs;
    vg_reader *rrp = &recs[nrecs < 4095 ? nrecs++ : 4095];
    *rrp = rr;
    char err[256];
    d->enc = d->pl->encoder_open(&d->content, rrp, err, sizeof err);
    if (!d->enc) { fprintf(stderr, "  %s: encoder_open: %s\n", d->name, err); CHECK(0); return 0; }
    d->out.ctx = d; d->out.size = d->size; d->out.read = out_read;
    /* a small node's content, read from its members, is the content its decode wrote */
    if (d->cn <= (64u << 20)) {
        unsigned char *b = malloc(d->cn ? d->cn : 1), h[32];
        CHECK(content_read(d, 0, b, d->cn) == VG_OK);
        vg_sha256_of(b, d->cn, h);
        CHECK(memcmp(h, d->csha, 32) == 0);
        free(b);
    }
    return 1;
}

static void chain(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "  %s: does not open\n", path); CHECK(0); return; }
    struct stat st;
    fstat(fd, &st);
    uint64_t size = (uint64_t)st.st_size;
    printf("CHAIN %s (%llu bytes)\n", path, (unsigned long long)size);
    total_members = total_records = total_leaf_bytes = 0;
    double t0 = now();
    node *root = decode_node(fd, 0, size, path, 0);
    double t1 = now();
    CHECK(root != NULL);
    if (!root) { close(fd); return; }
    printf("decoded in %.1f s: %llu members, records %llu bytes together (%.5f%%), leaves %llu bytes\n", t1 - t0,
           (unsigned long long)total_members, (unsigned long long)total_records, 100.0 * total_records / size, (unsigned long long)total_leaf_bytes);
    if (!open_node(root)) { close(fd); return; }
    /* the file made again from its leaves alone, compared with the file and hashed */
    unsigned char *a = malloc(8u << 20), *b = malloc(8u << 20), ha[32], hb[32];
    vg_sha256 sa, sb;
    vg_sha256_init(&sa); vg_sha256_init(&sb);
    uint64_t first_diff = UINT64_MAX;
    double t2 = now();
    int ok = 1;
    for (uint64_t at = 0; at < size && ok; at += 8u << 20) {
        size_t k = size - at < (8u << 20) ? (size_t)(size - at) : (8u << 20);
        ok = root->out.read(root, at, a, k) == VG_OK && src_read(&root->sr, at, b, k) == VG_OK;
        if (!ok) break;
        if (first_diff == UINT64_MAX && memcmp(a, b, k)) for (size_t i = 0; i < k; ++i) if (a[i] != b[i]) { first_diff = at + i; break; }
        vg_sha256_update(&sa, a, k); vg_sha256_update(&sb, b, k);
    }
    double t3 = now();
    vg_sha256_final(&sa, ha); vg_sha256_final(&sb, hb);
    char xa[65], xb[65];
    hex32(ha, xa); hex32(hb, xb);
    CHECK(ok && first_diff == UINT64_MAX && memcmp(ha, hb, 32) == 0);
    printf("REBUILT %s: %s | sha256 made %s | sha256 file %s | rebuild %.1f MB/s (%.1f s)%s\n", path, ok && first_diff == UINT64_MAX ? "EXACT" : "DIFFERS",
           xa, xb, size / 1048576.0 / (t3 - t2 + 1e-9), t3 - t2, first_diff != UINT64_MAX ? " (first difference below)" : "");
    if (first_diff != UINT64_MAX) printf("  first difference at %llu\n", (unsigned long long)first_diff);
    free(a); free(b);
    close(fd);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NCA", 1);
    PMAGIC = "VGNCA01";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open && strcmp(P->name, "NCA") == 0);
    if (argc >= 3 && strcmp(argv[1], "-chain") == 0) {
        for (int i = 2; i < argc; ++i) chain(argv[i]);
        return PTEST_DONE();
    }
    sha_tests();
    program_nca();
    meta_nca();
    update_nca();
    return PTEST_DONE();
}
