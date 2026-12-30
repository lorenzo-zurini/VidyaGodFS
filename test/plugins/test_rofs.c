/* test_rofs.c - the ROFS plugin, version 1 (and hicomp.c under it): volumes made here as Resident Evil 3's are (the head,
 * the directory, files at 2048-byte boundaries, blocks XORed with the game's key stream, Hi_Comp blocks written by this
 * test's own encoder, which picks among equal matches at random and now and then writes a literal where a match was
 * possible, so the plugin must keep exceptions) list their files, decode to them and are made again bit for bit
 * (whole, in pieces, at random places); NotComp files, a last block's padding bits, a file of size 0 sharing its place;
 * damaged volumes (a bad kind, bytes in a gap, blocks not adding up) are refused; damaged records are refused; damaged
 * volumes never crash it. The stream decoder is checked against a block written bit by bit here.
 *
 * Both versions: version 1 against a writer that follows model 1, version 2 against one that follows model 2 (no
 * exception either way); each refuses the other's record.
 *
 * Extra arguments are real rofs*.dat files (read only): each must list, decode and be made again, by both versions.
 */
#include "psimple.h"
#include "hicomp.h"

static const vg_plugin *P;
static int RULE = 1;           /* the model the test's own writer follows in its model mode: 1 oldest; 2 a used place first */
static const uint16_t RUNS[64] = {
    230, 420, 230, 453, 304, 232, 987, 139, 321, 398, 942, 313, 240, 634, 713, 432, 503, 129, 312, 645, 602, 347, 783, 821, 740, 502, 323, 209,
    823, 901, 123, 198, 821, 321, 390, 673, 589, 834, 507, 997, 432, 109, 320, 192, 902, 363, 523, 154, 577, 222, 350, 858, 603, 340, 104, 744,
    801, 113, 432, 562, 729, 611, 356, 656,
};

static void xorb(unsigned char *b, size_t n, uint32_t key)
{
    uint32_t s = key;
#define STEP (s = s * 0x5D588B65u + 0x8000000Bu, s >> 24)
    unsigned x = STEP, run = STEP % 63, cnt = 0;
    for (size_t i = 0; i < n; ++i) {
        if (cnt > RUNS[run]) { run = STEP % 63; x = STEP; cnt = 0; }
        b[i] ^= (unsigned char)x;
        ++cnt;
    }
}

/* ---- this test's own Hi_Comp writer: a brute-force search, random among equal matches ---- */
typedef struct bw { unsigned char *p; size_t n; unsigned acc, nacc; } bw;
static void bput(bw *w, unsigned v, unsigned c)
{
    while (c--) {
        w->acc = w->acc << 1 | ((v >> c) & 1);
        if (++w->nacc == 8) { w->p[w->n++] = (unsigned char)w->acc; w->acc = 0; w->nacc = 0; }
    }
}

/* data[0, n) as a stream into out (room for 2n + 16); `pad` fills the last byte's free bits; the stream's size */
static size_t hiw(const unsigned char *data, size_t n, unsigned char *out, int wild, unsigned pad)
{
    unsigned char ring[4096 + 256];
    for (unsigned q = 0; q < 4096; ++q) ring[q] = (unsigned char)(q / 16);
    memset(ring + 4096, 0, 256);
    unsigned p = 0;
    unsigned char used[4096] = { 0 };
    bw w = { out, 0, 0, 0 };
    for (size_t pos = 0; pos < n;) {
        unsigned best = 1, cands[4096], nc = 0, want = n - pos < 17 ? (unsigned)(n - pos) : 17;
        for (unsigned q = 0; q < 4096; ++q) {
            unsigned l = 0;
            while (l < want && ring[q + l] == data[pos + l]) ++l;
            if (l > best) { best = l; nc = 0; }
            if (l == best && l >= 2) cands[nc++] = q;
        }
        unsigned len = 1, place = 0;
        if (best >= 2 && !(wild && ps_rnd() % 23 == 0)) {
            len = best;
            if (wild) place = cands[ps_rnd() % nc];
            else {                                                  /* the oldest: the first at or after P going round */
                place = cands[0];
                for (unsigned k = 1; k < nc; ++k)
                    if (((cands[k] - p) & 4095) < ((place - p) & 4095)) place = cands[k];
                if (RULE == 2) {                                    /* (model 2: the oldest used place, if any) */
                    int have = 0;
                    for (unsigned k = 0; k < nc; ++k)
                        if (used[cands[k]] && (!have || ((cands[k] - p) & 4095) < ((place - p) & 4095))) { place = cands[k]; have = 1; }
                }
            }
            if (wild && len > 2 && ps_rnd() % 9 == 0) --len;       /* (a shorter match than the longest, now and then) */
        }
        if (len == 1) bput(&w, data[pos], 9);
        else bput(&w, 1u << 16 | place << 4 | (len - 2), 17);
        unsigned char tmp[17];
        memcpy(tmp, len == 1 ? data + pos : ring + place, len);
        memcpy(ring + p, tmp, len);
        for (unsigned k = 0; k < len; ++k) if (p + k < 4096) used[p + k] = 0;
        if (len == 1) used[p] = 1;
        else if (place < 4096) used[place] = 1;
        pos += len;
        p += len;
        if (p >= 4096) p = 0;
    }
    if (w.nacc) bput(&w, pad & ((1u << (8 - w.nacc)) - 1), 8 - w.nacc);
    return w.n;
}

static unsigned char *texty(size_t n)
{
    unsigned char *p = malloc(n ? n : 1);
    static const char *W[] = { "ROOM", "\0\0\0\0", "EMD", "TIM\x10", "\xff\xff", "zombie", "\0" };
    size_t i = 0;
    while (i < n) {
        const char *w = W[ps_rnd() % 7];
        size_t k = strlen(w) ? strlen(w) : 1;
        for (size_t j = 0; j < k && i < n; ++j) p[i++] = (unsigned char)w[j];
        if (ps_rnd() % 5 == 0 && i < n) p[i++] = (unsigned char)ps_rnd();
    }
    return p;
}

typedef struct tf { const char *name; size_t size; int comp; int alias; } tf;

static void w32(ptest_buf *b, size_t at, uint32_t v) { p32(b->p + at, v); }

/* a volume of files; bodies[i] the decoded files (NULL for an alias) */
static unsigned char *volume(const tf *fs, unsigned nf, int wild, size_t *outn, unsigned char ***bodies, int damage)
{
    ptest_buf v = { 0 };
    b_u32(&v, 3); b_u32(&v, 1); b_u32(&v, 4); b_u32(&v, 0x10100); b_u32(&v, 0x400);
    b_u8(&v, 0);
    b_put(&v, "DATA_A", 7);
    size_t dirfield = v.n;
    b_u32(&v, 0x200); b_u32(&v, 0);
    b_put(&v, "PLD", 4);
    b_zeros(&v, 0x1000 - v.n);
    size_t dstart = v.n;
    b_u32(&v, nf);
    size_t *ent = malloc(sizeof *ent * nf);
    for (unsigned i = 0; i < nf; ++i) {
        ent[i] = v.n;
        b_u32(&v, 0); b_u32(&v, 0);
        b_put(&v, fs[i].name, strlen(fs[i].name) + 1);
    }
    w32(&v, dirfield + 4, (uint32_t)(v.n - dstart));
    *bodies = calloc(nf, sizeof **bodies);
    size_t last_at = 0;
    for (unsigned i = 0; i < nf; ++i) {
        if (fs[i].alias) {                         /* size 0, sharing the next file's place */
            size_t at = (v.n + 2047) / 2048 * 2048;
            w32(&v, ent[i], (uint32_t)(at / 8));
            continue;
        }
        b_zeros(&v, (2048 - v.n % 2048) % 2048);
        size_t at = v.n;
        last_at = at;
        if (i && fs[i - 1].alias) w32(&v, ent[i - 1], (uint32_t)(at / 8));
        unsigned char *body = texty(fs[i].size);
        (*bodies)[i] = body;
        unsigned nk = (unsigned)((fs[i].size + 0x7FFF) / 0x8000);
        b_u16(&v, 16 + 8 * nk); b_u16(&v, nk); b_u32(&v, (uint32_t)fs[i].size);
        const char *kind = damage == 1 && i == 0 ? "Hi_Cmop" : fs[i].comp ? "Hi_Comp" : "NotComp";
        for (int j = 0; j < 7; ++j) b_u8(&v, (unsigned char)kind[j] ^ (fs[i].size % 20));
        b_u8(&v, fs[i].size % 20);
        size_t keys = v.n;
        b_zeros(&v, 8 * nk);
        for (unsigned j = 0; j < nk; ++j) {
            size_t out = j + 1 < nk ? 0x8000 : fs[i].size - j * 0x8000;
            unsigned char *blk = malloc(2 * out + 64);
            size_t len;
            if (fs[i].comp) len = hiw(body + j * 0x8000, out, blk, wild, (unsigned)ps_rnd());
            else { memcpy(blk, body + j * 0x8000, out); len = out; }
            uint32_t key = (uint32_t)ps_rnd();
            xorb(blk, len, key);
            w32(&v, keys + 4 * j, key);
            w32(&v, keys + 4 * nk + 4 * j, (uint32_t)(len + (damage == 3 && i == 0)));
            b_put(&v, blk, len);
            free(blk);
        }
        w32(&v, ent[i], (uint32_t)(at / 8));
        w32(&v, ent[i] + 4, (uint32_t)(v.n - at));
    }
    (void)last_at;
    b_zeros(&v, (2048 - v.n % 2048) % 2048);
    if (damage == 2) v.p[v.n - 1] = 7;              /* a byte in the last gap */
    free(ent);
    *outn = v.n;
    return v.p;
}

static void case_stream(void)
{
    /* "AAAAB": a literal 'A', a match from place 16 * 'A' + 0 (the ring's run of 'A's) of 3, a literal 'B' */
    unsigned char s[8] = { 0 }, out[5];
    bw w = { s, 0, 0, 0 };
    bput(&w, 'A', 9);
    bput(&w, 1u << 16 | (16u * 'A') << 4 | 1, 17);
    bput(&w, 'B', 9);
    bput(&w, 0, 8 - w.nacc);
    int64_t bits = hicomp_decode(s, w.n, out, 5, NULL, NULL);
    CHECK(bits == 35 && memcmp(out, "AAAAB", 5) == 0);
    CHECK(hicomp_decode(s, w.n - 1, out, 5, NULL, NULL) == -1);         /* cut short */
    unsigned char big[6];
    CHECK(hicomp_decode(s, w.n, big, 3, NULL, NULL) == -1);             /* a match past the decoded size */
}

static size_t rd_dsz(const unsigned char *a) { return a[0x1c + 4] | a[0x1c + 5] << 8 | (size_t)a[0x1c + 6] << 16; }

static void case_made(void)
{
    tf fs[] = { { "PL000.TIM", 70000, 1, 0 }, { "PL001.EMD", 1, 1, 0 }, { "SOUND.VB", 40000, 0, 0 }, { "R31709.JPG", 0, 0, 1 },
                { "R3170A.JPG", 33000, 1, 0 }, { "EMPTY.DAT", 17, 1, 0 } };
    unsigned nf = sizeof fs / sizeof *fs;
    for (int wild = 0; wild < 2; ++wild) {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(fs, nf, wild, &n, &bodies, 0);
        CHECK(ps_recognise(P, a, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == nf + 2 && L.order_ok && L.parents_ok);
        if (*err) fprintf(stderr, "  list: %s\n", err);
        ptest_buf c, r;
        int ok = ps_round_trip(P, wild ? "wild" : "model", a, n, &c, &r, 80);
        CHECK(ok);
        for (unsigned i = 0; ok && i < nf; ++i) {
            char path[64];
            snprintf(path, sizeof path, "DATA_A/PLD/%s", fs[i].name);
            const lmember *m = ps_find(&L, path);
            CHECK(m && m->size == fs[i].size && (!fs[i].size || memcmp(c.p + m->at, bodies[i], fs[i].size) == 0));
        }
        if (ok && wild) {
            ps_hostile_container(P, a, n, 0x1100, 40);
            ps_hostile_record(P, &c, &r, n, 0x1100, 40);
            /* the record one byte short or long, and its magic: refused */
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, r.p, r.n - 1);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            unsigned char *rl = malloc(r.n + 1);
            memcpy(rl, r.p, r.n);
            rl[r.n] = 0;
            rd = ptest_reader(&rm, rl, r.n + 1);
            CHECK(P->encoded_size(&cr, &rd, err, sizeof err) == UINT64_MAX);
            rl[0] = 'X';
            rd = ptest_reader(&rm, rl, r.n);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            free(rl);
            cr = ptest_reader(&cm, c.p, c.n - 1);                 /* content one byte short */
            rd = ptest_reader(&rm, r.p, r.n);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
        }
        if (ok && !wild) {                                         /* the model's own choices: no exception at all */
            size_t want = 20 + 0x1000 + rd_dsz(a), blocks = 0;
            for (unsigned i = 0; i < nf; ++i)
                if (!fs[i].alias) {
                    size_t nk = (fs[i].size + 0x7FFF) / 0x8000;
                    want += 16 + 8 * nk;
                    if (fs[i].comp) blocks += nk;
                }
            want += 2 * blocks;                                     /* (each Hi_Comp block: its pad byte, 0 exceptions) */
            CHECK(r.n == want);
        }
        if (ok) fprintf(stderr, "  %s: volume %zu bytes, content %zu, record %zu\n", wild ? "wild" : "model", n, c.n, r.n);
        ps_free_listing(&L);
        free(c.p);
        free(r.p);
        for (unsigned i = 0; i < nf; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
}

static void case_refused(void)
{
    tf fs[] = { { "A.TIM", 5000, 1, 0 }, { "B.TIM", 3000, 0, 0 } };
    char err[256] = "";
    for (int damage = 1; damage <= 3; ++damage) {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(fs, 2, 1, &n, &bodies, damage);
        ptest_buf c, r;
        CHECK(ps_recognise(P, a, n) == 1);
        CHECK(ps_decode(P, a, n, &c, &r, err) == VG_ERR);
        free(c.p);
        free(r.p);
        free(bodies[0]);
        free(bodies[1]);
        free(bodies);
        free(a);
    }
    unsigned char z[64] = { 3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 1, 1, 0, 0, 4, 0, 0, 0 };
    CHECK(ps_recognise(P, z, 64) == 1);
    z[8] = 5;
    CHECK(ps_recognise(P, z, 64) == 0);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    if (*err) fprintf(stderr, "  list: %s\n", err);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 30);
    fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu bytes, record %zu bytes, made again: %s\n", path, n, L.n, c.n, r.n, ok ? "yes" : "NO");
    ps_free_listing(&L);
    free(c.p);
    free(r.p);
    free(a);
}

/* ---- version 3 (arc-capcom): every Hi_Comp block by model 2 or 1 with no exception, or the volume is refused ---- */
static void case_v3(void)
{
    const vg_plugin *P3 = vg_plugin_find("ROFS", 3);
    CHECK(P3 && P3->record_kept && P3->nsides == 0);
    if (!P3) return;
    tf fs[] = { { "PL000.TIM", 70000, 1, 0 }, { "SOUND.VB", 40000, 0, 0 }, { "R31709.JPG", 0, 0, 1 }, { "R3170A.JPG", 33000, 1, 0 } };
    unsigned nf = sizeof fs / sizeof *fs;
    char err[256] = "";
    for (RULE = 1; RULE <= 2; ++RULE) {
        /* model RULE's own blocks: made again, each block's record its pad byte and RULE; record_kept 0 */
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(fs, nf, 0, &n, &bodies, 0);
        ptest_buf c, r;
        P = P3;
        int ok = ps_round_trip(P3, RULE == 1 ? "v3 model 1" : "v3 model 2", a, n, &c, &r, 60);
        CHECK(ok);
        if (ok) {
            size_t want = 20 + 0x1000 + rd_dsz(a), blocks = 0;
            for (unsigned i = 0; i < nf; ++i)
                if (!fs[i].alias) { size_t nk = (fs[i].size + 0x7FFF) / 0x8000; want += 16 + 8 * nk; if (fs[i].comp) blocks += nk; }
            CHECK(r.n == want + 2 * blocks);
            CHECK(r.n > 8 && memcmp(r.p, "VGROFS3", 8) == 0);   /* (its own layout's magic, NUL included) */
            /* the model bytes: each block's second byte. Model 2's blocks name 2 (tried first); model 1's name 1 where
             * model 2 differs (the texty data makes them differ in every block here) */
            size_t at = want, ones = 0, twos = 0;
            for (size_t k = 0; k < blocks; ++k, at += 2) { if (r.p[at + 1] == 1) ++ones; if (r.p[at + 1] == 2) ++twos; }
            CHECK(ones + twos == blocks);
            if (RULE == 2) CHECK(twos == blocks);
            if (RULE == 1) CHECK(ones > 0);
            ptest_mem rm;
            vg_reader rd = ptest_reader(&rm, r.p, r.n);
            CHECK(P3->record_kept(&rd) == 0);
            /* a model byte other than 1 or 2: refused */
            unsigned char keep = r.p[want + 1];
            r.p[want + 1] = 3;
            rd = ptest_reader(&rm, r.p, r.n);
            ptest_mem cm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n);
            CHECK(P3->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            CHECK(P3->record_kept(&rd) == UINT64_MAX);
            /* the other model named: the block is not made (refused when read) */
            r.p[want + 1] = (unsigned char)(keep == 1 ? 2 : 1);
            void *e = P3->encoder_open(&cr, &rd, err, sizeof err);
            if (e) {
                unsigned char *o = malloc(n);
                CHECK(P3->encode(e, 0, o, n, err, sizeof err) != VG_OK || memcmp(o, a, n) != 0);
                free(o);
                P3->encoder_close(e);
            }
            r.p[want + 1] = keep;
            /* version 2's record refused by version 3 and version 3's by version 2 */
            const vg_plugin *P2 = vg_plugin_find("ROFS", 2);
            rd = ptest_reader(&rm, r.p, r.n);
            CHECK(P2->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            ptest_buf c2, r2;
            CHECK(ps_decode(P2, a, n, &c2, &r2, err) == VG_OK);
            vg_reader cr2 = ptest_reader(&cm, c2.p, c2.n), rd2 = ptest_reader(&rm, r2.p, r2.n);
            CHECK(P3->encoder_open(&cr2, &rd2, err, sizeof err) == NULL);
            free(c2.p); free(r2.p);
        }
        free(c.p); free(r.p);
        for (unsigned i = 0; i < nf; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
    /* blocks no model makes (the writer choosing at random): version 2 makes them with exceptions, version 3 refuses */
    {
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(fs, nf, 1, &n, &bodies, 0);
        ptest_buf c, r;
        CHECK(ps_decode(vg_plugin_find("ROFS", 2), a, n, &c, &r, err) == VG_OK);
        free(c.p); free(r.p);
        CHECK(ps_decode(P3, a, n, &c, &r, err) == VG_ERR && strstr(err, "not what any encoder here makes"));
        free(c.p); free(r.p);
        for (unsigned i = 0; i < nf; ++i) free(bodies[i]);
        free(bodies);
        free(a);
    }
    /* a volume of NotComp files only: layout alone */
    {
        tf nc[] = { { "A.VB", 50000, 0, 0 }, { "B.VB", 3, 0, 0 } };
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(nc, 2, 1, &n, &bodies, 0);
        ptest_buf c, r;
        CHECK(ps_round_trip(P3, "v3 NotComp", a, n, &c, &r, 30));
        free(c.p); free(r.p);
        free(bodies[0]); free(bodies[1]);
        free(bodies);
        free(a);
    }
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    if (argc > 1 && getenv("ROFS_VER")) {   /* real files through one version only */
        P = vg_plugin_find("ROFS", (uint32_t)atoi(getenv("ROFS_VER")));
        CHECK(P != NULL);
        for (int i = 1; P && i < argc; ++i) real(argv[i]);
        return PTEST_DONE();
    }
    fprintf(stderr, "a stream written bit by bit\n");
    case_stream();
    for (RULE = 1; RULE <= 2; ++RULE) {
        P = vg_plugin_find("ROFS", (uint32_t)RULE);
        CHECK(P != NULL);
        if (!P) return PTEST_DONE();
        CHECK(P->nsides == 0 && P->decode && P->encoder_open);
        fprintf(stderr, "version %d: volumes made here\n", RULE);
        case_made();
        fprintf(stderr, "version %d: refused\n", RULE);
        case_refused();
        for (int i = 1; i < argc; ++i) real(argv[i]);
    }
    fprintf(stderr, "version 3\n");
    case_v3();
    P = vg_plugin_find("ROFS", 3);
    for (int i = 1; i < argc; ++i) real(argv[i]);
    /* each version refuses the other's record */
    {
        tf fs[] = { { "X.TIM", 9000, 1, 0 } };
        size_t n;
        unsigned char **bodies;
        unsigned char *a = volume(fs, 1, 1, &n, &bodies, 0);
        const vg_plugin *P1 = vg_plugin_find("ROFS", 1), *P2 = vg_plugin_find("ROFS", 2);
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_decode(P1, a, n, &c, &r, err) == VG_OK);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, r.p, r.n);
        CHECK(P2->encoder_open(&cr, &rd, err, sizeof err) == NULL);
        free(c.p);
        free(r.p);
        CHECK(ps_decode(P2, a, n, &c, &r, err) == VG_OK);
        cr = ptest_reader(&cm, c.p, c.n);
        rd = ptest_reader(&rm, r.p, r.n);
        CHECK(P1->encoder_open(&cr, &rd, err, sizeof err) == NULL);
        free(c.p);
        free(r.p);
        free(bodies[0]);
        free(bodies);
        free(a);
    }
    return PTEST_DONE();
}
