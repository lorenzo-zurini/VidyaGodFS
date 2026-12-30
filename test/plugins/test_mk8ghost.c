/* test_mk8ghost.c - the MK8GHOST plugin (src/plugins/mk8ghost.c): Mario Kart 8 Deluxe's time-trial ghosts.
 *
 * A synthetic ghost laid out as the game's: a 3 KiB head (its section's offset 0xC00, 0x200000, the file's size, a
 * player's bytes), the replay section (its head's size H, the section's size, the decoded size, N marks, K stream
 * offsets, more head bytes), then K Yaz0 streams on 64-byte boundaries with zeros after each: two of 32 KiB decoded made
 * by Nintendo's Switch encoder (yaz0nx.h: kept with no ops), one made by a greedy encoder (kept by the LZ model or its
 * ops), one of literals only, the last one short. Checked: one member "replay", every stream's decoded bytes back to back;
 * the record's pieces by kind; a round trip bit for bit (whole, in pieces, at random places). A stream that does not
 * decode is kept RAW and still made again. Refused: a size at 8 that is not the file's, a section size that is not the
 * rest, no streams or too many, a first offset that is not H, a stream that is no Yaz0, decoded sizes that do not add up.
 * Random damage and damaged records: never a crash, never wrong bytes without an error. Extra arguments: real ghosts
 * (each must round-trip; the record's pieces printed). */
#include "pconsole.h"
#include "yaz0nx.h"
#include "yaz0mk8.h"

#define MK8_KA_LEN 19446u
#define MK8_KA_HASH 0x76799e47a07cf0aaull
/* a second known answer whose input exercises every slide rule: the frame keeps exactly 4,096 bytes behind, the held
 * item goes out as a literal at the slide, and a head exactly 4,096 back is taken (a unique 24-byte run at 1,000 and
 * 5,096); each rule changed alone changes these bytes (checked on the encoder's variants when it was written) */
#define MK8_KA2_LEN 8793u
#define MK8_KA2_HASH 0xb7eee9f3608d0d77ull
static void ka2_input(unsigned char *d, size_t n)
{
    uint64_t s = 2 | 1;
    unsigned char fr[32] = { 0 };
    const unsigned frame = 8;
    for (size_t i = 0; i < n; i += frame) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        if (s % 7 == 0) fr[s % frame] = (unsigned char)(s >> 20);
        if (s % 97 == 0) for (unsigned k = 0; k < frame; k++) fr[k] = (unsigned char)(s >> (k * 5));
        for (unsigned k = 0; k < frame && i + k < n; k++) d[i + k] = fr[k];
    }
    uint64_t l = 2 * 31 + 7;
    for (size_t k = 0; k < n; k++) { l = l * 6364136223846793005ull + 1442695040888963407ull; if ((l >> 56) < 12) d[k] ^= (unsigned char)(l >> 40); }
    for (int k = 0; k < 24; k++) { d[1000 + k] = (unsigned char)(0xE5 + k * 7); d[5096 + k] = (unsigned char)(0xE5 + k * 7); }
}

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

/* a greedy Yaz0 encoder (the longest match in the last 4096 bytes, at least 3), or literals only */
static ptest_buf greedy(const unsigned char *d, size_t n, int literals_only)
{
    ptest_buf b = { 0 };
    unsigned char h[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n };
    ptest_buf_write(&b, h, 16);
    size_t i = 0;
    while (i < n) {
        size_t code_at = b.n;
        unsigned char code = 0;
        ptest_buf_write(&b, &code, 1);
        for (int k = 0; k < 8 && i < n; ++k) {
            size_t best = 0, dist = 0;
            if (!literals_only)
                for (size_t j = i > 4096 ? i - 4096 : 0; j < i; ++j) {
                    size_t L = 0;
                    while (L < 0x111 && i + L < n && d[j + L] == d[i + L]) ++L;
                    if (L > best) { best = L; dist = i - j; }
                }
            if (best >= 3) {
                size_t dd = dist - 1;
                if (best >= 0x12) { unsigned char m[3] = { (unsigned char)(dd >> 8), (unsigned char)dd, (unsigned char)(best - 0x12) }; ptest_buf_write(&b, m, 3); }
                else { unsigned char m[2] = { (unsigned char)(((best - 2) << 4) | (dd >> 8)), (unsigned char)dd }; ptest_buf_write(&b, m, 2); }
                i += best;
            } else {
                code |= (unsigned char)(0x80 >> k);
                ptest_buf_write(&b, &d[i], 1);
                ++i;
            }
        }
        b.p[code_at] = code;
    }
    return b;
}

static ptest_buf mk8(const unsigned char *d, size_t n)
{
    unsigned char h[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n };
    ptest_buf b = { 0 };
    b.cap = n + n / 8 + 64;
    b.p = malloc(b.cap);
    b.n = yaz0mk8_encode(h, d, n, b.p, b.cap, NULL);
    CHECK(b.n != SIZE_MAX);
    return b;
}

static ptest_buf nx(const unsigned char *d, size_t n)
{
    unsigned char h[16] = { 'Y', 'a', 'z', '0', (unsigned char)(n >> 24), (unsigned char)(n >> 16), (unsigned char)(n >> 8), (unsigned char)n };
    ptest_buf b = { 0 };
    b.cap = n + n / 8 + 64;
    b.p = malloc(b.cap);
    b.n = yaz0nx_encode(h, d, n, b.p, b.cap, NULL);
    CHECK(b.n != SIZE_MAX);
    return b;
}

/* the replay: input frames (a few bytes changing slowly, runs, now and then noise) */
static unsigned char *replay(size_t n)
{
    unsigned char *d = malloc(n);
    uint64_t s = 777;
    unsigned char frame[12] = { 0 };
    for (size_t i = 0; i < n; i += 12) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        if (s % 7 == 0) frame[s % 12] = (unsigned char)(s >> 20);
        if (s % 97 == 0) for (int k = 0; k < 12; ++k) frame[k] = (unsigned char)(s >> (k * 5));
        for (int k = 0; k < 12 && i + k < n; ++k) d[i + k] = frame[k];
    }
    return d;
}

#define S0 0xC00u
#define NMARKS 30u
#define NSTREAMS 5u
static const size_t DN[NSTREAMS] = { 32768, 32768, 32768, 32768, 9001 };
static unsigned char *G;
static size_t GN, H, AT[NSTREAMS], END[NSTREAMS];
static unsigned char *DEC;
static size_t DECN;

static int ALLNX;   /* version 2: every stream by the Switch encoder */
static int MK8MIX;  /* version 3: streams 2 and 4 by the game's run-time encoder, 0 and 1 by the Switch encoder, 3 literals only (MK8MIX 2: 3 by the game's too) */
static void make(void)
{
    DECN = 0;
    for (unsigned i = 0; i < NSTREAMS; ++i) DECN += DN[i];
    DEC = replay(DECN);
    ptest_buf st[NSTREAMS];
    size_t off = 0;
    for (unsigned i = 0; i < NSTREAMS; ++i) {
        st[i] = MK8MIX ? (i < 2 ? nx(DEC + off, DN[i]) : (i == 3 && MK8MIX == 1) ? greedy(DEC + off, DN[i], 1) : mk8(DEC + off, DN[i]))
                      : (i < 2 || ALLNX) ? nx(DEC + off, DN[i]) : greedy(DEC + off, DN[i], i == 3);
        off += DN[i];
    }
    H = 0x48 + 4 * (NMARKS + NSTREAMS) + 0x500;    /* (more head bytes after the tables) */
    H = (H + 63) / 64 * 64;
    size_t at = S0 + H, total = 0;
    for (unsigned i = 0; i < NSTREAMS; ++i) { AT[i] = at; END[i] = (at + st[i].n + 63) / 64 * 64; at = END[i]; total += st[i].n; }
    GN = at;
    G = calloc(GN, 1);
    w32(G, S0); w32(G + 4, 0x200000); w32(G + 8, (uint32_t)GN);
    for (size_t k = 12; k < 0x400; ++k) G[k] = (unsigned char)(k * 31 + 7);   /* (the player, the Mii) */
    unsigned char *s = G + S0;
    w32(s, 0x9917288B); w32(s + 4, (uint32_t)H); w32(s + 0x34, (uint32_t)(GN - S0)); w32(s + 0x38, (uint32_t)(H + DECN));
    w32(s + 0x3C, NMARKS); w32(s + 0x40, 0x14ED); w32(s + 0x44, NSTREAMS);
    for (unsigned k = 0; k < NMARKS; ++k) w32(s + 0x48 + 4 * k, (uint32_t)(H + k * 1000));
    for (unsigned i = 0; i < NSTREAMS; ++i) w32(s + 0x48 + 4 * NMARKS + 4 * i, (uint32_t)(AT[i] - S0));
    for (size_t k = 0x48 + 4 * (NMARKS + NSTREAMS); k < H; ++k) s[k] = (unsigned char)(k * 13 + 1);
    for (unsigned i = 0; i < NSTREAMS; ++i) { memcpy(G + AT[i], st[i].p, st[i].n); free(st[i].p); }
    (void)total;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("MK8GHOST", 1);
    PMAGIC = "VGMK8GH1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1) { real_files(argc, argv); return PTEST_DONE(); }
    make();
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    {
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, G, GN);
        CHECK(P->recognise(&rr) == 1);
    }
    CHECK(do_list(G, GN, NULL, &l, err) == VG_OK && l.n == 1 && l.order_ok);
    CHECK(round_trip("ghost", G, GN, NULL, &c, &r, 200));
    CHECK(member_is(&l, &c, "replay", DEC, DECN));
    vgs_stats st = rec_stats(&r);
    fprintf(stderr, "  ghost %zu bytes: content %zu, record %zu; pieces %llu, Switch encoder's %llu, model %llu, raw %llu\n", GN, c.n, r.n,
            (unsigned long long)st.pieces, (unsigned long long)st.yaz0_nx, (unsigned long long)st.yaz0_model, (unsigned long long)st.raw);
    CHECK(st.pieces == NSTREAMS && st.yaz0_nx == 2 && st.raw == 0);
    CHECK(r.n < GN / 2);
    damaged_records(G, GN, &c, &r, NULL);
    free_listing(&l);
    free(c.p); free(r.p);

    /* a damaged stream (a match reaching before the stream's start): kept RAW, the container still made again */
    {
        unsigned char *b = malloc(GN);
        memcpy(b, G, GN);
        b[AT[3] + 17] = 0x0F; b[AT[3] + 16] = 0x00;   /* (the literal-only stream's first flag byte cleared: a match first) */
        CHECK(round_trip("damaged stream", b, GN, NULL, &c, &r, 50));
        st = rec_stats(&r);
        CHECK(st.raw == 1);
        free(c.p); free(r.p);
        free(b);
    }
    /* refused */
    {
        unsigned char *b = malloc(GN);
        struct { size_t at; uint32_t v; const char *why; } bad[] = {
            { 8, 0, "size at 8" },
            { S0 + 0x34, 1, "rest of the file" },
            { S0 + 0x44, 0, "do not fit" },
            { S0 + 0x44, 5000, "do not fit" },
            { S0 + 0x3C, 70000, "do not fit" },
            { S0 + 0x48 + 4 * NMARKS, 0, "stream 0" },
            { S0 + 0x48 + 4 * NMARKS + 8, 0, "stream 2" },
            { S0 + 0x38, 1, "add up" },
        };
        for (size_t k = 0; k < sizeof bad / sizeof *bad; ++k) {
            memcpy(b, G, GN);
            if (bad[k].v == 1) w32(b + bad[k].at, (uint32_t)(b[bad[k].at] | b[bad[k].at + 1] << 8 | b[bad[k].at + 2] << 16 | (uint32_t)b[bad[k].at + 3] << 24) + 1);
            else if (bad[k].at == S0 + 0x48 + 4 * NMARKS + 8) w32(b + bad[k].at, (uint32_t)(AT[2] - S0 + 64));
            else if (bad[k].at == S0 + 0x48 + 4 * NMARKS) w32(b + bad[k].at, (uint32_t)(H + 64));
            else w32(b + bad[k].at, bad[k].v);
            ptest_mem m;
            vg_reader rr = ptest_reader(&m, b, GN);
            int ok = P->recognise(&rr) == 0 && do_list(b, GN, NULL, &l, err) == VG_ERR && strstr(err, bad[k].why);
            CHECK(ok);
            if (!ok) fprintf(stderr, "  case %zu: %s\n", k, err);
            free_listing(&l);
        }
        memcpy(b, G, GN); memcpy(b + AT[2], "Yaz1", 4);
        CHECK(do_list(b, GN, NULL, &l, err) == VG_ERR && strstr(err, "stream 2")); free_listing(&l);
        free(b);
    }
    fuzz(G, GN, NULL, 300);
    /* VERSION 2 (arc-lzss3): exact only. The same ghost (two streams another encoder made) is refused, the first such
     * stream named; version 1 still takes it. */
    {
        const vg_plugin *v1 = P, *v2 = vg_plugin_find("MK8GHOST", 2);
        CHECK(v2 && v2->record_kept);
        if (!v2) return PTEST_DONE();
        ptest_buf c1, r1;
        P = v2;
        CHECK(do_decode(G, GN, NULL, &c, &r, err) == VG_ERR);
        if (!strstr(err, "piece 2): no exact encoder makes it")) { CHECK(0); fprintf(stderr, "  v2: %s\n", err); }
        /* version 1's record (it keeps the LZ model) with version 2's magic: version 2's encoder refuses it */
        P = v1;
        CHECK(do_decode(G, GN, NULL, &c1, &r1, err) == VG_OK);
        P = v2;
        {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c1.p, c1.n), rr = ptest_reader(&rm, r1.p, r1.n);
            CHECK(v2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
            unsigned char *hack = malloc(r1.n);
            memcpy(hack, r1.p, r1.n);
            memcpy(hack + r1.n - 96, "VGMK8GH2", 8);
            rr = ptest_reader(&rm, hack, r1.n);
            CHECK(v2->encoder_open(&cr, &rr, err, sizeof err) == NULL && strstr(err, "keeps no Yaz0 stream's ops or model"));
            free(hack);
        }
        free(c1.p); free(r1.p);
        free(G); free(DEC);
        /* a ghost whose every stream the Switch encoder made: made again with nothing kept */
        ALLNX = 1;
        make();
        PMAGIC = "VGMK8GH2";
        CHECK(do_list(G, GN, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("ghost v2", G, GN, NULL, &c, &r, 200));
        CHECK(member_is(&l, &c, "replay", DEC, DECN));
        st = rec_stats(&r);
        CHECK(st.pieces == NSTREAMS && st.yaz0_nx == NSTREAMS && st.yaz0_model == 0 && st.raw == 0);
        {
            ptest_mem rm, cm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n), cr = ptest_reader(&cm, c.p, c.n);
            CHECK(v2->record_kept(&rr) == 0);
            CHECK(v1->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        }
        /* version 1 makes the same content; its record is no smaller */
        P = v1;
        CHECK(do_decode(G, GN, NULL, &c1, &r1, err) == VG_OK && c1.n == c.n && r1.n >= r.n);
        free(c1.p); free(r1.p);
        P = v2;
        damaged_records(G, GN, &c, &r, NULL);
        free_listing(&l); free(c.p); free(r.p);
        /* a damaged stream is still kept RAW (the damage as shipped), the ghost made again */
        unsigned char *b = malloc(GN);
        memcpy(b, G, GN);
        b[AT[3] + 20] ^= 0xFF; b[AT[3] + 16] = 0x00; b[AT[3] + 17] = 0x0F; b[AT[3] + 18] = 0xFF;
        if (do_decode(b, GN, NULL, &c, &r, err) == VG_OK) {
            st = rec_stats(&r);
            CHECK(st.raw == 1);
            ptest_mem rm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n);
            CHECK(v2->record_kept(&rr) != UINT64_MAX);
            free(c.p); free(r.p);
            CHECK(round_trip("ghost v2 damaged", b, GN, NULL, &c, &r, 50));
            free(c.p); free(r.p);
        } else { CHECK(0); fprintf(stderr, "  v2 damaged: %s\n", err); }
        free(b);
        fuzz(G, GN, NULL, 200);
    }
    /* VERSION 3 (arc-lzss3): the game's own run-time encoder (yaz0mk8.h) as an exact path */
    {
        ptest_buf c1, r1;
        const vg_plugin *v2 = vg_plugin_find("MK8GHOST", 2), *v3 = vg_plugin_find("MK8GHOST", 3);
        CHECK(v3 && v3->record_kept);
        if (!v3) return PTEST_DONE();
        /* known answers: the encoder's bytes over the test replay are pinned (an FNV-1a hash and the length); a 32 KiB
         * stream slides its frame three times, so the slide rule (4,096 kept behind, the prev slots left) is in it */
        {
            unsigned char *rp = replay(32768);
            uint64_t ls = 12345;
            for (size_t k = 0; k < 32768; ++k) { ls = ls * 6364136223846793005ull + 1442695040888963407ull; if ((ls >> 59) < 6) rp[k] ^= (unsigned char)(ls >> 40); }
            ptest_buf b = mk8(rp, 32768);
            uint64_t h = 1469598103934665603ull;
            for (size_t k = 0; k < b.n; ++k) { h ^= b.p[k]; h *= 1099511628211ull; }
            fprintf(stderr, "  yaz0mk8 known answer: %zu bytes, hash %016llx\n", b.n, (unsigned long long)h);
            CHECK(b.n == MK8_KA_LEN && h == MK8_KA_HASH);
            ptest_buf c = nx(rp, 32768);
            {
                unsigned char *k2 = malloc(32768);
                ka2_input(k2, 32768);
                ptest_buf b2 = mk8(k2, 32768);
                uint64_t h2 = 1469598103934665603ull;
                for (size_t k = 0; k < b2.n; ++k) { h2 ^= b2.p[k]; h2 *= 1099511628211ull; }
                CHECK(b2.n == MK8_KA2_LEN && h2 == MK8_KA2_HASH);
                free(b2.p); free(k2);
            }
            CHECK(c.n != b.n || memcmp(c.p, b.p, b.n) != 0);   /* not the Switch encoder's stream */
            free(b.p); free(c.p); free(rp);
        }
        free(G); free(DEC);
        ALLNX = 0; MK8MIX = 2;
        make();
        PMAGIC = "VGMK8GH3";
        P = v3;
        CHECK(do_list(G, GN, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("ghost v3", G, GN, NULL, &c, &r, 200));
        CHECK(member_is(&l, &c, "replay", DEC, DECN));
        st = rec_stats(&r);
        fprintf(stderr, "  ghost v3: pieces %llu, Switch %llu, game's %llu, family %llu\n", (unsigned long long)st.pieces, (unsigned long long)st.yaz0_nx,
                (unsigned long long)st.yaz0_mk8, (unsigned long long)st.yaz0_family);
        CHECK(st.pieces == NSTREAMS && st.yaz0_nx + st.yaz0_family == 2 && st.yaz0_mk8 == 3 && st.yaz0_model == 0 && st.raw == 0);
        {
            ptest_mem rm, cm;
            vg_reader rr = ptest_reader(&rm, r.p, r.n), cr = ptest_reader(&cm, c.p, c.n);
            CHECK(v3->record_kept(&rr) == 0);
            CHECK(v2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
        }
        /* version 2 refuses this ghost (the game's streams are not Nintendo's tool's) */
        P = v2;
        CHECK(do_decode(G, GN, NULL, &c1, &r1, err) == VG_ERR);
        P = v3;
        damaged_records(G, GN, &c, &r, NULL);
        free_listing(&l); free(c.p); free(r.p);
        fuzz(G, GN, NULL, 150);
        /* a stream of literals only (no Nintendo encoder leaves this replay unmatched) among them: refused, named */
        free(G); free(DEC);
        MK8MIX = 1;
        make();
        { err[0] = 0; int okr = do_decode(G, GN, NULL, &c, &r, err) == VG_ERR && strstr(err, "piece 3): no exact encoder makes it"); CHECK(okr); if (!okr) fprintf(stderr, "  v3 literals: %s\n", err); }
        /* version 2's exact ghost (all Switch-encoder streams) is version 3's too */
        free(G); free(DEC);
        MK8MIX = 0; ALLNX = 1;
        make();
        CHECK(round_trip("ghost v3 all-nx", G, GN, NULL, &c, &r, 50));
        free(c.p); free(r.p);
    }
    free(G);
    free(DEC);
    return PTEST_DONE();
}
