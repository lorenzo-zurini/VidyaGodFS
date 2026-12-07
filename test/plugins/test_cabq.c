/* test_cabq.c - CAB version 5: Quantum folders. A cabinet made here (a stored folder, then a Quantum folder of a 64 KiB
 * window whose frames qtm.h makes, with header, folder and data reserves as Internet Explorer 4's signed cabinets have)
 * decodes to its files' bytes, keeps the Quantum payloads (method 4) and is made again bit for bit, whole and in pieces;
 * versions 1 to 4 still refuse it (list and decode); a damaged one is refused or made again, never a crash.
 *
 * Extra arguments are real cabinets to code with version 5 (read only).
 */
#include "plist.h"
#include "qtm.h"

static const vg_plugin *P;

static size_t pv(uint8_t *p, uint64_t v) { size_t i = 0; while (v >= 128) { p[i++] = (uint8_t)(v | 128); v >>= 7; } p[i++] = (uint8_t)v; return i; }

/* the Quantum payloads of d[0, n) (frames of 32 KiB, a greedy parse), and their count */
static int quantum(const uint8_t *d, uint32_t n, uint32_t wbits, uint8_t **pay, uint32_t *pn, uint32_t *un)
{
    qtm *q = qtm_new(wbits);
    uint8_t *ops = malloc(40 * QTM_FRAME);
    int k = 0;
    for (uint32_t f0 = 0; f0 < n; f0 += QTM_FRAME, ++k) {
        uint32_t fs = n - f0 < QTM_FRAME ? n - f0 : QTM_FRAME, run = 0;
        size_t on = 0;
        for (uint32_t p = 0; p < fs;) {
            uint32_t best = 0, bd = 0;
            for (uint32_t dist = 1; dist <= 4000 && dist <= f0 + p; ++dist) {
                uint32_t l = 0;
                while (p + l < fs && l < 259 && d[f0 + p + l] == d[f0 + p + l - dist]) l++;
                if (l > best) { best = l; bd = dist; }
            }
            if (best >= 3) { on += pv(ops + on, run); on += pv(ops + on, best); on += pv(ops + on, bd); run = 0; p += best; }
            else { run++; p++; }
        }
        on += pv(ops + on, run);
        pay[k] = malloc(80000);
        size_t m = qtm_compress(q, d + f0, fs, ops, on, pay[k], 80000);
        CHECK(m != (size_t)-1);
        pn[k] = (uint32_t)m; un[k] = fs;
    }
    free(ops);
    qtm_free(q);
    return k;
}

static uint8_t *make(const uint8_t *st, uint32_t stn, const uint8_t *qd, uint32_t qn, size_t *outn)
{
    uint8_t *pay[16];
    uint32_t pn[16], un[16];
    int nb = quantum(qd, qn, 16, pay, pn, un);
    const uint32_t resH = 6, resF = 2, resD = 3;
    ptest_buf h = { 0 };
    const char *names[3] = { "stored.txt", "dir\\quantum.bin", "dir\\tail.bin" };
    size_t hdr = 36 + 4 + resH, ftab = 2 * (8 + resF), files = 0;
    for (int i = 0; i < 3; ++i) files += 16 + strlen(names[i]) + 1;
    size_t at = hdr + ftab + files, total = at + 8 + resD + stn;
    for (int k = 0; k < nb; ++k) total += 8 + resD + pn[k];
    b_put(&h, "MSCF", 4); b_u32(&h, 0); b_u32(&h, (uint32_t)total); b_u32(&h, 0); b_u32(&h, (uint32_t)(hdr + ftab)); b_u32(&h, 0);
    b_u8(&h, 3); b_u8(&h, 1); b_u16(&h, 2); b_u16(&h, 3); b_u16(&h, 4); b_u16(&h, 0x1234); b_u16(&h, 0);
    b_u16(&h, resH); b_u8(&h, resF); b_u8(&h, resD);
    for (uint32_t i = 0; i < resH; ++i) b_u8(&h, 0xA0 + i);
    b_u32(&h, (uint32_t)at); b_u16(&h, 1); b_u16(&h, 0); b_u8(&h, 1); b_u8(&h, 2);
    b_u32(&h, (uint32_t)(at + 8 + resD + stn)); b_u16(&h, (unsigned)nb); b_u16(&h, 2 | 7 << 4 | 16 << 8); b_u8(&h, 3); b_u8(&h, 4);
    uint32_t fsz[3] = { stn, qn - 1000, 1000 }, foff[3] = { 0, 0, qn - 1000 }, ffo[3] = { 0, 1, 1 };
    for (int i = 0; i < 3; ++i) { b_u32(&h, fsz[i]); b_u32(&h, foff[i]); b_u16(&h, ffo[i]); b_u16(&h, 0x5A21); b_u16(&h, 0x6000); b_u16(&h, 0x20); b_put(&h, names[i], strlen(names[i]) + 1); }
    b_u32(&h, 0); b_u16(&h, stn); b_u16(&h, stn); b_zeros(&h, resD); b_put(&h, st, stn);
    for (int k = 0; k < nb; ++k) { b_u32(&h, 0); b_u16(&h, pn[k]); b_u16(&h, un[k]); b_u8(&h, 1); b_u8(&h, 2); b_u8(&h, 3); b_put(&h, pay[k], pn[k]); free(pay[k]); }
    *outn = h.n;
    return h.p;
}

static void case_quantum(void)
{
    uint32_t qn = 100000, stn = 3000;
    uint8_t *qd = malloc(qn), *st = ps_bytes(stn, 0);
    for (uint32_t i = 0; i < qn; ++i) qd[i] = (i % 3000 < 2000) ? (uint8_t)"Internet Explorer 4 "[i % 20] : (uint8_t)ps_rnd();
    size_t n;
    uint8_t *cab = make(st, stn, qd, qn, &n);
    ptest_buf c, r;
    if (ps_round_trip(P, "quantum", cab, n, &c, &r, 60)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, cab, n, &L, err) == VG_OK && L.order_ok);
        CHECK(ps_member_is(&L, "stored.txt", c.p, st, stn));
        CHECK(ps_member_is(&L, "dir/quantum.bin", c.p, qd, qn - 1000));
        CHECK(ps_member_is(&L, "dir/tail.bin", c.p, qd + qn - 1000, 1000));
        ps_free_listing(&L);
        /* the record: the Quantum payloads whole (no Quantum compressor is known), a little more */
        size_t pays = n - 3000 - 200;
        CHECK(r.n > pays - 400 && r.n < n);
        fprintf(stderr, "  quantum: %zu bytes, content %zu, record %zu\n", n, c.n, r.n);
        ps_hostile_record(P, &c, &r, n, r.n, 100);
        free(c.p); free(r.p);
    }
    /* versions 1-4: refused, list and decode */
    char err[256] = "";
    for (uint32_t v = 1; v <= 4; ++v) {
        const vg_plugin *Q = vg_plugin_find("CAB", v);
        listing L;
        CHECK(Q && ps_list(Q, cab, n, &L, err) == VG_ERR && strstr(err, "Quantum"));
        ps_free_listing(&L);
        CHECK(ps_decode(Q, cab, n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p);
    }
    /* a Quantum window that does not exist (9 bits) */
    uint8_t *x = malloc(n);
    memcpy(x, cab, n);
    size_t ft = 36 + 4 + 6;
    x[ft + 10 + 6 + 1] = 9;
    CHECK(ps_decode(P, x, n, &c, &r, err) == VG_ERR && strstr(err, "Quantum window"));
    free(c.p); free(r.p);
    ps_hostile_container(P, cab, n, 200, 40);
    free(x); free(cab); free(qd); free(st);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("CAB", 5);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "a cabinet with a Quantum folder\n");
    case_quantum();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *a = pl_read_spec(argv[i], &n);
        ptest_buf c, r;
        if (a && ps_round_trip(P, argv[i], a, n, &c, &r, 20)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", argv[i], n, c.n, r.n); free(c.p); free(r.p); }
        else CHECK(0);
        free(a);
    }
    return PTEST_DONE();
}
