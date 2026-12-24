/* test_pecab.c - the PECAB plugin (programs carrying a Microsoft cabinet in their sections, listed). Programs built
 * here: IExpress's kind (an RT_RCDATA resource "CABINET" that is exactly a cabinet, beside small settings resources and
 * an icon; a numbered one; one name in two languages; a signature after the sections), the Visual Studio 2008
 * self-extractor's kind (a cabinet past the resource section's virtual size, after "PADDINGXX" filler). The members are
 * the cabinets and "stub.exe", every other byte, so the members cover the file exactly. Not recognised: a resource
 * whose cabinet is not exactly its size, a cabinet past the 64 KiB scan, not 8-aligned, running past its section;
 * refused: a cabinet resource whose name a path cannot take, two that overlap. Hostile files never crash.
 *
 * Version 2 runs the same cases, and cabinets that are resources of named types ("CABFILE/GAME.CAB" as Microsoft Game
 * Studios' setups keep them, without ".cab" in the name, in two languages; not a numbered type's), which version 1 does not list.
 *
 * Extra arguments are real programs to list (read only; PECAB_VERSION=2 for version 2): each must list, its members cover it, and every cabinet is
 * one the CAB plugin (version 7) recognises.
 */
#include "psimple.h"

static const vg_plugin *P;

/* ---- a PE with a .text section and a .rsrc section of given raw bytes and virtual size -------------------------- */

#define TEXT_RVA 0x1000u
#define RSRC_RVA 0x2000u

static size_t make_pe(ptest_buf *b, const ptest_buf *rs, uint32_t rs_vsize, uint32_t rsrc_dir_n)
{
    memset(b, 0, sizeof *b);
    const size_t traw = 0x200, rraw = (rs->n + 0x1ff) & ~(size_t)0x1ff;
    b_u8(b, 'M'); b_u8(b, 'Z'); b_zeros(b, 58); b_u32(b, 64);
    b_put(b, "PE\0\0", 4);
    b_u16(b, 0x14c); b_u16(b, 2); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0); b_u16(b, 224); b_u16(b, 0x102);
    b_u16(b, 0x10b); b_zeros(b, 90); b_u32(b, 16);
    for (int i = 0; i < 16; ++i) {
        if (i == 2 && rsrc_dir_n) { b_u32(b, RSRC_RVA); b_u32(b, rsrc_dir_n); }
        else { b_u32(b, 0); b_u32(b, 0); }
    }
    b_put(b, ".text\0\0\0", 8); b_u32(b, 0x100); b_u32(b, TEXT_RVA); b_u32(b, (uint32_t)traw); b_u32(b, 0x400); b_zeros(b, 16);
    b_put(b, ".rsrc\0\0\0", 8); b_u32(b, rs_vsize); b_u32(b, RSRC_RVA); b_u32(b, (uint32_t)rraw); b_u32(b, (uint32_t)(0x400 + traw)); b_zeros(b, 16);
    b_zeros(b, 0x400 - b->n);
    for (size_t k = 0; k < traw; ++k) b_u8(b, (unsigned)"code"[k % 4] ^ (unsigned)(k >> 5));
    b_put(b, rs->p, rs->n); b_zeros(b, rraw - rs->n);
    return 0x400 + traw;   /* where .rsrc's raw data begins */
}

/* a cabinet's bytes: an MSCF header (format 1.3) of size n, then filler */
static unsigned char *make_cab(size_t n, unsigned seed)
{
    unsigned char *c = calloc(1, n);
    memcpy(c, "MSCF", 4); p32(c + 8, (uint32_t)n); p32(c + 16, 44); c[24] = 3; c[25] = 1;
    for (size_t i = 36; i < n; ++i) c[i] = (unsigned char)(i * 31 + seed);
    return c;
}

/* ---- a resource tree: leaves of (type, name or id, language, data) ---------------------------------------------- */

/* a type of TNAMED + k is the named type TNAMES[k] (version 2's cabinets of other types) */
#define TNAMED 0xFFFF0000u
static const char *const TNAMES[] = { "CABFILE", "SETUPBINARY" };

typedef struct leaf { uint32_t type; const char *name; uint32_t id, lang; const unsigned char *d; size_t n; } leaf;

static void put32(ptest_buf *b, size_t at, uint32_t v) { p32(b->p + at, v); }

/* the .rsrc section's bytes; *dir_n: the directory's size; data at RVA RSRC_RVA + offset */
static void make_rsrc(ptest_buf *rs, const leaf *L, int n, uint32_t *dir_n)
{
    memset(rs, 0, sizeof *rs);
    /* types, then per type its names (in order of first appearance), then per name its languages */
    uint32_t types[8]; int nt = 0;
    for (int i = 0; i < n; ++i) { int k = 0; while (k < nt && types[k] != L[i].type) k++; if (k == nt) types[nt++] = L[i].type; }
    b_zeros(rs, 16); rs->p[12 + 2] = (unsigned char)nt;     /* root: nt id entries */
    size_t root_e = rs->n; b_zeros(rs, 8 * (size_t)nt);
    size_t entry_of_leaf[32], str_fix[32]; int nstr = 0; const char *str_name[32];
    for (int t = 0; t < nt; ++t) {
        if (types[t] >= TNAMED) { str_fix[nstr] = root_e + 8 * t; str_name[nstr++] = TNAMES[types[t] - TNAMED]; }   /* (a named type) */
        else put32(rs, root_e + 8 * t, types[t]);
        put32(rs, root_e + 8 * t + 4, 0x80000000u | (uint32_t)rs->n);
        int first[32], nn = 0;
        for (int i = 0; i < n; ++i) {
            if (L[i].type != types[t]) continue;
            int k = 0;
            while (k < nn && !((L[first[k]].name && L[i].name && !strcmp(L[first[k]].name, L[i].name)) || (!L[first[k]].name && !L[i].name && L[first[k]].id == L[i].id))) k++;
            if (k == nn) first[nn++] = i;
        }
        size_t d1 = rs->n; b_zeros(rs, 16); rs->p[d1 + 12] = 0; rs->p[d1 + 14] = (unsigned char)nn;
        size_t e1 = rs->n; b_zeros(rs, 8 * (size_t)nn);
        for (int k = 0; k < nn; ++k) {
            const leaf *f = &L[first[k]];
            if (f->name) { str_fix[nstr] = e1 + 8 * k; str_name[nstr++] = f->name; } else put32(rs, e1 + 8 * k, f->id);
            put32(rs, e1 + 8 * k + 4, 0x80000000u | (uint32_t)rs->n);
            int langs[32], nl = 0;
            for (int i = 0; i < n; ++i)
                if (L[i].type == f->type && ((f->name && L[i].name && !strcmp(f->name, L[i].name)) || (!f->name && !L[i].name && f->id == L[i].id))) langs[nl++] = i;
            size_t d2 = rs->n; b_zeros(rs, 16); rs->p[d2 + 14] = (unsigned char)nl;
            size_t e2 = rs->n; b_zeros(rs, 8 * (size_t)nl);
            for (int j = 0; j < nl; ++j) { put32(rs, e2 + 8 * j, L[langs[j]].lang); entry_of_leaf[langs[j]] = e2 + 8 * j; }
        }
    }
    size_t de[32];
    for (int i = 0; i < n; ++i) { put32(rs, entry_of_leaf[i] + 4, (uint32_t)rs->n); de[i] = rs->n; b_zeros(rs, 16); }
    for (int s = 0; s < nstr; ++s) {
        put32(rs, str_fix[s], 0x80000000u | (uint32_t)rs->n);
        size_t l = strlen(str_name[s]);
        b_u16(rs, (unsigned)l);
        for (size_t k = 0; k < l; ++k) b_u16(rs, (unsigned char)str_name[s][k]);
    }
    *dir_n = (uint32_t)rs->n;
    for (int i = 0; i < n; ++i) {
        b_zeros(rs, ((rs->n + 7) & ~(size_t)7) - rs->n);
        put32(rs, de[i], RSRC_RVA + (uint32_t)rs->n); put32(rs, de[i] + 4, (uint32_t)L[i].n);
        b_put(rs, L[i].d, L[i].n);
    }
}

/* ---- a listing with every extent ---------------------------------------------------------------------------------- */

typedef struct xm { char path[64]; uint64_t size; vg_extent x[8]; size_t nx; } xm;
typedef struct xl { xm m[16]; size_t n; int ok; } xl;

static int collect(void *u, const vg_member *m)
{
    xl *l = u;
    if (l->n == 16 || m->nextents > 8 || m->where != VG_IN_CONTAINER || m->kind != VG_FILE) { l->ok = 0; return VG_OK; }
    if (l->n && strcmp(l->m[l->n - 1].path, m->path) >= 0) l->ok = 0;
    xm *x = &l->m[l->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents;
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) { x->x[i] = m->extents[i]; sum += m->extents[i].n; if (!m->extents[i].n) l->ok = 0; }
    if (sum != m->size) l->ok = 0;
    return VG_OK;
}

static int list(const unsigned char *a, size_t n, xl *l, char *err)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(l, 0, sizeof *l);
    l->ok = 1;
    return P->list(&r, collect, l, err, 256);
}

static const xm *find(const xl *l, const char *p) { for (size_t i = 0; i < l->n; ++i) if (!strcmp(l->m[i].path, p)) return &l->m[i]; return NULL; }

/* every byte of the file in exactly one member */
static int covers(const xl *l, size_t n)
{
    unsigned char *seen = calloc(1, n ? n : 1);
    int ok = 1;
    for (size_t i = 0; i < l->n; ++i)
        for (size_t k = 0; k < l->m[i].nx; ++k) {
            const vg_extent *e = &l->m[i].x[k];
            if (e->at + e->n > n) { ok = 0; continue; }
            for (uint64_t j = e->at; j < e->at + e->n; ++j) { if (seen[j]) ok = 0; seen[j] = 1; }
        }
    for (size_t j = 0; j < n; ++j) if (!seen[j]) { ok = 0; break; }
    free(seen);
    return ok;
}

static int member_is(const xl *l, const char *p, const unsigned char *a, const unsigned char *want, size_t n)
{
    const xm *m = find(l, p);
    if (!m) { fprintf(stderr, "  no member %s\n", p); return 0; }
    return m->nx == 1 && m->size == n && memcmp(a + m->x[0].at, want, n) == 0;
}

/* ---- cases -------------------------------------------------------------------------------------------------------- */

static void case_iexpress(void)
{
    unsigned char *cab = make_cab(5000, 1), *cab2 = make_cab(700, 2), icon[300];
    memset(icon, 0x11, sizeof icon);
    leaf L[5] = {
        { 3, NULL, 1, 1033, icon, sizeof icon },
        { 10, "CABINET", 0, 1033, cab, 5000 },
        { 10, "TITLE", 0, 1033, (const unsigned char *)"Installing\0", 11 },
        { 10, "RUNPROGRAM", 0, 1033, (const unsigned char *)"msiinst.exe /delayreboot\0", 25 },
        { 10, NULL, 7, 0, cab2, 700 } };
    ptest_buf rs, a;
    uint32_t dn;
    make_rsrc(&rs, L, 5, &dn);
    make_pe(&a, &rs, (uint32_t)rs.n, dn);
    size_t E = a.n;
    b_zeros(&a, 8); b_put(&a, "SIGNATURE-BYTES!", 16);          /* an Authenticode signature after the sections */
    xl l; char err[256] = "";
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 3);
    CHECK(!strcmp(l.m[0].path, "7.cab") && !strcmp(l.m[1].path, "CABINET.cab") && !strcmp(l.m[2].path, "stub.exe"));
    CHECK(member_is(&l, "CABINET.cab", a.p, cab, 5000) && member_is(&l, "7.cab", a.p, cab2, 700));
    CHECK(find(&l, "stub.exe") && find(&l, "stub.exe")->nx == 3 && find(&l, "stub.exe")->size == a.n - 5700);
    CHECK(covers(&l, a.n));
    fprintf(stderr, "IExpress: %zu bytes (sections end %zu), stub %llu in %zu extents\n", a.n, E, (unsigned long long)(find(&l, "stub.exe") ? find(&l, "stub.exe")->size : 0), find(&l, "stub.exe") ? find(&l, "stub.exe")->nx : 0);
    ps_hostile_container(P, a.p, a.n, 0x800, 400);
    free(a.p); free(rs.p);

    /* one name, two languages */
    leaf L2[2] = { { 10, "CABINET", 0, 1033, cab, 5000 }, { 10, "CABINET", 0, 1036, cab2, 700 } };
    make_rsrc(&rs, L2, 2, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 3);
    CHECK(member_is(&l, "CABINET.1033.cab", a.p, cab, 5000) && member_is(&l, "CABINET.1036.cab", a.p, cab2, 700) && covers(&l, a.n));
    free(a.p); free(rs.p);

    /* an IExpress program with a cabinet's header past its resource section's virtual size too: the resource kind
     * only (the tail is not read when a resource is a cabinet) */
    {
        leaf L7[1] = { { 10, "CABINET", 0, 1033, cab, 5000 } };
        make_rsrc(&rs, L7, 1, &dn);
        const uint32_t vs = (uint32_t)rs.n;
        b_zeros(&rs, ((rs.n + 7) & ~(size_t)7) - rs.n);
        b_put(&rs, cab2, 700);
        make_pe(&a, &rs, vs, dn);
        CHECK(list(a.p, a.n, &l, err) == VG_OK && l.n == 2 && member_is(&l, "CABINET.cab", a.p, cab, 5000) && !find(&l, "payload.cab"));
        free(a.p); free(rs.p);
    }
    /* a cabinet one byte longer than its resource (and one shorter): no cabinet, not recognised */
    for (int d = -1; d <= 1; d += 2) {
        leaf L3[1] = { { 10, "CABINET", 0, 1033, cab, 5000 } };
        unsigned char *c3 = make_cab(5000, 1);
        p32(c3 + 8, (uint32_t)(5000 + d));
        L3[0].d = c3;
        make_rsrc(&rs, L3, 1, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        CHECK(list(a.p, a.n, &l, err) == VG_ERR && strstr(err, "no cabinet"));
        free(a.p); free(rs.p); free(c3);
    }
    /* a cabinet in RT_RCDATA of another type (an icon that is a cabinet): not this plugin's */
    {
        leaf L4[1] = { { 3, NULL, 1, 1033, cab, 5000 } };
        make_rsrc(&rs, L4, 1, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
        CHECK(ps_recognise(P, a.p, a.n) == 0);
        free(a.p); free(rs.p);
    }
    /* a cabinet resource whose name is not a path's ("CAB/X"): refused, not misnamed */
    {
        leaf L5[1] = { { 10, "CAB/X", 0, 1033, cab, 5000 } };
        make_rsrc(&rs, L5, 1, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
        CHECK(list(a.p, a.n, &l, err) == VG_ERR && strstr(err, "name"));
        free(a.p); free(rs.p);
    }
    /* two names whose resources are one cabinet (overlapping): refused */
    {
        leaf L6[2] = { { 10, "A", 0, 1033, cab, 5000 }, { 10, "B", 0, 1033, cab, 5000 } };
        make_rsrc(&rs, L6, 2, &dn);
        /* B's data entry made to point at A's data */
        uint32_t a_rva = 0, b_de = 0;
        for (size_t o = 0; o + 16 <= dn; o += 4) {
            uint32_t v = (uint32_t)rs.p[o] | (uint32_t)rs.p[o + 1] << 8 | (uint32_t)rs.p[o + 2] << 16 | (uint32_t)rs.p[o + 3] << 24;
            uint32_t sz = (uint32_t)rs.p[o + 4] | (uint32_t)rs.p[o + 5] << 8 | (uint32_t)rs.p[o + 6] << 16 | (uint32_t)rs.p[o + 7] << 24;
            if (v > RSRC_RVA && v < RSRC_RVA + rs.n && sz == 5000) { if (!a_rva) a_rva = v; else b_de = (uint32_t)o; }
        }
        CHECK(a_rva && b_de);
        if (b_de) p32(rs.p + b_de, a_rva);
        make_pe(&a, &rs, (uint32_t)rs.n, dn);
        CHECK(list(a.p, a.n, &l, err) == VG_ERR);
        free(a.p); free(rs.p);
    }
    free(cab); free(cab2);
}

static void case_vs2008(void)
{
    unsigned char icon[600], *cab = make_cab(9000, 3);
    memset(icon, 0x22, sizeof icon);
    leaf L[1] = { { 3, NULL, 1, 1033, icon, sizeof icon } };
    for (int v = 0; v < 6; ++v) {
        ptest_buf rs, a;
        uint32_t dn;
        make_rsrc(&rs, L, 1, &dn);
        const uint32_t vsize = (uint32_t)rs.n;
        /* filler to a 512-byte boundary of the file, then the cabinet, then zeros to the section's end */
        size_t rs_file = 0x600, at = ((rs_file + rs.n + 0x1ff) & ~(size_t)0x1ff) - rs_file;
        if (v == 1) at += 4;                                             /* not 8-aligned: not found */
        if (v == 2) at += 70000;                                         /* past the 64 KiB scan */
        size_t k = 0;
        while (rs.n < at) b_u8(&rs, v == 5 ? 0 : (unsigned)"PADDINGXX"[k++ % 9]);
        size_t cab_off = rs.n;
        b_put(&rs, cab, 9000);
        b_zeros(&rs, 300);
        if (v == 3) p32(rs.p + cab_off + 8, 9000 + 300 + 0x200);       /* runs past the section's raw data */
        make_pe(&a, &rs, v == 4 ? (uint32_t)rs.n : vsize, dn);           /* (4: the virtual size covers it: not a tail) */
        xl l; char err[256] = "";
        int want = v == 0 || v == 5;
        CHECK(ps_recognise(P, a.p, a.n) == want);
        if (want) {
            CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 2);
            CHECK(member_is(&l, "payload.cab", a.p, cab, 9000) && find(&l, "stub.exe") && find(&l, "stub.exe")->nx == 2 && covers(&l, a.n));
            CHECK(find(&l, "payload.cab") && find(&l, "payload.cab")->x[0].at == rs_file + cab_off && (rs_file + cab_off) % 512 == 0);
            if (v == 0) ps_hostile_container(P, a.p, a.n, a.n, 300);
        }
        free(a.p); free(rs.p);
    }
    free(cab);
}

static void case_other(void)
{
    /* a program with no cabinet; not a program */
    ptest_buf rs, a;
    unsigned char *icon = ps_bytes(100, 1);
    leaf L[1] = { { 3, NULL, 1, 1033, icon, 100 } };
    uint32_t dn;
    make_rsrc(&rs, L, 1, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    a.p[0] = 'X';
    CHECK(ps_recognise(P, a.p, a.n) == 0);
    free(a.p); free(rs.p); free(icon);
}

/* (version 2) cabinets as resources of other types: Microsoft Game Studios' "CABFILE/GAME.CAB" beside its
 * "SETUPBINARY/SETUPDATA" settings, an RCDATA cabinet as version 1 names it, a numbered type, a name without ".cab", one
 * name in two languages; a numbered type's cabinet is no member; version 1 lists only the RCDATA cabinet, and does not take a program with only the others */
static void case_v2(const vg_plugin *P1, const vg_plugin *P2)
{
    unsigned char *cab = make_cab(5000, 1), *cab2 = make_cab(700, 2), *cab3 = make_cab(900, 3), *set = ps_bytes(300, 1);
    ptest_buf rs, a;
    uint32_t dn;
    xl l; char err[256] = "";
    leaf L[4] = {
        { TNAMED + 0, "GAME.CAB", 0, 1033, cab, 5000 },
        { TNAMED + 1, "SETUPDATA", 0, 1033, set, 300 },
        { 10, "CABINET", 0, 1033, cab2, 700 },
        { 0x100, NULL, 5, 1033, cab3, 900 } };
    make_rsrc(&rs, L, 4, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    P = P2;
    CHECK(ps_recognise(P2, a.p, a.n) == 1);
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 3);   /* (the numbered type 0x100's cabinet is no member) */
    CHECK(member_is(&l, "GAME.CAB", a.p, cab, 5000) && member_is(&l, "CABINET.cab", a.p, cab2, 700) && !find(&l, "5.cab"));
    CHECK(find(&l, "stub.exe") && covers(&l, a.n));
    ps_hostile_container(P2, a.p, a.n, 0x800, 200);
    P = P1;
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.n == 2 && member_is(&l, "CABINET.cab", a.p, cab2, 700));
    free(a.p); free(rs.p);
    /* only CABFILE: version 1 does not take it; a name without ".cab" */
    leaf L2[2] = { { TNAMED + 0, "PAYLOAD", 0, 1033, cab, 5000 }, { TNAMED + 1, "SETUPDATA", 0, 1033, set, 300 } };
    make_rsrc(&rs, L2, 2, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    CHECK(ps_recognise(P1, a.p, a.n) == 0 && ps_recognise(P2, a.p, a.n) == 1);
    P = P2;
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.n == 2 && member_is(&l, "PAYLOAD.cab", a.p, cab, 5000) && covers(&l, a.n));
    free(a.p); free(rs.p);
    /* GAME.CAB in two languages */
    leaf L3[2] = { { TNAMED + 0, "GAME.CAB", 0, 1033, cab, 5000 }, { TNAMED + 0, "GAME.CAB", 0, 1045, cab2, 700 } };
    make_rsrc(&rs, L3, 2, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    CHECK(list(a.p, a.n, &l, err) == VG_OK && l.n == 3 && member_is(&l, "GAME.1033.CAB", a.p, cab, 5000) && member_is(&l, "GAME.1045.CAB", a.p, cab2, 700));
    free(a.p); free(rs.p);
    /* cabinets whose names sort after "stub.exe" (the listing gives the stub first and then ends with them) */
    {
        leaf L5[2] = { { 10, "update", 0, 1033, cab2, 700 }, { TNAMED + 0, "zz.cab", 0, 1033, cab, 5000 } };
        make_rsrc(&rs, L5, 2, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
        P = P1;
        CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 2 && !strcmp(l.m[0].path, "stub.exe") && member_is(&l, "update.cab", a.p, cab2, 700));
        P = P2;
        CHECK(list(a.p, a.n, &l, err) == VG_OK && l.ok && l.n == 3 && !strcmp(l.m[2].path, "zz.cab") && member_is(&l, "zz.cab", a.p, cab, 5000) && covers(&l, a.n));
        free(a.p); free(rs.p);
    }
    /* a CABFILE resource whose cabinet is not exactly its size: not taken */
    leaf L4[1] = { { TNAMED + 0, "GAME.CAB", 0, 1033, cab, 4999 } };
    make_rsrc(&rs, L4, 1, &dn); make_pe(&a, &rs, (uint32_t)rs.n, dn);
    CHECK(ps_recognise(P2, a.p, a.n) == 0);
    free(a.p); free(rs.p);
    free(cab); free(cab2); free(cab3); free(set);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    xl l; char err[256] = "";
    int rc = list(a, n, &l, err);
    CHECK(rc == VG_OK && l.ok && covers(&l, n));
    const vg_plugin *C = vg_plugin_find("CAB", 7);
    fprintf(stderr, "%s: %zu bytes, %s", path, n, rc == VG_OK ? "" : err);
    for (size_t i = 0; rc == VG_OK && i < l.n; ++i) {
        fprintf(stderr, " %s (%llu in %zu)", l.m[i].path, (unsigned long long)l.m[i].size, l.m[i].nx);
        if (strcmp(l.m[i].path, "stub.exe") != 0) {
            ptest_mem m; vg_reader r = ptest_reader(&m, a + l.m[i].x[0].at, l.m[i].size);
            CHECK(C && C->recognise(&r) == 1);
        }
    }
    fprintf(stderr, "\n");
    free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("PECAB", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->decode == NULL && P->nsides == 0);
    const vg_plugin *P1 = P, *P2 = vg_plugin_find("PECAB", 2);
    CHECK(P2 != NULL && P2->decode == NULL && P2->nsides == 0);
    if (getenv("PECAB_VERSION") && atoi(getenv("PECAB_VERSION")) == 2 && P2) P = P2;
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    for (int v = 1; v <= 2 && (v == 1 || P2); ++v) {
        P = v == 1 ? P1 : P2;
        fprintf(stderr, "version %d\n", v);
        case_iexpress();
        case_vs2008();
        case_other();
    }
    if (P2) case_v2(P1, P2);
    return PTEST_DONE();
}
