/* test_refpack.c - EA's RefPack made again exactly (src/plugins/refpackx.c) and the REFPACK plugin's version 3
 * (src/plugins/refpack.c, segs.h's REFPACKX segment), arc-refpack 12-28.
 *
 * KNOWN ANSWERS. RPX_EAC: ten synthetic inputs (made here by a 64-bit LCG) and the length and FNV-1a 64 of what EA
 * Canada's RefPack library (the Command & Conquer Generals source, GPL 3: built in scratch and run as a black box, never
 * read) writes for each: a match exactly 131,071 back used and 131,072 back not, matches cut at 1,028, runs of one
 * byte, two-byte repeats, short tokens, 300 KB of three letters (long chains), inputs of 13, 9 and 1 byte (the
 * ends) and a 3-byte repeat 7 bytes before the end (not searched). RPX_TOEND, RPX_EAC16 and RPX_TOEND_SKIP: real streams as the games shipped them (a 273-byte SimCity 4 QFS
 * resource, a 214-byte Dungeon Keeper 2 mesh, a 119-byte Harry Potter: Quidditch World Cup .ccd stream, a 2,290-byte map
 * of a SimCity 4 city the game saved, a 5,376-byte FIFA 12 chunk, a 629-byte FIFA 2005 BIG file), each made by its variant
 * and by no variant with other ends, insertion or tie rule; RPX_EAC_LONG's gate on a synthetic file (arc-refpack-b). RPX_EAC16's window: a repeat 16,384 back is not used, one 16,383 back is.
 *
 * THE PLUGIN. REFPACK 3 makes the known streams again with a record of layout only (record_kept 0); it refuses a
 * RefPack stream that walks but that no variant makes (an all-literal encoding of matchable bytes); it does not
 * recognise what version 2 took and kept whole: a head 0x50FB, bytes after the end code, a stream cut short, a
 * match before the start, a decoded size other than the stated one, and a file that only begins like RefPack (an
 * object file's flags 0x10 0xFB, as RollerCoaster Tycoon 2's BULLET.DAT). Damaged containers and records never crash.
 */
#include "psimple.h"
#include "refpackx.h"

static const vg_plugin *P2, *P3;

static uint64_t lcg_x;
static unsigned lcg(void) { lcg_x = lcg_x * 6364136223846793005ull + 1442695040888963407ull; return (unsigned)(lcg_x >> 56); }
static void lcg_bytes(unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)lcg(); }
static uint64_t fnv(const unsigned char *p, size_t n) { uint64_t h = 0xcbf29ce484222325ull; for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * 0x100000001b3ull; return h; }

/* the synthetic input k (as the oracle run had it); *n its length */
static unsigned char *synth(int k, size_t *n)
{
    lcg_x = (uint64_t)k + 1;
    unsigned char *p = NULL;
    if (k == 0 || k == 1) {
        size_t w = k == 0 ? 131071 : 131072;
        unsigned char *a = malloc(w + 2100);
        lcg_bytes(a, w + 2100);
        *n = w + 2000 + 100;
        p = malloc(*n);
        memcpy(p, a, w); memcpy(p + w, a, 2000); memcpy(p + w + 2000, a + w, 100);
        free(a);
    } else if (k == 2) {
        unsigned char b[3000];
        lcg_bytes(b, 3000);
        *n = 7520; p = malloc(*n);
        memcpy(p, b, 3000); memcpy(p + 3000, b, 3000); memcpy(p + 6000, b, 1500); lcg_bytes(p + 7500, 20);
    } else if (k == 3) { *n = 70000; p = calloc(1, *n); }
    else if (k == 4) { *n = 80000; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = i & 1 ? 'b' : 'a'; }
    else if (k == 5) {
        unsigned char tok[30][8]; size_t tl[30], t = 0;
        for (int i = 0; i < 30; ++i) { tl[i] = 2 + lcg() % 7; lcg_bytes(tok[i], tl[i]); }
        p = malloc(60000 * 8);
        for (int i = 0; i < 60000; ++i) { unsigned j = lcg() % 30; memcpy(p + t, tok[j], tl[j]); t += tl[j]; }
        *n = t;
    } else if (k == 6) { *n = 300000; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = "abc"[lcg() % 3]; }
    else if (k == 7 || k == 8) { *n = k == 7 ? 13 : 9; p = malloc(*n); for (size_t i = 0; i < *n; ++i) p[i] = "ab"[lcg() % 2]; }
    else if (k == 9) { *n = 1; p = malloc(1); p[0] = (unsigned char)lcg(); }
    else {   /* 10: a 3-byte repeat starting 7 bytes before the end (not searched: fewer than 8 left) */
        *n = 207; p = malloc(*n);
        lcg_bytes(p, 200); memcpy(p + 200, p + 50, 3); lcg_bytes(p + 203, 4);
    }
    return p;
}

/* the oracle's streams (EA Canada's library): length, head, FNV-1a 64 */
static const struct { size_t n; unsigned head; uint64_t h; } KA[11] = {
    { 132355u, 0x10FB, 0xb52bf3898ab62f95ull },
    { 134364u, 0x10FB, 0xea32e276824e9eeeull },
    { 3074u, 0x10FB, 0x621d59a930cd985full },
    { 288u, 0x10FB, 0x4fc7445183c46091ull },
    { 325u, 0x10FB, 0xc7f96241c09118ccull },
    { 80064u, 0x10FB, 0x06225aed5d621b0bull },
    { 98603u, 0x10FB, 0x505cb722356480bfull },
    { 18u, 0x10FB, 0x5ed06859f0823121ull },
    { 16u, 0x10FB, 0x84c2d96bdc1079d6ull },
    { 7u, 0x10FB, 0x252bbc48afa3d12bull },
    { 215u, 0x10FB, 0x215759b4b2121160ull },
};

/* a 0x10FB (or 0x90FB past 16 MiB) stream of dec by variant v into a new buffer; *sn its length */
static unsigned char *stream_of(const unsigned char *dec, size_t n, int v, size_t *sn)
{
    size_t cap = n * 2 + 64, h = 0;
    unsigned char *s = malloc(cap);
    s[h++] = 0x10; s[h++] = 0xFB; s[h++] = (unsigned char)(n >> 16); s[h++] = (unsigned char)(n >> 8); s[h++] = (unsigned char)n;
    size_t m = rpx_encode(dec, n, v, s + h, cap - h);
    *sn = m && m <= cap - h ? h + m : 0;
    return s;
}

/* a minimal RefPack decoder for the checks: the decoded bytes (NULL when it does not decode), the farthest match */
static unsigned char *rp_dec(const unsigned char *s, size_t n, size_t *dn, size_t *far)
{
    size_t w = (s[0] & 0x80) ? 4 : 3, i = 2 + ((s[0] & 1) ? w : 0), sz = 0, o = 0;
    for (size_t k = 0; k < w; ++k) sz = sz << 8 | s[i + k];
    i += w;
    unsigned char *p = malloc(sz + 1);
    *far = 0;
    for (;;) {
        if (i >= n) { free(p); return NULL; }
        unsigned b0 = s[i++]; size_t lit, ml = 0, d = 0; int end = 0;
        if (b0 < 0x80) { lit = b0 & 3; ml = ((b0 & 0x1C) >> 2) + 3; d = ((b0 & 0x60) << 3) + s[i] + 1; i += 1; }
        else if (b0 < 0xC0) { lit = s[i] >> 6; ml = (b0 & 0x3F) + 4; d = ((s[i] & 0x3F) << 8) + s[i + 1] + 1; i += 2; }
        else if (b0 < 0xE0) { lit = b0 & 3; ml = ((b0 & 0x0C) << 6) + s[i + 2] + 5; d = ((size_t)(b0 & 0x10) << 12) + ((size_t)s[i] << 8) + s[i + 1] + 1; i += 3; }
        else if (b0 < 0xFC) lit = ((b0 & 0x1F) << 2) + 4;
        else { lit = b0 & 3; end = 1; }
        if (lit > sz - o || i + lit > n) { free(p); return NULL; }
        memcpy(p + o, s + i, lit); i += lit; o += lit;
        if (end) break;
        if (d > o || ml > sz - o) { free(p); return NULL; }
        if (d > *far) *far = d;
        for (size_t k = 0; k < ml; ++k, ++o) p[o] = p[o - d];
    }
    if (o != sz || i != n) { free(p); return NULL; }
    *dn = sz;
    return p;
}

static unsigned char *unhex(const char *h, size_t *n)
{
    *n = strlen(h) / 2;
    unsigned char *p = malloc(*n);
    for (size_t i = 0; i < *n; ++i) { unsigned v; sscanf(h + 2 * i, "%2x", &v); p[i] = (unsigned char)v; }
    return p;
}

/* real streams as the games shipped them */
static const char *SC4 =   /* SimCity 4, EP1.dat, resource 5AD0E817-BADB57F1-01E60000 (Maxis, 2003) */
    "10fb0001ace533444d44883f0000484541440c0000000100050056455254060be0210400e60700014000807ee525c0df9ab840ec18b24000"
    "00f23e25497d3f78a31613284089c0134992f6e2f6f4afc09224fb3e00007b3f143b041304271413045d144f0b3b49927f14130427880013"
    "144f0463e0494e4458169f96090bb702001201010201090301c104091b01040909170604d5e05052494d0e3566020c390400043be04d4154"
    "530e15b70b0537abe0030100ff091e7f00120356f90103014521e02630314502003630e85f3132334575726f54696e79486f757365355f52"
    "24347831305f5a315300414e494dc9050c4e04900c00e001001f009800361a2a5f30e050524f50248b04001b0b524547fc";
static const char *DK2 =   /* Dungeon Keeper 2, Meshes.WAD entry 315 (Bullfrog, 1999) */
    "10fb0001c0e34b4d5348c00100001100000048454144010710000e0803e04d41544c1d0b4c02073240e1636f6d666c6f6f720b0770697408"
    "1c180c880000e344656661756c74456e764d6170004d45032b53485804630d473003386261740a42313389403b04e080bef304068bb53ee0"
    "4354524c11150ce0535052530907dc03074844508740ab029400039800000103050067055740151484e001020100938002030404711e0300"
    "80026380bf040b870011080789002319d603890035890023e047454f4d11fb3800038740073e140b8800031813fc";
static const char *HPQ =   /* Harry Potter: Quidditch World Cup, stadium/sum_cha/game.ccd's stream (head 0x15FB read as 0x90FB; EA UK, 2003) */
    "90fb000000c8e67374616469756d2e68656967687420300d0a70697463682e676f616c10131914320c1013196d617016193131091048e24d"
    "617050726f62203020302e92801b3334011b3192801b363702503220091850e0446566611b1f756c74041906196d610505630625736e0d0b"
    "20e06e680d0afc";

static const char *SC4CITY =   /* SimCity 4, Regions/Berlin/City - New City (12).sc4, resource 49B9E60A-299B2D1B-00000000
                                * (the game's own save: 493,424 bytes of a map in 2,290) */
    "10fb078770e637100000947cde49dc7e1c010100010ae6b949d0c2d56904000000020003110320e000008042100301073c00030018cc0002"
    "ffcc0403ffcc0403ffcc0403ea801036e041df1c9084d0369c041dcd1036ffe1cc0c0affcc0403ffcc0403ff8f0403801036e0fa2de6b884"
    "d0360cb42fce206dff30c3cc082fffcc0403ffcc0403ff8e0403801036e0a40331a684d036443434cd206dffd1cc082dffcc0403ffcc0403"
    "ff93206de07c7bbcaf84d036bc117acd1036ffe0cc082effcc0403ffcc0403ff901036e104000094fa79acec84903689efe06fbbd549012a"
    "08010303110310000611034301073ccc5112fc8024a4e0ba6c2d31858436eca4cd34dbff24cc0c65ffcc0403ffcc0403ff9324a4e175597a"
    "cab480280dc0658002cd24a4ffd2cc082effcc0403ffcc0403ff931036e0b764bdd984d0364c17a4cd1036ffe2cc082effcc0403ffcc0403"
    "ff901036e1000100e3f625f93c84b4db791fe0e0c3d569112a010107800403e000008041100301073d0003cc044fffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffc80403fde13700010093d2a95dd375ee0454be22dc0036ffcc0b1dffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc040322e13700010097d731c9d30036039c7431dd0036ffe2cc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "cc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ff"
    "dc003626e0220fce23d30036039c656cdd0036fffacc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffdc003626e3f963da079c1d"
    "5e0d0100010ae6b949acdc0036ffcc0b42ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc04"
    "03ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffdc003626e04b34a6a8d3003603f43f65e00e"
    "c4d569713e010107800403e000008041100301073d0003cc0763ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc"
    "0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffc80403fde1"
    "37000100b7b2ca75d3003603ec96bcde0036ffe3c3cc0b1effcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403"
    "ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc0403ffcc040321fc";

static const char *F12 =   /* FIFA 12, data0.big, a chunkref file's last RefPack chunk (34,677 bytes in 5,376; EA Canada, 2011) */
    "10fb008775ea626f6172645f6c6564696e74656e736974796600033f8000003f19999a3cf5c28f086578706f737572656600051301e31166"
    "696e67726173735f636f6c6f726d0618697800308740181de17665726167656d61010b7002146e741124741924171456e05f736361055c6c"
    "e04029999a191e13e07368616403956f7774e26600043ef8d3073f0551a83f07450978d51d26101223756ee23f7604193f7ae1483f7ced91"
    "042319231b007fe16e73706172656e63196d790422e01c666c610d6874e35f616d6269656e74436f72726563746902526f6e010000010340"
    "e13f7d70a441f0000098402f24e15f7573655f726762005b0437e00e6c677404ff0077e0616d5f3104a02454041a1000e61b50495443485f"
    "42554d505f444952545f434f4c4f525f54494c455334830003010341e30f70697463685f62756d70696e65737304bf00410d1613e2646573"
    "617475726174654661016872e13dcccccd3fa6666608410007103d03ae64697220b22450e1e4c9833ee666663e2b5095c28f0c22282f1823"
    "e1817daf3ea8f5c33d0723b67a108c4023110524320b48cdfa4407d4589375106b5d4c492869101601bd6c145ee33f1e4e8a3f1f2df33f11"
    "ea203ed20d202d0e16e353504143455f4f46465f47524f554e44304ee114506978656c4f7503c4747075e06e73746122066e744591043c52"
    "279e000006e165727300010c68640a76725fe02e66780c29b553047b017c7588403203e109746563686e69710235756510e4e06d756c742d"
    "e969016b1de1645f6e696768745f0a1e312f30fbe15f3137350019156176436462e367726f756e64676c6f77660002409000228a003e8740"
    "2014a10364c30364552e147b93c364266666e23d1f65563d2acea33d3020c59503640bb77fbcc3c303649179168741fb4cc403644c4091c0"
    "03645989436413e1736b795f32360008c0035a4dc1028f6cc00449008d14009501620099920162210d0ae0646f6d6520608941251ce06861"
    "6972026d5f63e174756e6e656c0014884412130c8211d0308800828f002685069e870026e00e656e7687c0484c6774e03f333333144c44fe"
    "8a002114431400e04348000089017be070a3d70c08b38a009a88000088001f084fe36ed9173f581f233f4586fd3f0831270e8ac0936b6579"
    "65ef3e100308b58900210843e074fdf43f079b79652c44338a0021645ee13f72f1aa3f756cb534018a002131c533441314fde00b6d746c88"
    "0118e12230773f26dada3f072249ba5e87001e38598646a79987001e047e212842011e3e343c9502222040920222253607401f51a60e8a01"
    "60e038d1b71714da890386e2056261736963117772696e6b42dc6c65e0706c696662ba696581044e151813e163757276655f706f191a7749"
    "881262a66461e02f6d616e404be07200161d51574342585f4de04d61696e46aa5f4ce0536f75724101638d01ed89403012115f509182a240"
    "a0a702c9044188002641a71225735f81074be0436f65668742ab6634d715251601b46808b814291447e0be63886692031911444004064489"
    "8f03198708a78b831943968d0273485430b241b3be9302d910219202b748d999002144d92852509b8f02d98c01b29002d98701698b02d964"
    "3621423f9d02d98700428b04fc505dc002dc6749dc1e445980c568636173e06469666683c5fc757365b68696001384c696b33333ba02e281"
    "087d87002645bc11e06c67743100c9006c8206c9e14604d00045fa00000107c688002488402432e1c57a0000455ac00001284428c26806e0"
    "69785f6183894f75788903b391034b0419e042c7ffff89008e0425241885088b24a6e07ab5ba3f070b77cb7c96037014d91407152915e073"
    "7065630377756c6188005280851ae148040b192814e0757266611a50636588c0c57ff9721850810ab58589b26d69e13f3d70a43f63d70a54"
    "528903a69cc83c3333332497e0401333334405043fc0083c628307988e033f28cd41bf4460408f0963c109634f39c00bf36da40126960466"
    "8609638f0125c501250d388205230289736e12fa312f850f15b881303537c30bbac3d9999a8a41191120378b425d21e0696e5f6c8049496f"
    "e1726b5f66656d656ebac6197500128c00268f08ac10af8508148d08ac8800cd8e8bc6447a9308ac20b514799a08ac930b869900218508ac"
    "87061b8c0b86e1178d503e449ba63eaec8ac10624ee041700000804c493db50b86e00b626f6425cf79ae08ad02430466b008ac99129dc112"
    "9d4e39e03ed70a3dc0129d5594d29d733333e190917d3d9aeb0b3d95d29d9fbe77800dc8376278cb08c0129d8d8b039cc4129d404491c012"
    "9d5969641a804ed172e1312f74726f70687943d15f706ce069630010bb0eab405c9b05ae002124ce8010e9921175043711433e8d05ae920e"
    "5b8c06249905ae44ff9a05ae8e00218c05ae8010e0aa0e5b840b42941135824f6ac8b60e5b8a41c9119e05b48fce623333335d1c24840586"
    "8d0910c109104f350013c00910929519938e0910864a4818880b73c201314e3333e03e6b851fc01bf26e9f013104999d0b73821374830b73"
    "c001245404fcc00256918413a8990124292417e06475736b84090e8086726e6fb8090994038000b3c0090954801393930909e13f08d9f93f"
    "110665800aee950909e17ef9db3f7886b13f9fc90971f8e4a001f48413c881085a002fc009098893c9094ccccd81182024c1044100078f09"
    "09048be03eda9c4c80539e3e940909071f86f007e03dfae1489609090b4cd439588253348ca709091703189d8be03ee5be5eb31ba79506eb"
    "854909126c0ea8090f0dae124141732ef06c658c55221f8119b7455b73603ee06f640017c017c149961771042561983e9a0ec49017718c1a"
    "8b8c013c8d1a8b1703276275e03ef74bc788001f24fc800f56840f5a8e09538509750003964975bf801f5610038e00218c09758e00219f0f"
    "249c17d187180f930975880998a40289e00f72696d04a64022e0656e6774218368242b11160c1b137769645cb429610ba10f4f92099ab00f"
    "508c42da220272636823eb63746542e16f72e069740011c011a25c40ff142544e89202dd80058921abbea20bf38b4192bf9b1a4fb3027d48"
    "3f871260af1a4f96027d2116418818f9a4027d9a023c8d04f0b6023c86487d19845a363203566f7061b81a3587087fc00e6c49c01a358280"
    "07a2c01a35d5a1c95aa666660090c01a35461cb5960325009992082d2863801a35e04f6e6c794ac05f4f92227ec007f2459e227e8807f204"
    "dfab07f28f227e9d07f28805108dc7f208312784c5aae000009207f28421d78005a69e05749e07f2642aae17179b229e9bc574733333a107"
    "f28b17179007f2004a8d07f22043b107f2c01ff0458217438222cd8802d5832557c022d8859f25a2870205447bae2288ad03239d25a20435"
    "44b7a21a1b9e22c892146c9b25a2ba0878a525a2950d80c025a26c8a5a1833e06f73745f8290806678e16f6c735f337264700098e16f6e66"
    "726565726f2406e13930000f1267726180466f644478e0656e616281c6676c65698e80190113111a32055d0e005ce06175746f404d108005"
    "1512e146585f426c656e648444024c4408112f0ce0626c6f6f112d6d152d1905b172800fd6205784112b68121020e043616d526081e06472"
    "6f702071081a151a11810eca57cb437562111816e04465707489401d680436151d0a8b80114f468bc0c4466f6780477b52800f3880105308"
    "2b11190fe15368696674485356101611160b81518754890029e05669676e177e65747429a023e0726576698496316577229c736300668464"
    "6b67c10a354015c0279994960a80e09c4000c5824c475ac00a807f77ff35c28fc00a80acc02269ae93430f1a8517057036e170687973696f"
    "0014c002e0849e4fda41866d4413920ac5841564912d44961bce8700799b07619bea2a333333c30fdaa2d9999a5c33e010736c638551ac5f"
    "c0076a6789476a1464a3e031333700c126334d07c01bf16d21910c86454aaca41bf12811e069756d642a1b622fe33138365f3400030b7765"
    "61746865725f23716472798759ab0b151a0c801d48181b821f72181b801afb181b821b08820e930c43e12f6163636573736f848bba7279bb"
    "254b9e0b6f8006149b0b6f9831129103cd9f0b2f8038e2e03fe6cb3f9edf9c13b5bf9630d29703cde23e96872b3e07a40a3dc3afb7b203cd"
    "87660e3eae03cd39cb0cc02dfa6d84065c830b33035676616ce05f36363683cae3003d0ce05f62696184238215131960dd8007e9e15f6c75"
    "6d696e616e80067808551920181418e05f746172808a206765800407151f0de072616e67003438bd440504031820881baf814b3e1b818b30"
    "5f62201a801bdbe168726573686f6c6410780d2212630c6b6572e05f7369678486e56d610c1902866d6507425f7765248f84090814001040"
    "045c200182dc5c636f75830d840107408006f00d250c0c46107a0d970a831b9f8018361d110b4022081281498d17e063756265808c255f62"
    "e06f6e63682402830c571d1e0fe0696e64650d16780616000de075725f6d80dd6f6174728124998c0000a80013875d960880174b150f0904"
    "a70410808c401d640c76088e223963614d8f6100df05490244f38d00282913688a0028e0461c40008c4028161421890746e24708b8000b64"
    "6f665f666172207d844d0a631412420f666f8022bf556a6e151a0d88001409140f8d002b05160c800cd187005a1913148e002f191b0e8800"
    "15088c80053d371872696430a821d609011761685e226842c2518b65043be2547ae113476175737369616e00818982dd6e76884e6e110044"
    "32e86179e03f00808102033e80acc00fc8c8ca890edd085420e1e2103e38b8bc3e5cdcdf3ea0a06975a1e19292923eb6b6b93e0b41f8f8f9"
    "e13ababb3f48c8c83f8cc55758d8d804038900aa48c70cff89406e0c0818830f318880190a1650ce33fe6c756de041b80000020342746422"
    "92002900b7082a020342140d2a8e810e7ae15f65666665637473603de044455054825f4748e043554245219713820f36604d861e9004451d"
    "1a15e170726f626162696c0c1c218a3f81482c1e820efbe05f64697381c83b746f72100a830fd38840251421cc69834fdb7a86c5d5666666"
    "824ff909e02e667808814f3773844f0d75150f096473041009100f825fcb538108db08168b401610142e09170a8045aa5610111d110b1824"
    "80211d8801a21e110a0b309b06120609246940b58d0ad40841081c8d1599e0b7cb7e1b834fe276e2426f74746f6d4f66536372651695656e"
    "80062c15220d900061e03f20d20d152015802c11e06f666662800a388c04180400152812e0496e6e650626724210e618191f194f757422e8"
    "3fa01419e153686170654d6f648407176472151c1890c0ba546f70151f1c4201566560ab01a1468700430423821b0089270ce0676f616c00"
    "36c010ca42bb09d08b0026c41b0060c0107f5a81d48d0d6745e04e6f726d814659610070c032fe5050c989ca6e2e6678e00a616e6942ae6d"
    "618fe8cd65742ce3636c6f636b73636f7265686f6d656f6ebfb8486573c0031145c50311cdc0b62a879602fce00b75766f4bfd666673870f"
    "7387631e32830f73bb231c9e0f73880bba800e64c00f7366e0710a573fc24882007899930f734443c34046307d46b2e13e8e56043c0d3288"
    "0403b313414d7123c0231c458009bfc01d664e8b2f21b9b83232348032e890132f206b9c0367e03e6147ae8015108032c0bf217a8336ba9d"
    "03678b2ccb9e2f2184064ee162656e6368706c61bcd2dd7965729e296488036944089b2171c043f00ebc21118e20efc0290440c043b039b4"
    "21113ce58741c60ec012df67822bb783152d83269fe0616c7068c108928761c440db70200ac03000799503448b01a47c4428888026a546c2"
    "5f4160478e4b7e20c043bb45c00b72dbc002dfd9c00b72afc043bb068305b881093bc0403510c01f02859e0856c0486f078009099b26a4a2"
    "1f028c0c36c02664508104fac0492d15e23f31a9fc3e4ed9173e24dd2f900856871b11902664e02000003c51bfa3b20231c040804f240994"
    "08528453f1c089057344b7b8df013234389439c19e6d4ce6c003c64ae02666663f9f0bd104998801948a0bb568b2c443df7b400b840c7c81"
    "18b1ad0bb580469607c043db66c0488a01830bad803bf0c03e4851801dc6c009fb910499c049b022890125c0487f4f0437c001259200999d"
    "01258e599828873a0ec058d042943d28c058d01400adbc3d28c258d0144006e23ed4fdf43ed2cf103eba5e35953d2864b1c35425007aac11"
    "c03d2841c046329893fd2833333318b6963d28e23e9eb8523e976b3c3e2b6ae8953d28e19da1ec3ec28f5c3d96fd28d21ff3e1c279833edc"
    "28f63eabfd2837777ae21e774f3f1eb8523f1205bc3ec358d04bd1eb85b83d28c046380d820e90873a4c800641c04bed479f3d2887074f64"
    "9cab080d992a6fa23cc8c0549a3896080de23ee8f5c33d9fbe773d916873af13c360988817f0af31d1c0080d7dc043ff509e6a6459c006e7"
    "720099c006e744c04d1a38940c9dc04d1a14c806e773c04d1a15c006e749a40375c10a5d4f38cb0a5d8a4ccccd9518b2c0037549832ead88"
    "0375881bd3c018ec81c42771cec0275c4f08e8c0427204841bd082154548e1822a4802896261c32a4d813138328b1470c802db1355b90b40"
    "d1e01773696d0365706c65148a2cc40040e23ed57b093eef96f93ee967f0044c192a10192331e13f2276283f208b0b81c6ff3f2060c05699"
    "0183278a246c811c1825c76cc036fc5d85363e20de8038298f1bc7c0609806a21bc7837748bfa22788967aca3e832788b11868e23eae978d"
    "3dbbad363d940dd4ae1868801bc7880060af023034c99e105ea8279e97d05ff33333c056c701c056c20ae06469676957aa74616cc0622f4f"
    "c263561d3eb3c055957200999201a091411e1820ad823c0a8713f0801bf9c013e45ec0510d3cc050ad92a013e4971bf230382816c313e454"
    "9d8adbc0507e279a0385c157e40815803039800407bd0241c05c6520144ce03f3851ec9b2d54c06ac128a2219380144cb01626c061b307c0"
    "40962e8006bb971626872193b33cc838c4c002464828ec920246041aa005ccb84e20368705ccc029edd0c432808c9507728f29f4852721c0"
    "0b0840aa077e64c492077ee03c03126fc0509913c061a21597077e88234fc145b10b99c01b6340812371e09fa1d63e90c53c10e23b87057a"
    "931b63c045d320c067514fb607824c50831b68850d53811db4c444563c9c2921c00d5986a7025098292200468e44a125e06d65746180c752"
    "6c70618433eac83a0ea9872e9ba00a6bc50a6bf435c02db26ea411de8b2db29f0a6bc04c6d08c025cb4b9f2dd9880a67912dd9883138a325"
    "cb83306dc0601e03930816e0602cd53f47d84b5aa79b08168d0a89800816880878c015704d86798f4864e2c025cb7e970f9ee03f800000fc";

static const char *F05 =   /* FIFA Soccer 2005, data/zdata_01.big, file 62 (EA Canada's 2004 build tool) */
    "10fb0004ddee33332e35393335323533393036323520322e3231313239323938323637373838202d352e3734343533303236363134303220"
    "3120302e333337323534050939e0343131370a133635080016520d0ae137383332303331320053e13130373531393631010e36e43937202d"
    "32312e373330353932383534383137370c54e03038343906093637e0313234310a133833e0343537351d54321ca703a3313135e031303938"
    "02103738e0312e3132031e36353703bf313438b200a7e137393034303639350001e434312031372e3836393738343133303135343720a440"
    "53328700a6e237343834353433333238383602f93820e130313930353036380115339f0051e0352e343201d332074f343337e03933313421"
    "1c39e13731353133392032031b332e36e03037323900ffa04050318f00f620992350343634e038333636045301b0300422e032323338b140"
    "f63102e7333401e335e13636373120362e3800a0e03731373203f9303933a6019d8702984287363203ed35373721df30200be03134333200"
    "6804a420adac0052e0312e39392237383541f33320df0321202d3140e8e135373133333437339f0052309de03539393600d94021e02e3934"
    "3721e93142483035e13135202d382e383906a53439014732a68054303834f2e0383033332039e031313937009600a5e1362e363232383334"
    "0204323071923899033d8e00a603e637373521fa30413b3243a420392e628b363542093937b1414d3403f43637340305353531e033202d39"
    "0011000a20ee405d324e303000cd4a51393200df018b31000900728ec0f937303622a13532e0363137334345313837608fe035323130214e"
    "3721f8309902ece033333333fc";

/* which variants make the real stream s (bit v) */
static unsigned makers(const unsigned char *s, size_t n)
{
    size_t dn, far, h = 2 + ((s[0] & 1) ? ((s[0] & 0x80) ? 4 : 3) : 0) + ((s[0] & 0x80) ? 4 : 3);
    unsigned char *d = rp_dec(s, n, &dn, &far);
    unsigned m = 0;
    if (!d) return 0;
    for (int v = 1; v < RPX_VARIANTS; ++v) if (rpx_check(d, dn, v, s + h, n - h) == 1) m |= 1u << v;
    free(d);
    return m;
}

static void known_answers(void)
{
    for (int k = 0; k < 11; ++k) {
        size_t n, sn;
        unsigned char *d = synth(k, &n), *s = stream_of(d, n, RPX_EAC, &sn);
        int ok = sn == KA[k].n && (unsigned)(s[0] << 8 | s[1]) == KA[k].head && fnv(s, sn) == KA[k].h;
        CHECK(ok);
        if (!ok) fprintf(stderr, "  synthetic %d: %zu bytes, fnv %016llx\n", k, sn, (unsigned long long)fnv(s, sn));
        size_t dn, far;
        unsigned char *back = rp_dec(s, sn, &dn, &far);
        CHECK(back && dn == n && memcmp(back, d, n) == 0);
        if (k == 0) CHECK(far == 131071);   /* the repeat exactly 131,071 back is used */
        if (k == 1) CHECK(far < 131071);    /* 131,072 back is not */
        CHECK(rpx_check(d, n, RPX_EAC, s + 5, sn - 5) == 1);
        CHECK(rpx_check(d, n, RPX_EAC, s + 5, sn - 6) == 0);   /* one byte short */
        free(back); free(d); free(s);
    }
    size_t n;
    unsigned char *s = unhex(SC4, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND));
    free(s);
    s = unhex(DK2, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND));
    free(s);
    s = unhex(HPQ, &n);
    CHECK(makers(s, n) == ((1u << RPX_EAC) | (1u << RPX_EAC16) | (1u << RPX_EAC_NO0) | (1u << RPX_EAC_LONG)));   /* (120 bytes: neither the window, position 0, ties nor the gate matter) */
    free(s);
    s = unhex(SC4CITY, &n);
    CHECK(makers(s, n) == (1u << RPX_TOEND_SKIP));   /* a match's other positions never in the chains */
    free(s);
    s = unhex(F12, &n);
    CHECK(makers(s, n) == (1u << RPX_EAC_NO0));   /* position 0 never a match's source */
    free(s);
    s = unhex(F05, &n);
    CHECK(makers(s, n) == (1u << RPX_EAC_LONG));   /* of equal worth, the longer */
    free(s);
    /* RPX_EAC_LONG's gate: the latest "XYZ" is 20,000 back and agrees in 3 bytes only, an older one 30,000 back in 40:
     * RPX_EAC copies the 40 bytes from 30,000 back; RPX_EAC_LONG searches nothing there, sends the first byte as a literal
     * and copies the other 39 (the next three bytes' latest place is the old copy) */
    {
        size_t n2 = 40000;
        unsigned char *d = malloc(n2);
        lcg_x = 77;
        lcg_bytes(d, n2);
        memcpy(d + 39000, d + 9000, 40);           /* 40 bytes from 30,000 back */
        memcpy(d + 19000, d + 39000, 3);           /* the same three bytes 20,000 back */
        d[19003] = (unsigned char)(d[39003] ^ 0x55);   /* (then they differ) */
        size_t a, b, dn, far;
        unsigned char *x = stream_of(d, n2, RPX_EAC, &a), *y = stream_of(d, n2, RPX_EAC_LONG, &b);
        unsigned char *bx = rp_dec(x, a, &dn, &far);
        CHECK(bx && far == 30000);
        free(bx);
        unsigned char *by = rp_dec(y, b, &dn, &far);
        CHECK(by && dn == n2 && memcmp(by, d, n2) == 0 && far == 30000 && b == a + 1);
        free(by); free(x); free(y);
        /* with the latest "XYZ" agreeing in 4 bytes, the gate is open: both copy the 40 bytes */
        d[19003] = d[39003];
        x = stream_of(d, n2, RPX_EAC, &a); y = stream_of(d, n2, RPX_EAC_LONG, &b);
        CHECK(a == b && memcmp(x, y, a) == 0);
        free(x); free(y);
        /* the latest "XYZ" exactly 16,384 back (3 bytes): not more than 16,384, the gate is open, both copy the 40 */
        d[19003] = (unsigned char)(d[39003] ^ 0x55);
        memcpy(d + 39000 - 16384, d + 39000, 3);
        d[39000 - 16384 + 3] = (unsigned char)(d[39003] ^ 0x33);
        memcpy(d + 19000, "\x01\x02\x03\x04", 4);   /* (the one 20,000 back no longer agrees) */
        x = stream_of(d, n2, RPX_EAC, &a); y = stream_of(d, n2, RPX_EAC_LONG, &b);
        by = rp_dec(y, b, &dn, &far);
        CHECK(by && far == 30000 && a == b);
        free(by); free(x); free(y); free(d);
    }
    /* RPX_EAC_LONG's tie: a 3-byte match 100 back and a 4-byte one 5,000 back are worth 1 each: the library takes the
     * nearer, RPX_EAC_LONG the longer */
    {
        size_t n3 = 6000;
        unsigned char *d = malloc(n3);
        lcg_x = 91;
        lcg_bytes(d, n3);
        memcpy(d + 5500, d + 500, 4);
        memcpy(d + 5400, d + 5500, 3);
        d[5403] = (unsigned char)(d[5503] ^ 0x5A);
        size_t a, b, dn, fa, fb;
        unsigned char *x = stream_of(d, n3, RPX_EAC, &a), *y = stream_of(d, n3, RPX_EAC_LONG, &b);
        unsigned char *bx = rp_dec(x, a, &dn, &fa), *by = rp_dec(y, b, &dn, &fb);
        CHECK(bx && by && fb == 5000 && fa < 5000);
        free(bx); free(by); free(x); free(y); free(d);
    }
    /* RPX_EAC_NO0 against RPX_EAC: a repeat of the first 60 bytes: one copies it from position 0 (300 back), the other
     * takes its first byte as a literal and copies the rest from position 1 */
    {
        unsigned char d[600];
        lcg_x = 5;
        lcg_bytes(d, 600);
        memcpy(d + 300, d, 60);
        size_t a, b, dn, far;
        unsigned char *x = stream_of(d, 600, RPX_EAC, &a), *y = stream_of(d, 600, RPX_EAC_NO0, &b);
        unsigned char *bx = rp_dec(x, a, &dn, &far);
        CHECK(bx && far == 300);
        free(bx);
        unsigned char *by = rp_dec(y, b, &dn, &far);
        CHECK(by && dn == 600 && memcmp(by, d, 600) == 0 && b == a + 1);   /* from position 1: one literal more */
        free(by); free(x); free(y);
    }
    /* RPX_EAC16's window: a repeat 16,384 back is not used, one 16,383 back is */
    for (int w = 16383; w <= 16384; ++w) {
        unsigned char *d = malloc(w + 600);
        lcg_x = 99;
        lcg_bytes(d, (size_t)w);
        memcpy(d + w, d, 500);
        lcg_bytes(d + w + 500, 100);
        size_t sn, sn2, dn, far;
        unsigned char *a = stream_of(d, w + 600, RPX_EAC16, &sn), *b = stream_of(d, w + 600, RPX_EAC, &sn2);
        unsigned char *back = rp_dec(a, sn, &dn, &far);
        CHECK(back && dn == (size_t)w + 600 && memcmp(back, d, dn) == 0);
        if (w == 16383) CHECK(far == 16383 && sn == sn2 && memcmp(a, b, sn) == 0);
        else CHECK(far < 16384 && sn > sn2 + 400);
        free(back); free(a); free(b); free(d);
    }
    /* not a variant */
    unsigned char out[16];
    CHECK(rpx_encode((const unsigned char *)"abc", 3, 0, out, sizeof out) == 0);
    CHECK(rpx_encode((const unsigned char *)"abc", 3, RPX_VARIANTS, out, sizeof out) == 0);
    CHECK(rpx_encode((const unsigned char *)"abc", 3, RPX_TOEND, out, 2) > 2);   /* too small: its length, more than cap */
}

static int rec_kept(const vg_plugin *P, const ptest_buf *rec)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, rec->p, rec->n);
    return (int)P->record_kept(&r);
}

static void plugin(void)
{
    P2 = P3 = NULL;
    for (size_t i = 0; vg_plugins[i]; ++i) {
        if (!strcmp(vg_plugins[i]->name, "REFPACK") && vg_plugins[i]->version == 2) P2 = vg_plugins[i];
        if (!strcmp(vg_plugins[i]->name, "REFPACK") && vg_plugins[i]->version == 3) P3 = vg_plugins[i];
    }
    CHECK(P2 && P3);
    if (!P2 || !P3) return;
    const char *real[5] = { SC4, DK2, HPQ, SC4CITY, F12 };   /* (F05's variant is BIG 4's, not REFPACK 3's: below) */
    for (int k = 0; k < 5; ++k) {
        size_t n;
        unsigned char *s = unhex(real[k], &n);
        ptest_buf c, r;
        CHECK(ps_recognise(P3, s, n));
        CHECK(ps_round_trip(P3, "real", s, n, &c, &r, 50));
        CHECK(rec_kept(P3, &r) == 0 && r.n < 56 + 32);
        free(c.p); free(r.p);
        /* a byte after the end: version 2 takes it (kept RAW), version 3 does not recognise it */
        unsigned char *t = malloc(n + 1);
        memcpy(t, s, n); t[n] = 0;
        CHECK(!ps_recognise(P3, t, n + 1) && ps_recognise(P2, t, n + 1));
        /* cut short */
        CHECK(!ps_recognise(P3, s, n - 1));
        /* a head of 0x50FB (bit 6), as Bloodborne's textures */
        memcpy(t, s, n); t[0] |= 0x40;
        CHECK(!ps_recognise(P3, t, n));
        /* another stated size */
        memcpy(t, s, n); t[(t[0] & 0x80) ? 5 : 4] ^= 1;
        CHECK(!ps_recognise(P3, t, n));
        free(t);
        ps_hostile_container(P3, s, n, n, 200);
        free(s);
    }
    /* the oracle's streams on synthetic inputs (a 1-byte one, the ends, long matches) */
    int ks[4] = { 2, 4, 7, 9 };
    for (int j = 0; j < 4; ++j) {
        size_t n, sn;
        unsigned char *d = synth(ks[j], &n), *s = stream_of(d, n, RPX_EAC, &sn);
        ptest_buf c, r;
        CHECK(ps_round_trip(P3, "synthetic", s, sn, &c, &r, 20));
        CHECK(c.n == n && memcmp(c.p, d, n) == 0 && rec_kept(P3, &r) == 0);
        if (j == 0) ps_hostile_record(P3, &c, &r, sn, r.n, 200);
        free(c.p); free(r.p); free(d); free(s);
    }
    /* a RefPack stream no encoder of ours makes: walks (recognised), refused by decode; version 2 keeps its opcodes */
    {
        size_t n = 400;
        unsigned char d[400], s[600];
        for (size_t i = 0; i < n; ++i) d[i] = "abcd"[i % 4];
        size_t m = 0;
        s[m++] = 0x10; s[m++] = 0xFB; s[m++] = 0; s[m++] = (unsigned char)(n >> 8); s[m++] = (unsigned char)n;
        for (size_t i = 0; i < n; i += 100) { s[m++] = 0xE0 + 100 / 4 - 1; memcpy(s + m, d + i, 100); m += 100; }
        s[m++] = 0xFC;
        ptest_buf c, r;
        char err[256] = "";
        CHECK(ps_recognise(P3, s, m));
        CHECK(ps_decode(P3, s, m, &c, &r, err) != VG_OK && strstr(err, "not made again"));
        free(c.p); free(r.p);
        CHECK(ps_round_trip(P2, "literals", s, m, &c, &r, 5));
        free(c.p); free(r.p);
    }
    /* what only begins like RefPack: an object file's flags 0x10 0xFB and a stated size, then its name and data
     * (RollerCoaster Tycoon 2's ObjData/BULLET.DAT, which version 2 kept whole) */
    {
        unsigned char f[4096];
        lcg_x = 7;
        lcg_bytes(f, sizeof f);
        f[0] = 0x10; f[1] = 0xFB; f[2] = 0x00; f[3] = 0x30; f[4] = 0x00;
        memcpy(f + 5, "BULLET  ", 8);
        CHECK(ps_recognise(P2, f, sizeof f) && !ps_recognise(P3, f, sizeof f));
    }
    /* a match before the start */
    {
        unsigned char s[] = { 0x10, 0xFB, 0, 0, 4, 0x01, 0x10, 'a', 0xFC };   /* 1 literal, then 3 bytes 17 back: 4 bytes */
        CHECK(!ps_recognise(P3, s, sizeof s));
    }
}

int main(void)
{
    known_answers();
    plugin();
    return PTEST_DONE();
}
