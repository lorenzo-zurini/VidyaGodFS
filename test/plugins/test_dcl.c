/* test_dcl.c - PKWARE DCL implode (src/plugins/dcl.c) and Storm's Huffman coder (src/plugins/mpqhuff.c): implode and
 * Huffman against the output StormLib's pklib and huff.cpp made for the same input (known answers recorded once from
 * them built as a test oracle: sizes and hashes), streams they made decoded, round trips, and damaged streams. */
#include "dcl.h"
#include "mpqhuff.h"
#include "pcodec.h"
#include "ptest.h"

typedef struct { int kind; size_t n; unsigned mode, dbits; size_t len; uint64_t hash; } katdcl;
typedef struct { int kind; size_t n; int type; size_t len; uint64_t hash; } kathuff;

/* PKWARE implode: kind, size, mode, dictionary bits; the stream */
static const katdcl KDCL[] = {
    { 0, 4096, 0, 4, 4589, 0xf7b8c72e07d43760ull },
    { 0, 4096, 0, 5, 4586, 0x0268812b66612f97ull },
    { 0, 4096, 0, 6, 4587, 0xf8d98f0269e9421dull },
    { 0, 4096, 1, 4, 5947, 0xd8a8224f7d334a80ull },
    { 0, 4096, 1, 5, 5942, 0x51365401ea05056eull },
    { 0, 4096, 1, 6, 5942, 0xe3ef43931780d8a0ull },
    { 0, 100000, 0, 4, 111962, 0x018dddbe3234b8daull },
    { 0, 100000, 0, 5, 111919, 0x6db2965313115803ull },
    { 0, 100000, 0, 6, 111855, 0xdbe15144dcd55ddbull },
    { 1, 0, 0, 4, 4, 0x2a7c637f8a2ba12dull },
    { 1, 0, 0, 5, 4, 0x21d93a7f85489986ull },
    { 1, 0, 0, 6, 4, 0x192a117f805cba83ull },
    { 1, 0, 1, 4, 4, 0x8a890d7733fc956cull },
    { 1, 0, 1, 5, 4, 0x932a367738dc3713ull },
    { 1, 0, 1, 6, 4, 0x9bdb5f773dcb7c16ull },
    { 1, 1, 0, 4, 6, 0x967d965af41930d2ull },
    { 1, 1, 0, 5, 6, 0x86ca29055717b8c9ull },
    { 1, 1, 0, 6, 6, 0x9ca3b4060a70ececull },
    { 1, 1, 1, 4, 5, 0x1e54d389c847dc64ull },
    { 1, 1, 1, 5, 5, 0xd3794992bb79b6c5ull },
    { 1, 1, 1, 6, 5, 0x3224bfa096b31382ull },
    { 1, 3, 0, 4, 8, 0x480c59469cdb02b4ull },
    { 1, 3, 0, 5, 8, 0xafc2b0e5545792dbull },
    { 1, 3, 0, 6, 8, 0xc147ff10a0fd7886ull },
    { 1, 3, 1, 4, 7, 0x14b810e2ade07afeull },
    { 1, 3, 1, 5, 7, 0x0d638c438a2661d3ull },
    { 1, 3, 1, 6, 7, 0x45b0daecb6dc19b8ull },
    { 1, 4, 0, 4, 9, 0x36ad0dddce507cb7ull },
    { 1, 4, 0, 5, 9, 0x08b96ce868a792baull },
    { 1, 4, 0, 6, 9, 0x4962879464b92d41ull },
    { 1, 4, 1, 4, 7, 0xa385ec30f7647a45ull },
    { 1, 4, 1, 5, 7, 0x367d9bc00b247968ull },
    { 1, 4, 1, 6, 7, 0xac4873ac234cbc43ull },
    { 1, 100, 0, 4, 62, 0xcf049a0e82dc304aull },
    { 1, 100, 0, 5, 63, 0x7374f3e847d82b05ull },
    { 1, 100, 0, 6, 63, 0x2983ddfac25c122bull },
    { 1, 100, 1, 4, 52, 0x95d71fc84da07427ull },
    { 1, 100, 1, 5, 52, 0xa69e023bf676f0b4ull },
    { 1, 100, 1, 6, 53, 0x3b475eeabcb0eb0full },
    { 1, 4096, 0, 4, 987, 0x408fddfeeb97999eull },
    { 1, 4096, 0, 5, 961, 0x379e626c8f32bfceull },
    { 1, 4096, 0, 6, 959, 0xa1fd06da6e03278bull },
    { 1, 4096, 1, 4, 973, 0x8a9da9413dbdac95ull },
    { 1, 4096, 1, 5, 949, 0xdee95f88cfdc1a20ull },
    { 1, 4096, 1, 6, 946, 0x71721e08be8269acull },
    { 1, 4612, 0, 4, 1111, 0x1a0a3508cb0720daull },
    { 1, 4612, 0, 5, 1090, 0x9abb33214a253dceull },
    { 1, 4612, 0, 6, 1078, 0xbac9d62505518402ull },
    { 1, 4612, 1, 4, 1105, 0xafcb921ce4bd9affull },
    { 1, 4612, 1, 5, 1086, 0x56645482a19a47f0ull },
    { 1, 4612, 1, 6, 1070, 0xffae22d3ce8243efull },
    { 1, 8708, 0, 4, 2075, 0x87694405462b2a5dull },
    { 1, 8708, 0, 5, 1983, 0xed26b98e226a3959ull },
    { 1, 8708, 0, 6, 1923, 0x7ea5d2132f6d3e9full },
    { 1, 8708, 1, 4, 2075, 0x8f908715d76cdb26ull },
    { 1, 8708, 1, 5, 1977, 0xb668017f794d3c00ull },
    { 1, 8708, 1, 6, 1916, 0xf95b0cae181e3b22ull },
    { 1, 20000, 1, 4, 4573, 0x22d2d0a1feedb75dull },
    { 1, 20000, 1, 5, 4385, 0x4131bbd816a6a89dull },
    { 1, 20000, 1, 6, 4240, 0xbcf0b472c6f80296ull },
    { 1, 100000, 1, 4, 22729, 0x084ca024c9f6251dull },
    { 1, 100000, 1, 5, 21447, 0x751faeb0ef18772full },
    { 1, 100000, 1, 6, 20707, 0x65cc41744fbdff2bull },
    { 2, 0, 0, 4, 4, 0x2a7c637f8a2ba12dull },
    { 2, 0, 0, 5, 4, 0x21d93a7f85489986ull },
    { 2, 0, 0, 6, 4, 0x192a117f805cba83ull },
    { 2, 0, 1, 4, 4, 0x8a890d7733fc956cull },
    { 2, 0, 1, 5, 4, 0x932a367738dc3713ull },
    { 2, 0, 1, 6, 4, 0x9bdb5f773dcb7c16ull },
    { 2, 1, 0, 4, 6, 0x7894f2cfbe6fbc38ull },
    { 2, 1, 0, 5, 6, 0xecc18490b659b40bull },
    { 2, 1, 0, 6, 6, 0xb87857d3f0287efeull },
    { 2, 1, 1, 4, 5, 0x8842738cd9484d84ull },
    { 2, 1, 1, 5, 5, 0x3d64e995cc76c1e5ull },
    { 2, 1, 1, 6, 5, 0xc8371f9d85b2a262ull },
    { 2, 3, 0, 4, 8, 0x5bbb71fb23c035b0ull },
    { 2, 3, 0, 5, 8, 0x38e027e4753d1ff3ull },
    { 2, 3, 0, 6, 8, 0xcf99dee67ed534d6ull },
    { 2, 3, 1, 4, 9, 0xe51162a89056813eull },
    { 2, 3, 1, 5, 9, 0xa99dc85c895a9ecfull },
    { 2, 3, 1, 6, 9, 0x822f252020dbc36cull },
    { 2, 4, 0, 4, 8, 0x36bdecc2687d6883ull },
    { 2, 4, 0, 5, 8, 0xa28071cdd7f62dd0ull },
    { 2, 4, 0, 6, 8, 0xb7051ebca1a4f2b1ull },
    { 2, 4, 1, 4, 9, 0xb27afe01ab87162cull },
    { 2, 4, 1, 5, 9, 0xd0121f5f0d7e18f9ull },
    { 2, 4, 1, 6, 9, 0x9ac91049c21b6f96ull },
    { 2, 100, 0, 4, 20, 0x7884b3da5e871e2cull },
    { 2, 100, 0, 5, 21, 0x11db46cbc9342102ull },
    { 2, 100, 0, 6, 21, 0x8019e09f77b4d860ull },
    { 2, 100, 1, 4, 24, 0x892663457612e120ull },
    { 2, 100, 1, 5, 24, 0xb8c7ef95e6944eb0ull },
    { 2, 100, 1, 6, 25, 0x83c6d75b559a7d1eull },
    { 2, 4096, 0, 4, 72, 0xfe89b92267a17edcull },
    { 2, 4096, 0, 5, 73, 0x7d28812d4c578bc7ull },
    { 2, 4096, 0, 6, 75, 0x12f678a67a4940caull },
    { 2, 4096, 1, 4, 78, 0x198c12ec189f1170ull },
    { 2, 4096, 1, 5, 78, 0x9a4bd7d483f5b454ull },
    { 2, 4096, 1, 6, 80, 0x9b12f456032c2cf7ull },
    { 2, 4612, 0, 4, 180, 0xc83b31e72b77a54dull },
    { 2, 4612, 0, 5, 176, 0xe562bdb51c162f44ull },
    { 2, 4612, 0, 6, 176, 0xabfd6f976e7531aeull },
    { 2, 4612, 1, 4, 193, 0x2163312b1f15bfb7ull },
    { 2, 4612, 1, 5, 188, 0xb960bd1647a3b964ull },
    { 2, 4612, 1, 6, 187, 0x4a617cacfeaf3038ull },
    { 2, 8708, 0, 4, 206, 0xf603674671f5e5d2ull },
    { 2, 8708, 0, 5, 209, 0x34ec643ba830d986ull },
    { 2, 8708, 0, 6, 202, 0xba144af344fe9333ull },
    { 2, 8708, 1, 4, 223, 0xdc1e819b7a260877ull },
    { 2, 8708, 1, 5, 223, 0x4e449bd3ad08fcfdull },
    { 2, 8708, 1, 6, 213, 0xe33f5fcc0678c679ull },
    { 2, 20000, 0, 4, 459, 0x070c14baf9dc0c2cull },
    { 2, 20000, 0, 5, 449, 0x263ccf7cd296f2f4ull },
    { 2, 20000, 0, 6, 444, 0x478dff56db2cbbbaull },
    { 2, 100000, 0, 4, 2269, 0x0b8cbae148160338ull },
    { 2, 100000, 0, 5, 2195, 0xe52887afacb8fa59ull },
    { 2, 100000, 0, 6, 2133, 0x388a461ec26f47b5ull },
    { 3, 0, 0, 4, 4, 0x2a7c637f8a2ba12dull },
    { 3, 0, 0, 5, 4, 0x21d93a7f85489986ull },
    { 3, 0, 0, 6, 4, 0x192a117f805cba83ull },
    { 3, 0, 1, 4, 4, 0x8a890d7733fc956cull },
    { 3, 0, 1, 5, 4, 0x932a367738dc3713ull },
    { 3, 0, 1, 6, 4, 0x9bdb5f773dcb7c16ull },
    { 3, 1, 0, 4, 6, 0x84bdfb58e1595a59ull },
    { 3, 1, 0, 5, 6, 0x8ea9cf7df19077e2ull },
    { 3, 1, 0, 6, 6, 0x95e40f1d9bd982a3ull },
    { 3, 1, 1, 4, 6, 0xee6a071ba823ccf1ull },
    { 3, 1, 1, 5, 6, 0xf15078498663ddfeull },
    { 3, 1, 1, 6, 6, 0x4abbe9727ca5440bull },
    { 3, 3, 0, 4, 8, 0x0f7e0d2dbf7fd5e5ull },
    { 3, 3, 0, 5, 8, 0x7c549405d0dab7aaull },
    { 3, 3, 0, 6, 8, 0x77afb370ae8073fbull },
    { 3, 3, 1, 4, 8, 0xfb737f4680c32fc1ull },
    { 3, 3, 1, 5, 8, 0xe0fd995c768da8daull },
    { 3, 3, 1, 6, 8, 0x34fd44007f738623ull },
    { 3, 4, 0, 4, 9, 0x668708adfe540473ull },
    { 3, 4, 0, 5, 9, 0x5b6b2ec5784f0b32ull },
    { 3, 4, 0, 6, 9, 0x825e103ad92fe8e5ull },
    { 3, 4, 1, 4, 10, 0x4ad6044dac595d6dull },
    { 3, 4, 1, 5, 10, 0x0ecdfce147b787e6ull },
    { 3, 4, 1, 6, 10, 0x9c4e2b41deafc18full },
    { 3, 100, 0, 4, 61, 0xac989bcab94d129aull },
    { 3, 100, 0, 5, 61, 0x83634afe33b1f85aull },
    { 3, 100, 0, 6, 61, 0x9cacc1754305bd0full },
    { 3, 100, 1, 4, 77, 0x5ae60f59d8ff4949ull },
    { 3, 100, 1, 5, 78, 0x6f2f25d50d731d8full },
    { 3, 100, 1, 6, 77, 0xa11a5c087813ad87ull },
    { 3, 4096, 0, 4, 1242, 0xe0c8535db7fbf83cull },
    { 3, 4096, 0, 5, 1259, 0xccbdb466f4c312abull },
    { 3, 4096, 0, 6, 1256, 0x16e0100b9373d3d9ull },
    { 3, 4096, 1, 4, 1410, 0x0359effe0673b356ull },
    { 3, 4096, 1, 5, 1426, 0x75b8565ff35e8d67ull },
    { 3, 4096, 1, 6, 1423, 0x839079c4dbb40ab1ull },
    { 3, 4612, 0, 4, 1445, 0xf48a86bfdb9abe7aull },
    { 3, 4612, 0, 5, 1463, 0x455a3275f9b9bd00ull },
    { 3, 4612, 0, 6, 1454, 0x994b23967c49e359ull },
    { 3, 4612, 1, 4, 1640, 0x532ba972858fcb9cull },
    { 3, 4612, 1, 5, 1658, 0xda3d220062e26445ull },
    { 3, 4612, 1, 6, 1646, 0xa3253ed395792a75ull },
    { 3, 8708, 0, 4, 2493, 0x66e0811c236079faull },
    { 3, 8708, 0, 5, 2512, 0x34e6da1a06657d89ull },
    { 3, 8708, 0, 6, 2496, 0x0fdcd6f047f0a743ull },
    { 3, 8708, 1, 4, 2810, 0x27916a0fa8918bb6ull },
    { 3, 8708, 1, 5, 2828, 0x6d57c82e443241ccull },
    { 3, 8708, 1, 6, 2809, 0xbe3fc63f577003bfull },
    { 3, 20000, 1, 4, 6497, 0x27a529948b209cbeull },
    { 3, 20000, 1, 5, 6529, 0x85e80b19b71cca9bull },
    { 3, 20000, 1, 6, 6455, 0x272cf9bc36024d57ull },
    { 3, 100000, 1, 4, 32265, 0x79efe3928b6a7829ull },
    { 3, 100000, 1, 5, 32418, 0x58f6a70297a18a4dull },
    { 3, 100000, 1, 6, 32144, 0x4b89075c15f30e81ull },
    { 4, 0, 0, 4, 4, 0x2a7c637f8a2ba12dull },
    { 4, 0, 0, 5, 4, 0x21d93a7f85489986ull },
    { 4, 0, 0, 6, 4, 0x192a117f805cba83ull },
    { 4, 0, 1, 4, 4, 0x8a890d7733fc956cull },
    { 4, 0, 1, 5, 4, 0x932a367738dc3713ull },
    { 4, 0, 1, 6, 4, 0x9bdb5f773dcb7c16ull },
    { 4, 1, 0, 4, 6, 0x7774f13f928e6768ull },
    { 4, 1, 0, 5, 6, 0xec5d872ba839d0bbull },
    { 4, 1, 0, 6, 6, 0xb8dc5538fe48624eull },
    { 4, 1, 1, 4, 6, 0x643368dc62e41519ull },
    { 4, 1, 1, 5, 6, 0x86cdce329af4f956ull },
    { 4, 1, 1, 6, 6, 0x630dd386f63f9eb3ull },
    { 4, 3, 0, 4, 8, 0xf4f08c6632bd528dull },
    { 4, 3, 0, 5, 8, 0x72b6a5f9473772b6ull },
    { 4, 3, 0, 6, 8, 0xf365c892285e1ae7ull },
    { 4, 3, 1, 4, 9, 0xe50eb21db1b39565ull },
    { 4, 3, 1, 5, 9, 0xee852171ad00c0d4ull },
    { 4, 3, 1, 6, 9, 0x8c0505293e94ace3ull },
    { 4, 4, 0, 4, 9, 0xeb8b16b3d8eff33full },
    { 4, 4, 0, 5, 9, 0xefd6bc5b42ef7e76ull },
    { 4, 4, 0, 6, 9, 0x6cf09c41a400ee89ull },
    { 4, 4, 1, 4, 10, 0x73f134c81e8eb4d2ull },
    { 4, 4, 1, 5, 10, 0x168c362e8038d125ull },
    { 4, 4, 1, 6, 10, 0x81509340eb9534ecull },
    { 4, 100, 0, 4, 116, 0x8a4134dd865c44f9ull },
    { 4, 100, 0, 5, 116, 0x0aa47236d71ee54aull },
    { 4, 100, 0, 6, 116, 0x11b10db0038e5fb7ull },
    { 4, 100, 1, 4, 147, 0xf724e5811a5c0e14ull },
    { 4, 100, 1, 5, 147, 0x1316366467aa9051ull },
    { 4, 100, 1, 6, 147, 0x5c40a8e69a31694eull },
    { 4, 4096, 0, 4, 4056, 0xd3829bd3d44f63eaull },
    { 4, 4096, 0, 5, 3919, 0x78c60180dbba5967ull },
    { 4, 4096, 0, 6, 3926, 0x47d6c5ae48d41220ull },
    { 4, 4096, 1, 4, 5124, 0xae01e25825f36e7bull },
    { 4, 4096, 1, 5, 4944, 0xeba26a8e06677675ull },
    { 4, 4096, 1, 6, 4952, 0x685c067e13e95e7cull },
    { 4, 4612, 0, 4, 5169, 0xb219e97c1c70b9edull },
    { 4, 4612, 0, 5, 3099, 0x8734ce1d15a5a52bull },
    { 4, 4612, 0, 6, 3099, 0x35877e6296621e54ull },
    { 4, 4612, 1, 4, 6693, 0xa694b226585e4246ull },
    { 4, 4612, 1, 5, 4027, 0xc7f02731e59cd7ecull },
    { 4, 4612, 1, 6, 4027, 0x9a44d25197bde50dull },
    { 4, 8708, 0, 4, 7090, 0xf7c3d76a4ba0b6e5ull },
    { 4, 8708, 0, 5, 7095, 0x2da13961b3eb328bull },
    { 4, 8708, 0, 6, 7100, 0x0fffe5846c6e53b2ull },
    { 4, 8708, 1, 4, 9046, 0x4aeeb3da795e5334ull },
    { 4, 8708, 1, 5, 9051, 0x564db4e1198472b5ull },
    { 4, 8708, 1, 6, 9056, 0x2763cc62f93bdb4bull },
    { 4, 20000, 0, 4, 14815, 0x634dfc53943f7cbbull },
    { 4, 20000, 0, 5, 11903, 0x7f14fbc2ad478063ull },
    { 4, 20000, 0, 6, 10829, 0xa29ba4f2bba10b64ull },
    { 4, 100000, 0, 4, 79152, 0x24238eacd99ebeafull },
    { 4, 100000, 0, 5, 77789, 0x39a8bac7b0e270b5ull },
    { 4, 100000, 0, 6, 74600, 0xd9285ce6193abb65ull },
    { 5, 4096, 0, 4, 873, 0x9db0355e6523c273ull },
    { 5, 4096, 0, 5, 873, 0x808d244a4e69cd1aull },
    { 5, 4096, 0, 6, 884, 0x4b14f86dfa3b11b0ull },
    { 5, 4096, 1, 4, 869, 0x42d71c0012462bceull },
    { 5, 4096, 1, 5, 870, 0xd63b6825ef2684a9ull },
    { 5, 4096, 1, 6, 881, 0x98971b5d9ba7d99bull },
    { 5, 100000, 1, 4, 20915, 0x0d9beb4fc1459ba0ull },
    { 5, 100000, 1, 5, 20686, 0xa5882b662cb25a45ull },
    { 5, 100000, 1, 6, 20446, 0x47767b99d39b06f0ull },
};

/* Storm's Huffman: kind, size, data type; the stream */
static const kathuff KHUFF[] = {
    { 0, 1, 0, 3, 0xd8e07f186bb3170eull },
    { 0, 1, 1, 4, 0x3402a97af9b546b1ull },
    { 0, 1, 2, 5, 0xfb0e802200da03caull },
    { 0, 1, 3, 4, 0x4d990b85e6764bb7ull },
    { 0, 1, 4, 5, 0xd5ae9c8b929d45b7ull },
    { 0, 1, 5, 5, 0x2e12c7988739ec70ull },
    { 0, 1, 6, 5, 0x3a3d58abcc24964dull },
    { 0, 1, 7, 5, 0x95829f21deca151aull },
    { 0, 1, 8, 5, 0xf25d8e8ba3141c67ull },
    { 0, 100, 0, 168, 0x5f670a53cb996bedull },
    { 0, 100, 1, 113, 0xa0011cfb1c3c85e5ull },
    { 0, 100, 2, 168, 0xa97973f95fe150d2ull },
    { 0, 100, 3, 115, 0xc4f9a896bb55af74ull },
    { 0, 100, 4, 215, 0x9179250ce8e479deull },
    { 0, 100, 5, 206, 0x56da516e5068724full },
    { 0, 100, 6, 220, 0x991ae7c47d21d285ull },
    { 0, 100, 7, 225, 0x5f017d5a21169bcdull },
    { 0, 100, 8, 218, 0xcc6edbcf7d512067ull },
    { 0, 4096, 0, 4376, 0x57bf016820812233ull },
    { 0, 4096, 1, 4455, 0xab72df48c07c9cb4ull },
    { 0, 4096, 2, 4863, 0xd1044d03086c39dbull },
    { 0, 4096, 3, 4606, 0x6ef72687c54a2fddull },
    { 0, 4096, 4, 5222, 0x8eea55982db8cdceull },
    { 0, 4096, 5, 5352, 0x5e39a9622f6240b5ull },
    { 0, 4096, 6, 5504, 0x39e7f17db3b55301ull },
    { 0, 4096, 7, 5582, 0xd00fa971bc0a8002ull },
    { 0, 4096, 8, 5676, 0xec85f73920824856ull },
    { 0, 30000, 0, 30324, 0x5732ad65b7c27d0eull },
    { 0, 30000, 1, 32623, 0xac382c6f3359f8e3ull },
    { 0, 30000, 2, 34554, 0x0b64ace7bdb7911cull },
    { 0, 30000, 3, 33707, 0x0070840ccf287c55ull },
    { 0, 30000, 4, 36547, 0x64715628d7dcafedull },
    { 0, 30000, 5, 37774, 0x2138f7fb015980edull },
    { 0, 30000, 6, 38614, 0xd7f7bf743c2abfb8ull },
    { 0, 30000, 7, 39019, 0x2a85b46d33905779ull },
    { 0, 30000, 8, 39944, 0x8dcef4646661bb9bull },
    { 1, 1, 0, 3, 0xd79a01186a9d7e54ull },
    { 1, 1, 1, 4, 0x57e8007b0e649b20ull },
    { 1, 1, 2, 4, 0xa476e58fc6ce3a59ull },
    { 1, 1, 3, 4, 0x26efcd88a651d922ull },
    { 1, 1, 4, 5, 0x6557708d053b6873ull },
    { 1, 1, 5, 4, 0xe57cda56e7ad32a9ull },
    { 1, 1, 6, 5, 0x03931cab1c82dc59ull },
    { 1, 1, 7, 5, 0x60f8d12405673d95ull },
    { 1, 1, 8, 5, 0x61638e875ae7239dull },
    { 1, 100, 0, 75, 0x867a007a464bfa9bull },
    { 1, 100, 1, 93, 0x0e497767c1ec7274ull },
    { 1, 100, 2, 64, 0xc43400dcd3c69207ull },
    { 1, 100, 3, 96, 0xb3f98beb38a93de7ull },
    { 1, 100, 4, 143, 0x3a5f0919de082f7cull },
    { 1, 100, 5, 148, 0x7cc2e9ee0da3ba71ull },
    { 1, 100, 6, 154, 0x0a7ab88c48c368b0ull },
    { 1, 100, 7, 168, 0xbddb2a8ae176480aull },
    { 1, 100, 8, 181, 0xa040fa9eddfa43f5ull },
    { 1, 4096, 0, 2122, 0x46d470b19c4b2c1aull },
    { 1, 4096, 1, 3685, 0x9a8742f9d67fd565ull },
    { 1, 4096, 2, 2424, 0xc1917453e3517907ull },
    { 1, 4096, 3, 3851, 0x4c3574455c366fb4ull },
    { 1, 4096, 4, 4793, 0x0bf140a8709fb11cull },
    { 1, 4096, 5, 5163, 0xc2b574d15ed42b50ull },
    { 1, 4096, 6, 5464, 0xf8bf6b94f188e02cull },
    { 1, 4096, 7, 5791, 0xd23c582bee13becfull },
    { 1, 4096, 8, 6064, 0xb1eb82ffaefd7ee8ull },
    { 1, 30000, 0, 15453, 0x365698e0f05adeabull },
    { 1, 30000, 1, 26958, 0x70002dca95ed63f0ull },
    { 1, 30000, 2, 17833, 0x39cf0a5ab7c98e92ull },
    { 1, 30000, 3, 28233, 0x0b22a42cc2d3fb22ull },
    { 1, 30000, 4, 35580, 0xd6bc5c80e3aa08daull },
    { 1, 30000, 5, 37450, 0xf53bb6bbde74a361ull },
    { 1, 30000, 6, 40332, 0x41f5b665f85264eaull },
    { 1, 30000, 7, 42830, 0x9d824996a50390d2ull },
    { 1, 30000, 8, 44358, 0x1f4c902466301688ull },
    { 1, 0, 0, 2, 0x08328407b4eb6921ull },
    { 1, 0, 1, 3, 0xd0709b1866fbde3full },
    { 1, 0, 2, 3, 0xebd54c1876e5f006ull },
    { 1, 0, 3, 3, 0xe01e2c186f65d8d2ull },
    { 1, 0, 4, 2, 0x08259a07b4e10427ull },
    { 1, 0, 5, 3, 0xaf0a1d18546b426full },
    { 1, 0, 6, 2, 0x082c2207b4e656edull },
    { 1, 0, 7, 3, 0xbe0031185c395e41ull },
    { 1, 0, 8, 3, 0x1d85a91892654d95ull },
    { 2, 1, 0, 3, 0xd7b571186ab5045cull },
    { 2, 1, 1, 4, 0xf0252a79b1686079ull },
    { 2, 1, 2, 4, 0x5e345993957135caull },
    { 2, 1, 3, 4, 0xd1a44d89064a3f81ull },
    { 2, 1, 4, 5, 0x27f6c38ce241c0ceull },
    { 2, 1, 5, 4, 0x78f174585d84cf09ull },
    { 2, 1, 6, 5, 0xe5572bab0a2eed18ull },
    { 2, 1, 7, 5, 0xb3a01523a3305a21ull },
    { 2, 1, 8, 5, 0x317d6687d0d51b05ull },
    { 2, 100, 0, 26, 0x7327a6daabc99956ull },
    { 2, 100, 1, 98, 0x822c137d3bbc8e7aull },
    { 2, 100, 2, 127, 0xf7c0499a6f83d4e5ull },
    { 2, 100, 3, 95, 0xd92222eb6c7218c1ull },
    { 2, 100, 4, 84, 0xf6720347c4f97466ull },
    { 2, 100, 5, 105, 0xe1218880676ea53cull },
    { 2, 100, 6, 88, 0x5086e9e0ed3b6dd3ull },
    { 2, 100, 7, 109, 0x3db69a3221dd7addull },
    { 2, 100, 8, 121, 0x25437f0a2ab6fa1cull },
    { 2, 4096, 0, 831, 0xec90c59edd60b1f2ull },
    { 2, 4096, 1, 3172, 0xd04b9ce64ca53d17ull },
    { 2, 4096, 2, 4616, 0xe7da72c599c35e47ull },
    { 2, 4096, 3, 3599, 0xa1e5a716f32625daull },
    { 2, 4096, 4, 1872, 0x5f560907fc2f3517ull },
    { 2, 4096, 5, 2803, 0x05a642db742d42c2ull },
    { 2, 4096, 6, 2318, 0xb3264eb89812a121ull },
    { 2, 4096, 7, 2893, 0xfc9cf6d1ce2afbd9ull },
    { 2, 4096, 8, 3405, 0x444c71c21c3bec6bull },
    { 2, 30000, 0, 11183, 0x3616889540e1673full },
    { 2, 30000, 1, 23278, 0x8f88ce662776781eull },
    { 2, 30000, 2, 33813, 0x9b6571d522fbb77dull },
    { 2, 30000, 3, 23436, 0x3f7382cc99da50afull },
    { 2, 30000, 4, 19526, 0xf2f31f77988372c3ull },
    { 2, 30000, 5, 24053, 0x9e0ee73ad6b3a582ull },
    { 2, 30000, 6, 22503, 0xef47284f3234546dull },
    { 2, 30000, 7, 26185, 0x080cf8a842852a37ull },
    { 2, 30000, 8, 29182, 0x42d83fe744936ce6ull },
    { 3, 1, 0, 3, 0xd8e07f186bb3170eull },
    { 3, 1, 1, 4, 0x3402a97af9b546b1ull },
    { 3, 1, 2, 5, 0xfb0e802200da03caull },
    { 3, 1, 3, 4, 0x4d990b85e6764bb7ull },
    { 3, 1, 4, 5, 0xd5ae9c8b929d45b7ull },
    { 3, 1, 5, 5, 0x2e12c7988739ec70ull },
    { 3, 1, 6, 5, 0x3a3d58abcc24964dull },
    { 3, 1, 7, 5, 0x95829f21deca151aull },
    { 3, 1, 8, 5, 0xf25d8e8ba3141c67ull },
    { 3, 100, 0, 114, 0x798922e9706c1222ull },
    { 3, 100, 1, 115, 0x78db8b60dea28ea5ull },
    { 3, 100, 2, 143, 0xe834330a34064c43ull },
    { 3, 100, 3, 117, 0xf632e503e25b4413ull },
    { 3, 100, 4, 162, 0x592dae4606d58d61ull },
    { 3, 100, 5, 159, 0x044334f8a83553afull },
    { 3, 100, 6, 176, 0x58fb76b0dc244f46ull },
    { 3, 100, 7, 182, 0x2f33e3f184b6924aull },
    { 3, 100, 8, 180, 0xb9d90b652dd4467dull },
    { 3, 4096, 0, 3188, 0x7bb82191e7842876ull },
    { 3, 4096, 1, 4418, 0xf71c278a248ceabfull },
    { 3, 4096, 2, 4712, 0x9f96cdf4ff3d2c7aull },
    { 3, 4096, 3, 4494, 0xc0c1f36576f96fa4ull },
    { 3, 4096, 4, 5165, 0x3a0173a54596cca0ull },
    { 3, 4096, 5, 5445, 0xdb3e00fea1e4e0c4ull },
    { 3, 4096, 6, 5383, 0xa305c0d64f7813d0ull },
    { 3, 4096, 7, 5786, 0x128debea2f355280ull },
    { 3, 4096, 8, 6126, 0x196dcbb372acdc7cull },
    { 3, 30000, 0, 23401, 0x0a7762f43267cf9aull },
    { 3, 30000, 1, 32193, 0xf78717024285e8abull },
    { 3, 30000, 2, 34388, 0xccd8687e36fb2740ull },
    { 3, 30000, 3, 32901, 0x9cf21bf288fab33full },
    { 3, 30000, 4, 36348, 0x118b5cafcc62e6d2ull },
    { 3, 30000, 5, 36885, 0xe009f3d423f62de1ull },
    { 3, 30000, 6, 38843, 0x1d82024b5fd54516ull },
    { 3, 30000, 7, 38506, 0x8263620c9f8a4865ull },
    { 3, 30000, 8, 38838, 0xab4ff5b03f4c1c9eull },
    { 4, 1, 0, 3, 0xd6dbf21869fc3bcfull },
    { 4, 1, 1, 4, 0x1c36ea7aecd99fb9ull },
    { 4, 1, 2, 5, 0x909fa423787d0831ull },
    { 4, 1, 3, 4, 0x7838f58842f17199ull },
    { 4, 1, 4, 5, 0x823b9b8da65358f6ull },
    { 4, 1, 5, 4, 0xe2771e577777da01ull },
    { 4, 1, 6, 5, 0xb4cdf3ab7f926800ull },
    { 4, 1, 7, 5, 0x48d9b52091786501ull },
    { 4, 1, 8, 4, 0xfa8749c3d423094eull },
    { 4, 100, 0, 168, 0x3fad345a509dd921ull },
    { 4, 100, 1, 112, 0x409bc3e556bcc9e1ull },
    { 4, 100, 2, 165, 0xbf461085b912bffcull },
    { 4, 100, 3, 116, 0x5771d11a2ba35309ull },
    { 4, 100, 4, 212, 0x509ad81467fb2f40ull },
    { 4, 100, 5, 206, 0xc5fde103d57fcb22ull },
    { 4, 100, 6, 214, 0x40131efae3db5428ull },
    { 4, 100, 7, 220, 0x8f714f0b37b6f540ull },
    { 4, 100, 8, 212, 0xec7e554dfd9c5901ull },
    { 4, 4096, 0, 4072, 0xf48dc69a4fe33a3full },
    { 4, 4096, 1, 4295, 0xd5137a63ca84c20bull },
    { 4, 4096, 2, 4486, 0x8b6b2751bcc64374ull },
    { 4, 4096, 3, 4541, 0x3a2ec4dc9e3393ebull },
    { 4, 4096, 4, 5233, 0xe8da24e2e10ce661ull },
    { 4, 4096, 5, 5489, 0xf2ac3185e959e27bull },
    { 4, 4096, 6, 5463, 0x579eb4d817e2df89ull },
    { 4, 4096, 7, 5621, 0x3cd523c6fe373a13ull },
    { 4, 4096, 8, 5918, 0x5ff587a265945ea0ull },
    { 4, 30000, 0, 21656, 0x4c7f84e347b42ed5ull },
    { 4, 30000, 1, 29132, 0xcd61f888b1b39efeull },
    { 4, 30000, 2, 27356, 0x592a2b187a822c6bull },
    { 4, 30000, 3, 32245, 0x9c8d30ce7c35e489ull },
    { 4, 30000, 4, 37248, 0x97e317079b3e5500ull },
    { 4, 30000, 5, 39987, 0xafa06ff3b601a5dcull },
    { 4, 30000, 6, 39243, 0x828d8c47c26cd818ull },
    { 4, 30000, 7, 40515, 0x2a582ca97b469528ull },
    { 4, 30000, 8, 43113, 0x5f0cad45051f2c11ull },
    { 5, 4096, 0, 771, 0x93c94b4b046f5b7dull },
    { 5, 4096, 1, 3587, 0xc2b796ffd7bc8a7cull },
    { 5, 4096, 2, 3087, 0x57de174babe4849full },
    { 5, 4096, 3, 4361, 0x76ef8bc4158fe21eull },
    { 5, 4096, 4, 4351, 0x2541c2e6d69e8b49ull },
    { 5, 4096, 5, 5887, 0x03f16951ddea4123ull },
    { 5, 4096, 6, 4351, 0x822969dd74507595ull },
    { 5, 4096, 7, 5375, 0x5e6889a2c53821ceull },
    { 5, 4096, 8, 5887, 0x1c26c2f37459c5b3ull },
};

/* pklib's implode of pc_data(1, 300): ASCII, 1 KiB */
static const unsigned char DCL_ASC[120] = {
    0x01, 0x04, 0xb8, 0xe0, 0x71, 0x71, 0xf1, 0x3d, 0x08, 0x7a, 0x4d, 0x36, 0x6c, 0xaf, 0x50, 0xf6,
    0x75, 0x1a, 0x4d, 0xb5, 0x15, 0x4f, 0x44, 0xac, 0x2a, 0x9b, 0x66, 0x6c, 0x51, 0xb6, 0xd2, 0x56,
    0x36, 0xd3, 0x31, 0x14, 0x5b, 0x33, 0xde, 0xec, 0x28, 0x96, 0xbe, 0x3d, 0x55, 0x67, 0x9a, 0x96,
    0x91, 0xc8, 0xbb, 0xf2, 0x20, 0x98, 0x7b, 0x72, 0xc9, 0xc4, 0xdd, 0x80, 0xb2, 0x3c, 0x97, 0xb7,
    0x99, 0x7b, 0x81, 0x5e, 0xf5, 0xad, 0xa7, 0xea, 0x61, 0xae, 0x2e, 0x7e, 0xd5, 0x4c, 0x7b, 0x25,
    0x62, 0xee, 0xf6, 0x39, 0x24, 0x79, 0xf3, 0x0c, 0xca, 0x93, 0xe5, 0xc6, 0xd8, 0x44, 0xb5, 0xbb,
    0x5e, 0xc5, 0xc7, 0x55, 0xac, 0x7b, 0xb6, 0x60, 0x02, 0xa4, 0x6f, 0x2d, 0xa9, 0x05, 0xa9, 0xdd,
    0xed, 0xdd, 0xb2, 0x19, 0x33, 0x02, 0xfe, 0x01,
};
/* pklib's implode of pc_data(3, 200): binary, 4 KiB */
static const unsigned char DCL_BIN[123] = {
    0x00, 0x06, 0xc8, 0x68, 0xba, 0x85, 0x6d, 0x1e, 0x0e, 0x2f, 0x18, 0x04, 0xf0, 0xdb, 0xe5, 0x00,
    0x0b, 0x1e, 0x7d, 0x89, 0xdc, 0xd5, 0x03, 0xf4, 0x48, 0xd5, 0x8c, 0x3e, 0x6d, 0x46, 0xd9, 0x5a,
    0xe6, 0x6a, 0x15, 0x17, 0x2e, 0x1a, 0x84, 0xf5, 0x29, 0x25, 0x69, 0x11, 0xa1, 0x1e, 0xf6, 0xff,
    0x84, 0xd9, 0x9f, 0x50, 0xe7, 0x93, 0xa1, 0x44, 0x9e, 0xe5, 0xd3, 0x55, 0xdc, 0x27, 0x3d, 0xf6,
    0x3e, 0xfe, 0x69, 0x39, 0xfd, 0xa4, 0x3f, 0x9f, 0xa2, 0xd3, 0x7e, 0x10, 0x97, 0x4f, 0x22, 0x82,
    0xdf, 0x0f, 0xd9, 0x64, 0x3f, 0xeb, 0x0e, 0x54, 0xbd, 0x50, 0x2c, 0x54, 0xb1, 0xc4, 0xf5, 0xcd,
    0xd9, 0x22, 0x47, 0xdf, 0xd3, 0xb7, 0x39, 0x71, 0xf3, 0x29, 0xc6, 0xae, 0x9d, 0xd2, 0x4f, 0xad,
    0x0f, 0x55, 0xfe, 0x44, 0xe0, 0x6f, 0x59, 0xaf, 0x7b, 0xc0, 0x3f,
};
/* StormLib's Huffman of pc_data(1, 200), type 2 */
static const unsigned char HUFF_TEXT[119] = {
    0x02, 0xaa, 0x25, 0x3b, 0xb1, 0x85, 0x00, 0xc5, 0x70, 0xef, 0x84, 0xc2, 0xbb, 0x31, 0xdb, 0xb6,
    0x25, 0x86, 0x6d, 0xdb, 0xc2, 0x9d, 0xe2, 0x90, 0xbe, 0x95, 0x7f, 0x7b, 0x7b, 0xf7, 0xbf, 0x5e,
    0x33, 0xd1, 0xff, 0x7a, 0xcd, 0x44, 0x4b, 0x14, 0xde, 0x8d, 0xd9, 0xb6, 0xcf, 0xcf, 0x82, 0x6b,
    0x8b, 0xe1, 0xde, 0x09, 0x6d, 0xe1, 0x4e, 0x9f, 0x9f, 0x05, 0xd7, 0x16, 0xc3, 0xbd, 0x13, 0xda,
    0xc2, 0x9d, 0x4e, 0xbc, 0xb8, 0xfe, 0xb6, 0x64, 0xfb, 0xe9, 0x87, 0xbf, 0x08, 0x06, 0x31, 0xdc,
    0x3b, 0xa1, 0x6f, 0xe5, 0xdf, 0xde, 0xde, 0xc5, 0x21, 0x55, 0x1c, 0xd2, 0xe7, 0x67, 0xc1, 0xb5,
    0x9d, 0xd8, 0x42, 0x80, 0xb6, 0x70, 0xa7, 0xda, 0x12, 0xc3, 0xb6, 0x9d, 0xd8, 0x42, 0x80, 0x62,
    0xb8, 0x77, 0x42, 0x9f, 0x9f, 0x55, 0x2e,
};

static void test_implode(dcl *w)
{
    for (size_t i = 0; i < sizeof KDCL / sizeof *KDCL; ++i) {
        const katdcl *k = &KDCL[i];
        size_t cap = 2 * k->n + 64, len = 0, got = 0;
        unsigned char *d = malloc(k->n + 1), *o = malloc(cap), *back = malloc(k->n + 1);
        pc_data(k->kind, d, k->n);
        CHECK(dcl_implode(w, d, k->n, k->mode, k->dbits, o, cap, &len) == 0);
        CHECK(len == k->len && pc_hash(o, len) == k->hash);
        if (len != k->len || pc_hash(o, len) != k->hash) fprintf(stderr, "  implode kind %d size %zu mode %u bits %u: %zu bytes\n", k->kind, k->n, k->mode, k->dbits, len);
        if (k->n) CHECK(dcl_explode(w, o, len, back, k->n, &got) == 0 && got == k->n && memcmp(back, d, k->n) == 0);
        /* the first cap bytes only, and the whole length */
        if (len > 3) {
            size_t l2 = 0;
            unsigned char *o2 = malloc(len);
            CHECK(dcl_implode(w, d, k->n, k->mode, k->dbits, o2, len - 3, &l2) == 0 && l2 == len && memcmp(o2, o, len - 3) == 0);
            free(o2);
        }
        free(d); free(o); free(back);
    }
    unsigned char d[10] = { 0 }, o[64];
    size_t len;
    CHECK(dcl_implode(w, d, 10, 2, 4, o, sizeof o, &len) < 0);
    CHECK(dcl_implode(w, d, 10, 0, 7, o, sizeof o, &len) < 0);
}

static void test_explode(dcl *w)
{
    unsigned char d[400], back[400];
    size_t got;
    pc_data(1, d, 300);
    CHECK(dcl_explode(w, DCL_ASC, sizeof DCL_ASC, back, sizeof back, &got) == 0 && got == 300 && memcmp(back, d, 300) == 0);
    pc_data(3, d, 200);
    CHECK(dcl_explode(w, DCL_BIN, sizeof DCL_BIN, back, sizeof back, &got) == 0 && got == 200 && memcmp(back, d, 200) == 0);
    CHECK(dcl_explode(w, DCL_BIN, sizeof DCL_BIN, back, 199, &got) < 0);    /* no room */
    CHECK(dcl_explode(w, DCL_BIN, sizeof DCL_BIN - 2, back, sizeof back, &got) < 0);   /* cut short */
    unsigned char s[sizeof DCL_BIN];
    memcpy(s, DCL_BIN, sizeof s);
    s[1] = 7;   /* a dictionary size the format does not have */
    CHECK(dcl_explode(w, s, sizeof s, back, sizeof back, &got) < 0);
    CHECK(dcl_explode(w, DCL_BIN, 4, back, sizeof back, &got) < 0);   /* the header and 2 bytes */
    /* PKWARE's reader: the end marker needs the byte after its length code, not its extra bits' */
    size_t len;
    unsigned char o[64];
    CHECK(dcl_implode(w, (const unsigned char *)"abcabcabcabc", 12, 0, 4, o, sizeof o, &len) == 0);
    CHECK(dcl_explode(w, o, len, back, sizeof back, &got) == 0 && got == 12 && memcmp(back, "abcabcabcabc", 12) == 0);
}

static void test_huff(void)
{
    for (size_t i = 0; i < sizeof KHUFF / sizeof *KHUFF; ++i) {
        const kathuff *k = &KHUFF[i];
        size_t cap = 2 * k->n + 64;
        unsigned char *d = malloc(k->n + 1), *o = malloc(cap), *back = malloc(k->n + 1);
        pc_data(k->kind, d, k->n);
        size_t r = mph_compress((unsigned)k->type, d, k->n, o, cap);
        CHECK(r == k->len && pc_hash(o, r) == k->hash);
        if (r != k->len || pc_hash(o, r) != k->hash) fprintf(stderr, "  huffman kind %d size %zu type %d: %zu bytes\n", k->kind, k->n, k->type, r);
        if (k->n) {
            CHECK(mph_decompress(o, r, back, k->n) == k->n && memcmp(back, d, k->n) == 0);
            CHECK(mph_decompress(o, r, back, k->n / 2 + 1) == k->n / 2 + 1);   /* stops when the room is full */
            CHECK(mph_decompress(o, r > 1 ? r - 1 : 0, back, k->n) == 0 || r <= 2);    /* cut short: no end code */
        }
        if (r > 4) CHECK(mph_compress((unsigned)k->type, d, k->n, o, r - 2) == r - 2);   /* the first bytes, cut */
        free(d); free(o); free(back);
    }
    unsigned char d[200], back[300];
    pc_data(1, d, 200);
    CHECK(mph_decompress(HUFF_TEXT, sizeof HUFF_TEXT, back, sizeof back) == 200 && memcmp(back, d, 200) == 0);
    CHECK(mph_compress(9, d, 10, back, sizeof back) == 0);   /* types 0-8 only */
    unsigned char t[sizeof HUFF_TEXT];
    memcpy(t, HUFF_TEXT, sizeof t);
    t[0] = 12;
    CHECK(mph_decompress(t, sizeof t, back, sizeof back) == 0);
}

int main(void)
{
    (void)ptest_reader; (void)ptest_writer; (void)ptest_slurp;
    dcl *w = dcl_new();
    test_explode(w);
    test_implode(w);
    test_huff();
    dcl_free(w);
    return PTEST_DONE();
}
