/* test_lz4x.c - LZ4 (src/plugins/lz4x.c): every encoder against the output the original lz4 release made for the same
 * input (known answers recorded once from lz4 r117, r131 and 1.9.4 built as a test oracle: sizes and hashes of their
 * output), frames and blocks those releases made decoded, round trips at every setting, and damaged blocks and frames
 * refused. */
#include "lz4x.h"
#include "pcodec.h"
#include "ptest.h"

typedef struct { int kind; size_t n, blk, total; uint64_t hash; } kat117;
typedef struct { int kind; size_t n; int level, bsid, indep, ck, cs; size_t len; uint64_t hash; } kat131;
typedef struct { int kind; size_t n; int level; long len; uint64_t hash; } kat194;

/* lz4 r117 streams: kind, size, block size; the blocks' sizes and bytes hashed */
static const kat117 K117[] = {
    { 1, 700000, 196608, 299617, 0xef0567862092fb43ull },
    { 2, 700000, 196608, 20918, 0x253a11b40d277cfdull },
    { 3, 700000, 196608, 331845, 0x531d47aca73a7648ull },
    { 4, 9000000, 196608, 5814211, 0xe6f1701725958a3aull },
    { 4, 300000, 3000, 208139, 0xd44cdc3476a2e32dull },
    { 0, 200000, 196608, 200787, 0xa148c8049e990aa4ull },
    { 5, 50000, 7, 57143, 0xa01bf1813f0b4f77ull },
};

/* lz4 r131 frames: kind, size, level, block size id, independent, checksum, content size; the frame */
static const kat131 K131[] = {
    /* a size right at a block size: the smaller block size holds it */
    { 1, 65536, 9, 7, 0, 0, 0, 14586, 0x322a2638067c0f82ull },
    { 2, 262144, 9, 6, 0, 0, 0, 5747, 0x38ffceffdf77d6abull },
    { 4, 65537, 9, 7, 0, 0, 0, 37316, 0x5b630dd1ab2db7d3ull },
    { 1, 300000, 16, 7, 0, 0, 0, 61641, 0xfe92df345eb0166dull },
    { 4, 5000000, 9, 7, 0, 0, 0, 2628203, 0x71a68d3819f4a6e3ull },
    { 3, 600000, 9, 4, 0, 1, 1, 214201, 0xcae48ac3e35a814aull },
    { 2, 300000, 16, 5, 1, 0, 0, 5991, 0x92ac6ae6e5deeaecull },
    { 0, 100000, 16, 7, 0, 0, 0, 100015, 0xb59fa02684a3ed89ull },
    { 5, 13, 16, 7, 0, 0, 0, 28, 0x59f37826a2648a3full },
    { 1, 0, 16, 7, 0, 0, 1, 11, 0xc9f800316be3db2cull },
    { 4, 1000000, 12, 4, 0, 0, 1, 574712, 0xe5685f5f7fe726efull },
    { 1, 70000, 3, 4, 0, 1, 0, 19976, 0x715489270b49fa50ull },
    { 3, 9000000, 16, 7, 0, 0, 0, 3203696, 0x767e628dd6e29c2full },
};

/* lz4 1.9.4 blocks: kind, size, level (0 fast, 10-12 HC); the block */
static const kat194 K194[] = {
    { 0, 0, 0, 1, 0xaf63bd4c8601b7dfull },
    { 0, 0, 10, 1, 0xaf63bd4c8601b7dfull },
    { 0, 0, 11, 1, 0xaf63bd4c8601b7dfull },
    { 0, 0, 12, 1, 0xaf63bd4c8601b7dfull },
    { 0, 12, 0, 13, 0x95ecb3f59c300eebull },
    { 0, 12, 10, 13, 0x95ecb3f59c300eebull },
    { 0, 12, 11, 13, 0x95ecb3f59c300eebull },
    { 0, 12, 12, 13, 0x95ecb3f59c300eebull },
    { 0, 13, 0, 14, 0xe4c5e76aeaa73fa7ull },
    { 0, 13, 10, 14, 0xe4c5e76aeaa73fa7ull },
    { 0, 13, 11, 14, 0xe4c5e76aeaa73fa7ull },
    { 0, 13, 12, 14, 0xe4c5e76aeaa73fa7ull },
    { 0, 1000, 0, 1005, 0xc73974e620af42ceull },
    { 0, 1000, 10, 1005, 0xc73974e620af42ceull },
    { 0, 1000, 11, 1005, 0xc73974e620af42ceull },
    { 0, 1000, 12, 1005, 0xc73974e620af42ceull },
    { 0, 65546, 0, 65804, 0x6461c8c8312f2892ull },
    { 0, 65546, 10, 65802, 0xf39c3eddb80a41acull },
    { 0, 65546, 11, 65802, 0xf39c3eddb80a41acull },
    { 0, 65546, 12, 65802, 0xf39c3eddb80a41acull },
    { 0, 65547, 0, 65805, 0xc99b1555d3475914ull },
    { 0, 65547, 10, 65804, 0x00d9b9164b6387bbull },
    { 0, 65547, 11, 65804, 0x00d9b9164b6387bbull },
    { 0, 65547, 12, 65804, 0x00d9b9164b6387bbull },
    { 0, 300000, 0, 301178, 0x4ee1502df9ea49aeull },
    { 0, 300000, 10, 301158, 0xaecd08c7e1a6078cull },
    { 0, 300000, 11, 301158, 0xaecd08c7e1a6078cull },
    { 0, 300000, 12, 301158, 0xaecd08c7e1a6078cull },
    { 1, 12, 0, 13, 0x6dd8a70560239ee5ull },
    { 1, 12, 10, 13, 0x6dd8a70560239ee5ull },
    { 1, 12, 11, 13, 0x6dd8a70560239ee5ull },
    { 1, 12, 12, 13, 0x6dd8a70560239ee5ull },
    { 1, 13, 0, 14, 0x72bae663db6b0109ull },
    { 1, 13, 10, 14, 0x72bae663db6b0109ull },
    { 1, 13, 11, 14, 0x72bae663db6b0109ull },
    { 1, 13, 12, 14, 0x72bae663db6b0109ull },
    { 1, 1000, 0, 503, 0x50c84572da7e7102ull },
    { 1, 1000, 10, 448, 0xe0b50cefb9774af2ull },
    { 1, 1000, 11, 448, 0xe0b50cefb9774af2ull },
    { 1, 1000, 12, 448, 0xa5e9ea6a8859a9d8ull },
    { 1, 65546, 0, 27918, 0xa9ae6e170c7c9688ull },
    { 1, 65546, 10, 13741, 0x05a6c858652bb7dcull },
    { 1, 65546, 11, 13501, 0xe0ea6e5fa8e1b626ull },
    { 1, 65546, 12, 13500, 0xad1a1da871be5cb1ull },
    { 1, 65547, 0, 25757, 0x11830351cab8007full },
    { 1, 65547, 10, 13821, 0x28fa787d0461cacbull },
    { 1, 65547, 11, 13566, 0x7629cba75dad3bc2ull },
    { 1, 65547, 12, 13555, 0x77386922770a7769ull },
    { 1, 300000, 0, 117019, 0x9bfbda7506e8048eull },
    { 1, 300000, 10, 58699, 0x0a42871e8e82d203ull },
    { 1, 300000, 11, 57134, 0x24bf5e030b813e86ull },
    { 1, 300000, 12, 57001, 0x91da565c0159b3b2ull },
    { 2, 12, 0, 13, 0x7199f358b29a7b6full },
    { 2, 12, 10, 13, 0x7199f358b29a7b6full },
    { 2, 12, 11, 13, 0x7199f358b29a7b6full },
    { 2, 12, 12, 13, 0x7199f358b29a7b6full },
    { 2, 13, 0, 10, 0xcbb9347a2d313cf7ull },
    { 2, 13, 10, 10, 0xcbb9347a2d313cf7ull },
    { 2, 13, 11, 10, 0xcbb9347a2d313cf7ull },
    { 2, 13, 12, 10, 0xcbb9347a2d313cf7ull },
    { 2, 1000, 0, 18, 0x0493424d296292ceull },
    { 2, 1000, 10, 18, 0x0493424d296292ceull },
    { 2, 1000, 11, 18, 0x0493424d296292ceull },
    { 2, 1000, 12, 18, 0x0493424d296292ceull },
    { 2, 65546, 0, 2126, 0x18f0d2f8184b1de3ull },
    { 2, 65546, 10, 1472, 0x78d6373f7e279acfull },
    { 2, 65546, 11, 1472, 0x78d6373f7e279acfull },
    { 2, 65546, 12, 1462, 0x812b28009cd5a63bull },
    { 2, 65547, 0, 1573, 0x2830379f0f9f583bull },
    { 2, 65547, 10, 1137, 0xb78960a7e5157aaeull },
    { 2, 65547, 11, 1130, 0xd2d559a02ece87ceull },
    { 2, 65547, 12, 1122, 0x1cca1c8a2ad209f8ull },
    { 2, 300000, 0, 8458, 0xa5f52ab747bf5573ull },
    { 2, 300000, 10, 5888, 0xbaa4284c3d1d9219ull },
    { 2, 300000, 11, 5879, 0xa1f24a9af774961dull },
    { 2, 300000, 12, 5812, 0x05ffbd5df167619cull },
    { 3, 12, 0, 13, 0xbae251d7bd521834ull },
    { 3, 12, 10, 13, 0xbae251d7bd521834ull },
    { 3, 12, 11, 13, 0xbae251d7bd521834ull },
    { 3, 12, 12, 13, 0xbae251d7bd521834ull },
    { 3, 13, 0, 14, 0x039df24b495d5450ull },
    { 3, 13, 10, 14, 0x039df24b495d5450ull },
    { 3, 13, 11, 14, 0x039df24b495d5450ull },
    { 3, 13, 12, 14, 0x039df24b495d5450ull },
    { 3, 1000, 0, 499, 0x5f7b231f8f985941ull },
    { 3, 1000, 10, 422, 0x566fb8c6a5146cf7ull },
    { 3, 1000, 11, 422, 0x566fb8c6a5146cf7ull },
    { 3, 1000, 12, 422, 0x72e3f5802116b934ull },
    { 3, 65546, 0, 30746, 0x2064e213fdc89446ull },
    { 3, 65546, 10, 23367, 0x0db5136958ea3fdbull },
    { 3, 65546, 11, 23275, 0x7bf78654f71b99e8ull },
    { 3, 65546, 12, 23270, 0x362b00a5f35628daull },
    { 3, 65547, 0, 30995, 0x36a7c915e4e2d941ull },
    { 3, 65547, 10, 23986, 0x9773b212bff97d46ull },
    { 3, 65547, 11, 23914, 0x068ce4db8ddba89eull },
    { 3, 65547, 12, 23913, 0xa6135c082f7cdab3ull },
    { 3, 300000, 0, 139860, 0xae43a11fb008ae9aull },
    { 3, 300000, 10, 107271, 0x083d043511a5d433ull },
    { 3, 300000, 11, 106790, 0x3f3e739a8580ab17ull },
    { 3, 300000, 12, 106744, 0x20df2f8aeadc6726ull },
    { 4, 12, 0, 13, 0xe7b96a49c10c6f5full },
    { 4, 12, 10, 13, 0xe7b96a49c10c6f5full },
    { 4, 12, 11, 13, 0xe7b96a49c10c6f5full },
    { 4, 12, 12, 13, 0xe7b96a49c10c6f5full },
    { 4, 13, 0, 14, 0xc1065c1f0729b051ull },
    { 4, 13, 10, 14, 0xc1065c1f0729b051ull },
    { 4, 13, 11, 14, 0xc1065c1f0729b051ull },
    { 4, 13, 12, 14, 0xc1065c1f0729b051ull },
    { 4, 1000, 0, 1005, 0x68c5a979482c5215ull },
    { 4, 1000, 10, 1005, 0x68c5a979482c5215ull },
    { 4, 1000, 11, 1005, 0x68c5a979482c5215ull },
    { 4, 1000, 12, 1005, 0x68c5a979482c5215ull },
    { 4, 65546, 0, 35875, 0x4af9aff505bda12cull },
    { 4, 65546, 10, 28163, 0x4c5172b989d9a988ull },
    { 4, 65546, 11, 28163, 0x4c5172b989d9a988ull },
    { 4, 65546, 12, 28163, 0x1046eb5931eafffeull },
    { 4, 65547, 0, 34411, 0xb4484dfccb03338full },
    { 4, 65547, 10, 31160, 0xc9982c9de9be64f2ull },
    { 4, 65547, 11, 31160, 0xc9982c9de9be64f2ull },
    { 4, 65547, 12, 31162, 0x3bb9c0f3c7c62e11ull },
    { 4, 300000, 0, 198710, 0x3e4fa97e73667882ull },
    { 4, 300000, 10, 175745, 0x255d2332924bdb1aull },
    { 4, 300000, 11, 175745, 0x255d2332924bdb1aull },
    { 4, 300000, 12, 175748, 0x8cfc01a713b162a1ull },
    { 5, 12, 0, 13, 0xdaadc035c50fcac8ull },
    { 5, 12, 10, 13, 0xdaadc035c50fcac8ull },
    { 5, 12, 11, 13, 0xdaadc035c50fcac8ull },
    { 5, 12, 12, 13, 0xdaadc035c50fcac8ull },
    { 5, 13, 0, 14, 0x4f160b2b99a75f9dull },
    { 5, 13, 10, 14, 0x4f160b2b99a75f9dull },
    { 5, 13, 11, 14, 0x4f160b2b99a75f9dull },
    { 5, 13, 12, 14, 0x4f160b2b99a75f9dull },
    { 5, 1000, 0, 611, 0xed50a1f45bac19e2ull },
    { 5, 1000, 10, 343, 0x66bcdab125223c1bull },
    { 5, 1000, 11, 343, 0x66bcdab125223c1bull },
    { 5, 1000, 12, 343, 0x66bcdab125223c1bull },
    { 5, 65546, 0, 39083, 0xabe562fa7b21e97full },
    { 5, 65546, 10, 17369, 0x74edf37e6b550d2aull },
    { 5, 65546, 11, 14663, 0x07b0bbb8996ce0ebull },
    { 5, 65546, 12, 13203, 0x1ea66e3ff9840435ull },
    { 5, 65547, 0, 32694, 0xd62b7336b05a4f2dull },
    { 5, 65547, 10, 17329, 0x55bf83214db38ea9ull },
    { 5, 65547, 11, 14642, 0x716cfb38537e00b4ull },
    { 5, 65547, 12, 13238, 0xe106a86d8e3dac08ull },
    { 5, 300000, 0, 149661, 0x21df82efa9a8067cull },
    { 5, 300000, 10, 79243, 0x8c63efd2e1078a9full },
    { 5, 300000, 11, 66197, 0x44b1a111fe8feea3ull },
    { 5, 300000, 12, 56416, 0x65378a42698e5faeull },
};
/* lz4 r131's LZ4F_compressFrame of pc_data(1, 300): level 9, checksum, content size */
static const unsigned char FRAME_R131[207] = {
    0x04, 0x22, 0x4d, 0x18, 0x6c, 0x40, 0x2c, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0xb4,
    0x00, 0x00, 0x00, 0xf3, 0x12, 0x30, 0x78, 0x30, 0x30, 0x2c, 0x20, 0x7b, 0x20, 0x72, 0x75, 0x6e,
    0x65, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6f, 0x66, 0x66, 0x73, 0x65, 0x74, 0x20, 0x0d, 0x0a, 0x73,
    0x74, 0x72, 0x75, 0x63, 0x74, 0x20, 0x07, 0x00, 0x03, 0x17, 0x00, 0x03, 0x07, 0x00, 0xf6, 0x07,
    0x6c, 0x61, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x20, 0x73, 0x74, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x20,
    0x67, 0x6f, 0x62, 0x6c, 0x69, 0x6e, 0x3c, 0x00, 0x34, 0x7b, 0x20, 0x7b, 0x14, 0x00, 0x04, 0x23,
    0x00, 0x00, 0x5c, 0x00, 0x84, 0x0d, 0x0a, 0x74, 0x75, 0x6e, 0x6e, 0x65, 0x6c, 0x1c, 0x00, 0x12,
    0x7d, 0x77, 0x00, 0x01, 0x05, 0x00, 0x02, 0x89, 0x00, 0x04, 0x2e, 0x00, 0x03, 0x76, 0x00, 0x02,
    0x35, 0x00, 0x23, 0x0d, 0x0a, 0x59, 0x00, 0x04, 0x1e, 0x00, 0x14, 0x20, 0x6a, 0x00, 0x75, 0x6d,
    0x61, 0x74, 0x63, 0x68, 0x20, 0x7d, 0x19, 0x00, 0x0a, 0x45, 0x00, 0x02, 0x1e, 0x00, 0x02, 0x06,
    0x00, 0x03, 0x79, 0x00, 0x22, 0x0d, 0x0a, 0x0f, 0x00, 0x04, 0xc1, 0x00, 0x00, 0x61, 0x00, 0x05,
    0x0c, 0x00, 0x02, 0x23, 0x00, 0x02, 0x21, 0x00, 0x05, 0xbe, 0x00, 0xb0, 0x72, 0x75, 0x63, 0x74,
    0x20, 0x20, 0x20, 0x7b, 0x20, 0x7b, 0x20, 0x00, 0x00, 0x00, 0x00, 0x85, 0x4d, 0xef, 0xb8,
};
/* lz4 1.9.4's LZ4HC level 12 block of pc_data(3, 500) */
static const unsigned char BLOCK_V194[223] = {
    0xf1, 0x23, 0x5a, 0xb8, 0x79, 0x67, 0x81, 0x28, 0xf0, 0xca, 0x3b, 0x8f, 0xce, 0x03, 0xb9, 0xcc,
    0x7f, 0x39, 0x41, 0x8d, 0x8c, 0x5f, 0xf9, 0x2c, 0xbd, 0x4d, 0x37, 0x9b, 0x98, 0x35, 0x85, 0x1a,
    0x6a, 0x2a, 0x94, 0xfd, 0x60, 0x28, 0x82, 0x9f, 0xec, 0xed, 0x5a, 0xb8, 0xe3, 0x67, 0x81, 0x28,
    0x06, 0xca, 0x3b, 0x06, 0x28, 0x00, 0x9e, 0xe4, 0x41, 0x8d, 0x66, 0x6f, 0xf9, 0xf0, 0xbd, 0xd8,
    0x28, 0x00, 0x10, 0x12, 0x28, 0x00, 0x19, 0x06, 0x50, 0x00, 0x05, 0x28, 0x00, 0x26, 0xcb, 0xa5,
    0x28, 0x00, 0x12, 0x79, 0x50, 0x00, 0x0a, 0x28, 0x00, 0x1e, 0x21, 0x50, 0x00, 0x1e, 0x79, 0x28,
    0x00, 0x37, 0x2e, 0xff, 0x9a, 0x28, 0x00, 0x11, 0xc2, 0x28, 0x00, 0x16, 0xcd, 0x28, 0x00, 0x9e,
    0xdd, 0xcc, 0x7f, 0x39, 0x01, 0x8d, 0x8c, 0x85, 0xf9, 0xa0, 0x00, 0x56, 0x18, 0x5a, 0xb8, 0x79,
    0x77, 0x50, 0x00, 0x14, 0x91, 0x78, 0x00, 0x11, 0xd5, 0x28, 0x00, 0x1d, 0x98, 0x78, 0x00, 0x1e,
    0xfd, 0xc8, 0x00, 0x0f, 0xa0, 0x00, 0x04, 0xc7, 0xf8, 0xce, 0x03, 0x37, 0xcc, 0x7f, 0x39, 0x3a,
    0x8d, 0x8c, 0x5f, 0x7f, 0x28, 0x00, 0x13, 0x2c, 0x28, 0x00, 0x19, 0x78, 0xc8, 0x00, 0x1b, 0x45,
    0x50, 0x00, 0x45, 0xc6, 0x2a, 0x94, 0xb4, 0x50, 0x00, 0x2e, 0x1a, 0x81, 0x18, 0x01, 0x1e, 0x88,
    0x78, 0x00, 0x1b, 0x90, 0x18, 0x01, 0x15, 0xba, 0x50, 0x00, 0x18, 0x79, 0x28, 0x00, 0x12, 0x90,
    0x78, 0x00, 0xc0, 0xfd, 0x8f, 0xce, 0x03, 0xa1, 0xcc, 0x7f, 0x39, 0x41, 0x8d, 0xa3, 0x6d,
};

static void test_r117(lz4x *x)
{
    for (size_t i = 0; i < sizeof K117 / sizeof *K117; ++i) {
        const kat117 *k = &K117[i];
        unsigned char *d = malloc(k->n + 1), *o = malloc(LZ4X_BOUND(k->blk)), *back = malloc(k->n + 1);
        pc_data(k->kind, d, k->n);
        CHECK(lz4x_r117_reset(x, 4u << 20) == 0);
        uint64_t h = 0xcbf29ce484222325ull;
        size_t tot = 0, made = 0;
        int dec_ok = 1;
        for (size_t at = 0; at < k->n; at += k->blk) {
            size_t b = k->n - at < k->blk ? k->n - at : k->blk;
            long c = lz4x_r117_block(x, d + at, b, o);
            if (c < 0) { CHECK(c >= 0); break; }
            tot += (size_t)c;
            h = (h ^ pc_hash(o, (size_t)c)) * 0x100000001b3ull;
            /* the linked block decodes with the stream before it as history */
            long r = lz4x_block_decode(o, (size_t)c, back + at, b, at);
            dec_ok &= r == (long)b;
            made += r > 0 ? (size_t)r : 0;
        }
        CHECK(tot == k->total);
        CHECK(h == k->hash);
        CHECK(dec_ok && made == k->n && memcmp(back, d, k->n) == 0);
        if (tot != k->total || h != k->hash) fprintf(stderr, "  r117 kind %d size %zu: %zu bytes\n", k->kind, k->n, tot);
        free(d); free(o); free(back);
    }
}

static void test_r131(lz4x *x)
{
    for (size_t i = 0; i < sizeof K131 / sizeof *K131; ++i) {
        const kat131 *k = &K131[i];
        unsigned char *d = malloc(k->n + 1), *back = malloc(k->n + 1);
        pc_data(k->kind, d, k->n);
        lz4x_fprefs p = { k->level, (unsigned)k->bsid, k->indep, k->ck, k->cs };
        size_t cap = lz4x_r131_frame_bound(k->n);
        unsigned char *o = malloc(cap);
        size_t r = lz4x_r131_frame(x, d, k->n, &p, o, cap);
        CHECK(r == k->len && pc_hash(o, r) == k->hash);
        if (r != k->len || pc_hash(o, r) != k->hash) fprintf(stderr, "  r131 kind %d size %zu level %d: %zu bytes\n", k->kind, k->n, k->level, r);
        CHECK(lz4x_frame_decode(o, r, back, k->n) == k->n && memcmp(back, d, k->n) == 0);
        CHECK(r == SIZE_MAX || lz4x_frame_decode(o, r - 1, back, k->n) == SIZE_MAX);   /* cut short */
        if (k->n) CHECK(lz4x_frame_decode(o, r, back, k->n - 1) == SIZE_MAX);          /* no room */
        free(d); free(o); free(back);
    }
    /* levels r131 makes with its fast compressor are not made here */
    lz4x_fprefs p = { 2, 7, 0, 0, 0 };
    unsigned char d[100], o[400];
    pc_data(1, d, 100);
    CHECK(lz4x_r131_frame(x, d, 100, &p, o, sizeof o) == SIZE_MAX);
}

static void test_v194(lz4x *x)
{
    for (size_t i = 0; i < sizeof K194 / sizeof *K194; ++i) {
        const kat194 *k = &K194[i];
        unsigned char *d = malloc(k->n + 1), *o = malloc(LZ4X_BOUND(k->n)), *back = malloc(k->n + 1);
        pc_data(k->kind, d, k->n);
        long r = lz4x_v194(x, d, k->n, k->level, o, LZ4X_BOUND(k->n));
        CHECK(r == k->len && pc_hash(o, (size_t)r) == k->hash);
        if (r != k->len || pc_hash(o, (size_t)r) != k->hash) fprintf(stderr, "  1.9.4 kind %d size %zu level %d: %ld bytes\n", k->kind, k->n, k->level, r);
        CHECK(lz4x_block_decode(o, (size_t)r, back, k->n, 0) == (long)k->n && memcmp(back, d, k->n) == 0);
        free(d); free(o); free(back);
    }
    unsigned char d[100], o[200];
    pc_data(1, d, 100);
    CHECK(lz4x_v194(x, d, 100, 9, o, sizeof o) < 0);   /* the hash-chain levels are not made here */
    CHECK(lz4x_v194(x, d, 100, 12, o, 100) < 0);       /* less room than the bound */
}

static void test_foreign(void)
{
    unsigned char d[600], back[600];
    pc_data(1, d, 300);
    CHECK(lz4x_frame_decode(FRAME_R131, sizeof FRAME_R131, back, sizeof back) == 300 && memcmp(back, d, 300) == 0);
    pc_data(3, d, 500);
    CHECK(lz4x_block_decode(BLOCK_V194, sizeof BLOCK_V194, back, sizeof back, 0) == 500 && memcmp(back, d, 500) == 0);
    /* damaged frames: the header check, the content checksum, a block past the end */
    unsigned char f[sizeof FRAME_R131];
    memcpy(f, FRAME_R131, sizeof f);
    f[4] ^= 0x10;   /* block checksums: refused */
    CHECK(lz4x_frame_decode(f, sizeof f, back, sizeof back) == SIZE_MAX);
    memcpy(f, FRAME_R131, sizeof f);
    f[sizeof f - 1] ^= 1;   /* the content checksum */
    CHECK(lz4x_frame_decode(f, sizeof f, back, sizeof back) == SIZE_MAX);
    memcpy(f, FRAME_R131, sizeof f);
    f[14] ^= 1;   /* the header check byte */
    CHECK(lz4x_frame_decode(f, sizeof f, back, sizeof back) == SIZE_MAX);
    /* blocks: an offset of 0, one before the start, a block ending in a match, a literal run past the end */
    static const unsigned char off0[] = { 0x10, 'a', 0x00, 0x00, 0x00 };
    static const unsigned char before[] = { 0x10, 'a', 0x02, 0x00, 0x00 };
    static const unsigned char endmatch[] = { 0x10, 'a', 0x01, 0x00 };
    static const unsigned char litpast[] = { 0x50, 'a', 'b' };
    static const unsigned char good[] = { 0x10, 'a', 0x01, 0x00, 0x10, 'b' };
    CHECK(lz4x_block_decode(off0, sizeof off0, back, 100, 0) < 0);
    CHECK(lz4x_block_decode(before, sizeof before, back, 100, 0) < 0);
    CHECK(lz4x_block_decode(before, sizeof before, back + 10, 100, 1) == 5);   /* one byte of history makes it good */
    CHECK(lz4x_block_decode(endmatch, sizeof endmatch, back, 100, 0) < 0);
    CHECK(lz4x_block_decode(litpast, sizeof litpast, back, 100, 0) < 0);
    CHECK(lz4x_block_decode(good, sizeof good, back, 100, 0) == 6 && memcmp(back, "aaaaab", 6) == 0);
    CHECK(lz4x_block_decode(good, sizeof good, back, 5, 0) < 0);
    /* a skippable frame decodes to nothing */
    static const unsigned char skip[] = { 0x53, 0x2A, 0x4D, 0x18, 2, 0, 0, 0, 9, 9 };
    CHECK(lz4x_frame_decode(skip, sizeof skip, back, 10) == 0);
    CHECK(lz4x_frame_decode(skip, sizeof skip - 1, back, 10) == SIZE_MAX);
    /* XXH32's published answers */
    CHECK(lz4x_xxh32("", 0, 0) == 0x02CC5D05u);
    CHECK(lz4x_xxh32("abc", 3, 0) == 0x32D153FFu);
}

int main(void)
{
    (void)ptest_reader; (void)ptest_writer; (void)ptest_slurp;
    lz4x *x = lz4x_new();
    test_foreign();
    test_v194(x);
    test_r131(x);
    test_r117(x);
    lz4x_free(x);
    return PTEST_DONE();
}
