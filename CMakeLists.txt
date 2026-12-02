cmake_minimum_required(VERSION 3.16)
project(vidyagodfs LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Hard floor: src/overlay.h uses std::atomic<std::shared_ptr<>>, whose libstdc++ specialization landed in gcc-12.
# On gcc-11 it degrades to a cryptic "std::atomic requires a trivially copyable type" static_assert deep in
# <atomic>; fail early with the real reason. Lives here (beside the code) so both a standalone FS build AND the
# parent's add_subdirectory(VidyaGodFS) are covered. (This is a g++ project; clang would also need libstdc++ >= 13.)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 12)
    message(FATAL_ERROR "VidyaGodFS needs g++ >= 12 (std::atomic<std::shared_ptr>); found ${CMAKE_CXX_COMPILER_VERSION}.")
endif()

# ---- Build hardening ----
# Warnings mirror the parent's set; -Werror and sanitizers are opt-in and, when built as a subdirectory,
# are driven by the parent (which forwards VIDYAGOD_WERROR/VIDYAGOD_SANITIZE into VGFS_WERROR/VGFS_SANITIZE).
option(VGFS_WERROR      "Treat C++ warnings as errors" OFF)
option(VGFS_SANITIZE    "Build with AddressSanitizer + UndefinedBehaviorSanitizer" OFF)
option(VGFS_BUILD_TESTS "Build the vgfs_tests unit suite" ON)
# array-bounds/stringop-overflow/maybe-uninitialized are warnings, not errors — newer GCC false-positives via
# shared_ptr inplace control blocks + nlohmann + std::function/<regex> in system headers, several appearing only
# under sanitizer codegen (mirrors the parent's VG_WARNINGS rationale). These are the speculative -Wmaybe-* family;
# the reliable -Wuninitialized stays an error. Caveat (see parent): ASan/UBSan do NOT catch uninitialized reads
# at runtime (that is MemorySanitizer, clang-only), so path-dependent uninit reads have no hard gate here.
set(VGFS_WARNINGS -Wall -Wextra -Wshadow=local -Wnon-virtual-dtor
    -Wno-error=array-bounds -Wno-error=stringop-overflow -Wno-error=maybe-uninitialized)

# vidyagodfs links libzip + libzstd + a mount backend (FUSE on Linux, WinFsp on Windows); the merged-tree
# spec is parsed with nlohmann_json. libzstd backs the .vgdelta binary-delta layers (random-access,
# per-block-compressed reconstruction).
find_package(nlohmann_json REQUIRED)

# --- backend-neutral core (no FUSE / WinFsp): host I/O goes through the HostIO shim, the ops through
# VfsOps, the mount lifecycle through MountSession. Everything here is unit-testable WITHOUT mounting —
# a test builds a Spec + VfsState::Init and drives Resolve/CollectChildren/VfsOps directly. main.cpp
# (arg parse + backend handoff) is deliberately NOT part of the core so tests can link it. ---
set(VGFS_CORE_SRC
    src/layerspec.cpp
    src/treeplan.cpp
    src/ziplayer.cpp
    src/overlay.cpp
    src/vfsops.cpp
    src/vgdelta.cpp
    src/memlimit.cpp
    src/deflatelayer.cpp
    src/coding.cpp
    src/codingtext.cpp
    src/viewmode.cpp
    src/treelayer.cpp
    src/lz4family.cpp
    src/zfamily.cpp
    src/zipscan.cpp
    src/cidstore.cpp
    src/pluginsource.cpp
)
if(WIN32)
    list(APPEND VGFS_CORE_SRC src/hostio_win.cpp)
else()
    list(APPEND VGFS_CORE_SRC src/hostio_posix.cpp)
endif()

# The LZX encoder family (lzxmakecab.c: MAKECAB 1.00's compressor, reimplemented), C, linked into vgfs_core
add_library(vgfs_lzxmakecab STATIC src/lzxmakecab.c)
set_target_properties(vgfs_lzxmakecab PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_lzxmakecab PRIVATE -O2 -Wall -Wextra $<$<BOOL:${VGFS_WERROR}>:-Werror>)

# The format plugins (src/plugins: MetaPackageFormat 26.4, generation 10): plain C11 behind the C ABI of vgplugin.h, one
# file (or folder of files) per format, built into the application. Every .c under src/plugins is one.
file(GLOB_RECURSE VGFS_PLUGIN_SRC CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins/*.c)
add_library(vgfs_plugins STATIC ${VGFS_PLUGIN_SRC})
set_target_properties(vgfs_plugins PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
target_include_directories(vgfs_plugins PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src
                           ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lzma920 ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lz4r131)
target_compile_options(vgfs_plugins PRIVATE -O2 -Wall -Wextra -Wshadow -Wvla $<$<BOOL:${VGFS_WERROR}>:-Werror>)
# zlib backs the zlib family (src/plugins/zfamily.c: deflate streams zlib makes again). It is portable C; the Windows build
# bundles it. The family was checked with zlib 1.4 (zfamily.h: VGZ_ZLIB_CHECKED), and a record refuses a zlib that does
# not give its known-answer check. INNO reads LZMA2 chunks with the LZMA SDK 9.20's decoder and makes them again with
# its encoder (vgfs_lzma920).
find_package(ZLIB REQUIRED)
# BSA makes Skyrim SE's LZ4 frames again with lz4 r131 (third_party/lz4r131: unchanged, BSD-2), its symbols renamed
# (lz4r131_names.h) so that it links beside the system's liblz4; its headers are the plugins' alone (PRIVATE), never
# in the way of the system's lz4.h
add_library(vgfs_lz4r131 STATIC third_party/lz4r131/vg_lz4.c third_party/lz4r131/vg_lz4hc.c third_party/lz4r131/vg_lz4frame.c
            third_party/lz4r131/vg_xxhash.c)
set_target_properties(vgfs_lz4r131 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_lz4r131 PRIVATE -O2 -w)
# The Unity plugin makes UnityFS bundles' LZ4HC blocks again with lz4 1.9.4 (third_party/lz4v194: unchanged, BSD-2) at
# level 12, its symbols renamed (lz4v194_names.h) like lz4 r131's; the plugin includes its headers by their folder
# ("lz4v194/lz4hc.h"), so they never stand in for r131's or the system's
add_library(vgfs_lz4v194 STATIC third_party/lz4v194/vg_lz4.c third_party/lz4v194/vg_lz4hc.c)
set_target_properties(vgfs_lz4v194 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_lz4v194 PRIVATE -O2 -w)
# BZIP2 makes bzip2 streams again with bzip2 1.0.8 (third_party/bzip2108: unchanged, BSD-style), its symbols renamed
# (bz108_names.h) so that it links beside the system's libbz2, built without its file functions (BZ_NO_STDIO)
add_library(vgfs_bz108 STATIC third_party/bzip2108/vg_blocksort.c third_party/bzip2108/vg_huffman.c third_party/bzip2108/vg_crctable.c
            third_party/bzip2108/vg_randtable.c third_party/bzip2108/vg_compress.c third_party/bzip2108/vg_decompress.c
            third_party/bzip2108/vg_bzlib.c third_party/bzip2108/vg_error.c)
set_target_properties(vgfs_bz108 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_bz108 PRIVATE -O2 -w)
# XZ makes .xz blocks' LZMA2 data again with liblzma 5.4.5 (third_party/xz545: the raw LZMA2 encoder and decoder,
# unchanged, public domain), its symbols renamed (xz545_names.h) so that it links beside the system's liblzma
set(VGFS_XZ545 common filter_common filter_encoder filter_decoder easy_preset vli_size vli_encoder vli_decoder lz_encoder
    lz_encoder_mf lz_decoder lzma_encoder lzma_encoder_optimum_fast lzma_encoder_optimum_normal lzma_encoder_presets lzma2_encoder
    lzma_decoder lzma2_decoder fastpos_table price_table crc32_table crc32_fast)
list(TRANSFORM VGFS_XZ545 PREPEND third_party/xz545/vg_)
list(TRANSFORM VGFS_XZ545 APPEND .c)
add_library(vgfs_xz545 STATIC ${VGFS_XZ545})
set_target_properties(vgfs_xz545 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(vgfs_xz545 PRIVATE HAVE_CONFIG_H)
target_include_directories(vgfs_xz545 PRIVATE third_party/xz545 third_party/xz545/api third_party/xz545/common third_party/xz545/check
                           third_party/xz545/lz third_party/xz545/lzma third_party/xz545/rangecoder third_party/xz545/tuklib
                           third_party/xz545/simple third_party/xz545/delta)
target_compile_options(vgfs_xz545 PRIVATE -O2 -w)
target_include_directories(vgfs_plugins PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_link_libraries(vgfs_plugins PUBLIC vgfs_lzxmakecab vgfs_lzma920 vgfs_lz4r131 vgfs_lz4v194 vgfs_bz108 vgfs_xz545 ZLIB::ZLIB)
# The VFS4A plugin makes Metro: Last Light Redux's linked LZ4 blocks again with lz4 r117's streaming compressor
# (third_party/lz4r117: unchanged, BSD-2), its symbols renamed (lz4r117_names.h) like the others'
add_library(vgfs_lz4r117 STATIC third_party/lz4r117/vg_lz4.c)
set_target_properties(vgfs_lz4r117 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_lz4r117 PRIVATE -O2 -w)
target_link_libraries(vgfs_plugins PUBLIC vgfs_lz4r117)
# ZSTD and ZSTDDICT make Tears of the Kingdom's frames again with level-19 encoders adapted from zstd 1.4.5, 1.3.7 and 1.5.7
# (src/plugins/zstd145/zs145.c and the others: one file each, BSD, their notice kept): compiled as libzstd is, without
# the plugins' warnings
set_source_files_properties(src/plugins/zstd145/zs145.c src/plugins/zstd137/zs137.c src/plugins/zstd157/zs157.c PROPERTIES COMPILE_OPTIONS "-w")
# ARXPAK and MPQ make PKWARE-imploded data again with StormLib's pklib (third_party/pklib: unchanged, MIT), its symbols
# renamed (pklib_names.h)
add_library(vgfs_pklib STATIC third_party/pklib/vg_implode.c third_party/pklib/vg_explode.c)
set_target_properties(vgfs_pklib PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_pklib PRIVATE -O2 -w)
target_link_libraries(vgfs_plugins PUBLIC vgfs_pklib)
# MPQ makes the Huffman layer of Warcraft III's sound sectors again with StormLib's coder (third_party/stormhuff: huff.cpp
# unchanged, MIT; vg_huff.cpp renames its classes and gives C calls)
add_library(vgfs_stormhuff STATIC third_party/stormhuff/vg_huff.cpp)
set_target_properties(vgfs_stormhuff PROPERTIES CXX_STANDARD 11 POSITION_INDEPENDENT_CODE ON)
target_compile_options(vgfs_stormhuff PRIVATE -O2 -w)
target_link_libraries(vgfs_plugins PUBLIC vgfs_stormhuff)
if(VGFS_SANITIZE)
    target_compile_options(vgfs_plugins PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(vgfs_plugins PUBLIC -fsanitize=address,undefined)
endif()

add_library(vgfs_core STATIC ${VGFS_CORE_SRC})
target_link_libraries(vgfs_core PUBLIC vgfs_lzxmakecab vgfs_plugins)
# The LZMA encoder family (third_party/lzma920: the LZMA SDK 9.20's encoder and decoder, public domain, unchanged;
# lzma2step.c drives its LZMA2 encoder one sub-block at a time), C, single-threaded, linked into vgfs_core
# (LzmaEnc.c is built without _7ZIP_ST so that it can run the SDK's match finder of two threads, which seqmt/ runs on
# one thread: that is what 7-Zip and Inno Setup made their LZMA2 with; with one match finder thread it is unchanged)
add_library(vgfs_lzma920 STATIC third_party/lzma920/lzma2step.c third_party/lzma920/LzmaEnc.c third_party/lzma920/LzFind.c
            third_party/lzma920/LzmaDec.c third_party/lzma920/Lzma2Dec.c third_party/lzma920/seqmt/lzfindmt_seq.c)
set_target_properties(vgfs_lzma920 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
set_source_files_properties(third_party/lzma920/lzma2step.c third_party/lzma920/LzFind.c third_party/lzma920/LzmaDec.c
                            third_party/lzma920/Lzma2Dec.c PROPERTIES COMPILE_DEFINITIONS _7ZIP_ST)
target_include_directories(vgfs_lzma920 PUBLIC third_party/lzma920 PRIVATE third_party/lzma920/seqmt)
target_compile_options(vgfs_lzma920 PRIVATE -O2 -w)
target_link_libraries(vgfs_core PUBLIC vgfs_lzma920)
# The FLAC family (ISA 10): libFLAC 1.5.0's encoder, vendored (BSD, COPYING.Xiph), built as the reference build is (below)
# with its own libm (flacmath.h): its frames are the reference build's, on a machine with AVX2 and FMA (the paths it then
# takes), checked by a pinned self-test stream per process (flacstep.c includes stream_encoder.c: one frame at a time)
file(GLOB VGFS_LIBFLAC_SRC third_party/libflac150/src/*.c)
list(FILTER VGFS_LIBFLAC_SRC EXCLUDE REGEX "stream_encoder\\.c$")
# its libm (flacmath.h): optimized-routines' cosf/log/exp built as glibc's FMA variants, the bits the library's FLACs carry
add_library(vgfs_flacmath STATIC third_party/libflac150/math/cosf.c third_party/libflac150/math/sincosf_data.c third_party/libflac150/math/log.c
            third_party/libflac150/math/log_data.c third_party/libflac150/math/exp.c third_party/libflac150/math/exp_data.c
            third_party/libflac150/math/math_err.c third_party/libflac150/math/math_errf.c)
set_target_properties(vgfs_flacmath PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_include_directories(vgfs_flacmath PRIVATE third_party/libflac150/math)
target_compile_options(vgfs_flacmath PRIVATE -O2 -w -ffp-contract=fast -fno-builtin)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i.86")
  target_compile_options(vgfs_flacmath PRIVATE -mfma)   # (elsewhere flacstep makes no frame: no build there is checked yet)
endif()
add_library(vgfs_libflac150 STATIC ${VGFS_LIBFLAC_SRC} third_party/libflac150/flacstep.c)
set_target_properties(vgfs_libflac150 PROPERTIES C_STANDARD 99 POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(vgfs_libflac150 PRIVATE HAVE_CONFIG_H FLAC__NO_DLL)
target_include_directories(vgfs_libflac150 PRIVATE third_party/libflac150 third_party/libflac150/include third_party/libflac150/src/include third_party/libflac150/src)
target_include_directories(vgfs_libflac150 PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party/libflac150/public>)
# (built as the reference libFLAC is, Arch's flac 1.5.0: -O2 -march=x86-64 -mtune=generic, libFLAC's own associative math
#  (src/libFLAC/CMakeLists.txt), its x86 intrinsics chosen at run time: the library's FLACs carry the float sums in the
#  order these give. Measured: plain C at -ffp-contract=off differed in NetMech Track04 frame 63, plain C at -O3 in
#  Mercenaries Track17 frame 85; this build makes both, and every other, identical)
target_compile_options(vgfs_libflac150 PRIVATE -O2 -march=x86-64 -mtune=generic -w -fassociative-math -fno-signed-zeros -fno-trapping-math -freciprocal-math -include ${CMAKE_CURRENT_SOURCE_DIR}/third_party/libflac150/flacmath.h)
target_link_libraries(vgfs_libflac150 PRIVATE vgfs_flacmath m)
target_link_libraries(vgfs_core PUBLIC vgfs_libflac150)
set_target_properties(vgfs_core PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF POSITION_INDEPENDENT_CODE ON)
target_include_directories(vgfs_core PUBLIC src)
target_link_libraries(vgfs_core PUBLIC nlohmann_json::nlohmann_json)
target_compile_options(vgfs_core PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)
if(VGFS_SANITIZE)
    target_compile_options(vgfs_lzxmakecab PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_compile_options(vgfs_core PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(vgfs_core PUBLIC -fsanitize=address,undefined)
endif()
if(NOT WIN32)
    target_compile_definitions(vgfs_core PRIVATE _FILE_OFFSET_BITS=64)
endif()

# --- platform-selected mount backend: op adapter + mount lifecycle ---
if(WIN32)
    set(VGFS_BACKEND src/winfsp_backend.cpp src/mountsession_win.cpp)
else()
    set(VGFS_BACKEND src/fuseops.cpp src/mountsession_fuse.cpp)
endif()

# Test fixtures: descriptions built by code (the engine carries none; packages carry theirs as node text)
add_library(vgfs_descbuilders STATIC test/descbuilders.cpp)
target_include_directories(vgfs_descbuilders PUBLIC test src)
target_link_libraries(vgfs_descbuilders PUBLIC vgfs_core)

add_executable(vidyagodfs src/main.cpp ${VGFS_BACKEND})
set_target_properties(vidyagodfs PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
target_link_libraries(vidyagodfs PRIVATE vgfs_core)
target_compile_options(vidyagodfs PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)

# vgcode: the coding algebra from the command line (mint, verify, rebuild coded streams)
if(NOT WIN32)
    add_executable(vgcode tools/vgcode.cpp)
    set_target_properties(vgcode PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
    target_link_libraries(vgcode PRIVATE vgfs_core)
    target_compile_options(vgcode PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)
endif()

if(WIN32)
    # WinFsp's FUSE-compatibility layer (<fuse3/fuse.h>): header-only glue whose static inlines
    # load winfsp-x64.dll at runtime, so we only need its include dir — no import lib for the FUSE API.
    set(WINFSP_ROOT "C:/Program Files (x86)/WinFsp" CACHE PATH "WinFsp SDK install root")
    if(NOT EXISTS "${WINFSP_ROOT}/inc/fuse3/fuse.h")
        message(FATAL_ERROR "WinFsp SDK not found at ${WINFSP_ROOT} (need inc/fuse3/fuse.h). Set -DWINFSP_ROOT=…")
    endif()
    target_include_directories(vidyagodfs PRIVATE "${WINFSP_ROOT}/inc")
    target_link_libraries(vidyagodfs PRIVATE "${WINFSP_ROOT}/bin/winfsp-x64.dll")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBZIP  REQUIRED IMPORTED_TARGET libzip)
    pkg_check_modules(LIBZSTD REQUIRED IMPORTED_TARGET libzstd)
    target_link_libraries(vgfs_core  PUBLIC PkgConfig::LIBZIP PkgConfig::LIBZSTD)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(FUSE3  REQUIRED IMPORTED_TARGET fuse3)
    pkg_check_modules(LIBZIP REQUIRED IMPORTED_TARGET libzip)
    pkg_check_modules(LIBZSTD REQUIRED IMPORTED_TARGET libzstd)
    # FUSE_USE_VERSION=31: only the FUSE 3.0/3.1 ops are used, so this builds against any libfuse 3.x.
    target_compile_definitions(vidyagodfs PRIVATE FUSE_USE_VERSION=31 _FILE_OFFSET_BITS=64)
    target_link_libraries(vidyagodfs PRIVATE PkgConfig::FUSE3)
    target_link_libraries(vgfs_core  PUBLIC PkgConfig::LIBZIP PkgConfig::LIBZSTD)
endif()

# ---- unit tests (unmounted: real temp-dir fixtures + in-test zips, drive VfsState/Resolve/VfsOps) ----
if(VGFS_BUILD_TESTS AND NOT WIN32)
    enable_testing()
    add_executable(vgfs_tests test/vgfs_tests.cpp)
    target_link_libraries(vgfs_tests PRIVATE vgfs_descbuilders)
    target_compile_definitions(vgfs_tests PRIVATE VGFS_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/test/data")
    set_target_properties(vgfs_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
    find_package(ZLIB REQUIRED)   # the tests make real deflate streams to rebuild (the plugins link it too: the zlib family)
    # liblzma and liblz4 are the tests' reference encoders for the coding algebra (the core needs neither)
    pkg_check_modules(TEST_LZMA REQUIRED IMPORTED_TARGET liblzma)
    pkg_check_modules(TEST_LZ4 REQUIRED IMPORTED_TARGET liblz4)
    target_link_libraries(vgfs_tests PRIVATE vgfs_core PkgConfig::LIBZIP PkgConfig::LIBZSTD ZLIB::ZLIB PkgConfig::TEST_LZMA PkgConfig::TEST_LZ4)
    target_compile_options(vgfs_tests PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)
    if(VGFS_SANITIZE)
        target_compile_options(vgfs_tests PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(vgfs_tests PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME vgfs_tests COMMAND vgfs_tests)

    # ---- mounted: the real vidyagodfs binary on a real FUSE mount (the --watch-pid lifecycle) ----
    add_executable(vgfs_mount_tests test/vgfs_mount_tests.cpp)
    set_target_properties(vgfs_mount_tests PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF)
    target_compile_options(vgfs_mount_tests PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)
    add_dependencies(vgfs_mount_tests vidyagodfs)
    add_test(NAME vgfs_mount_tests COMMAND vgfs_mount_tests $<TARGET_FILE:vidyagodfs>)
    set_tests_properties(vgfs_mount_tests PROPERTIES SKIP_RETURN_CODE 77)
endif()

# Each plugin's own tests (test/plugins/test_<name>.c, C, with test/plugins/ptest.h): one executable each, so plugins are
# built and tested apart. Run: vgfs_ptest_<name> (exit 0: every check passed).
if(VGFS_BUILD_TESTS)
    file(GLOB VGFS_PLUGIN_TESTS CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/test/plugins/test_*.c)
    foreach(T ${VGFS_PLUGIN_TESTS})
        get_filename_component(N ${T} NAME_WE)
        string(REPLACE "test_" "" N ${N})
        add_executable(vgfs_ptest_${N} ${T})
        set_target_properties(vgfs_ptest_${N} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
        target_include_directories(vgfs_ptest_${N} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/test/plugins)
        if(N STREQUAL "bsa")   # it makes LZ4 frames with the plugins' own lz4 r131
            target_include_directories(vgfs_ptest_${N} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lz4r131)
        endif()
        if(N STREQUAL "vfs4a" OR N STREQUAL "arxpak" OR N STREQUAL "mpq")   # lz4 r117 ("lz4r117/lz4.h"), pklib ("pklib/pklib.h")
            target_include_directories(vgfs_ptest_${N} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
        endif()
        if(N STREQUAL "unity" OR N STREQUAL "bzip2")   # LZ4HC blocks with the plugins' own lz4 1.9.4 ("lz4v194/lz4hc.h"),
            # bzip2 streams with their own bzip2 1.0.8 ("bzip2108/bzlib.h")
            target_include_directories(vgfs_ptest_${N} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
        endif()
        if(N STREQUAL "zstd")   # it makes test frames of other settings (and trains a dictionary) with the system's libzstd
            target_link_libraries(vgfs_ptest_${N} PRIVATE PkgConfig::LIBZSTD)
        endif()
        if(N STREQUAL "xz")   # it makes .xz files with the system's liblzma
            target_link_libraries(vgfs_ptest_${N} PRIVATE PkgConfig::TEST_LZMA)
        endif()
        target_compile_definitions(vgfs_ptest_${N} PRIVATE VGFS_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/test/data")
        target_compile_options(vgfs_ptest_${N} PRIVATE -O1 -g -Wall -Wextra)
        if(VGFS_SANITIZE)
            target_compile_options(vgfs_ptest_${N} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        endif()
        target_link_libraries(vgfs_ptest_${N} PRIVATE vgfs_plugins)
    endforeach()
endif()
