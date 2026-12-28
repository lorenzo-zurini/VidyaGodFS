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
    src/deflatelayer.cpp
    src/coding.cpp
    src/codingtext.cpp
    src/viewmode.cpp
    src/treelayer.cpp
    src/lz4family.cpp
    src/zfamily.cpp
    src/zipscan.cpp
    src/cidstore.cpp
    src/delta3.cpp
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
target_include_directories(vgfs_plugins PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/plugins PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(vgfs_plugins PRIVATE -O2 -Wall -Wextra -Wshadow -Wvla $<$<BOOL:${VGFS_WERROR}>:-Werror>)
# zlib backs the zlib family (src/plugins/zfamily.c: deflate streams zlib makes again). It is portable C; the Windows build
# bundles it. The family was checked with zlib 1.4 (zfamily.h: VGZ_ZLIB_CHECKED), and a record refuses a zlib that does
# not give its known-answer check. The LZMA family is ours (src/plugins/lzmadec.c, lzmaenc.c: LZMA, LZMA2 and xz decoders,
# and the LZMA SDK 9.20's and liblzma 5.4.5's encoders' decisions, adapted): INNO, UNITYFS, XZ and the coding algebra use it.
# LZ4 (lz4x.c: lz4 r117, r131 and 1.9.4's decisions), PKWARE's DCL implode (dcl.c), Storm's Huffman coder (mpqhuff.c) and
# bzip2 (bz2x*.c: bzip2 1.0.8's decoder and 1.0.x's compressor) are plugin sources like any other, adapted from lz4
# (BSD-2), StormLib (MIT) and bzip2 (BSD-style).
find_package(ZLIB REQUIRED)
target_link_libraries(vgfs_plugins PUBLIC vgfs_lzxmakecab ZLIB::ZLIB)
if(UNIX)
    target_link_libraries(vgfs_plugins PUBLIC m)   # (flacx: fma, lround, frexp)
endif()
# ZSTD and ZSTDDICT make Tears of the Kingdom's frames again with level-19 encoders adapted from zstd 1.4.5, 1.3.7 and 1.5.7
# (src/plugins/zstd145/zs145.c and the others: one file each, BSD, their notice kept): compiled as libzstd is, without
# the plugins' warnings
set_source_files_properties(src/plugins/zstd145/zs145.c src/plugins/zstd137/zs137.c src/plugins/zstd157/zs157.c src/plugins/zstd152/zs152.c src/plugins/zstd150/zs150.c src/plugins/zstd148/zs148.c src/plugins/zstd155/zs155.c PROPERTIES COMPILE_OPTIONS "-w")
# FLAC (flacx*.c: frames decoded, and libFLAC 1.5.0's encoder decisions for the FLAC family, adapted from libFLAC (BSD)
# and Arm's optimized-routines (MIT)): its float sums are the reference build's only when no multiply and add are fused
# behind its back (it writes the fused ones as fma()): never contract, never fast-math, at any optimisation level
set_source_files_properties(src/plugins/flacxenc.c src/plugins/flacxdec.c src/plugins/flacxmath.c PROPERTIES COMPILE_OPTIONS "-ffp-contract=off;-fno-fast-math")
if(VGFS_SANITIZE)
    target_compile_options(vgfs_plugins PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(vgfs_plugins PUBLIC -fsanitize=address,undefined)
endif()

# gen 9's .vgdelta applier (and the memory limits it keeps) with VGDELTA 1, the plugin that keeps an opaque delta as a
# coded line (src/vgdeltaplugin.cpp): C++ over libzstd, host code the plugin registry (vgplugins.c) names, so the plugins
# link it; vgfs_core gets it through them.
add_library(vgfs_vgdelta STATIC src/vgdelta.cpp src/memlimit.cpp src/vgdeltaplugin.cpp)
set_target_properties(vgfs_vgdelta PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF POSITION_INDEPENDENT_CODE ON)
target_include_directories(vgfs_vgdelta PUBLIC src)
target_compile_options(vgfs_vgdelta PRIVATE ${VGFS_WARNINGS} $<$<BOOL:${VGFS_WERROR}>:-Werror>)
target_link_libraries(vgfs_plugins PUBLIC vgfs_vgdelta)
if(VGFS_SANITIZE)
    target_compile_options(vgfs_vgdelta PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

add_library(vgfs_core STATIC ${VGFS_CORE_SRC})
target_link_libraries(vgfs_core PUBLIC vgfs_lzxmakecab vgfs_plugins)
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

# plugprobe (arc-identify, 12-21): what the format plugins make of files and folders, every member at every depth
# (tools/plugprobe.c: the plugin that took each item, or none, its first bytes and hints that it is a container)
if(NOT WIN32)
    add_executable(plugprobe tools/plugprobe.c)
    set_target_properties(plugprobe PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_link_libraries(plugprobe PRIVATE vgfs_plugins m)
    # recprobe (arc-recmem, 12-23): plugprobe with --recmem, over an allocator that counts (tools/recmem_alloc.c), to
    # measure each plugin's recognise: its peak heap, the bytes it reads, its time
    add_executable(recprobe tools/plugprobe.c tools/recmem_alloc.c)
    set_target_properties(recprobe PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    target_compile_definitions(recprobe PRIVATE RECMEM)
    target_link_libraries(recprobe PRIVATE vgfs_plugins m)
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
    target_link_libraries(vgfs_vgdelta PUBLIC PkgConfig::LIBZSTD)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(FUSE3  REQUIRED IMPORTED_TARGET fuse3)
    pkg_check_modules(LIBZIP REQUIRED IMPORTED_TARGET libzip)
    pkg_check_modules(LIBZSTD REQUIRED IMPORTED_TARGET libzstd)
    # FUSE_USE_VERSION=31: only the FUSE 3.0/3.1 ops are used, so this builds against any libfuse 3.x.
    target_compile_definitions(vidyagodfs PRIVATE FUSE_USE_VERSION=31 _FILE_OFFSET_BITS=64)
    target_link_libraries(vidyagodfs PRIVATE PkgConfig::FUSE3)
    target_link_libraries(vgfs_core  PUBLIC PkgConfig::LIBZIP PkgConfig::LIBZSTD)
    target_link_libraries(vgfs_vgdelta PUBLIC PkgConfig::LIBZSTD)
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
        if(N STREQUAL "zstd" OR N STREQUAL "vgdelta" OR N STREQUAL "fr3" OR N STREQUAL "dwarfs")   # zstd: test frames of other settings (and a dictionary); vgdelta: .vgdelta files written by hand; fr3, dwarfs (arc-wrappers): OpenGOAL-style level-1 frames, DwarFS sections
            target_link_libraries(vgfs_ptest_${N} PRIVATE PkgConfig::LIBZSTD)
        endif()
        if(N STREQUAL "lz4f")   # (arc-wrappers) it makes .lz4 frames with the system's liblz4
            pkg_check_modules(TEST_LZ4 REQUIRED IMPORTED_TARGET liblz4)
            target_link_libraries(vgfs_ptest_${N} PRIVATE PkgConfig::TEST_LZ4)
        endif()
        if(N STREQUAL "xz")   # it makes .xz files with the system's liblzma
            target_link_libraries(vgfs_ptest_${N} PRIVATE PkgConfig::TEST_LZMA)
        endif()
        if(N STREQUAL "bcj")   # (stage2-refusals) it checks the branch converters against the system's liblzma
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
