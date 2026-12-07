#!/usr/bin/env bash
#
# mayhem/build.sh — build zsign's fuzz targets and the oracle build.
#
# Runs in the commit image as `mayhem` in /mayhem. Outputs (all under mayhem/out/, gitignored):
#   mayhem/out/fuzz/bin/zsign        upstream's zsign CLI, ASan+UBSan+SanCov (file-input targets)
#   mayhem/out/fuzz/bin/zsign_copyin  the same, run on a private copy of its input (Mach-O targets)
#   mayhem/out/fuzz_plist            libFuzzer harness over the vendored jvalue plist/JSON reader
#   mayhem/out/fuzz_plist-standalone run-once reproducer for fuzz_plist
#   mayhem/out/test/bin/zsign        upstream's zsign CLI with its NORMAL flags (test.sh oracle)
# Both zsign builds use upstream's own build/linux/Makefile, with object/bin dirs redirected so they
# never collide with each other or with upstream's default .build/ and bin/.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# UBSan `alignment` is relaxed (only that check; ASan and the rest of UBSan stay halting): zsign
# parses Mach-O load commands and code-signature blobs by casting byte offsets to uint32_t*/struct
# pointers, and real signatures put slots at odd offsets (e.g. CSSLOT_REQUIREMENTS at 453 in
# test/dylib/bin/demo1.dylib), so the check fires on every genuine signed binary
# (signing.cpp SlotParseGeneralHeader) and the info/check targets could not run a single input.
# Appended only when sanitizers are on, so an empty SANITIZER_FLAGS still builds with none.
[ -z "$SANITIZER_FLAGS" ] || SANITIZER_FLAGS="$SANITIZER_FLAGS -fno-sanitize=alignment"

# SanCov on the project itself, unconditionally (also when SANITIZER_FLAGS is empty), so the
# file-input targets record coverage in Mayhem.
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS"
VERSION_DEF="-DZSIGN_VERSION=0.0.0-mayhem"

# LeakSanitizer off at build time (SPEC §6.2 item 15).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"

# 1) Sanitized zsign (upstream Makefile). Its zlib/minizip rules ignore CFLAGS, so the flags ride in CC.
make -C build/linux -j"$MAYHEM_JOBS" \
  CXX="$CXX" CC="$CC $FUZZ_FLAGS" \
  CXXFLAGS="-std=c++11 -O1 -Wno-unused-result -MMD -MP $VERSION_DEF $FUZZ_FLAGS" \
  LIBS="$(pkg-config --libs openssl) $SANITIZER_FLAGS $DEBUG_FLAGS $OUT/lsan_off.o" \
  OBJDIR="$OUT/fuzz/obj" BINDIR="$OUT/fuzz/bin"

# 1b) zsign_copyin: the same sanitized objects, with zsign.cpp's main renamed and a wrapper main that
#     runs it on a private copy of the input (mayhem/zsign_copyin_main.cc explains why).
$CXX -std=c++11 -O1 -Wno-unused-result $VERSION_DEF $FUZZ_FLAGS \
  -I"$SRC/src" -I"$SRC/src/common" -I"$SRC/src/third-party/zlib" $(pkg-config --cflags openssl) \
  -Dmain=zsign_original_main -c "$SRC/src/zsign.cpp" -o "$OUT/zsign_renamed_main.o"
$CXX -std=c++11 $FUZZ_FLAGS -c "$SRC/mayhem/zsign_copyin_main.cc" -o "$OUT/zsign_copyin_main.o"
mapfile -t ZSIGN_OBJS < <(find "$OUT/fuzz/obj" -name '*.o' ! -path "$OUT/fuzz/obj/zsign.o" | LC_ALL=C sort)
$CXX $FUZZ_FLAGS "$OUT/zsign_copyin_main.o" "$OUT/zsign_renamed_main.o" "${ZSIGN_OBJS[@]}" \
  $(pkg-config --libs openssl) "$OUT/lsan_off.o" -o "$OUT/fuzz/bin/zsign_copyin"

# 2) libFuzzer harness over src/common/json.cpp (standalone: it depends on libc only).
$CXX -std=c++11 $FUZZ_FLAGS -I"$SRC/src/common" -c "$SRC/src/common/json.cpp" -o "$OUT/json_fuzz.o"
$CXX -std=c++11 $SANITIZER_FLAGS $DEBUG_FLAGS -I"$SRC/src/common" -c "$SRC/mayhem/fuzz_plist.cc" -o "$OUT/fuzz_plist.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_plist.o" "$OUT/json_fuzz.o" \
  "$OUT/lsan_off.o" -o "$OUT/fuzz_plist"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -x c -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/fuzz_plist.o" "$OUT/json_fuzz.o" \
  "$OUT/lsan_off.o" -o "$OUT/fuzz_plist-standalone"

# 3) Oracle build: upstream's Makefile with its normal flags (-O3, no sanitizers).
make -C build/linux -j"$MAYHEM_JOBS" \
  CXX="$CXX" CC="$CC" \
  CXXFLAGS="-std=c++11 -O3 -Wno-unused-result -MMD -MP $VERSION_DEF $COVERAGE_FLAGS" \
  LIBS="$(pkg-config --libs openssl) $COVERAGE_FLAGS" \
  OBJDIR="$OUT/test/obj" BINDIR="$OUT/test/bin"

ls -l "$OUT/fuzz/bin/zsign" "$OUT/fuzz/bin/zsign_copyin" "$OUT/fuzz_plist" "$OUT/fuzz_plist-standalone" "$OUT/test/bin/zsign"
