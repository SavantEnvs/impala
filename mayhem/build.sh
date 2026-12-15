#!/usr/bin/env bash
#
# mayhem/build.sh — build Impala's fuzz targets (runs as `mayhem` in /mayhem; offline-safe).
#
# PARTIAL BUILD, on purpose: Impala's real build (buildall.sh) needs its native toolchain
# (several GB of prebuilt gcc/llvm/boost/thrift/kudu... from native-toolchain.s3), the
# Hadoop/Hive/Java components and hours of compile. Here the fuzzed translation units are
# compiled directly against Debian's -dev packages, after generating the thrift/protobuf
# headers they include from the repo's own IDL exactly where upstream puts them
# (common/thrift/ErrorCodes.thrift, be/generated-sources/), all gitignored upstream.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
GEN="$SRC/be/generated-sources"
OUT="$SRC/mayhem/out"            # gitignored by mayhem/.gitignore
mkdir -p "$GEN/gen-cpp" "$OUT"

# 1) Generated headers (upstream: common/thrift/CMakeLists.txt, common/protobuf/CMakeLists.txt).
(cd common/thrift && python3 generate_error_codes.py >/dev/null)
for f in ErrorCodes Types Status Metrics Data RuntimeProfile; do
  thrift -r -I common/thrift --gen cpp:moveable_types,no_default_operators,templates \
    -o "$GEN" "common/thrift/$f.thrift"
done
protoc -I be/src --cpp_out="$GEN" \
  kudu/rpc/rpc_header.proto kudu/util/pb_util.proto kudu/security/token.proto
protoc -I common/protobuf -I be/src --cpp_out="$GEN/gen-cpp" \
  common/protobuf/common.proto common/protobuf/row_batch.proto \
  common/protobuf/data_stream_service.proto

# Flags upstream's be/CMakeLists.txt sets for every backend TU.
IMPALA_CXXFLAGS="-std=c++17 -I$SRC/be/src -I$GEN -DBOOST_DATE_TIME_POSIX_TIME_STD_CONFIG
  -DBOOST_SYSTEM_NO_DEPRECATED -DBOOST_BIND_GLOBAL_PLACEHOLDERS -DBOOST_ALLOW_DEPRECATED_HEADERS
  -DRAPIDJSON_HAS_STDSTRING=1 -DHAVE_INTTYPES_H -DHAVE_NETINET_IN_H -DKUDU_HEADERS_USE_RICH_SLICE
  -DKUDU_HEADERS_NO_STUBS -Wno-deprecated-declarations"
LIBS="-lglog -lgflags -lpthread -lm"
# Impala sources the targets exercise.
PROJECT_SRCS="be/src/util/url-parser.cc be/src/util/string-parser.cc be/src/exec/read-write-util.cc
  be/src/exec/parquet/parquet-byte-stream-split-decoder.cc"

# 2) Fuzz build: project sources + harnesses, sanitized, DWARF 3.
FZ="$OUT/fuzz"; mkdir -p "$FZ"
# common/config.h exactly as be/src/common/CMakeLists.txt configures it on Linux (gitignored).
sed -e 's,^#cmakedefine \(HAVE_SCHED_GETCPU\|IMPALA_HAVE_FALLOCATE\|HAVE_PREADV\|HAVE_PIPE2\|HAVE_SYNC_FILE_RANGE\)$,#define \1,' \
    -e 's,^#cmakedefine \(.*\)$,/* #undef \1 */,' be/src/common/config.h.in > be/src/common/config.h
CCTZ_INC=/opt/toolchains/deps/cctz-2.2/src/include
# The DATE parsers (and what they use). datetime-parser-common.cc also holds code that refers
# to the expression/UDF libraries (TimestampFunctions, FunctionContext); the date parsing path
# never reaches it, so every TU is built with -ffunction-sections -fdata-sections and the links
# use --gc-sections to drop it, as the test link below does.
DATE_SRCS="be/src/runtime/date-value.cc be/src/runtime/date-parse-util.cc
  be/src/runtime/datetime-simple-date-format-parser.cc be/src/runtime/datetime-iso-sql-format-parser.cc
  be/src/runtime/datetime-parser-common.cc be/src/runtime/datetime-iso-sql-format-tokenizer.cc
  be/src/runtime/string-value.cc be/src/gutil/strings/substitute.cc be/src/gutil/strings/escaping.cc
  be/src/gutil/strings/numbers.cc be/src/gutil/strings/util.cc be/src/gutil/strings/stringpiece.cc
  be/src/gutil/strings/ascii_ctype.cc"
# UBSan checks upstream's own UBSAN build turns off as noisy (be/CMakeLists.txt CXX_FLAGS_UBSAN):
# the bit-unpacking and hashing code reads unaligned words by design. ASan and the rest of
# UBSan stay on and halting.
UBSAN_RELAX="-fno-sanitize=alignment,function,vptr,float-divide-by-zero,float-cast-overflow"
FFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -ffunction-sections -fdata-sections"
objs=()
for s in $PROJECT_SRCS $DATE_SRCS; do
  o="$FZ/$(echo "$s" | tr / _ | sed 's/\.cc$/.o/')"
  $CXX $IMPALA_CXXFLAGS -I$CCTZ_INC $FFLAGS -c "$s" -o "$o" &
  objs+=("$o")
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
while [ "$(jobs -rp | wc -l)" -gt 0 ]; do wait -n; done
# JsonParser<>'s member definitions live in json-parser.cc, which also includes
# exec/json/hdfs-json-scanner.h and instantiates JsonParser<HdfsJsonScanner>: those need the
# whole HDFS scanner (runtime/descriptors.h -> gen-cpp/CatalogObjects_types.h -> the CDP
# hive_metastore.thrift). Copy it with only those two lines blanked (so line numbers and the
# #line'd file name still point at the real source); mayhem/fuzz_json_parser.cc includes it,
# and the upstream test build below compiles it for json-parser-test (JsonParser<SimpleJsonScanner>).
JP="be/src/exec/json/json-parser.cc"
{ echo "#line 1 \"$JP\""
  sed -e 's,^#include "exec/json/hdfs-json-scanner.h"$,,' \
      -e 's,^template class impala::JsonParser<HdfsJsonScanner>;$,,' "$JP"; } > "$FZ/json-parser-defs.cc"
if grep -q 'HdfsJsonScanner' "$FZ/json-parser-defs.cc"; then
  echo "build.sh: $JP still refers to HdfsJsonScanner after the edit; update build.sh" >&2; exit 1
fi
# Parse()/CountJsonObjects() return impala::Status: upstream's common/status.cc, with the
# ErrorMsg it wraps (util/error-msg.cc, gen-cpp/ErrorCodes_*.cpp). Linked into json_parser
# and the upstream tests only. GetStackTrace() comes from mayhem/stack_trace.cc: upstream's
# util/stack-trace.cc needs a glog symbol Debian's libglog does not export (see there).
STATUS_SRCS="be/src/common/status.cc be/src/util/error-msg.cc mayhem/stack_trace.cc
  be/generated-sources/gen-cpp/ErrorCodes_types.cpp be/generated-sources/gen-cpp/ErrorCodes_constants.cpp"
sobjs=()
for s in $STATUS_SRCS; do
  o="$FZ/$(echo "$s" | tr / _ | sed -E 's/\.(cc|cpp)$/.o/')"
  $CXX $IMPALA_CXXFLAGS $FFLAGS -c "$s" -o "$o" &
  sobjs+=("$o")
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
while [ "$(jobs -rp | wc -l)" -gt 0 ]; do wait -n; done
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$FZ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FZ/standalone_main.o"
for t in url_parser string_parser parquet_decoders varint date_parser json_parser; do
  # (fuzz_json_parser.cc turns UBSan pointer-overflow off for rapidjson's own functions only,
  # in the source; see there.)
  extra=(); [ "$t" = json_parser ] && extra=("${sobjs[@]}")
  $CXX $IMPALA_CXXFLAGS -I$CCTZ_INC -I"$FZ" $FFLAGS -c "mayhem/fuzz_$t.cc" -o "$FZ/fuzz_$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FZ/fuzz_$t.o" "${objs[@]}" "${extra[@]}" \
    "$FZ/lsan_off.o" -Wl,--gc-sections,-z,start-stop-gc $LIBS -o "$SRC/mayhem/out/fuzz_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FZ/fuzz_$t.o" "${objs[@]}" "${extra[@]}" "$FZ/standalone_main.o" \
    "$FZ/lsan_off.o" -Wl,--gc-sections,-z,start-stop-gc $LIBS -o "$SRC/mayhem/out/fuzz_$t-standalone"
done

# 3) Upstream's own backend gtest suites for the fuzzed code, with normal (unsanitized) flags,
#    linked into one binary like upstream's unified-be-test (ADD_UNIFIED_BE_LSAN_TEST in
#    be/src/{util,exec,exec/parquet}/CMakeLists.txt), run by mayhem/test.sh. mayhem/test_main.cc
#    stands in for IMPALA_TEST_MAIN (see there). --gc-sections drops the unreferenced parts of the
#    date/time parsers, which would otherwise pull in the expression and UDF libraries.
TESTS="be/src/util/rle-test.cc be/src/util/bit-packing-test.cc be/src/util/bit-stream-utils-test.cc
  be/src/util/string-parser-test.cc be/src/exec/zigzag-test.cc be/src/exec/read-write-util-test.cc
  be/src/exec/parquet/parquet-byte-stream-split-test.cc be/src/exec/json/json-parser-test.cc"
TEST_SRCS="$PROJECT_SRCS be/src/util/bit-packing.cc be/src/exec/parquet/parquet-byte-stream-split-encoder.cc
  be/src/util/cpu-info.cc $DATE_SRCS $STATUS_SRCS
  $FZ/json-parser-defs.cc"
BT="$OUT/test"; mkdir -p "$BT"
TFLAGS="$IMPALA_CXXFLAGS -I$CCTZ_INC -O2 -ffunction-sections -fdata-sections $COVERAGE_FLAGS"
tobjs=()
for s in $TESTS $TEST_SRCS mayhem/test_main.cc; do
  o="$BT/$(basename "$(dirname "$s")")_$(basename "$s" | sed -E 's/\.(cc|cpp)$/.o/')"
  $CXX $TFLAGS -c "$s" -o "$o" &
  tobjs+=("$o")
  while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
done
while [ "$(jobs -rp | wc -l)" -gt 0 ]; do wait -n; done
$CXX $COVERAGE_FLAGS "${tobjs[@]}" -Wl,--gc-sections -lgtest -lboost_filesystem $LIBS \
  -o "$OUT/impala-be-test"

# 4) Known-answer checks for UrlParser (upstream has no url-parser test), also run by test.sh.
$CXX $IMPALA_CXXFLAGS -O2 $COVERAGE_FLAGS mayhem/selftest.cc $PROJECT_SRCS $LIBS \
  -o "$OUT/impala_selftest"
