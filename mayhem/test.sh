#!/usr/bin/env bash
#
# mayhem/test.sh — RUN what build.sh produced with normal flags (never compiles):
#  1) mayhem/out/impala-be-test: upstream's own gtest suites for the fuzzed code (rle-test,
#     bit-packing-test, bit-stream-utils-test, string-parser-test, zigzag-test,
#     read-write-util-test, parquet-byte-stream-split-test), counted from gtest's JSON report;
#  2) mayhem/out/impala_selftest: extra known-answer checks, mainly UrlParser, which upstream
#     has no unit test for.
# A neutered binary writes no report and no PASS lines, so it fails.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

bt="$SRC/mayhem/out/impala-be-test"
st="$SRC/mayhem/out/impala_selftest"
for r in "$bt" "$st"; do
  if [ ! -x "$r" ]; then
    echo "test.sh: $r missing — mayhem/build.sh must build it" >&2
    emit_ctrf gtest 0 1
    exit 1
  fi
done

# 1) Upstream gtest suites. Fewer results than the 134 tests they hold means a broken runner.
expected_gtests=134
json="${TMPDIR:-/tmp}/impala-be-test.$$.json"
rm -f "$json"
"$bt" --gtest_output="json:$json"; rc=$?
counts=$(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
p = f = s = 0
for suite in d.get("testsuites", []):
    for t in suite.get("testsuite", []):
        if t.get("result") == "SKIPPED" or t.get("status") == "NOTRUN":
            s += 1
        elif t.get("failures"):
            f += 1
        else:
            p += 1
print(p, f, s)
' "$json" 2>/dev/null) || counts="0 1 0"
read -r gp gf gs <<<"$counts"
rm -f "$json"
[ "$rc" -eq 0 ] || gf=$((gf + 1))
[ $((gp + gf + gs)) -ge "$expected_gtests" ] || gf=$((gf + expected_gtests - gp - gf - gs))
echo "upstream gtest: passed=$gp failed=$gf skipped=$gs"

# 2) Extra known-answer checks (28).
out=$("$st" 2>&1); rc=$?
echo "$out"
sp=$(grep -c '^PASS ' <<<"$out" || true)
sf=$(grep -c '^FAIL ' <<<"$out" || true)
expected=28
if [ "$rc" -ne 0 ] || ! grep -q "^SUMMARY $sp $sf\$" <<<"$out"; then sf=$((sf + 1)); fi
if [ $((sp + sf)) -lt "$expected" ]; then sf=$((sf + expected - sp - sf)); fi

emit_ctrf gtest $((gp + sp)) $((gf + sf)) "$gs"
