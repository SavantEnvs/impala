// main() for the upstream backend gtest suites mayhem/build.sh links into
// mayhem/out/impala-be-test (upstream links them into its unified-be-test binary).
//
// Upstream's IMPALA_TEST_MAIN (testutil/gtest-util.h) calls InitCommonRuntime
// (common/init.cc), which starts the whole backend (metrics, JVM hooks, mem trackers...)
// and does not build here. These suites only rely on two pieces of that init, so this
// calls exactly those two, the same way common/init.cc does.
#include <gflags/gflags.h>
#include <gtest/gtest.h>

#include "runtime/datetime-simple-date-format-parser.h"
#include "util/cpu-info.h"

// The two flags util/cpu-info.cc reads. Upstream defines them in common/global-flags.cc,
// which drags in the rest of the backend's flags; same names and defaults.
DEFINE_bool(abort_on_config_error, true,
    "Abort Impala startup if there are improper configs or running on unsupported "
    "hardware.");
DEFINE_bool(enable_legacy_avx_support, false,
    "If true, Impala relaxes its x86_64 CPU feature requirement to allow running on "
    "machines with AVX but no AVX2.");

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  impala::CpuInfo::Init();  // common/init.cc InitCommonRuntime
  impala::datetime_parse_util::SimpleDateFormatTokenizer::InitCtx();  // ditto
  return RUN_ALL_TESTS();
}
