// impala::GetStackTrace() (util/stack-trace.h) for the json_parser target and the upstream
// tests. Upstream's util/stack-trace.cc calls glog's private
// google::glog_internal_namespace_::DumpStackTraceToString(), which Debian's libglog 0.6
// does not export. common/status.cc only uses it in VLOG(1) messages for error statuses,
// which are off unless --v=1, so a libc backtrace() stands in for it.
#include "util/stack-trace.h"

#include <execinfo.h>

#include <cstdlib>
#include <string>

namespace impala {

std::string GetStackTrace() {
  void* frames[64];
  int n = backtrace(frames, 64);
  char** syms = backtrace_symbols(frames, n);
  std::string s;
  for (int i = 0; syms != nullptr && i < n; ++i) {
    s += "    @ ";
    s += syms[i];
    s += '\n';
  }
  free(syms);
  return s;
}

}  // namespace impala
