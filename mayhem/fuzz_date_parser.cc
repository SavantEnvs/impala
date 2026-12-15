// Fuzzes Impala's DATE parsers (be/src/runtime/date-parse-util.cc and the
// SimpleDateFormat / ISO:SQL:2016 tokenizers and parsers under be/src/runtime/):
//   - StringParser::StringToDate, the conversion exec/text-converter.inline.h applies to
//     every TYPE_DATE field of a text table (untrusted file data);
//   - a user format pattern plus a value, as CAST(s AS DATE FORMAT 'fmt') (ISO:SQL,
//     exprs/cast-format-expr.cc) and to_date/unix_timestamp-style functions
//     (SimpleDateFormat, exprs/timestamp-functions.cc) tokenize and apply it.
// Input: byte 0 selects the mode, byte 1 the length of the format pattern that follows
// (modes 2 and 3); the rest is the value text.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "runtime/date-parse-util.h"
#include "runtime/date-value.h"
#include "runtime/datetime-iso-sql-format-tokenizer.h"
#include "runtime/datetime-simple-date-format-parser.h"
#include "runtime/timestamp-value.h"
#include "util/string-parser.h"

using namespace impala;
using namespace impala::datetime_parse_util;

// Fixed "now" for the century break / round-year logic, so each input's result depends
// only on the input (upstream takes it from RuntimeState::now()). Read-only after init.
static const TimestampValue* kNow;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  // Builds the read-only default format contexts (InitCommonRuntime does this upstream);
  // DateParser::ParseSimpleDateFormat's default path requires it.
  SimpleDateFormatTokenizer::InitCtx();
  kNow = new TimestampValue(boost::gregorian::date(2020, 6, 15),
      boost::posix_time::time_duration(12, 0, 0));
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2 || size > (1 << 16)) return -1;
  const uint8_t mode = data[0] % 4;
  data += 1;
  size -= 1;
  std::string fmt;
  if (mode >= 2) {
    size_t fmt_len = data[0];
    data += 1;
    size -= 1;
    if (fmt_len > size) return -1;
    fmt.assign(reinterpret_cast<const char*>(data), fmt_len);
    data += fmt_len;
    size -= fmt_len;
    // Callers reject an empty format before tokenizing (timestamp-functions.cc
    // UnixAndFromUnixPrepare; the FE for CAST ... FORMAT).
    if (fmt.empty()) return -1;
  }
  std::vector<char> buf(data, data + size);
  const char* s = buf.data();
  const int len = static_cast<int>(buf.size());
  DateValue d;
  switch (mode) {
    case 0: {
      StringParser::ParseResult r;
      d = StringParser::StringToDate(s, len, &r);
      if (r == StringParser::PARSE_SUCCESS) {
        // Round-trip through the default formatter, as a text-table write does.
        (void)d.ToString();
      }
      break;
    }
    case 1:
      (void)DateParser::ParseSimpleDateFormat(s, len, true, &d);
      break;
    case 2: {
      // SimpleDateFormat pattern, as to_date()/unix_timestamp() tokenize it
      // (exprs/timestamp-functions.cc UnixAndFromUnixPrepare).
      DateTimeFormatContext ctx(fmt.data(), fmt.size());
      if (!SimpleDateFormatTokenizer::Tokenize(&ctx, PARSE, false)) break;
      ctx.SetCenturyBreakAndCurrentTime(*kNow);
      // date-parse-util.h: dt_ctx "must contain valid date tokens", len "must be > 0".
      if (!ctx.has_date_toks || len <= 0) break;
      (void)DateParser::ParseSimpleDateFormat(s, len, ctx, &d);
      break;
    }
    default: {
      // ISO:SQL:2016 pattern, as CastFormatExpr::OpenEvaluator tokenizes it for
      // CAST(s AS DATE FORMAT 'fmt').
      DateTimeFormatContext ctx(fmt.data(), fmt.size());
      IsoSqlFormatTokenizer tok(&ctx, PARSE, false);
      if (tok.Tokenize() != SUCCESS) break;
      ctx.SetCenturyBreakAndCurrentTime(*kNow);
      if (!ctx.has_date_toks || len <= 0) break;
      (void)DateParser::ParseIsoSqlFormat(s, len, ctx, &d);
      break;
    }
  }
  return 0;
}
