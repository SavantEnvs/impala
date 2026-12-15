// Fuzzes impala::StringParser (be/src/util/string-parser.h/.cc): the text-to-number
// conversion applied to every field of a text/CSV/JSON table scan and to string CASTs.
// Input: byte 0 selects the conversion, byte 1/2 the decimal precision/scale or the
// integer base; the rest is the field text.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "runtime/decimal-value.inline.h"
#include "util/string-parser.h"

using impala::StringParser;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3 || size > (1 << 20)) return -1;
  const uint8_t sel = data[0];
  const uint8_t a = data[1];
  const uint8_t b = data[2];
  std::vector<char> buf(data + 3, data + size);
  const char* s = buf.data();
  const int len = static_cast<int>(buf.size());
  StringParser::ParseResult r;
  switch (sel % 14) {
    case 0: StringParser::StringToInt<int8_t>(s, len, &r); break;
    case 1: StringParser::StringToInt<int16_t>(s, len, &r); break;
    case 2: StringParser::StringToInt<int32_t>(s, len, &r); break;
    case 3: StringParser::StringToInt<int64_t>(s, len, &r); break;
    case 4: StringParser::StringToInt<int32_t>(s, len, 10, &r); break;
    case 5: {
      // Bases accepted by conv(): 2..36 (StringToInt's documented contract).
      int base = 2 + a % 35;
      StringParser::StringToInt<int64_t>(s, len, base, &r);
      StringParser::StringToInt<uint64_t>(s, len, base, &r);
      break;
    }
    case 6: StringParser::StringToFloat<float>(s, len, &r); break;
    case 7: StringParser::StringToFloat<double>(s, len, &r); break;
    case 8: StringParser::StringToBool(s, len, &r); break;
    default: {
      // DECIMAL(p, s): 1 <= p <= 38, 0 <= s <= p (ColumnType's contract).
      int max_p = (sel % 14 == 9 || sel % 14 == 12) ? 9
          : (sel % 14 == 10 || sel % 14 == 13) ? 18 : 38;
      int precision = 1 + a % max_p;
      int scale = b % (precision + 1);
      bool round = sel % 14 >= 12;
      if (precision <= 9) {
        StringParser::StringToDecimal<int32_t>(s, len, precision, scale, round, &r);
      } else if (precision <= 18) {
        StringParser::StringToDecimal<int64_t>(s, len, precision, scale, round, &r);
      } else {
        StringParser::StringToDecimal<__int128>(s, len, precision, scale, round, &r);
      }
      break;
    }
  }
  return 0;
}
