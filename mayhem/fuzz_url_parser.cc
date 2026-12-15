// Fuzzes impala::UrlParser, the implementation of the parse_url() SQL builtin
// (be/src/util/url-parser.cc). Row data reaching parse_url() is attacker-controlled.
// Input: <url> [ '\0' <key> ]. Every URL part is parsed, and the QUERY key lookup
// (parse_url(url, 'QUERY', key)) runs when a key is present.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "runtime/string-value.h"
#include "util/url-parser.h"

using impala::StringValue;
using impala::UrlParser;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // StringValue lengths are int.
  if (size > (1 << 20)) return -1;
  const uint8_t* sep = static_cast<const uint8_t*>(memchr(data, 0, size));
  size_t url_len = sep ? static_cast<size_t>(sep - data) : size;
  // Separate heap copies so ASan sees exact bounds.
  std::vector<char> url(data, data + url_len);
  StringValue url_sv(url.data(), static_cast<int>(url_len));
  const UrlParser::UrlPart parts[] = {UrlParser::AUTHORITY, UrlParser::FILE,
      UrlParser::HOST, UrlParser::PATH, UrlParser::PROTOCOL, UrlParser::QUERY,
      UrlParser::REF, UrlParser::USERINFO};
  StringValue result;
  for (UrlParser::UrlPart p : parts) UrlParser::ParseUrl(url_sv, p, &result);
  if (sep) {
    size_t key_len = size - url_len - 1;
    std::vector<char> key(sep + 1, sep + 1 + key_len);
    StringValue key_sv(key.data(), static_cast<int>(key_len));
    UrlParser::ParseUrlKey(url_sv, UrlParser::QUERY, key_sv, &result);
    // The part name itself comes from SQL too: parse_url(url, <part>). GetUrlPart reads
    // part.Ptr()[0] unchecked; Impala's StringVal for '' is not guaranteed to have a
    // readable byte, so only non-empty part names are passed.
    if (key_len > 0) UrlParser::GetUrlPart(key_sv);
  }
  return 0;
}
