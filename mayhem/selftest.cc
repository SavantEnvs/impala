// Known-answer checks for the two parsers the fuzz targets exercise, built with normal
// flags by build.sh and run by test.sh. Expected values follow Impala's documented
// parse_url() and CAST semantics (cf. upstream expr-test.cc / string-parser-test.cc).
// Prints "PASS <name>" / "FAIL <name>" per check and "SUMMARY <passed> <failed>".
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>

#include "exec/parquet/parquet-byte-stream-split-decoder.h"
#include "exec/read-write-util.h"
#include "runtime/decimal-value.inline.h"
#include "util/rle-encoding.h"
#include "runtime/string-value.h"
#include "util/string-parser.h"
#include "util/url-parser.h"

using namespace impala;

static int passed = 0, failed = 0;
static void Check(bool ok, const std::string& name) {
  printf("%s %s\n", ok ? "PASS" : "FAIL", name.c_str());
  ok ? ++passed : ++failed;
}

static void Url(const char* url, UrlParser::UrlPart part, const char* expect) {
  std::string u(url);
  StringValue sv(&u[0], u.size()), res;
  bool ok = UrlParser::ParseUrl(sv, part, &res);
  std::string got = ok ? std::string(res.Ptr(), res.Len()) : "<fail>";
  Check(got == expect, std::string("parse_url(") + url + "," + std::to_string(part) +
      ")=" + got);
}

static void UrlKey(const char* url, const char* key, const char* expect) {
  std::string u(url), k(key);
  StringValue sv(&u[0], u.size()), ksv(&k[0], k.size()), res;
  bool ok = UrlParser::ParseUrlKey(sv, UrlParser::QUERY, ksv, &res);
  std::string got = ok ? std::string(res.Ptr(), res.Len()) : "<fail>";
  Check(got == expect, std::string("parse_url_key(") + url + "," + key + ")=" + got);
}

int main() {
  const char* u = "http://user:pass@example.com:80/docs/books/tutorial/index.html"
                  "?name=networking&x=1#DOWNLOADING";
  Url(u, UrlParser::AUTHORITY, "user:pass@example.com:80");
  Url(u, UrlParser::FILE, "/docs/books/tutorial/index.html?name=networking&x=1");
  Url(u, UrlParser::HOST, "example.com");
  Url(u, UrlParser::PATH, "/docs/books/tutorial/index.html");
  Url(u, UrlParser::PROTOCOL, "http");
  Url(u, UrlParser::QUERY, "name=networking&x=1");
  Url(u, UrlParser::REF, "DOWNLOADING");
  Url(u, UrlParser::USERINFO, "user:pass");
  UrlKey(u, "name", "networking");
  UrlKey(u, "x", "1");
  UrlKey(u, "missing", "<fail>");
  Url("no-protocol", UrlParser::HOST, "<fail>");
  {
    std::string p("HOST");
    Check(UrlParser::GetUrlPart(StringValue(&p[0], p.size())) == UrlParser::HOST,
        "GetUrlPart(HOST)");
  }

  StringParser::ParseResult r;
  Check(StringParser::StringToInt<int32_t>("  -12345 ", 9, &r) == -12345 &&
      r == StringParser::PARSE_SUCCESS, "int32 -12345");
  StringParser::StringToInt<int8_t>("128", 3, &r);
  Check(r == StringParser::PARSE_OVERFLOW, "int8 128 overflows");
  StringParser::StringToInt<int32_t>("12a", 3, &r);
  Check(r == StringParser::PARSE_FAILURE, "int32 12a fails");
  Check(StringParser::StringToInt<int64_t>("ff", 2, 16, &r) == 255 &&
      r == StringParser::PARSE_SUCCESS, "int64 base16 ff");
  double d = StringParser::StringToFloat<double>("1.5e3", 5, &r);
  Check(d == 1500.0 && r == StringParser::PARSE_SUCCESS, "double 1.5e3");
  d = StringParser::StringToFloat<double>("-inf", 4, &r);
  Check(std::isinf(d) && d < 0, "double -inf");
  Check(StringParser::StringToBool("true", 4, &r) && r == StringParser::PARSE_SUCCESS,
      "bool true");
  StringParser::StringToBool("yes", 3, &r);
  Check(r == StringParser::PARSE_FAILURE, "bool yes fails");
  DecimalValue<int64_t> dv =
      StringParser::StringToDecimal<int64_t>("123.456", 7, 10, 3, false, &r);
  Check(dv.value() == 123456 && r == StringParser::PARSE_SUCCESS, "decimal(10,3) 123.456");
  dv = StringParser::StringToDecimal<int64_t>("1.2345", 6, 10, 2, true, &r);
  Check(dv.value() == 123, "decimal(10,2) round 1.2345");
  StringParser::StringToDecimal<int32_t>("123456", 6, 5, 0, false, &r);
  Check(r == StringParser::PARSE_OVERFLOW, "decimal(5,0) 123456 overflows");

  // Parquet RLE/bit-packed hybrid: 8 x 5 (repeated run) then 1..7 (literal run).
  {
    uint8_t enc[256];
    RleEncoder e(enc, sizeof(enc), 3);
    for (int i = 0; i < 8; ++i) (void)e.Put(5);
    for (int i = 1; i <= 7; ++i) (void)e.Put(i);
    int n = e.Flush();
    RleBatchDecoder<uint32_t> d(enc, n, 3);
    uint32_t vals[15] = {0};
    int got = d.GetValues(15, vals);
    bool ok = got == 15;
    for (int i = 0; i < 8; ++i) ok &= vals[i] == 5;
    for (int i = 1; i <= 7; ++i) ok &= vals[7 + i] == static_cast<uint32_t>(i);
    Check(ok, "rle decode 8x5,1..7");
  }
  // BYTE_STREAM_SPLIT of two int32 {0x04030201, 0x08070605}.
  {
    const uint8_t page[] = {1, 5, 2, 6, 3, 7, 4, 8};
    ParquetByteStreamSplitDecoder<4> d;
    d.NewPage(page, sizeof(page));
    int32_t out[2] = {0, 0};
    int n = d.NextValues(2, reinterpret_cast<uint8_t*>(out), 4);
    Check(n == 2 && out[0] == 0x04030201 && out[1] == 0x08070605, "byte stream split");
  }
  // Avro zig-zag varints: 0x01 -> -1, 0x96 0x01 -> 75.
  {
    uint8_t b[] = {0x01, 0x96, 0x01};
    uint8_t* p = b;
    auto r1 = ReadWriteUtil::ReadZLong(&p, b + 3);
    auto r2 = ReadWriteUtil::ReadZLong(&p, b + 3);
    Check(r1.ok && r1.val == -1 && r2.ok && r2.val == 75 && p == b + 3, "avro zlong");
  }
  // Hadoop VLong: 0x8e 0x01 0x00 -> 256 (two-byte positive).
  {
    uint8_t b[] = {0x8e, 0x01, 0x00};
    int64_t v = 0;
    int n = ReadWriteUtil::GetVLong(b, &v, 3);
    Check(n == 3 && v == 256, "hadoop vlong 256");
  }

  printf("SUMMARY %d %d\n", passed, failed);
  return failed == 0 ? 0 : 1;
}
