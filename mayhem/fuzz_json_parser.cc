// Fuzzes Impala's JSON table parser, JsonParser<Scanner> (be/src/exec/json/json-parser.h
// and json-parser.cc): the parser HdfsJsonScanner runs over every scan range of a
// JSON-format table (untrusted file data), both the materializing Parse() and the
// zero-slot CountJsonObjects() path used for count(*).
//
// The scanner is a template parameter. FuzzJsonScanner below plays the part of
// HdfsJsonScanner the way upstream's SimpleJsonScanner fixture (json-parser.h, driven by
// json-parser-test.cc) does: it serves the input through GetNextBuffer and copies every
// value the parser hands it, so ASan checks each (str, len) range.
//
// json-parser.cc includes exec/json/hdfs-json-scanner.h and instantiates
// JsonParser<HdfsJsonScanner>, which need the whole HDFS scanner and the CDP
// hive_metastore thrift. mayhem/build.sh copies json-parser.cc with just those two lines
// blanked (line numbers kept) to $FZ/json-parser-defs.cc, which is included below. The
// Status it returns comes from upstream's common/status.cc, linked in.
//
// Input: byte 0 = buffer chunk size (0: the whole input in one buffer, as when a scan
// range fits one I/O buffer; else 1..255 bytes per GetNextBuffer call, as across buffer
// boundaries); byte 1 bit 0 = BreakParse() after every row (HdfsJsonScanner stops when a
// row batch is full), bits 1..7 = max_rows - 1 per Parse/CountJsonObjects call. The rest
// is the JSON text. Each input runs Parse() to the end on a fresh parser, then
// CountJsonObjects() to the end on another fresh parser.
//
// UBSan: rapidjson 1.1.0 (Debian's, and the base of upstream's pinned 1.1.0-p7) computes
// NULL + offset on its empty initial stack (internal/stack.h:117) on every input, so the
// pointer-overflow check is turned off for rapidjson's functions only: its headers are
// included first, inside the clang attribute region below, and their include guards make
// json-parser.h's later includes no-ops. JsonParser<>'s own code (json-parser.h,
// json-parser.cc) and this harness keep every check. (Not -fsanitize-ignorelist=: ccache does
// not hash the list.) The standard headers rapidjson uses are included before the region so
// they keep the check too.
#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <inttypes.h>
#include <limits>
#include <stdint.h>
#include <string>
#include <type_traits>
#include <vector>

#pragma clang attribute push(__attribute__((no_sanitize("pointer-overflow"))), apply_to = function)
#include "rapidjson/rapidjson.h"
#include "rapidjson/reader.h"
#include "rapidjson/error/en.h"
#pragma clang attribute pop

#include "exec/json/json-parser.h"

namespace impala {

class FuzzJsonScanner {
 public:
  FuzzJsonScanner(const std::vector<std::string>& schema, const char* data, size_t size,
      size_t chunk, bool break_each_row)
    : data_(data), size_(size), chunk_(chunk), break_each_row_(break_each_row),
      parser_(schema, this) {
    parser_.ResetParser();
    current_row_.resize(schema.size());
  }

  // Same loop as HdfsJsonScanner::GetNextInternal / the upstream fixture: call until a
  // call produces no rows (end of stream) or fails.
  void ScanAll(int max_rows) {
    int num_rows;
    do {
      num_rows = 0;
      if (!parser_.Parse(max_rows, &num_rows).ok()) return;
    } while (num_rows > 0);
  }

  void CountAll(int max_rows) {
    int num_rows;
    do {
      num_rows = 0;
      if (!parser_.CountJsonObjects(max_rows, &num_rows).ok()) return;
    } while (num_rows > 0);
  }

 private:
  friend class JsonParser<FuzzJsonScanner>;

  // HdfsJsonScanner logs the error and continues unless abort_on_error is set (the
  // default is not to abort).
  Status HandleError(rapidjson::ParseErrorCode, size_t) { return Status::OK(); }

  bool BreakParse() { return break_each_row_; }

  void GetNextBuffer(const char** begin, const char** end) {
    *begin = *end = nullptr;
    if (pos_ >= size_) return;
    size_t len = chunk_ == 0 ? size_ - pos_ : std::min(chunk_, size_ - pos_);
    *begin = data_ + pos_;
    *end = *begin + len;
    pos_ += len;
  }

  void InitRow() {}
  void SubmitRow() { ++rows_; }
  void AddNull(int index) { current_row_[index].clear(); }
  bool AddBool(int index, bool b) {
    current_row_[index] = b ? "true" : "false";
    return true;
  }
  bool AddString(int index, const char* s, uint32_t len) {
    current_row_[index].assign(s, len);
    return true;
  }
  bool AddNumber(int index, const char* s, uint32_t len) {
    current_row_[index].assign(s, len);
    return true;
  }

  const char* data_;
  size_t size_;
  size_t pos_ = 0;
  size_t chunk_;
  bool break_each_row_;
  size_t rows_ = 0;
  std::vector<std::string> current_row_;
  JsonParser<FuzzJsonScanner> parser_;
};

}  // namespace impala

#include "json-parser-defs.cc"

template class impala::JsonParser<impala::FuzzJsonScanner>;

// A table schema: the column names are unique and lower case, as the catalog guarantees
// (JsonParser's constructor DCHECKs it).
static const std::vector<std::string> kSchema = {
    "name", "bool", "score", "address", "a", "b", "c", "id"};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2 || size > (1 << 16)) return -1;
  const size_t chunk = data[0];
  const bool break_each_row = data[1] & 1;
  const int max_rows = (data[1] >> 1) + 1;
  // A private copy, so ASan bounds the buffer exactly like a scan range's I/O buffer.
  std::vector<char> buf(data + 2, data + size);
  {
    impala::FuzzJsonScanner s(kSchema, buf.data(), buf.size(), chunk, break_each_row);
    s.ScanAll(max_rows);
  }
  {
    impala::FuzzJsonScanner s(kSchema, buf.data(), buf.size(), chunk, break_each_row);
    s.CountAll(max_rows);
  }
  return 0;
}
