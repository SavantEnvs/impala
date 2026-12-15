// Fuzzes the Parquet data-page value/level decoders the Parquet scanner runs over
// untrusted file bytes: RleBatchDecoder (RLE/bit-packed hybrid for definition/repetition
// levels, dictionary indices and booleans; be/src/util/rle-encoding.h) and
// ParquetByteStreamSplitDecoder (BYTE_STREAM_SPLIT pages;
// be/src/exec/parquet/parquet-byte-stream-split-decoder.cc).
// Input: byte 0 selects the decoder, byte 1 its bit width / value size, byte 2 the
// batch size; the rest is the page payload.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "exec/parquet/parquet-byte-stream-split-decoder.h"
#include "util/rle-encoding.h"

using namespace impala;

// Upper bound on decoded values per input: a repeated run can claim 2^31 values.
static constexpr int64_t kMaxValues = 1 << 18;

template <typename T>
static void DecodeRle(uint8_t* buf, int len, int bit_width, int batch, bool runs) {
  RleBatchDecoder<T> dec(buf, len, bit_width);
  std::vector<T> out(batch);
  int64_t total = 0;
  if (runs) {
    // The run-by-run API, as ParquetLevelDecoder / DictDecoder use it.
    while (total < kMaxValues) {
      int32_t rep = dec.NextNumRepeats();
      if (rep > 0) {
        int32_t n = rep < batch ? rep : batch;
        (void)dec.GetRepeatedValue(n);
        total += n;
        continue;
      }
      int32_t lit = dec.NextNumLiterals();
      if (lit == 0) break;
      int32_t n = lit < batch ? lit : batch;
      if (!dec.GetLiteralValues(n, out.data())) break;
      total += n;
    }
  } else {
    while (total < kMaxValues) {
      int32_t n = dec.GetValues(batch, out.data());
      if (n <= 0) break;
      total += n;
      if (dec.SkipValues(batch / 2 + 1) <= 0) break;
    }
  }
}

template <size_t SIZE>
static void DecodeByteStreamSplit(const uint8_t* buf, int len, int byte_count, int batch) {
  ParquetByteStreamSplitDecoder<SIZE> dec = [&]() {
    if constexpr (SIZE == 0) return ParquetByteStreamSplitDecoder<0>(byte_count);
    else return ParquetByteStreamSplitDecoder<SIZE>();
  }();
  const int size = SIZE == 0 ? byte_count : SIZE;
  // NewPage's contract: length a non-negative multiple of the value size (the scanner
  // validates the page size against the value count before calling it).
  dec.NewPage(buf, len - len % size);
  std::vector<uint8_t> out(static_cast<size_t>(batch) * size * 2);
  for (int i = 0; i < 1 << 16; ++i) {
    int n = dec.NextValues(batch, out.data(), size * 2);  // strided writes
    if (n <= 0) break;
    if (dec.SkipValues(1) < 0) break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3 || size > (1 << 20)) return -1;
  const uint8_t mode = data[0], param = data[1];
  const int batch = 1 + data[2] % 128;
  std::vector<uint8_t> page(data + 3, data + size);
  // Keep a valid non-null pointer for empty pages (Reset/NewPage DCHECK it).
  page.reserve(1);
  uint8_t* buf = page.data();
  const int len = static_cast<int>(page.size());
  // Reset's contract: bit_width <= 8 * sizeof(T); BatchedBitReader::SkipBatch further
  // requires bit_width > 0 (a 0-bit stream is never skipped by the scanner), so 1..max.
  switch (mode % 8) {
    case 0: DecodeRle<uint32_t>(buf, len, 1 + param % 32, batch, false); break;
    case 1: DecodeRle<uint32_t>(buf, len, param % 33, batch, true); break;
    case 2: DecodeRle<uint8_t>(buf, len, param % 9, batch, true); break;
    case 3: DecodeRle<uint64_t>(buf, len, 1 + param % 64, batch, false); break;
    case 4: DecodeRle<uint8_t>(buf, len, 1 + param % 8, batch, false); break;
    case 5: DecodeByteStreamSplit<4>(buf, len, 4, batch); break;
    case 6: DecodeByteStreamSplit<8>(buf, len, 8, batch); break;
    case 7: DecodeByteStreamSplit<0>(buf, len, 1 + param % 32, batch); break;
  }
  return 0;
}
