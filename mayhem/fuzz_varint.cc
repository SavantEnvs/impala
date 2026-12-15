// Fuzzes impala::ReadWriteUtil's variable-length integer decoders
// (be/src/exec/read-write-util.h/.cc): the zig-zag varints of Avro data blocks
// (ReadZLong/ReadZInt, used by the Avro scanner on file bytes) and the Hadoop VInt/VLong
// encoding of SequenceFile and RCFile headers and records (GetVLong/GetVInt).
// Input: byte 0 selects the decoder; the rest is the file buffer.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "exec/read-write-util.h"

using impala::ReadWriteUtil;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1 || size > (1 << 20)) return -1;
  const uint8_t mode = data[0];
  std::vector<uint8_t> v(data + 1, data + size);
  v.reserve(1);
  uint8_t* buf = v.data();
  uint8_t* end = buf + v.size();
  const int32_t len = static_cast<int32_t>(v.size());
  switch (mode % 4) {
    case 0: {  // a stream of Avro longs
      uint8_t* p = buf;
      while (p < end) {
        ReadWriteUtil::ZLongResult r = ReadWriteUtil::ReadZLong(&p, end);
        if (!r.ok) break;
      }
      break;
    }
    case 1: {  // a stream of Avro ints
      uint8_t* p = buf;
      while (p < end) {
        ReadWriteUtil::ZIntResult r = ReadWriteUtil::ReadZInt(&p, end);
        if (!r.ok) break;
      }
      break;
    }
    case 2: {  // consecutive VLongs, as the RCFile/SequenceFile readers walk a buffer
      // The RCFile reader only asks for another field length while key bytes remain, so
      // stop at the end of the buffer (offset == len would read past it on every input).
      int64_t offset = 0;
      while (offset < len) {
        int64_t val = 0;
        int n = ReadWriteUtil::GetVLong(buf, offset, &val, len);
        if (n <= 0) break;
        offset += n;
      }
      break;
    }
    case 3: {
      int32_t off = 0;
      while (off < len) {
        int32_t val = 0;
        int n = ReadWriteUtil::GetVInt(buf + off, &val, len - off);
        if (n <= 0) break;
        off += n;
      }
      break;
    }
  }
  return 0;
}
