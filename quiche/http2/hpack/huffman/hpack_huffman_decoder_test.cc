// Copyright 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/http2/hpack/huffman/hpack_huffman_decoder.h"

// Tests of HpackHuffmanDecoder and HuffmanBitBuffer.

#include <cstddef>
#include <iostream>
#include <string>

#include "absl/base/macros.h"
#include "absl/strings/escaping.h"
#include "quiche/http2/decoder/decode_buffer.h"
#include "quiche/http2/decoder/decode_status.h"
#include "quiche/http2/test_tools/random_decoder_test_base.h"
#include "quiche/common/platform/api/quiche_expect_bug.h"
#include "quiche/common/platform/api/quiche_flags.h"
#include "quiche/common/platform/api/quiche_test.h"

namespace http2 {
namespace test {
namespace {

TEST(HuffmanBitBufferTest, Reset) {
  HuffmanBitBuffer bb;
  EXPECT_TRUE(bb.IsEmpty());
  EXPECT_TRUE(bb.InputProperlyTerminated());
  EXPECT_EQ(bb.count(), 0u);
  EXPECT_EQ(bb.free_count(), 64u);
  EXPECT_EQ(bb.value(), 0u);
}

TEST(HuffmanBitBufferTest, AppendBytesAligned) {
  std::string s;
  s.push_back('\x11');
  s.push_back('\x22');
  s.push_back('\x33');
  absl::string_view sp(s);

  HuffmanBitBuffer bb;
  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_TRUE(sp.empty());
  EXPECT_FALSE(bb.IsEmpty()) << bb;
  EXPECT_FALSE(bb.InputProperlyTerminated());
  EXPECT_EQ(bb.count(), 24u) << bb;
  EXPECT_EQ(bb.free_count(), 40u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x112233) << 40) << bb;

  s.clear();
  s.push_back('\x44');
  sp = s;

  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_TRUE(sp.empty());
  EXPECT_EQ(bb.count(), 32u) << bb;
  EXPECT_EQ(bb.free_count(), 32u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x11223344) << 32) << bb;

  s.clear();
  s.push_back('\x55');
  s.push_back('\x66');
  s.push_back('\x77');
  s.push_back('\x88');
  s.push_back('\x99');
  sp = s;

  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_EQ(sp.size(), 1u);
  EXPECT_EQ('\x99', sp[0]);
  EXPECT_EQ(bb.count(), 64u) << bb;
  EXPECT_EQ(bb.free_count(), 0u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x1122334455667788LL)) << bb;

  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_EQ(sp.size(), 1u);
  EXPECT_EQ('\x99', sp[0]);
  EXPECT_EQ(bb.count(), 64u) << bb;
  EXPECT_EQ(bb.free_count(), 0u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x1122334455667788LL)) << bb;
}

TEST(HuffmanBitBufferTest, ConsumeBits) {
  std::string s;
  s.push_back('\x11');
  s.push_back('\x22');
  s.push_back('\x33');
  absl::string_view sp(s);

  HuffmanBitBuffer bb;
  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_TRUE(sp.empty());

  bb.ConsumeBits(1);
  EXPECT_EQ(bb.count(), 23u) << bb;
  EXPECT_EQ(bb.free_count(), 41u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x112233) << 41) << bb;

  bb.ConsumeBits(20);
  EXPECT_EQ(bb.count(), 3u) << bb;
  EXPECT_EQ(bb.free_count(), 61u) << bb;
  EXPECT_EQ(bb.value(), HuffmanAccumulator(0x3) << 61) << bb;
}

TEST(HuffmanBitBufferTest, AppendBytesUnaligned) {
  std::string s;
  s.push_back('\x11');
  s.push_back('\x22');
  s.push_back('\x33');
  s.push_back('\x44');
  s.push_back('\x55');
  s.push_back('\x66');
  s.push_back('\x77');
  s.push_back('\x88');
  s.push_back('\x99');
  s.push_back('\xaa');
  s.push_back('\xbb');
  s.push_back('\xcc');
  s.push_back('\xdd');
  absl::string_view sp(s);

  HuffmanBitBuffer bb;
  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_EQ(sp.size(), 5u);
  EXPECT_FALSE(bb.InputProperlyTerminated());

  bb.ConsumeBits(15);
  EXPECT_EQ(bb.count(), 49u) << bb;
  EXPECT_EQ(bb.free_count(), 15u) << bb;

  HuffmanAccumulator expected(0x1122334455667788);
  expected <<= 15;
  EXPECT_EQ(bb.value(), expected);

  sp.remove_prefix(bb.AppendBytes(
      sp, GetQuicheReloadableFlag(hpack_huffman_decoder_optimizations)));
  EXPECT_EQ(sp.size(), 4u);
  EXPECT_EQ(bb.count(), 57u) << bb;
  EXPECT_EQ(bb.free_count(), 7u) << bb;

  expected |= (HuffmanAccumulator(0x99) << 7);
  EXPECT_EQ(bb.value(), expected)
      << bb << std::hex << "\n   actual: " << bb.value()
      << "\n expected: " << expected;
}

TEST(HuffmanBitBufferTest, AppendBytesUnalignedEightOrMoreBytes) {
  // count_ = 7 (free_count = 57): 7 bytes fit from an 8-byte input, and bits
  // from the unconsumed 8th byte (0xff) must not leak into accumulator_.
  HuffmanBitBuffer bb;
  EXPECT_EQ(bb.AppendBytes("\xff", /*enable_optimizations=*/true), 1u);
  bb.ConsumeBits(1);
  EXPECT_EQ(bb.count(), 7u) << bb;

  const absl::string_view eight_bytes("\x11\x22\x33\x44\x55\x66\x7f\xff", 8);
  EXPECT_EQ(bb.AppendBytes(eight_bytes, /*enable_optimizations=*/true), 7u);
  EXPECT_EQ(bb.count(), 63u) << bb;
  EXPECT_EQ(bb.free_count(), 1u) << bb;
  const HuffmanAccumulator expected_63 =
      (HuffmanAccumulator{0xfe} << 56) |
      (HuffmanAccumulator{0x1122334455667f} << 1);
  EXPECT_EQ(bb.value(), expected_63) << bb;

  // Consuming 56 bits leaves the 7 trailing 1-bits of 0x7f with all lower bits
  // cleared, so InputProperlyTerminated() must succeed.
  bb.ConsumeBits(56);
  EXPECT_EQ(bb.count(), 7u) << bb;
  EXPECT_TRUE(bb.InputProperlyTerminated()) << bb;

  // count_ = 49 (free_count = 15): only 1 byte fits from an 8-byte input, and
  // the low 7 bits must stay zero so a subsequent append is not corrupted.
  HuffmanBitBuffer bb2;
  EXPECT_EQ(
      bb2.AppendBytes(absl::string_view("\x11\x22\x33\x44\x55\x66\x77\x88", 8),
                      /*enable_optimizations=*/true),
      8u);
  bb2.ConsumeBits(15);
  EXPECT_EQ(bb2.count(), 49u) << bb2;
  EXPECT_EQ(bb2.free_count(), 15u) << bb2;

  EXPECT_EQ(
      bb2.AppendBytes(absl::string_view("\x99\xff\xff\xff\xff\xff\xff\xff", 8),
                      /*enable_optimizations=*/true),
      1u);
  EXPECT_EQ(bb2.count(), 57u) << bb2;
  EXPECT_EQ(bb2.free_count(), 7u) << bb2;

  HuffmanAccumulator expected_57 =
      (HuffmanAccumulator{0x1122334455667788} << 15) |
      (HuffmanAccumulator{0x99} << 7);
  EXPECT_EQ(bb2.value(), expected_57) << bb2;

  bb2.ConsumeBits(57);
  EXPECT_EQ(bb2.value(), 0u) << bb2;
  EXPECT_EQ(bb2.AppendBytes(absl::string_view("\x00", 1),
                            /*enable_optimizations=*/true),
            1u);
  EXPECT_EQ(bb2.value(), 0u) << bb2;
}

class HpackHuffmanDecoderTest : public RandomDecoderTest {
 protected:
  HpackHuffmanDecoderTest() {
    // The decoder may return true, and its accumulator may be empty, at
    // many boundaries while decoding, and yet the whole string hasn't
    // been decoded.
    stop_decode_on_done_ = false;
  }

  DecodeStatus StartDecoding(DecodeBuffer* b) override {
    input_bytes_seen_ = 0;
    output_buffer_.clear();
    decoder_.Reset();
    return ResumeDecoding(b);
  }

  DecodeStatus ResumeDecoding(DecodeBuffer* b) override {
    input_bytes_seen_ += b->Remaining();
    absl::string_view sp(b->cursor(), b->Remaining());
    if (decoder_.Decode(sp, &output_buffer_)) {
      b->AdvanceCursor(b->Remaining());
      // Successfully decoded (or buffered) the bytes in absl::string_view.
      EXPECT_LE(input_bytes_seen_, input_bytes_expected_);
      // Have we reached the end of the encoded string?
      if (input_bytes_expected_ == input_bytes_seen_) {
        if (decoder_.InputProperlyTerminated()) {
          return DecodeStatus::kDecodeDone;
        } else {
          return DecodeStatus::kDecodeError;
        }
      }
      return DecodeStatus::kDecodeInProgress;
    }
    return DecodeStatus::kDecodeError;
  }

  HpackHuffmanDecoder decoder_;
  std::string output_buffer_;
  size_t input_bytes_seen_;
  size_t input_bytes_expected_;
};

TEST_F(HpackHuffmanDecoderTest, SpecRequestExamples) {
  HpackHuffmanDecoder decoder;
  std::string test_table[] = {
      "f1e3c2e5f23a6ba0ab90f4ff",
      "www.example.com",

      "a8eb10649cbf",
      "no-cache",

      "25a849e95ba97d7f",
      "custom-key",

      "25a849e95bb8e8b4bf",
      "custom-value",
  };
  for (size_t i = 0; i != std::size(test_table); i += 2) {
    std::string huffman_encoded;
    ASSERT_TRUE(absl::HexStringToBytes(test_table[i], &huffman_encoded));
    const std::string& plain_string(test_table[i + 1]);
    std::string buffer;
    decoder.Reset();
    EXPECT_TRUE(decoder.Decode(huffman_encoded, &buffer)) << decoder;
    EXPECT_TRUE(decoder.InputProperlyTerminated()) << decoder;
    EXPECT_EQ(buffer, plain_string);
  }
}

TEST_F(HpackHuffmanDecoderTest, SpecResponseExamples) {
  HpackHuffmanDecoder decoder;
  std::string test_table[] = {
      "6402",
      "302",

      "aec3771a4b",
      "private",

      "d07abe941054d444a8200595040b8166e082a62d1bff",
      "Mon, 21 Oct 2013 20:13:21 GMT",

      "9d29ad171863c78f0b97c8e9ae82ae43d3",
      "https://www.example.com",

      "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c0"
      "03ed4ee5b1063d5007",
      "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
  };
  for (size_t i = 0; i != std::size(test_table); i += 2) {
    std::string huffman_encoded;
    ASSERT_TRUE(absl::HexStringToBytes(test_table[i], &huffman_encoded));
    const std::string& plain_string(test_table[i + 1]);
    std::string buffer;
    decoder.Reset();
    EXPECT_TRUE(decoder.Decode(huffman_encoded, &buffer)) << decoder;
    EXPECT_TRUE(decoder.InputProperlyTerminated()) << decoder;
    EXPECT_EQ(buffer, plain_string);
  }
}

TEST(HpackHuffmanDecoderStandaloneTest, ReloadableFlag8BitTable) {
  std::string huffman_encoded;
  ASSERT_TRUE(
      absl::HexStringToBytes("f1e3c2e5f23a6ba0ab90f4ff", &huffman_encoded));
  std::string plain_string = "www.example.com";

  for (bool flag_value : {false, true}) {
    SetQuicheReloadableFlag(hpack_huffman_decoder_optimizations, flag_value);
    HpackHuffmanDecoder decoder;
    std::string buffer;
    EXPECT_TRUE(decoder.Decode(huffman_encoded, &buffer))
        << "Failed when flag is " << flag_value;
    EXPECT_TRUE(decoder.InputProperlyTerminated())
        << "Failed when flag is " << flag_value;
    EXPECT_EQ(buffer, plain_string) << "Failed when flag is " << flag_value;
  }
}

}  // namespace
}  // namespace test
}  // namespace http2
