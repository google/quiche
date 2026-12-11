// Copyright (c) 2022 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/load_balancer/load_balancer_encoder.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <queue>

#include "absl/numeric/int128.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/core/quic_connection_id.h"
#include "quiche/quic/core/quic_versions.h"
#include "quiche/quic/load_balancer/load_balancer_config.h"
#include "quiche/quic/load_balancer/load_balancer_server_id.h"
#include "quiche/quic/platform/api/quic_expect_bug.h"
#include "quiche/quic/platform/api/quic_test.h"
#include "quiche/quic/test_tools/quic_test_utils.h"

namespace quic {

namespace test {

class LoadBalancerEncoderPeer {
 public:
  static void SetOffsetFromSeed(LoadBalancerEncoder& encoder, uint64_t offset) {
    encoder.next_nonce_ =
        absl::uint128(encoder.seed_ + offset) & encoder.nonce_mask_;
  }
  static absl::uint128 GetOffsetFromSeed(LoadBalancerEncoder& encoder) {
    return (encoder.next_nonce_ - encoder.seed_) & encoder.nonce_mask_;
  }
};

namespace {

class TestLoadBalancerEncoderVisitor
    : public LoadBalancerEncoderVisitorInterface {
 public:
  ~TestLoadBalancerEncoderVisitor() override {}

  void OnConfigAdded(const uint8_t config_id) override {
    num_adds_++;
    current_config_id_ = config_id;
  }

  void OnConfigChanged(const uint8_t old_config_id,
                       const uint8_t new_config_id) override {
    num_adds_++;
    num_deletes_++;
    EXPECT_EQ(old_config_id, current_config_id_);
    current_config_id_ = new_config_id;
  }

  void OnConfigDeleted(const uint8_t config_id) override {
    EXPECT_EQ(config_id, current_config_id_);
    current_config_id_.reset();
    num_deletes_++;
  }

  uint32_t num_adds() const { return num_adds_; }
  uint32_t num_deletes() const { return num_deletes_; }

 private:
  uint32_t num_adds_ = 0, num_deletes_ = 0;
  std::optional<uint8_t> current_config_id_ = std::optional<uint8_t>();
};

// Allows the caller to specify the exact results in 64-bit chunks.
class TestRandom : public QuicRandom {
 public:
  uint64_t RandUint64() override {
    if (next_values_.empty()) {
      return base_;
    }
    uint64_t value = next_values_.front();
    next_values_.pop();
    return value;
  }

  void RandBytes(void* data, size_t len) override {
    size_t written = 0;
    uint8_t* ptr = static_cast<uint8_t*>(data);
    while (written < len) {
      uint64_t result = RandUint64();
      size_t to_write = (len - written > sizeof(uint64_t)) ? sizeof(uint64_t)
                                                           : (len - written);
      memcpy(ptr + written, &result, to_write);
      written += to_write;
    }
  }

  void InsecureRandBytes(void* data, size_t len) override {
    RandBytes(data, len);
  }

  uint64_t InsecureRandUint64() override { return RandUint64(); }

  void AddNextValues(uint64_t hi, uint64_t lo) {
    next_values_.push(hi);
    next_values_.push(lo);
  }

 private:
  std::queue<uint64_t> next_values_;
  uint64_t base_ = 0xDEADBEEFDEADBEEF;
};

class LoadBalancerEncoderTest : public QuicTest {
 public:
  TestRandom random_;
};

// Convenience function to shorten the code. Does not check if |array| is long
// enough or |length| is valid for a server ID.
LoadBalancerServerId MakeServerId(const uint8_t array[], const uint8_t length) {
  return LoadBalancerServerId(absl::Span<const uint8_t>(array, length));
}

constexpr char kRawKey[] = {0x8f, 0x95, 0xf0, 0x92, 0x45, 0x76, 0x5f, 0x80,
                            0x25, 0x69, 0x34, 0xe5, 0x0c, 0x66, 0x20, 0x7f};
constexpr absl::string_view kKey(kRawKey, kLoadBalancerKeyLen);
constexpr uint64_t kNonceHigh = 0x9321e7e34dde525d;
// Test vector nonce bytes in network byte order (from Appendix B.2 of
// draft-ietf-quic-load-balancers).
constexpr absl::uint128 kTestVectorNonce =
    absl::MakeUint128(0xee080dbf48c0d1e5, 0x5d52de4de3e72193);
constexpr uint8_t kServerId[] = {0xed, 0x79, 0x3a, 0x51, 0xd4, 0x9b, 0x8f, 0x5f,
                                 0xab, 0x65, 0xba, 0x04, 0xc3, 0x33, 0x0a};

TEST_F(LoadBalancerEncoderTest, BadUnroutableLength) {
  EXPECT_QUIC_BUG(
      EXPECT_FALSE(
          LoadBalancerEncoder::Create(random_, nullptr, false, 0).has_value()),
      "Invalid unroutable_connection_id_len = 0");
  EXPECT_QUIC_BUG(
      EXPECT_FALSE(
          LoadBalancerEncoder::Create(random_, nullptr, false, 21).has_value()),
      "Invalid unroutable_connection_id_len = 21");
}

TEST_F(LoadBalancerEncoderTest, BadServerIdLength) {
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true);
  ASSERT_TRUE(encoder.has_value());
  // Expects a 3 byte server ID and got 4.
  auto config = LoadBalancerConfig::CreateUnencrypted(1, 3, 4);
  ASSERT_TRUE(config.has_value());
  EXPECT_QUIC_BUG(
      EXPECT_FALSE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 4))),
      "Server ID length 4 does not match configured value of 3");
  EXPECT_FALSE(encoder->IsEncoding());
}

TEST_F(LoadBalancerEncoderTest, BadFixedNonceLength) {
  TestLoadBalancerEncoderVisitor visitor;
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, &visitor, true);
  ASSERT_TRUE(encoder.has_value());
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::CreateUnencrypted(1, 3, 4);
  ASSERT_TRUE(config.has_value());
  // Fixed nonce is 5 bytes, exceeding the configured nonce length of 4.
  EXPECT_QUIC_BUG(EXPECT_FALSE(encoder->UpdateConfig(
                      *config, MakeServerId(kServerId, 3),
                      absl::string_view("\x01\x02\x03\x04\x05", 5))),
                  "Fixed nonce length 5 is greater than configured value of 4");
  EXPECT_FALSE(encoder->IsEncoding());
  EXPECT_EQ(visitor.num_adds(), 0u);

  // Also verify an existing config is left unchanged on failure.
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  EXPECT_EQ(visitor.num_adds(), 1u);
  std::optional<LoadBalancerConfig> next_config =
      LoadBalancerConfig::Create(2, 3, 4, kKey);
  ASSERT_TRUE(next_config.has_value());
  EXPECT_QUIC_BUG(EXPECT_FALSE(encoder->UpdateConfig(
                      *next_config, MakeServerId(kServerId, 3),
                      absl::string_view("\x01\x02\x03\x04\x05", 5))),
                  "Fixed nonce length 5 is greater than configured value of 4");
  EXPECT_TRUE(encoder->IsEncoding());
  EXPECT_FALSE(encoder->IsEncrypted());
  EXPECT_EQ(visitor.num_adds(), 1u);
  EXPECT_EQ(visitor.num_deletes(), 0u);
}

TEST_F(LoadBalancerEncoderTest, FailToUpdateConfigWithSameId) {
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true);
  ASSERT_TRUE(encoder.has_value());
  auto config = LoadBalancerConfig::CreateUnencrypted(1, 3, 4);
  ASSERT_TRUE(config.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  EXPECT_EQ(visitor.num_adds(), 1u);
  EXPECT_QUIC_BUG(
      EXPECT_FALSE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3))),
      "Attempting to change config with same ID");
  EXPECT_EQ(visitor.num_adds(), 1u);
}

struct LoadBalancerEncoderTestCase {
  LoadBalancerConfig config;
  QuicConnectionId connection_id;
  LoadBalancerServerId server_id;
};

TEST_F(LoadBalancerEncoderTest, UnencryptedConnectionIdTestVectors) {
  const struct LoadBalancerEncoderTestCase test_vectors[2] = {
      {
          *LoadBalancerConfig::CreateUnencrypted(0, 3, 4),
          QuicConnectionId({0x07, 0xed, 0x79, 0x3a, 0x80, 0x49, 0x71, 0x8a}),
          MakeServerId(kServerId, 3),
      },
      {
          *LoadBalancerConfig::CreateUnencrypted(1, 8, 5),
          QuicConnectionId({0x2d, 0xed, 0x79, 0x3a, 0x51, 0xd4, 0x9b, 0x8f,
                            0x5f, 0x8e, 0x98, 0x53, 0xfe, 0x93}),
          MakeServerId(kServerId, 8),
      },
  };
  for (const LoadBalancerEncoderTestCase& test : test_vectors) {
    absl::uint128 nonce =
        kTestVectorNonce >> ((16 - test.config.nonce_len()) * 8);
    random_.AddNextValues(absl::Uint128High64(nonce),
                          absl::Uint128Low64(nonce));
    auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true, 8);
    EXPECT_TRUE(encoder->UpdateConfig(test.config, test.server_id));
    EXPECT_EQ(encoder->GenerateConnectionId(), test.connection_id);
    EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder), 1);
  }
}

// Follow example in draft-ietf-quic-load-balancers-19.
TEST_F(LoadBalancerEncoderTest, FollowSpecExample) {
  const uint8_t config_id = 0, server_id_len = 3, nonce_len = 4;
  const uint8_t raw_server_id[] = {
      0x31,
      0x44,
      0x1a,
  };
  const char raw_key[] = {
      0xfd, 0xf7, 0x26, 0xa9, 0x89, 0x3e, 0xc0, 0x5c,
      0x06, 0x32, 0xd3, 0x95, 0x66, 0x80, 0xba, 0xf0,
  };
  random_.AddNextValues(0, 0x9c69c275);
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  auto config = LoadBalancerConfig::Create(config_id, server_id_len, nonce_len,
                                           absl::string_view(raw_key));
  ASSERT_TRUE(config.has_value());
  EXPECT_TRUE(
      encoder->UpdateConfig(*config, LoadBalancerServerId(raw_server_id)));
  EXPECT_TRUE(encoder->IsEncoding());
  const char raw_connection_id[] = {0x07, 0x67, 0x94, 0x7d,
                                    0x29, 0xbe, 0x05, 0x4a};
  auto expected =
      QuicConnectionId(raw_connection_id, 1 + server_id_len + nonce_len);
  EXPECT_EQ(encoder->GenerateConnectionId(), expected);
}

// Compare test vectors from Appendix B of draft-ietf-quic-load-balancers-19.
TEST_F(LoadBalancerEncoderTest, EncoderTestVectors) {
  // Try (1) the "standard" ConnectionId length of 8
  // (2) server_id_len > nonce_len, so there is a fourth decryption pass
  // (3) the single-pass encryption case
  // (4) An even total length.
  const LoadBalancerEncoderTestCase test_vectors[4] = {
      {
          *LoadBalancerConfig::Create(0, 3, 4, kKey),
          QuicConnectionId({0x07, 0x20, 0xb1, 0xd0, 0x7b, 0x35, 0x9d, 0x3c}),
          MakeServerId(kServerId, 3),
      },
      {
          *LoadBalancerConfig::Create(1, 10, 5, kKey),
          QuicConnectionId({0x2f, 0xcc, 0x38, 0x1b, 0xc7, 0x4c, 0xb4, 0xfb,
                            0xad, 0x28, 0x23, 0xa3, 0xd1, 0xf8, 0xfe, 0xd2}),
          MakeServerId(kServerId, 10),
      },
      {
          *LoadBalancerConfig::Create(2, 8, 8, kKey),
          QuicConnectionId({0x50, 0x4d, 0xd2, 0xd0, 0x5a, 0x7b, 0x0d, 0xe9,
                            0xb2, 0xb9, 0x90, 0x7a, 0xfb, 0x5e, 0xcf, 0x8c,
                            0xc3}),
          MakeServerId(kServerId, 8),
      },
      {
          *LoadBalancerConfig::Create(0, 9, 9, kKey),
          QuicConnectionId({0x12, 0x57, 0x79, 0xc9, 0xcc, 0x86, 0xbe, 0xb3,
                            0xa3, 0xa4, 0xa3, 0xca, 0x96, 0xfc, 0xe4, 0xbf,
                            0xe0, 0xcd, 0xbc}),
          MakeServerId(kServerId, 9),
      },
  };
  for (const auto& test : test_vectors) {
    auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true, 8);
    ASSERT_TRUE(encoder.has_value());
    absl::uint128 nonce =
        kTestVectorNonce >> ((16 - test.config.nonce_len()) * 8);
    random_.AddNextValues(absl::Uint128High64(nonce),
                          absl::Uint128Low64(nonce));
    EXPECT_TRUE(encoder->UpdateConfig(test.config, test.server_id));
    EXPECT_EQ(encoder->GenerateConnectionId(), test.connection_id);
  }
}

TEST_F(LoadBalancerEncoderTest, RunOutOfNonces) {
  const uint8_t server_id_len = 3;
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true, 8);
  ASSERT_TRUE(encoder.has_value());
  auto config = LoadBalancerConfig::Create(0, server_id_len, 4, kKey);
  ASSERT_TRUE(config.has_value());
  EXPECT_TRUE(
      encoder->UpdateConfig(*config, MakeServerId(kServerId, server_id_len)));
  EXPECT_EQ(visitor.num_adds(), 1u);
  LoadBalancerEncoderPeer::SetOffsetFromSeed(*encoder, UINT32_MAX - 1);
  EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder),
            UINT32_MAX - 1);
  EXPECT_EQ(encoder->GenerateConnectionId(),
            QuicConnectionId({0x07, 0x24, 0x06, 0xf1, 0x43, 0xdf, 0x6b, 0x1c}));
  EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder), UINT32_MAX);
  encoder->GenerateConnectionId();
  EXPECT_EQ(encoder->IsEncoding(), false);
  // No retire_calls except for the initial UpdateConfig.
  EXPECT_EQ(visitor.num_deletes(), 1u);
}

TEST_F(LoadBalancerEncoderTest, UnroutableConnectionId) {
  random_.AddNextValues(0x83, kNonceHigh);
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, false);
  ASSERT_TRUE(encoder.has_value());
  auto connection_id = encoder->GenerateConnectionId();
  // The first byte is the config_id (0xe0) xored with (0x83 & 0x1f).
  // The remaining bytes are random, and therefore match kNonceHigh.
  QuicConnectionId expected({0xe3, 0x5d, 0x52, 0xde, 0x4d, 0xe3, 0xe7, 0x21});
  EXPECT_EQ(expected, connection_id);
}

TEST_F(LoadBalancerEncoderTest, NonDefaultUnroutableConnectionIdLength) {
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true, 9);
  ASSERT_TRUE(encoder.has_value());
  QuicConnectionId connection_id = encoder->GenerateConnectionId();
  EXPECT_EQ(connection_id.length(), 9);
}

TEST_F(LoadBalancerEncoderTest, DeleteConfigWhenNoConfigExists) {
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true);
  ASSERT_TRUE(encoder.has_value());
  encoder->DeleteConfig();
  EXPECT_EQ(visitor.num_deletes(), 0u);
}

TEST_F(LoadBalancerEncoderTest, AddConfig) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true);
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  EXPECT_EQ(visitor.num_adds(), 1u);
  EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder), 0);
  EXPECT_TRUE(encoder->IsEncoding());
  EXPECT_FALSE(encoder->IsEncrypted());
  encoder->GenerateConnectionId();
  EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder), 1);
  EXPECT_EQ(visitor.num_deletes(), 0u);
}

TEST_F(LoadBalancerEncoderTest, UpdateConfig) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true);
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  config = LoadBalancerConfig::Create(1, 4, 4, kKey);
  ASSERT_TRUE(config.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 4)));
  EXPECT_EQ(visitor.num_adds(), 2u);
  EXPECT_EQ(visitor.num_deletes(), 1u);
  EXPECT_TRUE(encoder->IsEncoding());
  EXPECT_TRUE(encoder->IsEncrypted());
}

TEST_F(LoadBalancerEncoderTest, DeleteConfig) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  TestLoadBalancerEncoderVisitor visitor;
  auto encoder = LoadBalancerEncoder::Create(random_, &visitor, true);
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  encoder->DeleteConfig();
  EXPECT_EQ(visitor.num_adds(), 1u);
  EXPECT_EQ(visitor.num_deletes(), 1u);
  EXPECT_FALSE(encoder->IsEncoding());
  EXPECT_FALSE(encoder->IsEncrypted());
}

TEST_F(LoadBalancerEncoderTest, DeleteConfigNoVisitor) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true);
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  encoder->DeleteConfig();
  EXPECT_FALSE(encoder->IsEncoding());
  EXPECT_FALSE(encoder->IsEncrypted());
}

TEST_F(LoadBalancerEncoderTest, MaybeReplaceConnectionIdReturnsNoChange) {
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, false);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_EQ(encoder->MaybeReplaceConnectionId(TestConnectionId(1),
                                              ParsedQuicVersion::Q046()),
            std::nullopt);
}

TEST_F(LoadBalancerEncoderTest, MaybeReplaceConnectionIdReturnsChange) {
  random_.AddNextValues(0x83, kNonceHigh);
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, false);
  ASSERT_TRUE(encoder.has_value());
  // The first byte is the config_id (0xc0) xored with (0x83 & 0x3f).
  // The remaining bytes are random, and therefore match kNonceHigh.
  QuicConnectionId expected({0xe3, 0x5d, 0x52, 0xde, 0x4d, 0xe3, 0xe7, 0x21});
  EXPECT_EQ(*encoder->MaybeReplaceConnectionId(TestConnectionId(1),
                                               ParsedQuicVersion::RFCv1()),
            expected);
}

TEST_F(LoadBalancerEncoderTest, GenerateNextConnectionIdReturnsNoChange) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true);
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 3)));
  EXPECT_EQ(encoder->GenerateNextConnectionId(TestConnectionId(1)),
            std::nullopt);
}

TEST_F(LoadBalancerEncoderTest, GenerateNextConnectionIdReturnsChange) {
  random_.AddNextValues(0x83, kNonceHigh);
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, false);
  ASSERT_TRUE(encoder.has_value());
  // The first byte is the config_id (0xc0) xored with (0x83 & 0x3f).
  // The remaining bytes are random, and therefore match kNonceHigh.
  QuicConnectionId expected({0xe3, 0x5d, 0x52, 0xde, 0x4d, 0xe3, 0xe7, 0x21});
  EXPECT_EQ(*encoder->GenerateNextConnectionId(TestConnectionId(1)), expected);
}

TEST_F(LoadBalancerEncoderTest, ConnectionIdLengthsEncoded) {
  // The first byte literally encodes the length.
  auto len_encoder = LoadBalancerEncoder::Create(random_, nullptr, true);
  ASSERT_TRUE(len_encoder.has_value());
  EXPECT_EQ(len_encoder->ConnectionIdLength(0xe8), 9);
  EXPECT_EQ(len_encoder->ConnectionIdLength(0x4a), 11);
  EXPECT_EQ(len_encoder->ConnectionIdLength(0x09), 10);
  // The length is not self-encoded anymore.
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, false);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_EQ(encoder->ConnectionIdLength(0xe8), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x4a), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x09), kQuicDefaultConnectionIdLength);
  // Add config ID 0, so that ID now returns a different length.
  uint8_t config_id = 0;
  uint8_t server_id_len = 3;
  uint8_t nonce_len = 6;
  uint8_t config_0_len = server_id_len + nonce_len + 1;
  auto config0 = LoadBalancerConfig::CreateUnencrypted(config_id, server_id_len,
                                                       nonce_len);
  ASSERT_TRUE(config0.has_value());
  EXPECT_TRUE(
      encoder->UpdateConfig(*config0, MakeServerId(kServerId, server_id_len)));
  EXPECT_EQ(encoder->ConnectionIdLength(0xe8), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x4a), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x09), config_0_len);
  // Replace config ID 0 with 1. There are probably still packets with config
  // ID 0 arriving, so keep that length in memory.
  config_id = 1;
  nonce_len++;
  uint8_t config_1_len = server_id_len + nonce_len + 1;
  auto config1 = LoadBalancerConfig::CreateUnencrypted(config_id, server_id_len,
                                                       nonce_len);
  ASSERT_TRUE(config1.has_value());
  // Old config length still there after replacement
  EXPECT_TRUE(
      encoder->UpdateConfig(*config1, MakeServerId(kServerId, server_id_len)));
  EXPECT_EQ(encoder->ConnectionIdLength(0xe8), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x2a), config_1_len);
  EXPECT_EQ(encoder->ConnectionIdLength(0x09), config_0_len);
  // Old config length still there after delete
  encoder->DeleteConfig();
  EXPECT_EQ(encoder->ConnectionIdLength(0xe8), kQuicDefaultConnectionIdLength);
  EXPECT_EQ(encoder->ConnectionIdLength(0x2a), config_1_len);
  EXPECT_EQ(encoder->ConnectionIdLength(0x09), config_0_len);
}

// Test that the encoder doesn't crash if the nonce is max length.
TEST_F(LoadBalancerEncoderTest, NonceIs16Bytes) {
  auto config = LoadBalancerConfig::CreateUnencrypted(0, 1, 16);
  ASSERT_TRUE(config.has_value());
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true);
  uint8_t server_id[] = {0x3e};
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(server_id, 1)));
  EXPECT_TRUE(encoder
                  ->MaybeReplaceConnectionId(TestConnectionId(1),
                                             ParsedQuicVersion::RFCv1())
                  .has_value());
  EXPECT_EQ(encoder->IsEncoding(), true);
}

TEST_F(LoadBalancerEncoderTest, NonceIncrementsInNetworkByteOrder) {
  const uint8_t raw_server_id[] = {0x31, 0x44, 0x1a};
  const char raw_key[] = {
      0xfd, 0xf7, 0x26, 0xa9, 0x89, 0x3e, 0xc0, 0x5c,
      0x06, 0x32, 0xd3, 0x95, 0x66, 0x80, 0xba, 0xf0,
  };
  auto config =
      LoadBalancerConfig::Create(0, 3, 4, absl::string_view(raw_key, 16));
  ASSERT_TRUE(config.has_value());
  // Start one below the spec example nonce 0x9c69c275.
  random_.AddNextValues(0, 0x9c69c274);
  auto encoder = LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(
      encoder->UpdateConfig(*config, LoadBalancerServerId(raw_server_id)));
  // First CID uses 0x9c69c274; second CID increments the least significant byte
  // to 0x9c69c275 and matches the spec example output.
  encoder->GenerateConnectionId();
  EXPECT_EQ(encoder->GenerateConnectionId(),
            QuicConnectionId({0x07, 0x67, 0x94, 0x7d, 0x29, 0xbe, 0x05, 0x4a}));
}

TEST_F(LoadBalancerEncoderTest, FixedNonceFullLength) {
  static constexpr uint8_t kLocalServerId[] = {0x31, 0x44, 0x1a};
  static constexpr absl::string_view kLocalKey =
      "\xfd\xf7\x26\xa9\x89\x3e\xc0\x5c"
      "\x06\x32\xd3\x95\x66\x80\xba\xf0";
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 3, 4, kLocalKey);
  ASSERT_TRUE(config.has_value());
  const QuicConnectionId expected(
      {0x07, 0x67, 0x94, 0x7d, 0x29, 0xbe, 0x05, 0x4a});

  // Exact nonce_len fixed_nonce overrides the random nonce completely.
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config,
                                    LoadBalancerServerId(kLocalServerId),
                                    absl::string_view("\x9c\x69\xc2\x75", 4)));
  EXPECT_EQ(encoder->GenerateConnectionId(), expected);
  EXPECT_TRUE(encoder->IsEncoding());
  EXPECT_EQ(LoadBalancerEncoderPeer::GetOffsetFromSeed(*encoder), 1);
}

TEST_F(LoadBalancerEncoderTest, FixedNoncePartialUsesRandomRemainingBytes) {
  const uint8_t raw_server_id[] = {0x31, 0x44, 0x1a};
  const char raw_key[] = {
      0xfd, 0xf7, 0x26, 0xa9, 0x89, 0x3e, 0xc0, 0x5c,
      0x06, 0x32, 0xd3, 0x95, 0x66, 0x80, 0xba, 0xf0,
  };
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 3, 4, absl::string_view(raw_key, 16));
  ASSERT_TRUE(config.has_value());
  const QuicConnectionId expected(
      {0x07, 0x67, 0x94, 0x7d, 0x29, 0xbe, 0x05, 0x4a});

  // Top 2 bytes of random value (0x1111) are replaced by fixed_nonce (0x9c69),
  // while bottom 2 bytes (0xc275) are retained.
  random_.AddNextValues(0xffffffffffffffff, 0x111111111111c275);
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config,
                                    LoadBalancerServerId(raw_server_id),
                                    absl::string_view("\x9c\x69", 2)));
  EXPECT_EQ(encoder->GenerateConnectionId(), expected);
}

TEST_F(LoadBalancerEncoderTest, FixedNoncePartialLongerThanEightBytes) {
  // Uses Appendix B.2 vector 3: server_id_len=9, nonce_len=9,
  // nonce=ee080dbf48c0d1e55d.
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 9, 9, kKey);
  ASSERT_TRUE(config.has_value());
  const QuicConnectionId expected({0x12, 0x57, 0x79, 0xc9, 0xcc, 0x86, 0xbe,
                                   0xb3, 0xa3, 0xa4, 0xa3, 0xca, 0x96, 0xfc,
                                   0xe4, 0xbf, 0xe0, 0xcd, 0xbc});

  // Fix the 3 most significant bytes (ee080d); bottom 6 bytes (bf48c0d1e55d)
  // come from random_.
  random_.AddNextValues(0xffffffffffffffff, 0xffffbf48c0d1e55d);
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, MakeServerId(kServerId, 9),
                                    absl::string_view("\xee\x08\x0d", 3)));
  EXPECT_EQ(encoder->GenerateConnectionId(), expected);
}

TEST_F(LoadBalancerEncoderTest, FixedNonceCarriesAndWrapsAcrossFullNonceLen) {
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 3, 4, kKey);
  ASSERT_TRUE(config.has_value());
  const LoadBalancerServerId server_id = MakeServerId(kServerId, 3);

  // Initialize nonce to 0x1234ffff (fixed_nonce = 0x1234, random low = 0xffff).
  random_.AddNextValues(0, 0x0000ffff);
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, server_id,
                                    absl::string_view("\x12\x34", 2)));

  // Reference encoder starting at 0x12350000 via full fixed_nonce.
  std::optional<LoadBalancerEncoder> reference_carry =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(reference_carry.has_value());
  EXPECT_TRUE(reference_carry->UpdateConfig(
      *config, server_id, absl::string_view("\x12\x35\x00\x00", 4)));

  // First CID uses 0x1234ffff; second CID carries into fixed bytes ->
  // 0x12350000.
  encoder->GenerateConnectionId();
  EXPECT_EQ(encoder->GenerateConnectionId(),
            reference_carry->GenerateConnectionId());

  // Full fixed_nonce of 0xffffffff wraps to 0x00000000 on next CID.
  std::optional<LoadBalancerEncoder> wrap_encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(wrap_encoder.has_value());
  EXPECT_TRUE(wrap_encoder->UpdateConfig(
      *config, server_id, absl::string_view("\xff\xff\xff\xff", 4)));
  std::optional<LoadBalancerEncoder> zero_encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(zero_encoder.has_value());
  EXPECT_TRUE(zero_encoder->UpdateConfig(
      *config, server_id, absl::string_view("\x00\x00\x00\x00", 4)));

  wrap_encoder->GenerateConnectionId();
  EXPECT_TRUE(wrap_encoder->IsEncoding());
  EXPECT_EQ(wrap_encoder->GenerateConnectionId(),
            zero_encoder->GenerateConnectionId());
}

TEST_F(LoadBalancerEncoderTest, FixedNonceEmbeddedNulAndHighBitBytes) {
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 3, 4, kKey);
  ASSERT_TRUE(config.has_value());
  const LoadBalancerServerId server_id = MakeServerId(kServerId, 3);

  // Reference encoder with random nonce 0x00ff8000.
  random_.AddNextValues(0, 0x00ff8000);
  std::optional<LoadBalancerEncoder> reference =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(reference.has_value());
  EXPECT_TRUE(reference->UpdateConfig(*config, server_id));

  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, server_id,
                                    absl::string_view("\x00\xff\x80\x00", 4)));
  EXPECT_EQ(encoder->GenerateConnectionId(), reference->GenerateConnectionId());
}

TEST_F(LoadBalancerEncoderTest, FixedNonceUnencryptedStillHashesFullNonce) {
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::CreateUnencrypted(0, 3, 4);
  ASSERT_TRUE(config.has_value());
  const LoadBalancerServerId server_id = MakeServerId(kServerId, 3);
  const QuicConnectionId expected(
      {0x07, 0xed, 0x79, 0x3a, 0x80, 0x49, 0x71, 0x8a});

  random_.AddNextValues(0, 0xdead0dbf);
  std::optional<LoadBalancerEncoder> encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true, 8);
  ASSERT_TRUE(encoder.has_value());
  EXPECT_TRUE(encoder->UpdateConfig(*config, server_id,
                                    absl::string_view("\xee\x08", 2)));
  EXPECT_EQ(encoder->GenerateConnectionId(), expected);
}

TEST_F(LoadBalancerEncoderTest, FixedNonceSixteenBytes) {
  std::optional<LoadBalancerConfig> config =
      LoadBalancerConfig::Create(0, 1, 16, kKey);
  ASSERT_TRUE(config.has_value());
  const uint8_t server_id[] = {0x3e};

  // Partial 1-byte fixed_nonce with 15 random bytes (random_bits = 120).
  random_.AddNextValues(0xff02030405060708, 0x090a0b0c0d0e0f10);
  std::optional<LoadBalancerEncoder> partial_encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true);
  ASSERT_TRUE(partial_encoder.has_value());
  EXPECT_TRUE(partial_encoder->UpdateConfig(*config, MakeServerId(server_id, 1),
                                            absl::string_view("\x01", 1)));

  // Full 16-byte fixed_nonce.
  constexpr absl::string_view kFullFixed(
      "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10", 16);
  std::optional<LoadBalancerEncoder> full_encoder =
      LoadBalancerEncoder::Create(random_, nullptr, true);
  ASSERT_TRUE(full_encoder.has_value());
  EXPECT_TRUE(full_encoder->UpdateConfig(*config, MakeServerId(server_id, 1),
                                         kFullFixed));

  // Reference encoder with identical 128-bit random nonce.
  random_.AddNextValues(0x0102030405060708, 0x090a0b0c0d0e0f10);
  std::optional<LoadBalancerEncoder> reference =
      LoadBalancerEncoder::Create(random_, nullptr, true);
  ASSERT_TRUE(reference.has_value());
  EXPECT_TRUE(reference->UpdateConfig(*config, MakeServerId(server_id, 1)));

  const QuicConnectionId expected = reference->GenerateConnectionId();
  EXPECT_EQ(partial_encoder->GenerateConnectionId(), expected);
  EXPECT_EQ(full_encoder->GenerateConnectionId(), expected);
}

}  // namespace

}  // namespace test

}  // namespace quic
