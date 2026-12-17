// Copyright 2025 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/quic_types.h"

#include "absl/strings/str_cat.h"
#include "quiche/quic/platform/api/quic_test.h"

namespace quic {
namespace {

TEST(PacketHeaderFormatTest, Stringify) {
  EXPECT_EQ(absl::StrCat(IETF_QUIC_LONG_HEADER_PACKET),
            "IETF_QUIC_LONG_HEADER_PACKET");
  EXPECT_EQ(absl::StrCat(IETF_QUIC_SHORT_HEADER_PACKET),
            "IETF_QUIC_SHORT_HEADER_PACKET");
  EXPECT_EQ(absl::StrCat(GOOGLE_QUIC_Q043_PACKET), "GOOGLE_QUIC_Q043_PACKET");
  EXPECT_EQ(absl::StrCat(static_cast<PacketHeaderFormat>(0xff)),
            "Unknown (255)");
}

TEST(QuicIetfFrameTypeStringTest, Stringify) {
  EXPECT_EQ(QuicIetfFrameTypeString(IETF_ACK), "IETF_ACK");
  EXPECT_EQ(QuicIetfFrameTypeString(IETF_ACK_ECN), "IETF_ACK_ECN");
  EXPECT_EQ(QuicIetfFrameTypeString(IETF_ACK_RECEIVE_TIMESTAMPS),
            "IETF_ACK_RECEIVE_TIMESTAMPS");
  EXPECT_EQ(QuicIetfFrameTypeString(IETF_ACK_RECEIVE_TIMESTAMPS_ECN),
            "IETF_ACK_RECEIVE_TIMESTAMPS_ECN");
  EXPECT_EQ(QuicIetfFrameTypeString(static_cast<QuicIetfFrameType>(0x1234)),
            "Private value (4660)");
}

TEST(QuicSSLConfigTest, Equality) {
  QuicSSLConfig config1;
  QuicSSLConfig config2;
  EXPECT_EQ(config1, config2);

  config1.reject_unusable_ech_config = true;
  EXPECT_NE(config1, config2);
  config2.reject_unusable_ech_config = true;
  EXPECT_EQ(config1, config2);

  config1.require_address_token_for_zero_rtt = true;
  EXPECT_NE(config1, config2);
  config2.require_address_token_for_zero_rtt = true;
  EXPECT_EQ(config1, config2);
}

TEST(QuicReceiveTimestampEnumsTest, Stringify) {
  EXPECT_EQ(absl::StrCat(QuicReceiveTimestampSource::kUnknown), "kUnknown");
  EXPECT_EQ(absl::StrCat(QuicReceiveTimestampSource::kDefaultClock),
            "kDefaultClock");
  EXPECT_EQ(absl::StrCat(QuicReceiveTimestampSource::kKernelTimestamp),
            "kKernelTimestamp");

  EXPECT_EQ(absl::StrCat(QuicReceiveTimestampSourcePolicy::kDefaultClockOnly),
            "kDefaultClockOnly");
  EXPECT_EQ(
      absl::StrCat(QuicReceiveTimestampSourcePolicy::kKernelTimestampsOnly),
      "kKernelTimestampsOnly");
  EXPECT_EQ(absl::StrCat(
                QuicReceiveTimestampSourcePolicy::kKernelTimestampsPreferred),
            "kKernelTimestampsPreferred");
}

}  // namespace
}  // namespace quic
