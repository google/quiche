// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_TEST_UTILS_H_
#define QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_TEST_UTILS_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "absl/base/attributes.h"
#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/qbone/platform/virtio_net_header.h"

namespace quic::test {

// TCP flags.
inline constexpr uint8_t kTcpFin = 0x01;
inline constexpr uint8_t kTcpSyn = 0x02;
inline constexpr uint8_t kTcpRst = 0x04;
inline constexpr uint8_t kTcpPsh = 0x08;
inline constexpr uint8_t kTcpAck = 0x10;
inline constexpr uint8_t kTcpUrg = 0x20;
inline constexpr uint8_t kTcpEce = 0x40;
inline constexpr uint8_t kTcpCwr = 0x80;

// What a TCP packet over IPv6 is made of, for a test.
struct TestTcpPacket {
  std::string source = "2001:db8::1";
  std::string destination = "2001:db8::2";
  uint16_t source_port = 1000;
  uint16_t destination_port = 2000;
  uint8_t traffic_class = 0;
  uint32_t flow_label = 0x12345;
  uint8_t hop_limit = 64;
  uint32_t sequence_number = 0;
  uint32_t ack_number = 7000;
  uint8_t flags = kTcpAck;
  uint16_t window = 4096;
  uint16_t urgent_pointer = 0;
  // A multiple of 4 bytes.
  std::string options;
  std::string payload;
};

// Returns the bytes of `packet`, IPv6 header included, with a valid checksum.
std::string SerializeTcpPacket(const TestTcpPacket& packet);

// Returns `count` packets like `first`, whose payloads of `payload_size` bytes
// follow each other in sequence. Each payload repeats one letter: 'a' in the
// first packet, 'b' in the second, and so on.
std::vector<std::string> SerializeTcpSegments(TestTcpPacket first, int count,
                                              size_t payload_size);

// Cuts `packet` (starting at the IPv6 header), written behind `vnet_hdr` and an
// optional `l2_header_size`-byte L2 header (e.g., ETH_HLEN for TAP, not present
// in `packet`), into the packets that the kernel would make of it, each with
// its checksum. With a header for a single segment, that is `packet` itself.
// Returns an InvalidArgumentError if the header or packet is not what the
// kernel accepts for a packet of several TCP segments.
absl::StatusOr<std::vector<std::string>> SegmentLikeTheKernel(
    const virtio_net_hdr& vnet_hdr, absl::string_view packet,
    size_t l2_header_size = 0);

// Returns a byte view aliasing `packet`.
absl::Span<const std::byte> AsBytes(
    absl::string_view packet ABSL_ATTRIBUTE_LIFETIME_BOUND);

}  // namespace quic::test

#endif  // QUICHE_QUIC_QBONE_BONNET_TCP_SEGMENT_MERGER_TEST_UTILS_H_
