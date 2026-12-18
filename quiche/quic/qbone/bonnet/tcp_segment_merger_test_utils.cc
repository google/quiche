// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/qbone/bonnet/tcp_segment_merger_test_utils.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/types/span.h"
#include "quiche/quic/qbone/bonnet/tcp_segment_merger.h"
#include "quiche/quic/qbone/platform/virtio_net_header.h"
#include "quiche/common/internet_checksum.h"
#include "quiche/common/platform/api/quiche_logging.h"

namespace quic::test {
namespace {

// Offsets in the TCP header.
constexpr size_t kFlagsOffset = 13;
constexpr size_t kChecksumOffset = 16;

// Returns the checksum of `tcp_segment`, a TCP header and its payload, as it
// goes in the header. Whatever is in the checksum field counts as zero.
uint16_t TcpChecksum(const ip6_hdr& ip_header, absl::string_view tcp_segment) {
  QUICHE_CHECK_GE(tcp_segment.size(), sizeof(tcphdr));
  std::string segment(tcp_segment);
  memset(&segment[kChecksumOffset], 0, sizeof(uint16_t));
  quiche::InternetChecksum checksum = TcpSegmentMerger::PseudoHeaderChecksum(
      absl::MakeConstSpan(reinterpret_cast<const std::byte*>(&ip_header),
                          sizeof(ip_header)),
      segment.size());
  checksum.Update(segment);
  return checksum.Value();
}

}  // namespace

std::string SerializeTcpPacket(const TestTcpPacket& packet) {
  QUICHE_CHECK_EQ(packet.options.size() % 4, 0u);
  QUICHE_CHECK_LE(packet.options.size(), 40u);

  tcphdr tcp_header = {};
  tcp_header.source = htons(packet.source_port);
  tcp_header.dest = htons(packet.destination_port);
  tcp_header.seq = htonl(packet.sequence_number);
  tcp_header.ack_seq = htonl(packet.ack_number);
  tcp_header.doff = (sizeof(tcphdr) + packet.options.size()) / 4;
  tcp_header.window = htons(packet.window);
  tcp_header.urg_ptr = htons(packet.urgent_pointer);
  std::string tcp_segment =
      absl::StrCat(absl::string_view(reinterpret_cast<const char*>(&tcp_header),
                                     sizeof(tcp_header)),
                   packet.options, packet.payload);
  tcp_segment[kFlagsOffset] = packet.flags;

  QUICHE_CHECK_LE(tcp_segment.size(), std::numeric_limits<uint16_t>::max());
  ip6_hdr ip_header = {};
  ip_header.ip6_flow = htonl(6u << 28 | uint32_t{packet.traffic_class} << 20 |
                             packet.flow_label);
  ip_header.ip6_plen = htons(tcp_segment.size());
  ip_header.ip6_nxt = IPPROTO_TCP;
  ip_header.ip6_hops = packet.hop_limit;
  QUICHE_CHECK_EQ(
      inet_pton(AF_INET6, packet.source.c_str(), &ip_header.ip6_src), 1);
  QUICHE_CHECK_EQ(
      inet_pton(AF_INET6, packet.destination.c_str(), &ip_header.ip6_dst), 1);

  const uint16_t checksum = TcpChecksum(ip_header, tcp_segment);
  memcpy(&tcp_segment[kChecksumOffset], &checksum, sizeof(checksum));
  return absl::StrCat(
      absl::string_view(reinterpret_cast<const char*>(&ip_header),
                        sizeof(ip_header)),
      tcp_segment);
}

std::vector<std::string> SerializeTcpSegments(TestTcpPacket first, int count,
                                              size_t payload_size) {
  QUICHE_CHECK_GE(count, 0);
  std::vector<std::string> packets;
  packets.reserve(count);
  for (int i = 0; i < count; ++i) {
    first.payload = std::string(payload_size, 'a' + i % 26);
    packets.push_back(SerializeTcpPacket(first));
    first.sequence_number += payload_size;
  }
  return packets;
}

absl::StatusOr<std::vector<std::string>> SegmentLikeTheKernel(
    const virtio_net_hdr& vnet_hdr, absl::string_view packet,
    size_t l2_header_size) {
  if (vnet_hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE) {
    if (vnet_hdr.flags != 0 || vnet_hdr.hdr_len != 0 ||
        vnet_hdr.csum_start != 0) {
      return absl::InvalidArgumentError(absl::StrCat(
          "Expected zeroed flags/hdr_len/csum_start for GSO_NONE, got flags=",
          vnet_hdr.flags, " hdr_len=", vnet_hdr.hdr_len,
          " csum_start=", vnet_hdr.csum_start));
    }
    return std::vector<std::string>{std::string(packet)};
  }
  if (vnet_hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Expected VIRTIO_NET_HDR_GSO_TCPV6, got ", vnet_hdr.gso_type));
  }
  if (vnet_hdr.flags != VIRTIO_NET_HDR_F_NEEDS_CSUM) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Expected VIRTIO_NET_HDR_F_NEEDS_CSUM, got ", vnet_hdr.flags));
  }
  const size_t expected_csum_start = l2_header_size + sizeof(ip6_hdr);
  if (vnet_hdr.csum_start != expected_csum_start) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected csum_start == ", expected_csum_start, ", got ",
                     vnet_hdr.csum_start));
  }
  if (vnet_hdr.csum_offset != kChecksumOffset) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected csum_offset == ", kChecksumOffset, ", got ",
                     vnet_hdr.csum_offset));
  }
  // Linux's virtio_net_hdr_to_skb() clamps SKB_GSO_TCPV6 gso_size up to
  // TCP_MIN_GSO_SIZE (8 bytes).
  if (vnet_hdr.gso_size < 8) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected gso_size >= 8, got ", vnet_hdr.gso_size));
  }
  const size_t min_l3_hdr_len = sizeof(ip6_hdr) + sizeof(tcphdr);
  if (vnet_hdr.hdr_len < l2_header_size + min_l3_hdr_len) {
    return absl::InvalidArgumentError(
        absl::StrCat("Invalid hdr_len ", vnet_hdr.hdr_len,
                     " for l2_header_size ", l2_header_size));
  }
  const size_t l3_hdr_len = vnet_hdr.hdr_len - l2_header_size;
  if (packet.size() < l3_hdr_len) {
    return absl::InvalidArgumentError(
        absl::StrCat("Invalid hdr_len ", vnet_hdr.hdr_len,
                     " for packet of size ", packet.size()));
  }

  const absl::string_view headers = packet.substr(0, l3_hdr_len);
  const absl::string_view payload = packet.substr(l3_hdr_len);
  // More than one segment, or the kernel takes the packet for a single one.
  if (payload.size() <= vnet_hdr.gso_size) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected payload size (", payload.size(),
                     ") > gso_size (", vnet_hdr.gso_size, ")"));
  }
  ip6_hdr merged_ip_header;
  memcpy(&merged_ip_header, headers.data(), sizeof(merged_ip_header));
  if (ntohs(merged_ip_header.ip6_plen) != packet.size() - sizeof(ip6_hdr)) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected ip6_plen == ", packet.size() - sizeof(ip6_hdr),
                     ", got ", ntohs(merged_ip_header.ip6_plen)));
  }
  tcphdr merged_tcp_header;
  memcpy(&merged_tcp_header, headers.data() + sizeof(ip6_hdr),
         sizeof(merged_tcp_header));
  if (sizeof(ip6_hdr) + merged_tcp_header.doff * 4 != l3_hdr_len) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Expected hdr_len == ",
        l2_header_size + sizeof(ip6_hdr) + merged_tcp_header.doff * 4, ", got ",
        vnet_hdr.hdr_len));
  }

  // The checksum field must hold the sum of the pseudo-header, which the
  // kernel completes for each segment: the complement of the checksum of the
  // pseudo-header alone.
  const quiche::InternetChecksum pseudo_header_checksum =
      TcpSegmentMerger::PseudoHeaderChecksum(AsBytes(headers),
                                             packet.size() - sizeof(ip6_hdr));
  uint16_t pseudo_header_sum;
  memcpy(&pseudo_header_sum, &headers[sizeof(ip6_hdr) + kChecksumOffset],
         sizeof(pseudo_header_sum));
  const uint16_t expected_pseudo_header_sum =
      static_cast<uint16_t>(~pseudo_header_checksum.Value());
  if (pseudo_header_sum != expected_pseudo_header_sum) {
    return absl::InvalidArgumentError(
        absl::StrCat("Expected pseudo-header sum ", expected_pseudo_header_sum,
                     ", got ", pseudo_header_sum));
  }

  std::vector<std::string> segments;
  segments.reserve((payload.size() + vnet_hdr.gso_size - 1) /
                   vnet_hdr.gso_size);
  for (size_t offset = 0; offset < payload.size();
       offset += vnet_hdr.gso_size) {
    const absl::string_view segment_payload =
        payload.substr(offset, vnet_hdr.gso_size);
    const bool last = offset + segment_payload.size() == payload.size();
    std::string segment = absl::StrCat(headers, segment_payload);

    ip6_hdr ip_header = merged_ip_header;
    ip_header.ip6_plen = htons(segment.size() - sizeof(ip6_hdr));
    memcpy(segment.data(), &ip_header, sizeof(ip_header));
    // Each segment has its own sequence number, and only the last has PSH.
    tcphdr tcp_header = merged_tcp_header;
    tcp_header.seq = htonl(ntohl(merged_tcp_header.seq) + offset);
    memcpy(&segment[sizeof(ip6_hdr)], &tcp_header, sizeof(tcp_header));
    if (!last) {
      segment[sizeof(ip6_hdr) + kFlagsOffset] &= ~kTcpPsh;
    }
    const uint16_t checksum = TcpChecksum(
        ip_header, absl::string_view(segment).substr(sizeof(ip6_hdr)));
    memcpy(&segment[sizeof(ip6_hdr) + kChecksumOffset], &checksum,
           sizeof(checksum));
    segments.push_back(std::move(segment));
  }
  return segments;
}

absl::Span<const std::byte> AsBytes(absl::string_view packet) {
  return absl::MakeConstSpan(reinterpret_cast<const std::byte*>(packet.data()),
                             packet.size());
}

}  // namespace quic::test
