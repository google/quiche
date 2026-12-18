// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/qbone/bonnet/tcp_segment_merger.h"

#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <sys/uio.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

#include "absl/base/nullability.h"
#include "absl/types/span.h"
#include "quiche/quic/qbone/platform/virtio_net_header.h"
#include "quiche/common/internet_checksum.h"
#include "quiche/common/platform/api/quiche_logging.h"
#include "quiche/common/quiche_endian.h"

namespace quic {
namespace {

using ::quiche::QuicheEndian;

constexpr size_t kMinHeadersSize = sizeof(ip6_hdr) + sizeof(tcphdr);
// The data offset has 4 bits and counts 32-bit words.
constexpr size_t kMaxTcpHeaderSize = 15 * 4;
// The IPv6 header has 16 bits for the payload length. This keeps the whole
// merged packet within 16 bits, which is a little less.
constexpr size_t kMaxMergedPacketSize = std::numeric_limits<uint16_t>::max();
// Linux's TCP_MIN_GSO_SIZE (TCP_MIN_SND_MSS - MAX_TCP_OPTION_SPACE = 8).
// virtio_net_hdr_to_skb() clamps SKB_GSO_TCPV6 gso_size up to this minimum,
// which changes segmentation boundaries and causes tcp_gso_segment() to drop
// packets with TCP options when total payload <= 8.
constexpr size_t kMinGsoSize = 8;

// <netinet/tcp.h> has TH_FIN to TH_URG, but not CWR.
constexpr uint8_t kTcpFlagCwr = 0x80;

struct FixedHeaders {
  ip6_hdr ip;
  tcphdr tcp;
};

FixedHeaders ReadFixedHeaders(absl::Span<const std::byte> packet) {
  QUICHE_DCHECK_GE(packet.size(), kMinHeadersSize);
  FixedHeaders headers;
  memcpy(&headers.ip, packet.data(), sizeof(headers.ip));
  memcpy(&headers.tcp, packet.subspan(sizeof(ip6_hdr)).data(),
         sizeof(headers.tcp));
  return headers;
}

void WriteFixedHeaders(absl::Span<std::byte> packet,
                       const FixedHeaders& headers) {
  QUICHE_DCHECK_GE(packet.size(), kMinHeadersSize);
  memcpy(packet.data(), &headers.ip, sizeof(headers.ip));
  memcpy(packet.subspan(sizeof(ip6_hdr)).data(), &headers.tcp,
         sizeof(headers.tcp));
}

// Returns whether the checksum of the TCP segment in `packet`, an IPv6 packet,
// is right. Summed with the pseudo-header and the rest of the segment, it
// should give all ones (RFC 1071).
bool HasValidTcpChecksum(absl::Span<const std::byte> packet) {
  QUICHE_DCHECK_GE(packet.size(), sizeof(ip6_hdr));
  const absl::Span<const std::byte> tcp = packet.subspan(sizeof(ip6_hdr));
  quiche::InternetChecksum checksum =
      TcpSegmentMerger::PseudoHeaderChecksum(packet, tcp.size());
  checksum.Update(reinterpret_cast<const uint8_t*>(tcp.data()), tcp.size());
  // Value() is the complement of the folded sum (which should be all ones), so
  // it should be 0.
  return checksum.Value() == 0;
}

// Returns whether `packet_headers` and `first_headers` (already matched on IPv6
// addresses and TCP ports) have identical IPv6 and TCP headers apart from the
// per-segment fields (payload length, sequence number, checksum, and PSH).
bool HasMatchingHeaders(absl::Span<const std::byte> first_headers,
                        absl::Span<const std::byte> packet_headers) {
  QUICHE_DCHECK_GE(first_headers.size(), kMinHeadersSize);
  QUICHE_DCHECK_GE(packet_headers.size(), kMinHeadersSize);
  if (first_headers.size() != packet_headers.size()) {
    return false;
  }
  const FixedHeaders first = ReadFixedHeaders(first_headers);
  const FixedHeaders packet = ReadFixedHeaders(packet_headers);
  // Version, traffic class, flow label, and hop limit.
  return packet.ip.ip6_flow == first.ip.ip6_flow &&
         packet.ip.ip6_hlim == first.ip.ip6_hlim &&
         // ACK number, reserved bits, window, and urgent pointer.
         packet.tcp.th_ack == first.tcp.th_ack &&
         packet.tcp.th_x2 == first.tcp.th_x2 &&
         // Flags must match except PSH, which may be set on the last segment.
         ((packet.tcp.th_flags ^ first.tcp.th_flags) & ~TH_PUSH) == 0 &&
         packet.tcp.th_win == first.tcp.th_win &&
         packet.tcp.th_urp == first.tcp.th_urp &&
         // TCP options.
         packet_headers.subspan(kMinHeadersSize) ==
             first_headers.subspan(kMinHeadersSize);
}

}  // namespace

TcpSegmentMerger::TcpSegmentMerger(WritePacketCallback write_packet,
                                   const Options& options)
    : write_packet_(std::move(write_packet)), options_(options) {
  QUICHE_DCHECK(write_packet_ != nullptr);
  QUICHE_CHECK_GE(options_.max_segments, 1);
  QUICHE_CHECK_GE(options_.max_flows, 1);
  QUICHE_CHECK_LE(options_.l2_header_size,
                  kMaxMergedPacketSize - sizeof(ip6_hdr) - kMaxTcpHeaderSize);
  flows_.resize(options_.max_flows);
  iov_.resize(size_t{1} + static_cast<size_t>(options_.max_segments));
  for (Flow& flow : flows_) {
    flow.segments.resize(options_.max_segments);
  }
  if (!options_.packets_outlive_merge) {
    copies_.resize(options_.max_held_bytes);
  }
}

bool TcpSegmentMerger::Add(absl::Span<const std::byte> packet) {
  if (options_.max_segments == 1 || packet.size() < kMinHeadersSize) {
    return false;
  }
  const FixedHeaders headers = ReadFixedHeaders(packet);
  // Check if the packet is an IPv6 TCP segment.
  if (headers.ip.ip6_vfc >> 4 != 6 || headers.ip.ip6_nxt != IPPROTO_TCP) {
    return false;
  }
  const size_t tcp_segment_size = packet.size() - sizeof(ip6_hdr);
  const size_t tcp_header_size = static_cast<size_t>(headers.tcp.th_off) * 4;
  const size_t ipv6_payload_length =
      QuicheEndian::NetToHost16(headers.ip.ip6_plen);
  // Reject malformed header lengths that the kernel will drop anyway, without
  // looking up or flushing a flow. Packets with trailing padding
  // (`ipv6_payload_length < tcp_segment_size`) are still trimmed and delivered
  // by Linux, so they fall through below to flush their flow.
  if (tcp_header_size < sizeof(tcphdr) ||
      ipv6_payload_length < tcp_header_size ||
      ipv6_payload_length > tcp_segment_size) {
    return false;
  }
  const size_t headers_size = sizeof(ip6_hdr) + tcp_header_size;
  const size_t payload_size = tcp_segment_size - tcp_header_size;

  // From here on, `packet` belongs to a TCP flow. If it can't be taken, then
  // what the merger already holds for that flow has to be written before the
  // caller writes this `packet`.
  // Only segments with no trailing padding and non-empty payload are merged.
  const bool has_exact_length_and_payload =
      ipv6_payload_length == tcp_segment_size && payload_size > 0;

  // Only segments with ACK and none of the flags that are for a single segment
  // are merged. Like Linux GRO, leave out the ones with CWR, which tells the
  // peer about one reduction of the congestion window.
  const uint8_t tcp_flags = headers.tcp.th_flags;
  const bool are_flags_mergeable =
      (tcp_flags & TH_ACK) != 0 &&
      (tcp_flags & (TH_FIN | TH_SYN | TH_RST | TH_URG | kTcpFlagCwr)) == 0;

  Flow* flow = FindFlow(headers.ip, headers.tcp);
  if (!has_exact_length_and_payload || !are_flags_mergeable) {
    // Can't be merged, so write what's held for its flow first to keep the
    // order.
    if (flow != nullptr) {
      WriteFlow(*flow);
    }
    return false;
  }
  const bool must_push = (tcp_flags & TH_PUSH) != 0;
  const bool has_held_segments = flow != nullptr && flow->num_segments > 0;
  // A segment with PSH or payload below Linux's TCP_MIN_GSO_SIZE can only end
  // an existing merged packet. Skip checksum verification when nothing is held
  // for its flow, since the segment won't be taken anyway.
  if (!has_held_segments && (must_push || payload_size < kMinGsoSize)) {
    return false;
  }
  if (!HasValidTcpChecksum(packet)) {
    if (has_held_segments) {
      WriteFlow(*flow);
    }
    return false;
  }

  const uint32_t sequence_number =
      QuicheEndian::NetToHost32(headers.tcp.th_seq);

  const bool has_room = packet.size() <= options_.max_held_bytes - held_bytes_;

  if (has_held_segments) {
    QUICHE_DCHECK_LT(flow->num_segments, options_.max_segments);
    const bool can_append =
        has_room && sequence_number == flow->next_sequence_number &&
        payload_size <= flow->segment_payload_size &&
        options_.l2_header_size + headers_size + flow->payload_size +
                payload_size <=
            kMaxMergedPacketSize &&
        HasMatchingHeaders(flow->segments[0].first(flow->headers_size),
                           packet.first(headers_size));
    if (can_append) {
      Hold(*flow, packet, payload_size);
      // A small segment, one with PSH, or reaching `max_segments` ends the
      // merged packet.
      if (must_push || payload_size < flow->segment_payload_size ||
          flow->num_segments == options_.max_segments) {
        WriteFlow(*flow);
      }
      return true;
    }
    // Can't append, so write what's already held for the flow.
    WriteFlow(*flow);
  }

  // Nothing is held for the flow at this point. The segment can be the first
  // of a merged packet, unless it has PSH (which only the last one can have),
  // its payload is below Linux's TCP_MIN_GSO_SIZE, or it exceeds
  // `max_held_bytes`.
  if (must_push || payload_size < kMinGsoSize ||
      packet.size() > options_.max_held_bytes) {
    return false;
  }
  if (!has_room) {
    Flush();
    flow = nullptr;
  }
  if (flow == nullptr) {
    flow = AllocateFlow(headers.ip, headers.tcp);
  }
  flow->headers_size = headers_size;
  flow->segment_payload_size = payload_size;
  flow->payload_size = 0;
  flow->next_sequence_number = sequence_number;
  Hold(*flow, packet, payload_size);
  return true;
}

void TcpSegmentMerger::Flush() {
  for (int i = 0; i < num_flows_; ++i) {
    WriteFlow(flows_[i]);
  }
  num_flows_ = 0;
  next_flow_to_evict_ = 0;
  held_bytes_ = 0;
}

quiche::InternetChecksum TcpSegmentMerger::PseudoHeaderChecksum(
    absl::Span<const std::byte> ipv6_header, size_t tcp_size) {
  QUICHE_CHECK_GE(ipv6_header.size(), sizeof(ip6_hdr));
  ip6_hdr ip;
  memcpy(&ip, ipv6_header.data(), sizeof(ip));
  quiche::InternetChecksum checksum;
  checksum.Update(ip.ip6_src.s6_addr, sizeof(ip.ip6_src.s6_addr));
  checksum.Update(ip.ip6_dst.s6_addr, sizeof(ip.ip6_dst.s6_addr));
  const uint32_t length = QuicheEndian::HostToNet32(tcp_size);
  checksum.Update(reinterpret_cast<const uint8_t*>(&length), sizeof(length));
  const uint8_t next_header[] = {0, 0, 0, IPPROTO_TCP};
  checksum.Update(next_header, sizeof(next_header));
  return checksum;
}

TcpSegmentMerger::Flow* absl_nullable TcpSegmentMerger::FindFlow(
    const ip6_hdr& ip_header, const tcphdr& tcp_header) {
  for (int i = 0; i < num_flows_; ++i) {
    if (flows_[i].source_port == tcp_header.th_sport &&
        flows_[i].destination_port == tcp_header.th_dport &&
        memcmp(&flows_[i].source_address, &ip_header.ip6_src,
               sizeof(in6_addr)) == 0 &&
        memcmp(&flows_[i].destination_address, &ip_header.ip6_dst,
               sizeof(in6_addr)) == 0) {
      return &flows_[i];
    }
  }
  return nullptr;
}

TcpSegmentMerger::Flow* absl_nonnull TcpSegmentMerger::AllocateFlow(
    const ip6_hdr& ip_header, const tcphdr& tcp_header) {
  int index = -1;
  if (num_flows_ < options_.max_flows) {
    index = num_flows_++;
  } else {
    // Reuse the slot of a flow with nothing held.
    for (int i = 0; i < options_.max_flows; ++i) {
      if (flows_[i].num_segments == 0) {
        index = i;
        break;
      }
    }
    // If every slot holds segments, evict the next one in turn by writing it.
    if (index < 0) {
      index = next_flow_to_evict_;
      next_flow_to_evict_ = (next_flow_to_evict_ + 1) % options_.max_flows;
      WriteFlow(flows_[index]);
    }
  }
  Flow& flow = flows_[index];
  flow.source_address = ip_header.ip6_src;
  flow.destination_address = ip_header.ip6_dst;
  flow.source_port = tcp_header.th_sport;
  flow.destination_port = tcp_header.th_dport;
  flow.num_segments = 0;
  return &flow;
}

void TcpSegmentMerger::Hold(Flow& flow, absl::Span<const std::byte> packet,
                            size_t payload_size) {
  if (!options_.packets_outlive_merge) {
    // Add() made sure that the packet fits.
    QUICHE_DCHECK_LE(packet.size(), copies_.size() - held_bytes_);
    const absl::Span<std::byte> copy =
        absl::MakeSpan(copies_).subspan(held_bytes_, packet.size());
    std::copy(packet.begin(), packet.end(), copy.begin());
    packet = copy;
  }
  held_bytes_ += packet.size();
  flow.segments[flow.num_segments++] = packet;
  flow.payload_size += payload_size;
  flow.next_sequence_number += payload_size;
}

void TcpSegmentMerger::WriteFlow(Flow& flow) {
  if (flow.num_segments == 0) {
    return;
  }
  const absl::Span<const absl::Span<const std::byte>> segments =
      absl::MakeConstSpan(flow.segments).first(flow.num_segments);
  // Before calling `write_packet_`, leave the flow as it must be afterwards.
  flow.num_segments = 0;

  if (segments.size() == 1) {
    // A single segment, with no need to merge.
    struct iovec iov;
    iov.iov_base = const_cast<std::byte*>(segments[0].data());
    iov.iov_len = segments[0].size();
    write_packet_(virtio_net_hdr{}, absl::MakeConstSpan(&iov, 1), segments);
    return;
  }

  // The merged packet is one copy of the first segment's headers, followed by
  // the payload of every segment. Copy the headers so that some of their fields
  // can be changed for the merged packet.
  std::array<std::byte, sizeof(ip6_hdr) + kMaxTcpHeaderSize> headers;
  QUICHE_DCHECK_GE(flow.headers_size, kMinHeadersSize);
  QUICHE_DCHECK_LE(flow.headers_size, headers.size());
  QUICHE_DCHECK_GE(segments[0].size(), flow.headers_size);
  const absl::Span<const std::byte> first_headers =
      segments[0].first(flow.headers_size);
  std::copy(first_headers.begin(), first_headers.end(), headers.begin());

  FixedHeaders merged = ReadFixedHeaders(first_headers);
  const size_t tcp_size =
      flow.headers_size - sizeof(ip6_hdr) + flow.payload_size;
  merged.ip.ip6_plen = QuicheEndian::HostToNet16(tcp_size);
  // The flags of the last segment, which only differ from the first's by PSH.
  merged.tcp.th_flags = ReadFixedHeaders(segments.back()).tcp.th_flags;
  // With VIRTIO_NET_HDR_F_NEEDS_CSUM, whoever completes the checksum (the
  // kernel or a NIC) only sums the TCP header and payload. So the sum of the
  // pseudo-header must already be in the checksum field.
  // Value() is the complement of the folded sum, so invert it.
  merged.tcp.th_sum = ~PseudoHeaderChecksum(first_headers, tcp_size).Value();
  WriteFixedHeaders(absl::MakeSpan(headers), merged);

  const virtio_net_hdr vnet_hdr = {
      .flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
      .gso_type = VIRTIO_NET_HDR_GSO_TCPV6,
      .hdr_len =
          static_cast<uint16_t>(options_.l2_header_size + flow.headers_size),
      .gso_size = static_cast<uint16_t>(flow.segment_payload_size),
      .csum_start =
          static_cast<uint16_t>(options_.l2_header_size + sizeof(ip6_hdr)),
      .csum_offset = offsetof(tcphdr, th_sum),
  };

  iov_[0].iov_base = headers.data();
  iov_[0].iov_len = flow.headers_size;
  for (size_t i = 0; i < segments.size(); ++i) {
    QUICHE_DCHECK_GE(segments[i].size(), flow.headers_size);
    const absl::Span<const std::byte> payload =
        segments[i].subspan(flow.headers_size);
    iov_[1 + i].iov_base = const_cast<std::byte*>(payload.data());
    iov_[1 + i].iov_len = payload.size();
  }
  write_packet_(vnet_hdr, absl::MakeConstSpan(iov_).first(1 + segments.size()),
                segments);
}

}  // namespace quic
