#include "quiche/http2/adapter/oghttp2_util.h"

#include <cstddef>
#include <memory>

namespace http2 {
namespace adapter {

quiche::HttpHeaderBlock ToHeaderBlock(absl::Span<const Header> headers) {
  quiche::HttpHeaderBlock block;
  for (const Header& header : headers) {
    absl::string_view name = GetStringView(header.first).first;
    absl::string_view value = GetStringView(header.second).first;
    block.AppendValueOrAddHeader(name, value);
  }
  return block;
}

std::unique_ptr<spdy::SpdyHeadersIR> ToHeadersFrame(
    Http2StreamId stream_id, absl::Span<const Header> headers) {
  auto frame = std::make_unique<spdy::SpdyHeadersIR>(stream_id);
  size_t bytes = 0;
  for (const Header& header : headers) {
    bytes += GetStringView(header.first).first.size() +
             GetStringView(header.second).first.size();
  }
  frame->ReserveHeaderList(headers.size(), bytes);
  for (const Header& header : headers) {
    frame->AddToHeaderList(GetStringView(header.first).first,
                           GetStringView(header.second).first);
  }
  return frame;
}

}  // namespace adapter
}  // namespace http2
