#ifndef QUICHE_HTTP2_ADAPTER_HEADER_VALIDATOR_H_
#define QUICHE_HTTP2_ADAPTER_HEADER_VALIDATOR_H_

#include <bitset>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "absl/strings/string_view.h"
#include "quiche/http2/adapter/header_validator_base.h"
#include "quiche/common/platform/api/quiche_export.h"

namespace http2 {
namespace adapter {

class QUICHE_EXPORT HeaderValidator : public HeaderValidatorBase {
 public:
  HeaderValidator() = default;

  void StartHeaderBlock() override;

  HeaderStatus ValidateSingleHeader(absl::string_view key,
                                    absl::string_view value) override;

  // Returns true if all required pseudoheaders and no extra pseudoheaders are
  // present for the given header type.
  bool FinishHeaderBlock(HeaderType type) override;

  // Returns whether `name` is valid according to RFC 9110 Section 5.1.
  // ':' is an invalid character, therefore HTTP/2 pseudo-headers must be
  // validated with the leading colon removed.
  static bool IsValidHeaderName(absl::string_view name);

  // Returns whether `value` is valid according to RFC 9110 Section 5.5 and
  // RFC 9113 Section 8.2.1.
  static bool IsValidHeaderValue(absl::string_view value,
                                 ObsTextOption ops_text_option);
  static bool IsValidHeaderValueWithObsText(absl::string_view value);
  static bool IsValidHeaderValueWithoutObsText(absl::string_view value);

  // Returns whether a single byte `c` is valid in a header value according to
  // RFC 9110 Section 5.5 and RFC 9113 Section 8.2.1:
  //   0x00-0x08 : invalid (control chars)
  //   0x09      : valid   (HTAB '\t')
  //   0x0a-0x1f : invalid (control chars)
  //   0x20-0x7e : valid   (SP ' ' through '~')
  //   0x7f      : invalid (DEL)
  //   0x80-0xff : valid only with obs-text allowed
  //
  // Equivalent to checking membership in:
  //   constexpr absl::string_view kHttp2HeaderValueAllowedChars =
  //       "\t "
  //       "!\"#$%&'()*+,-./"
  //       "0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`"
  //       "abcdefghijklmnopqrstuvwxyz{|}~";
  // (plus bytes 0x80-0xff for `IsValidHeaderValueCharWithObsText`).
  //
  // HTAB (0x09) sits isolated inside the 0x00-0x1f control range. XORing with
  // 0x16 (0x09 ^ 0x1f) moves HTAB right next to SP (0x20) at 0x1f, keeps every
  // other control byte below 0x1f, and leaves the top 3 bits of >= 0x20 bytes
  // non-zero. That turns `c == '\t' || c >= 0x20` into `(c ^ 0x16) >= 0x1f`.
  // Splitting into two functions and using bitwise `&` keeps both helpers
  // unconditionally branch-free and auto-vectorizable.
  static constexpr bool IsValidHeaderValueCharWithObsText(uint8_t c) {
    return static_cast<bool>(((c ^ 0x16) >= 0x1f) & (c != 0x7f));
  }
  static constexpr bool IsValidHeaderValueCharWithoutObsText(uint8_t c) {
    return static_cast<bool>(((c ^ 0x16) >= 0x1f) & (c < 0x7f));
  }

  // Returns whether `authority` is valid according to RFC 3986 Section 3.2.
  static bool IsValidAuthority(absl::string_view authority);

  // Returns whether `path` is valid according to RFC 3986 Section 3.3. May
  // contain the query part of a URI.
  static bool IsValidPath(absl::string_view path, bool allow_fragment);

 private:
  enum ContentLengthStatus : uint8_t {
    CONTENT_LENGTH_OK,
    CONTENT_LENGTH_SKIP,  // Used to handle duplicate content length values.
    CONTENT_LENGTH_ERROR,
  };
  ContentLengthStatus HandleContentLength(absl::string_view value);
  bool ValidateAndSetAuthority(absl::string_view authority);

  enum PseudoHeaderTag : uint8_t {
    TAG_AUTHORITY = 0,
    TAG_METHOD,
    TAG_PATH,
    TAG_PROTOCOL,
    TAG_SCHEME,
    TAG_STATUS,
    TAG_UNKNOWN_EXTRA,
    TAG_ENUM_SIZE,
  };
  void RecordPseudoHeader(PseudoHeaderTag tag);

  using PseudoHeaderTagSet = std::bitset<TAG_ENUM_SIZE>;

  enum PseudoHeaderState : uint8_t {
    STATE_AUTHORITY_IS_NONEMPTY,
    STATE_METHOD_IS_OPTIONS,
    STATE_METHOD_IS_CONNECT,
    STATE_PATH_IS_EMPTY,
    STATE_PATH_IS_STAR,
    STATE_PATH_INITIAL_SLASH,
    STATE_ENUM_SIZE,
  };
  using PseudoHeaderStateSet = std::bitset<STATE_ENUM_SIZE>;

  static bool ValidateRequestHeaders(
      const PseudoHeaderTagSet& pseudo_headers,
      const PseudoHeaderStateSet& pseudo_header_state,
      bool allow_extended_connect);
  static bool ValidateRequestTrailers(const PseudoHeaderTagSet& pseudo_headers);
  static bool ValidateResponseHeaders(const PseudoHeaderTagSet& pseudo_headers);
  static bool ValidateResponseTrailers(
      const PseudoHeaderTagSet& pseudo_headers);

  PseudoHeaderTagSet pseudo_headers_;
  PseudoHeaderStateSet pseudo_header_state_;

  std::string authority_;
};

}  // namespace adapter
}  // namespace http2

#endif  // QUICHE_HTTP2_ADAPTER_HEADER_VALIDATOR_H_
