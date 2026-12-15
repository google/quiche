// Copyright (c) 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "quiche/quic/core/crypto/quic_client_session_cache.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "absl/container/flat_hash_set.h"
#include "openssl/pool.h"
#include "openssl/ssl.h"
#include "openssl/stack.h"
#include "quiche/quic/core/crypto/transport_parameters.h"
#include "quiche/quic/core/quic_clock.h"
#include "quiche/quic/core/quic_tag.h"
#include "quiche/quic/core/quic_versions.h"

namespace quic {

namespace {

const size_t kDefaultMaxEntries = 1024;
// Approximate fixed overhead of BoringSSL's opaque SSL_SESSION struct on
// 64-bit platforms, excluding variable-length buffers fetched via getters.
constexpr size_t kEstimatedSslSessionStructBytes = 512;

// Returns false if the SSL |session| doesn't exist or it is expired at |now|.
bool IsValid(const SSL_SESSION* session, uint64_t now) {
  if (!session) return false;

  // now_u64 may be slightly behind because of differences in how
  // time is calculated at this layer versus BoringSSL.
  // Add a second of wiggle room to account for this.
  return !(now + 1 < SSL_SESSION_get_time(session) ||
           now >= SSL_SESSION_get_time(session) +
                      SSL_SESSION_get_timeout(session));
}

bool DoApplicationStatesMatch(const ApplicationState* state,
                              ApplicationState* other) {
  if ((state && !other) || (!state && other)) return false;
  if ((!state && !other) || *state == *other) return true;
  return false;
}

size_t EstimateTransportParametersMemory(const TransportParameters& params) {
  size_t bytes =
      sizeof(TransportParameters) + params.stateless_reset_token.size();
  if (params.version_information.has_value()) {
    bytes += params.version_information->other_versions.size() *
             sizeof(QuicVersionLabel);
  }
  if (params.preferred_address != nullptr) {
    bytes += sizeof(TransportParameters::PreferredAddress) +
             params.preferred_address->stateless_reset_token.size();
  }
  if (params.google_handshake_message.has_value()) {
    bytes += params.google_handshake_message->size();
  }
  if (params.debugging_sni.has_value()) {
    bytes += params.debugging_sni->size();
  }
  if (params.google_connection_options.has_value()) {
    bytes += params.google_connection_options->size() * sizeof(QuicTag);
  }
  for (const auto& [param_id, value] : params.custom_parameters) {
    bytes += sizeof(param_id) + sizeof(std::string) + value.size();
  }
  return bytes;
}

size_t EstimateSessionsMemory(const bssl::UniquePtr<SSL_SESSION> (&sessions)[2],
                              absl::flat_hash_set<const void*>& seen_buffers) {
  size_t bytes = 0;

  for (const bssl::UniquePtr<SSL_SESSION>& session : sessions) {
    if (session == nullptr) {
      continue;
    }
    bytes += kEstimatedSslSessionStructBytes;

    size_t ticket_len = 0;
    SSL_SESSION_get0_ticket(session.get(), nullptr, &ticket_len);
    bytes += ticket_len;

    const uint8_t* ocsp = nullptr;
    size_t ocsp_len = 0;
    SSL_SESSION_get0_ocsp_response(session.get(), &ocsp, &ocsp_len);
    if (ocsp != nullptr && ocsp_len > 0 && seen_buffers.insert(ocsp).second) {
      bytes += ocsp_len;
    }

    const uint8_t* sct = nullptr;
    size_t sct_len = 0;
    SSL_SESSION_get0_signed_cert_timestamp_list(session.get(), &sct, &sct_len);
    if (sct != nullptr && sct_len > 0 && seen_buffers.insert(sct).second) {
      bytes += sct_len;
    }

    const STACK_OF(CRYPTO_BUFFER)* certs =
        SSL_SESSION_get0_peer_certificates(session.get());
    if (certs != nullptr) {
      const size_t num_certs = sk_CRYPTO_BUFFER_num(certs);
      for (size_t i = 0; i < num_certs; ++i) {
        const CRYPTO_BUFFER* cert = sk_CRYPTO_BUFFER_value(certs, i);
        if (cert != nullptr && seen_buffers.insert(cert).second) {
          bytes += CRYPTO_BUFFER_len(cert);
        }
      }
    }
  }
  return bytes;
}

}  // namespace

QuicClientSessionCache::QuicClientSessionCache()
    : QuicClientSessionCache(kDefaultMaxEntries) {}

QuicClientSessionCache::QuicClientSessionCache(size_t max_entries)
    : cache_(max_entries) {}

QuicClientSessionCache::~QuicClientSessionCache() { Clear(); }

void QuicClientSessionCache::Insert(const QuicServerId& server_id,
                                    bssl::UniquePtr<SSL_SESSION> session,
                                    const TransportParameters& params,
                                    const ApplicationState* application_state) {
  QUICHE_DCHECK(session) << "TLS session is not inserted into client cache.";
  auto iter = cache_.Lookup(server_id.cache_key());
  if (iter == cache_.end()) {
    CreateAndInsertEntry(server_id, std::move(session), params,
                         application_state);
    return;
  }

  QUICHE_DCHECK(iter->second->params);
  // The states are both the same, so only need to insert sessions.
  if (params == *iter->second->params &&
      DoApplicationStatesMatch(application_state,
                               iter->second->application_state.get())) {
    iter->second->PushSession(std::move(session));
    return;
  }
  // Erase the existing entry because this Insert call must come from a
  // different QUIC session.
  cache_.Erase(iter);
  CreateAndInsertEntry(server_id, std::move(session), params,
                       application_state);
}

std::unique_ptr<QuicResumptionState> QuicClientSessionCache::Lookup(
    const QuicServerId& server_id, QuicWallTime now, const SSL_CTX* /*ctx*/) {
  auto iter = cache_.Lookup(server_id.cache_key());
  if (iter == cache_.end()) return nullptr;

  if (!IsValid(iter->second->PeekSession(), now.ToUNIXSeconds())) {
    QUIC_DLOG(INFO) << "TLS Session expired for host:" << server_id.host();
    cache_.Erase(iter);
    return nullptr;
  }
  auto state = std::make_unique<QuicResumptionState>();
  state->tls_session = iter->second->PopSession();
  if (iter->second->params != nullptr) {
    state->transport_params =
        std::make_unique<TransportParameters>(*iter->second->params);
  }
  if (iter->second->application_state != nullptr) {
    state->application_state =
        std::make_unique<ApplicationState>(*iter->second->application_state);
  }
  if (!iter->second->token.empty()) {
    state->token = iter->second->token;
    // Clear token after use.
    iter->second->token.clear();
  }

  return state;
}

void QuicClientSessionCache::ClearEarlyData(const QuicServerId& server_id) {
  auto iter = cache_.Lookup(server_id.cache_key());
  if (iter == cache_.end()) return;
  for (auto& session : iter->second->sessions) {
    if (session) {
      QUIC_DLOG(INFO) << "Clear early data for for host: " << server_id.host();
      session.reset(SSL_SESSION_copy_without_early_data(session.get()));
    }
  }
}

void QuicClientSessionCache::OnNewTokenReceived(const QuicServerId& server_id,
                                                absl::string_view token) {
  if (token.empty()) {
    return;
  }
  auto iter = cache_.Lookup(server_id.cache_key());
  if (iter == cache_.end()) {
    return;
  }
  iter->second->token = std::string(token);
}

void QuicClientSessionCache::RemoveExpiredEntries(QuicWallTime now) {
  auto iter = cache_.begin();
  while (iter != cache_.end()) {
    if (!IsValid(iter->second->PeekSession(), now.ToUNIXSeconds())) {
      iter = cache_.Erase(iter);
    } else {
      ++iter;
    }
  }
}

void QuicClientSessionCache::Clear() { cache_.Clear(); }

void QuicClientSessionCache::UpdateMaxSize(size_t max_entries) {
  cache_.UpdateMaxSize(max_entries);
}

size_t QuicClientSessionCache::GetSize() const { return cache_.Size(); }

size_t QuicClientSessionCache::GetMaxSize() const { return cache_.MaxSize(); }

SessionCache::Stats QuicClientSessionCache::GetStats(QuicWallTime now) const {
  Stats stats;
  if (cache_.Size() == 0) {
    return stats;
  }
  const uint64_t now_seconds = now.ToUNIXSeconds();
  // Shared across entries because SSL_CTX_set1_buffer_pool() pools identical
  // CRYPTO_BUFFER allocations across origins.
  absl::flat_hash_set<const void*> seen_buffers;
  for (const auto& [cache_key, entry] : cache_) {
    if (IsValid(entry->PeekSession(), now_seconds)) {
      ++stats.valid_entry_count;
    }
    stats.estimated_memory_bytes += sizeof(Entry) + sizeof(cache_key) +
                                    cache_key.size() + entry->token.size();
    if (entry->params != nullptr) {
      stats.estimated_memory_bytes +=
          EstimateTransportParametersMemory(*entry->params);
    }
    if (entry->application_state != nullptr) {
      stats.estimated_memory_bytes +=
          sizeof(ApplicationState) + entry->application_state->size();
    }
    stats.estimated_memory_bytes +=
        EstimateSessionsMemory(entry->sessions, seen_buffers);
  }
  return stats;
}

void QuicClientSessionCache::CreateAndInsertEntry(
    const QuicServerId& server_id, bssl::UniquePtr<SSL_SESSION> session,
    const TransportParameters& params,
    const ApplicationState* application_state) {
  auto entry = std::make_unique<Entry>();
  entry->PushSession(std::move(session));
  entry->params = std::make_unique<TransportParameters>(params);
  if (application_state) {
    entry->application_state =
        std::make_unique<ApplicationState>(*application_state);
  }
  cache_.Insert(server_id.cache_key(), std::move(entry));
}

QuicClientSessionCache::Entry::Entry() = default;
QuicClientSessionCache::Entry::Entry(Entry&&) = default;
QuicClientSessionCache::Entry::~Entry() = default;

void QuicClientSessionCache::Entry::PushSession(
    bssl::UniquePtr<SSL_SESSION> session) {
  if (sessions[0] != nullptr) {
    sessions[1] = std::move(sessions[0]);
  }
  sessions[0] = std::move(session);
}

bssl::UniquePtr<SSL_SESSION> QuicClientSessionCache::Entry::PopSession() {
  if (sessions[0] == nullptr) return nullptr;
  bssl::UniquePtr<SSL_SESSION> session = std::move(sessions[0]);
  sessions[0] = std::move(sessions[1]);
  sessions[1] = nullptr;
  return session;
}

const SSL_SESSION* QuicClientSessionCache::Entry::PeekSession() const {
  return sessions[0].get();
}

}  // namespace quic
