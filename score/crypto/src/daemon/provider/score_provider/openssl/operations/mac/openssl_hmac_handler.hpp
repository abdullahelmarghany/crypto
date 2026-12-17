/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_MAC_OPENSSL_HMAC_HANDLER_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_MAC_OPENSSL_HMAC_HANDLER_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/mac/mac_executor.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/mac/score_mac_handler.hpp"

#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace score::crypto::daemon::provider::score_provider::openssl::handler
{

class OpenSslHmacHandler final
    : public ::score::crypto::daemon::provider::score_provider::operations::mac::ScoreMacHandler
{
  public:
    using Sptr = std::shared_ptr<OpenSslHmacHandler>;

    explicit OpenSslHmacHandler(std::unique_ptr<operations::mac::MacExecutor> executor,
                                const AlgorithmDescriptor& algorithm);
    ~OpenSslHmacHandler() override;

    OpenSslHmacHandler(const OpenSslHmacHandler&) = delete;
    OpenSslHmacHandler& operator=(const OpenSslHmacHandler&) = delete;
    OpenSslHmacHandler(OpenSslHmacHandler&&) = delete;
    OpenSslHmacHandler& operator=(OpenSslHmacHandler&&) = delete;

    // -----------------------------------------------------------------------
    // Handler interface
    // -----------------------------------------------------------------------

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode>
    InitializeContext(const ::score::crypto::daemon::common::InitializationParams& init_params) override;

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> Reset()
        override;

    // -----------------------------------------------------------------------
    // MacHandler interface
    // -----------------------------------------------------------------------

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> InitMac(
        std::optional<score::cpp::span<const std::uint8_t>> iv) override;

    [[nodiscard]] ::score::crypto::Expected<std::monostate, ::score::crypto::daemon::common::DaemonErrorCode> UpdateMac(
        score::cpp::span<const std::uint8_t> data) override;

    [[nodiscard]] ::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode> FinalizeMac(
        score::cpp::span<std::uint8_t> tag) override;

    [[nodiscard]] ::score::crypto::Expected<bool, ::score::crypto::daemon::common::DaemonErrorCode> VerifyMac(
        score::cpp::span<const std::uint8_t> expected_tag) override;

    [[nodiscard]] ::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode>
    SingleShotMac(score::cpp::span<const std::uint8_t> data, score::cpp::span<std::uint8_t> tag) override;

    [[nodiscard]] ::score::crypto::Expected<bool, ::score::crypto::daemon::common::DaemonErrorCode> SingleShotVerifyMac(
        score::cpp::span<const std::uint8_t> data,
        score::cpp::span<const std::uint8_t> expected_tag) override;

    [[nodiscard]] std::size_t GetMacSize() const noexcept override;

    /// @brief Check if the given algorithm is supported by this handler.
    [[nodiscard]] static bool IsAlgorithmSupported(const AlgorithmDescriptor& algorithm) noexcept;

  private:
    /// @brief Map HMAC algorithm string (e.g. "HMAC-SHA256") to the underlying digest name
    ///        expected by EVP_MAC (e.g. "SHA256").
    [[nodiscard]] const char* GetDigestName() const noexcept;

    /// @brief Raw bytes of the bound key and the digest name EVP_MAC expects for it.
    struct BoundKey
    {
        const std::uint8_t* bytes{nullptr};
        std::size_t length{0U};
        const char* digest_name{nullptr};
    };

    /// @return kKeySlotEmpty when no usable key is bound, kUnsupportedAlgorithm for an unknown digest.
    [[nodiscard]] ::score::crypto::Expected<BoundKey, ::score::crypto::daemon::common::DaemonErrorCode> ResolveKey()
        const noexcept;

    /// @brief Destroy and zero the EVP_MAC context.
    void CleanupContext() noexcept;

    /// @brief Allocate (or resize) the internal output buffer.
    void AllocateOutputBuffer(std::size_t size);

    /// @brief Finish the stream on m_ctx into @p tag and return the stream to IDLE.
    /// @return Bytes written.
    [[nodiscard]] ::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode>
    FinalizeMacInternal(score::cpp::span<std::uint8_t> tag);

    EVP_MAC* m_mac{nullptr};
    EVP_MAC_CTX* m_ctx{nullptr};
    std::vector<uint8_t> m_output_buffer;
    /// Bound key, valid for the life of the context.
    /// nullptr when no key is bound.
    /// Only this pointer and the provider id are kept, because CTX_CREATE buffer entries dangle after the request.
    const ::score::crypto::daemon::key_management::IKeyHandler* m_bound_key{nullptr};
    ::score::crypto::daemon::common::ProviderId m_provider_id{::score::crypto::daemon::common::kInvalidProviderId};

    static constexpr std::string_view LOG_PREFIX = "[OPENSSL_HMAC_HANDLER]";
};

}  // namespace score::crypto::daemon::provider::score_provider::openssl::handler

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_OPERATIONS_MAC_OPENSSL_HMAC_HANDLER_HPP
