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

/// @file cert_verification_context_impl_test.cpp
/// @brief Verify() decoding of the verdict that the daemon reports, and the resource type checks of the setters.

#include "score/crypto/contexts/src/cert_verification_context_impl.hpp"

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/types/certificate.hpp"

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
using ::score::crypto::daemon::common::ResponseParameters;

constexpr std::uint64_t kContextId = 42U;
constexpr std::uint32_t kChainCount = 3U;

/// Answers every request successfully with the same parameters, echoing the request's operation id.
class FakeConnection final : public api::control_plane::IConnection
{
  public:
    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request) override
    {
        return SendRequest(request, std::chrono::milliseconds::max());
    }

    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request,
                                                                  std::chrono::milliseconds /*timeout*/) override
    {
        ++request_count;
        proto::ControlResponse response{};
        if (!request.operations.empty())
        {
            response.operations.push_back(proto::SingleOperationResponse{
                request.operations.front().operationId, proto::OPERATION_RESULT_SUCCESS, parameters});
        }
        return response;
    }

    proto::DataNodeId GetConnectionNodeId() const override
    {
        return 0U;
    }

    ResponseParameters parameters;
    std::size_t request_count{0U};
};

class CertVerificationVerifyTest : public ::testing::Test
{
  protected:
    void ReplyWithVerdict(const std::uint8_t verdict)
    {
        connection_->parameters = {verdict, kChainCount};
    }

    std::shared_ptr<FakeConnection> connection_{std::make_shared<FakeConnection>()};
    CertVerificationContextImpl context_{connection_, kContextId};
};

// Every verdict the daemon can report is returned unchanged, and the chain length is kept.
TEST_F(CertVerificationVerifyTest, ReturnsEachVerdictTheDaemonReports)
{
    for (const CertVerifyResult verdict : {CertVerifyResult::kValid,
                                           CertVerifyResult::kExpired,
                                           CertVerifyResult::kNotYetValid,
                                           CertVerifyResult::kRevoked,
                                           CertVerifyResult::kRevocationStatusUnavailable,
                                           CertVerifyResult::kNoRootFound,
                                           CertVerifyResult::kChainIncomplete,
                                           CertVerifyResult::kSignatureInvalid,
                                           CertVerifyResult::kInvalidPurpose,
                                           CertVerifyResult::kConstraintViolation,
                                           CertVerifyResult::kWeakAlgorithm})
    {
        ReplyWithVerdict(static_cast<std::uint8_t>(verdict));

        const auto result = context_.Verify();

        ASSERT_TRUE(result.has_value()) << static_cast<int>(verdict);
        EXPECT_EQ(result.value(), verdict);
        const auto count = context_.GetVerifiedChainCertificateCount();
        ASSERT_TRUE(count.has_value());
        EXPECT_EQ(count.value(), kChainCount);
    }
}

// A wire value that names no verdict is a failed operation, and no outcome is kept.
TEST_F(CertVerificationVerifyTest, RejectsAValueThatNamesNoVerdict)
{
    ReplyWithVerdict(0xFFU);

    const auto result = context_.Verify();

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kOperationFailed));
    EXPECT_FALSE(context_.GetVerifiedChainCertificateCount().has_value());
}

constexpr CryptoResourceId kCertificate{1U, ResourceType::kCertificate};
constexpr CryptoResourceId kCertSlot{2U, ResourceType::kCertSlot};
constexpr CryptoResourceId kTrustStore{3U, ResourceType::kCertificateTrustStore};
constexpr CryptoResourceId kKeySlot{4U, ResourceType::kKeySlot};

using CertVerificationSetterTest = CertVerificationVerifyTest;

// A resource of the wrong type is rejected as an invalid argument without a request to the daemon.
TEST_F(CertVerificationSetterTest, RejectsAResourceOfTheWrongTypeWithoutARequest)
{
    // The second entry is not a certificate source, so the whole set is rejected.
    const std::array<CryptoResourceId, 2U> mixed{kCertificate, kKeySlot};

    for (const auto& result : {context_.SetCertificate(kKeySlot),
                               context_.SetCertificate(kTrustStore),
                               context_.SetCertificateChain(mixed),
                               context_.SetTrustedCertificates(mixed),
                               context_.SetUntrustedCertificates(mixed),
                               context_.SetVerificationTrustStore(kCertificate),
                               context_.SetVerificationTrustStore(kCertSlot)})
    {
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kInvalidArgument));
    }
    EXPECT_EQ(connection_->request_count, 0U);
}

// Certificates and certificate slots are accepted as certificate inputs, and a trust store as the trust store.
TEST_F(CertVerificationSetterTest, SendsARequestForResourcesOfTheExpectedType)
{
    const std::array<CryptoResourceId, 2U> sources{kCertificate, kCertSlot};

    for (const auto& result : {context_.SetCertificate(kCertificate),
                               context_.SetCertificate(kCertSlot),
                               context_.SetCertificateChain(sources),
                               context_.SetTrustedCertificates(sources),
                               context_.SetUntrustedCertificates(sources),
                               context_.SetVerificationTrustStore(kTrustStore)})
    {
        EXPECT_TRUE(result.has_value());
    }
    EXPECT_EQ(connection_->request_count, 6U);
}

}  // namespace
}  // namespace score::crypto
