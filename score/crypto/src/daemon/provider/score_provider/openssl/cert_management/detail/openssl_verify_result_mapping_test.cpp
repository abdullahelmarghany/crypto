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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_verify_result_mapping.hpp"

#include "score/crypto/types/certificate.hpp"

#include <openssl/x509.h>

#include <gtest/gtest.h>

namespace
{

using score::crypto::CertVerifyResult;
using score::crypto::daemon::common::DaemonErrorCode;
using score::crypto::daemon::provider::openssl::detail::MapX509Error;
using score::crypto::daemon::provider::openssl::detail::MapX509OperationError;

void ExpectVerifyResult(int x509_error, CertVerifyResult expected)
{
    const auto mapped = MapX509Error(x509_error);
    ASSERT_TRUE(mapped.has_value());
    EXPECT_EQ(*mapped, expected);
}

}  // namespace

TEST(OpenSslVerifyResultMappingTest, VerificationDecisionsMapToCertVerifyResult)
{
    ExpectVerifyResult(X509_V_ERR_CERT_HAS_EXPIRED, CertVerifyResult::kExpired);
    ExpectVerifyResult(X509_V_ERR_CERT_REVOKED, CertVerifyResult::kRevoked);
    ExpectVerifyResult(X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, CertVerifyResult::kChainIncomplete);
    ExpectVerifyResult(X509_V_ERR_CERT_SIGNATURE_FAILURE, CertVerifyResult::kSignatureInvalid);
    ExpectVerifyResult(X509_V_ERR_UNABLE_TO_GET_CRL, CertVerifyResult::kRevocationStatusUnavailable);
}

// A violated path constraint is a completed negative decision, not a failure to verify.
TEST(OpenSslVerifyResultMappingTest, ConstraintFailuresMapToConstraintViolation)
{
    for (const int code : {X509_V_ERR_INVALID_CA,
                           X509_V_ERR_INVALID_NON_CA,
                           X509_V_ERR_PATH_LENGTH_EXCEEDED,
                           X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED,
                           X509_V_ERR_KEYUSAGE_NO_CERTSIGN,
                           X509_V_ERR_PERMITTED_VIOLATION,
                           X509_V_ERR_EXCLUDED_VIOLATION,
                           X509_V_ERR_SUBTREE_MINMAX,
                           X509_V_ERR_NO_EXPLICIT_POLICY})
    {
        ExpectVerifyResult(code, CertVerifyResult::kConstraintViolation);
    }
}

// A key or digest below the security level is a completed negative decision.
TEST(OpenSslVerifyResultMappingTest, WeakAlgorithmsMapToWeakAlgorithm)
{
    for (const int code : {X509_V_ERR_EE_KEY_TOO_SMALL, X509_V_ERR_CA_KEY_TOO_SMALL, X509_V_ERR_CA_MD_TOO_WEAK})
    {
        ExpectVerifyResult(code, CertVerifyResult::kWeakAlgorithm);
    }
}

// Further completed decisions map to the existing purpose, signature and revocation verdicts.
TEST(OpenSslVerifyResultMappingTest, FurtherDecisionsMapToExistingVerdicts)
{
    ExpectVerifyResult(X509_V_ERR_CERT_REJECTED, CertVerifyResult::kInvalidPurpose);
    ExpectVerifyResult(X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE, CertVerifyResult::kInvalidPurpose);
    ExpectVerifyResult(X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE, CertVerifyResult::kSignatureInvalid);
    ExpectVerifyResult(X509_V_ERR_KEYUSAGE_NO_CRL_SIGN, CertVerifyResult::kRevocationStatusUnavailable);
}

// A CRL that does not cover the certificate, or that cannot be interpreted, leaves its revocation status unknown.
TEST(OpenSslVerifyResultMappingTest, UnusableCrlsMapToRevocationStatusUnavailable)
{
    ExpectVerifyResult(X509_V_ERR_DIFFERENT_CRL_SCOPE, CertVerifyResult::kRevocationStatusUnavailable);
    ExpectVerifyResult(X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION, CertVerifyResult::kRevocationStatusUnavailable);
}

TEST(OpenSslVerifyResultMappingTest, NonOutcomeErrorsHaveNoVerifyResult)
{
    EXPECT_FALSE(MapX509Error(X509_V_ERR_OUT_OF_MEM).has_value());
    EXPECT_FALSE(MapX509Error(X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION).has_value());
    EXPECT_FALSE(MapX509Error(X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD).has_value());
}

TEST(OpenSslVerifyResultMappingTest, AllocationFailureMapsToAllocationFailed)
{
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_OUT_OF_MEM), DaemonErrorCode::kAllocationFailed);
}

TEST(OpenSslVerifyResultMappingTest, MalformedCertificateFieldsMapToParsingFailed)
{
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY),
              DaemonErrorCode::kCertificateParsingFailed);
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD),
              DaemonErrorCode::kCertificateParsingFailed);
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD),
              DaemonErrorCode::kCertificateParsingFailed);
}

TEST(OpenSslVerifyResultMappingTest, UnsupportedFeaturesMapToUnsupportedOperation)
{
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION), DaemonErrorCode::kUnsupportedOperation);
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE), DaemonErrorCode::kUnsupportedOperation);
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE), DaemonErrorCode::kUnsupportedOperation);
    EXPECT_EQ(MapX509OperationError(X509_V_ERR_UNSUPPORTED_NAME_SYNTAX), DaemonErrorCode::kUnsupportedOperation);
}

TEST(OpenSslVerifyResultMappingTest, UnknownErrorFallsBackToOperationFailed)
{
    constexpr int kUnmappedCode = 0x7FFF;
    EXPECT_FALSE(MapX509Error(kUnmappedCode).has_value());
    EXPECT_EQ(MapX509OperationError(kUnmappedCode), DaemonErrorCode::kOperationFailed);
}
