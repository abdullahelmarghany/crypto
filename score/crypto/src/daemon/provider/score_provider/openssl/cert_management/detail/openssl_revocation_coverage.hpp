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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_REVOCATION_COVERAGE_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_REVOCATION_COVERAGE_HPP

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_crl_selection.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_x509_utils.hpp"

#include <openssl/x509.h>

#include <cstdint>
#include <vector>

namespace score::crypto::daemon::provider::openssl::detail
{

/// Per-verification state shared with VerifyCrlCoverageCallback and RecordCrlUse via X509_STORE_CTX app data.
struct RevocationCoverageState
{
    bool best_effort{false};
    /// True when the path may end at the first trust anchor reached (kTrustStoreTerminated); selects how the trust
    /// anchor is located for the revocation scope, see TrustAnchorIndex().
    bool path_ends_at_first_anchor{false};
    /// The CRL that revoked a certificate on the path, recorded by the callback; null when none did. OpenSSL clears
    /// its current CRL once a check ends, so it is recorded while the revocation is reported.
    const X509_CRL* revoking_crl{nullptr};
    /// The CRL whose scope excludes the certificate being checked, recorded by the callback when OpenSSL reports the
    /// scope mismatch and consumed by RecordCrlUse() for the check that follows; null otherwise.
    const X509_CRL* out_of_scope_crl{nullptr};
    /// The context's original certificate-against-CRL check, which RecordCrlUse() calls.
    X509_STORE_CTX_cert_crl_fn default_cert_crl{nullptr};
    /// The CRLs that a certificate was checked against, in the order of first use, each once.
    std::vector<const X509_CRL*> used_crls;
};

/// @brief Tells whether the certificate a verification context is checking lies outside the revocation scope.
///
/// The revocation scope is every certificate of the path below its trust anchor, and the leaf when the leaf is itself
/// the trust anchor. The trust anchor, located by TrustAnchorIndex(), and any certificate above it are outside the
/// scope: trust in them is established by the trust anchor configuration, not by revocation evidence.
///
/// @param ctx Verification context; its error depth names the certificate being checked.
/// @param state Coverage state of the verification.
/// @return True if no revocation evidence is required for, or applied to, the certificate being checked.
[[nodiscard]] bool IsOutsideRevocationScope(X509_STORE_CTX* ctx, const RevocationCoverageState& state);

/// @brief X509_STORE_CTX verify callback implementing the revocation scope and the revocation coverage policy.
///
/// Passes through checks that succeeded. For X509_V_ERR_CERT_REVOKED, it records the CRL being checked as
/// RevocationCoverageState::revoking_crl and keeps the failure. For X509_V_ERR_DIFFERENT_CRL_SCOPE, it records the
/// CRL being checked as RevocationCoverageState::out_of_scope_crl, so that RecordCrlUse() does not apply it. A CRL
/// failure for a certificate outside the
/// revocation scope (IsOutsideRevocationScope()) is cleared. For another failed check, it clears the error and
/// continues only when the failure means that no usable CRL covers the certificate (the CRL is absent, not yet
/// valid, expired, of a different scope, or carries an unrecognized critical extension, or its signature cannot be
/// decoded) and RevocationCoverageState::best_effort is set in the context's app data. A CRL whose signature is
/// decoded but does not verify (X509_V_ERR_CRL_SIGNATURE_FAILURE) is never cleared for a certificate in the scope.
/// Otherwise the failure is kept.
///
/// @param ok Result of the current check (1 = passed).
/// @param ctx Verification context; its app data must be a RevocationCoverageState or null.
/// @return 1 to continue verification, 0 to fail it.
int VerifyCrlCoverageCallback(int ok, X509_STORE_CTX* ctx);

/// @brief Returns OpenSSL's built-in certificate-against-CRL check.
///
/// OpenSSL does not export the built-in check. A verification context initialized with a store that sets no check
/// receives it, so it is read from such a context with X509_STORE_CTX_get_cert_crl().
///
/// @return The built-in check; null if the context cannot be created or the check read is RecordCrlUse() itself.
X509_STORE_CTX_cert_crl_fn DefaultCertCrlCheck();

/// @brief Certificate-against-CRL check that records the CRLs used.
///
/// Installed on the store with X509_STORE_set_cert_crl(); OpenSSL has no setter on the context. OpenSSL calls it for
/// each certificate it checks against a chosen CRL, also after a scope mismatch that the verify callback cleared.
/// For a certificate outside the revocation scope (IsOutsideRevocationScope()), and for the CRL recorded as
/// RevocationCoverageState::out_of_scope_crl, it applies nothing and records nothing: a CRL whose scope excludes the
/// certificate is no evidence about it, and OpenSSL then reports that no CRL covers the certificate. Otherwise it
/// adds @p crl to RevocationCoverageState::used_crls and then runs RevocationCoverageState::default_cert_crl, the
/// check from DefaultCertCrlCheck().
///
/// @param ctx Verification context; its app data must be a RevocationCoverageState with default_cert_crl set.
/// @param crl CRL the certificate is checked against.
/// @param certificate Certificate being checked.
/// @return 1 for a certificate outside the revocation scope or a CRL outside the certificate's scope; otherwise the
///         result of the default check; 0 with X509_V_ERR_UNSPECIFIED when the state is missing.
int RecordCrlUse(X509_STORE_CTX* ctx, X509_CRL* crl, X509* certificate);

/// @brief Tells whether a reported revocation rests on stale evidence.
///
/// A revocation is definite when the CRL that produced it is fresh at @p verification_time. Stale entries in other
/// CRLs, for other certificates on the path, do not affect it.
///
/// @param selected CRLs returned by SelectCrlsPerIssuer(), which were added to the verification store.
/// @param revoking_crl The CRL recorded by VerifyCrlCoverageCallback; may be null.
/// @param verification_time Verification time in seconds since the Unix epoch.
/// @return True if @p revoking_crl is stale, or is null or not in @p selected, so that its freshness cannot be shown.
[[nodiscard]] bool IsRevocationIndeterminate(const std::vector<ParsedCrl>& selected,
                                             const X509_CRL* revoking_crl,
                                             std::int64_t verification_time);

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_REVOCATION_COVERAGE_HPP
