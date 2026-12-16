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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_revocation_coverage.hpp"

#include "score/crypto/types/certificate.hpp"

#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>

namespace score::crypto::daemon::provider::openssl::detail
{

namespace
{

// Failures that leave a certificate without usable CRL evidence.
bool IsUnavailableCrlError(int x509_err)
{
    switch (x509_err)
    {
        case X509_V_ERR_UNABLE_TO_GET_CRL:
        case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
        case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE:
        case X509_V_ERR_CRL_NOT_YET_VALID:
        case X509_V_ERR_CRL_HAS_EXPIRED:
        case X509_V_ERR_DIFFERENT_CRL_SCOPE:
        case X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION:
            return true;
        default:
            return false;
    }
}

// Every failure that OpenSSL raises while looking up, checking, or applying a CRL, apart from a revocation.
bool IsCrlError(int x509_err)
{
    return IsUnavailableCrlError(x509_err) || x509_err == X509_V_ERR_CRL_SIGNATURE_FAILURE ||
           x509_err == X509_V_ERR_KEYUSAGE_NO_CRL_SIGN;
}

}  // namespace

bool IsOutsideRevocationScope(X509_STORE_CTX* ctx, const RevocationCoverageState& state)
{
    const int depth = X509_STORE_CTX_get_error_depth(ctx);
    const int anchor = TrustAnchorIndex(ctx, state.path_ends_at_first_anchor);
    // The leaf is always in the scope, also when it is the trust anchor itself.
    return anchor >= 0 && depth > 0 && depth >= anchor;
}

int VerifyCrlCoverageCallback(int ok, X509_STORE_CTX* ctx)
{
    if (ok == 1)
        return 1;

    auto* state = static_cast<RevocationCoverageState*>(X509_STORE_CTX_get_app_data(ctx));
    if (state == nullptr)
        return 0;
    const int error = X509_STORE_CTX_get_error(ctx);
    if (error == X509_V_ERR_CERT_REVOKED)
        state->revoking_crl = X509_STORE_CTX_get0_current_crl(ctx);
    // OpenSSL goes on to check the certificate against a CRL of another scope once the mismatch is cleared.
    if (error == X509_V_ERR_DIFFERENT_CRL_SCOPE)
        state->out_of_scope_crl = X509_STORE_CTX_get0_current_crl(ctx);

    const bool outside_scope = IsCrlError(error) && IsOutsideRevocationScope(ctx, *state);
    const bool tolerated = state->best_effort && IsUnavailableCrlError(error);
    if (!outside_scope && !tolerated)
        return 0;

    X509_STORE_CTX_set_error(ctx, X509_V_OK);
    return 1;
}

X509_STORE_CTX_cert_crl_fn DefaultCertCrlCheck()
{
    UniqueX509Store store{X509_STORE_new()};
    UniqueX509StoreCtx ctx{X509_STORE_CTX_new()};
    if (!store || !ctx || X509_STORE_CTX_init(ctx.get(), store.get(), nullptr, nullptr) != 1)
        return nullptr;
    const X509_STORE_CTX_cert_crl_fn check = X509_STORE_CTX_get_cert_crl(ctx.get());
    // The recorder delegates to the returned check, so returning the recorder itself would make it call itself.
    return check == &RecordCrlUse ? nullptr : check;
}

int RecordCrlUse(X509_STORE_CTX* ctx, X509_CRL* crl, X509* certificate)
{
    auto* state = static_cast<RevocationCoverageState*>(X509_STORE_CTX_get_app_data(ctx));
    if (state == nullptr || state->default_cert_crl == nullptr)
    {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_UNSPECIFIED);
        return 0;
    }
    // The mark applies to the check that follows the mismatch only, so it is cleared on every check.
    const bool crl_out_of_scope = crl == state->out_of_scope_crl;
    state->out_of_scope_crl = nullptr;
    if (crl_out_of_scope || IsOutsideRevocationScope(ctx, *state))
        return 1;
    if (std::find(state->used_crls.begin(), state->used_crls.end(), crl) == state->used_crls.end())
        state->used_crls.push_back(crl);
    return state->default_cert_crl(ctx, crl, certificate);
}

bool IsRevocationIndeterminate(const std::vector<ParsedCrl>& selected,
                               const X509_CRL* revoking_crl,
                               std::int64_t verification_time)
{
    if (revoking_crl == nullptr)
        return true;

    for (const auto& candidate : selected)
    {
        if (candidate.value.get() == revoking_crl)
            return !IsCrlFresh(candidate.metadata, verification_time);
    }
    return true;
}

}  // namespace score::crypto::daemon::provider::openssl::detail
