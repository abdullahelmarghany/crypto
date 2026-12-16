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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_crl_selection.hpp"

#include "score/crypto/types/certificate.hpp"
#include "score/mw/log/logging.h"

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace score::crypto::daemon::provider::openssl::detail
{

namespace
{

constexpr std::string_view kLogPrefix{"[OPENSSL_CERT_PATH] "};
using Error = common::DaemonErrorCode;

// Returns the fingerprint of the candidate that may sign CRLs and whose key verifies the CRL signature, or nullopt if
// none does. A name match alone does not establish the issuer.
score::crypto::Expected<std::optional<Sha256Digest>, Error> IssuerFingerprint(X509_CRL* crl,
                                                                              const std::vector<CertSptr>& candidates)
{
    if (crl == nullptr)
        return score::crypto::make_unexpected(Error::kInvalidArgument);

    const auto* issuer = X509_CRL_get_issuer(crl);
    if (issuer == nullptr)
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);

    for (const auto& candidate : candidates)
    {
        if (!candidate)
            continue;
        const UniqueX509 x509 = CertToX509(*candidate);
        if (!x509 || X509_NAME_cmp(issuer, X509_get_subject_name(x509.get())) != 0)
            continue;
        // OpenSSL refuses a CRL whose issuer's key usage excludes CRL signing, so such a candidate issues no usable
        // CRL. A certificate without a key usage extension may sign CRLs.
        if ((X509_get_key_usage(x509.get()) & KU_CRL_SIGN) == 0U)
            continue;

        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{X509_get_pubkey(x509.get()), &EVP_PKEY_free};
        if (!key || X509_CRL_verify(crl, key.get()) != 1)
        {
            ERR_clear_error();
            continue;
        }

        const auto fingerprint = candidate->GetFingerprint();
        Sha256Digest result{};
        if (fingerprint.size() != result.size())
            return score::crypto::make_unexpected(Error::kInvalidArgument);

        std::copy(fingerprint.begin(), fingerprint.end(), result.begin());
        return std::optional<Sha256Digest>{result};
    }
    return std::optional<Sha256Digest>{};
}

// Whether @p candidate replaces @p incumbent as the CRL of their issuer and scope: a numbered CRL beats an unnumbered
// one, a higher number beats a lower one, and equal numbers or two unnumbered CRLs fall back to the later thisUpdate.
bool Supersedes(const ParsedCrl& candidate, const ParsedCrl& incumbent)
{
    const ASN1_INTEGER* candidate_number = candidate.crl_number.get();
    const ASN1_INTEGER* incumbent_number = incumbent.crl_number.get();
    if ((candidate_number == nullptr) != (incumbent_number == nullptr))
        return candidate_number != nullptr;

    const int order = candidate_number == nullptr ? 0 : ASN1_INTEGER_cmp(candidate_number, incumbent_number);
    if (order != 0)
        return order > 0;
    return candidate.metadata.this_update > incumbent.metadata.this_update;
}

// Whether @p candidate replaces @p incumbent as the CRL of their issuer and scope at @p verification_time: a fresh CRL
// beats one that is not, and CRLs that are equally fresh are ordered by Supersedes().
bool Prefers(const ParsedCrl& candidate, const ParsedCrl& incumbent, std::int64_t verification_time)
{
    const bool candidate_fresh = IsCrlFresh(candidate.metadata, verification_time);
    if (candidate_fresh != IsCrlFresh(incumbent.metadata, verification_time))
        return candidate_fresh;
    return Supersedes(candidate, incumbent);
}

// Keys the selection by the issuer certificate fingerprint and the CRL scope. The scope is the encoded value of the
// Issuing Distribution Point extension, and empty for a CRL without one, which covers every certificate of its issuer.
// CRL numbers order the CRLs of one scope only, so CRLs of different scopes never compete.
std::string SelectionKey(const ParsedCrl& crl)
{
    std::string key(reinterpret_cast<const char*>(crl.metadata.issuer_fingerprint.data()),
                    crl.metadata.issuer_fingerprint.size());
    const int position = X509_CRL_get_ext_by_NID(crl.value.get(), NID_issuing_distribution_point, -1);
    if (position >= 0)
    {
        const ASN1_OCTET_STRING* scope = X509_EXTENSION_get_data(X509_CRL_get_ext(crl.value.get(), position));
        if (scope != nullptr)
            key.append(reinterpret_cast<const char*>(ASN1_STRING_get0_data(scope)),
                       static_cast<std::size_t>(ASN1_STRING_length(scope)));
    }
    return key;
}

}  // namespace

score::crypto::Expected<std::vector<ParsedCrl>, common::DaemonErrorCode> SelectCrlsPerIssuer(
    const std::vector<std::shared_ptr<const ::score::crypto::daemon::cert_management::CrlData>>& crls,
    const std::vector<CertSptr>& issuer_candidates,
    std::int64_t verification_time)
{
    std::vector<ParsedCrl> candidates;
    for (const auto& crl_data : crls)
    {
        if (!crl_data)
        {
            score::mw::log::LogWarn() << kLogPrefix << "null CRL entry, skipping";
            continue;
        }

        // The format is the one the CRL was stored with; it is never assumed.
        UniqueX509Crl crl = ParseX509Crl(crl_data->bytes.data(), crl_data->bytes.size(), crl_data->format);
        if (!crl)
        {
            score::mw::log::LogWarn() << kLogPrefix << "failed to parse a CRL, skipping";
            continue;
        }
        // A delta CRL lists only the changes since its base CRL. Selected alone, or in place of its base, it would
        // hide the revocations that only the base lists.
        if (IsDeltaCrl(crl.get()))
        {
            score::mw::log::LogWarn() << kLogPrefix << "delta CRL, skipping";
            continue;
        }

        const auto issuer_fingerprint = IssuerFingerprint(crl.get(), issuer_candidates);
        if (!issuer_fingerprint.has_value())
        {
            score::mw::log::LogError() << kLogPrefix << "invalid CRL issuer fingerprint";
            return score::crypto::make_unexpected(issuer_fingerprint.error());
        }
        if (!issuer_fingerprint.value().has_value())
        {
            score::mw::log::LogWarn() << kLogPrefix << "no permitted issuer signed the CRL, skipping";
            continue;
        }

        score::crypto::CrlMetadata metadata{};
        if (!ReadCrlMetadata(crl.get(), metadata))
        {
            score::mw::log::LogError() << kLogPrefix << "failed to fingerprint CRL";
            return score::crypto::make_unexpected(Error::kOperationFailed);
        }
        if (crl_data->metadata.has_value() && crl_data->metadata->fingerprint != metadata.fingerprint)
        {
            score::mw::log::LogWarn() << kLogPrefix << "CRL metadata does not match the CRL bytes, skipping";
            continue;
        }
        // OpenSSL treats a CRL without nextUpdate as never expiring, so it would establish non-revocation without a
        // time bound. The check reads the CRL bytes, not the metadata supplied with them.
        if (metadata.next_update == 0)
        {
            score::mw::log::LogWarn() << kLogPrefix << "CRL has no nextUpdate, skipping";
            continue;
        }

        UniqueAsn1Integer crl_number;
        if (!ReadEncodedCrlNumber(crl.get(), crl_number))
        {
            score::mw::log::LogWarn() << kLogPrefix << "CRL has a malformed crlNumber, skipping";
            continue;
        }

        metadata.issuer_fingerprint = issuer_fingerprint.value().value();
        candidates.push_back(ParsedCrl{std::move(crl), metadata, std::move(crl_number)});
    }

    // winner_by_key maps each issuer and scope to the index of its selected CRL in candidates.
    std::vector<std::string> keys;
    keys.reserve(candidates.size());
    std::unordered_map<std::string, std::size_t> winner_by_key;
    for (std::size_t i = 0U; i < candidates.size(); ++i)
    {
        keys.push_back(SelectionKey(candidates[i]));
        const auto current = winner_by_key.find(keys[i]);
        if (current == winner_by_key.end())
        {
            winner_by_key.emplace(keys[i], i);
            continue;
        }
        if (Prefers(candidates[i], candidates[current->second], verification_time))
            current->second = i;
    }

    std::vector<ParsedCrl> selected_crls;
    for (std::size_t i = 0U; i < candidates.size(); ++i)
    {
        if (winner_by_key.at(keys[i]) == i)
            selected_crls.push_back(std::move(candidates[i]));
    }
    return selected_crls;
}

bool IsCrlFresh(const score::crypto::CrlMetadata& times, std::int64_t verification_time)
{
    return times.this_update != 0 && times.this_update <= verification_time && times.next_update != 0 &&
           times.next_update >= verification_time;
}

std::vector<score::crypto::CrlMetadata> AppliedCrlMetadata(const std::vector<ParsedCrl>& selected,
                                                           const std::vector<const X509_CRL*>& used)
{
    std::vector<score::crypto::CrlMetadata> applied;
    for (const auto* crl : used)
    {
        const auto match = std::find_if(selected.begin(), selected.end(), [crl](const ParsedCrl& candidate) {
            return candidate.value.get() == crl;
        });
        if (match != selected.end())
            applied.push_back(match->metadata);
    }
    return applied;
}

}  // namespace score::crypto::daemon::provider::openssl::detail
