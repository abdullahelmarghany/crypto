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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_CRL_SELECTION_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_CRL_SELECTION_HPP

#include "score/crypto/src/daemon/cert_management/interfaces/cert_types.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_x509_utils.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_cert_utils.hpp"
#include "score/crypto/types/certificate.hpp"

#include <openssl/x509.h>

#include <cstdint>
#include <memory>
#include <vector>

namespace score::crypto::daemon::provider::openssl::detail
{

/// A parsed CRL together with the metadata derived from its bytes.
struct ParsedCrl
{
    UniqueX509Crl value;
    score::crypto::CrlMetadata metadata;
    /// The encoded crlNumber, which orders the CRLs of one issuer. Null when the CRL has no number.
    /// metadata.crl_number is for inspection only and reads 0 for a number wider than 64 bits.
    UniqueAsn1Integer crl_number;
};

/// @brief Parses CRLs and keeps one per issuer and scope.
///
/// The scope of a CRL is its Issuing Distribution Point extension, which limits the certificates it covers; a CRL
/// without the extension covers every certificate of its issuer. CRL numbers order the CRLs of one scope only, so
/// CRLs of different scopes are selected independently, and OpenSSL picks the one that covers each certificate.
///
/// Each CRL is parsed from its own bytes and format. A delta CRL is skipped, since it lists only the changes since its
/// base CRL. The issuer of a CRL is the candidate whose subject matches the CRL issuer name, whose key usage, if
/// present, permits CRL signing, and whose key verifies the CRL signature. When the caller supplied metadata for a
/// CRL, its fingerprint must match the digest of the parsed CRL; a mismatch means the metadata does not describe these
/// bytes, and the CRL is skipped. A CRL whose bytes carry no nextUpdate has no expiry bound and is skipped; supplied
/// metadata is not required for this check.
///
/// Per issuer and scope, a CRL that is fresh at @p verification_time wins over one that is not, so a CRL issued after
/// that time does not displace one that covers it. Among CRLs that are equally fresh, the CRL with the highest CRL
/// number wins, and a numbered CRL beats an unnumbered one. The encoded numbers are compared, so numbers of any width
/// are ordered by value and a CRL numbered 0 counts as numbered. Equal numbers, or two unnumbered CRLs, fall back to
/// the latest thisUpdate, and a full tie keeps the earlier CRL. CRLs that fail to parse, that are delta CRLs, that no
/// candidate issuer signed, whose metadata does not match, that have no nextUpdate, or whose crlNumber cannot be
/// decoded or occurs more than once are skipped, so they take no part in the selection. The returned CRLs keep the
/// order of @p crls.
///
/// @param crls CRLs to consider; entries must not be null.
/// @param issuer_candidates Certificates that may have issued the CRLs (leaf, untrusted, trust anchors).
/// @param verification_time Verification time in seconds since the Unix epoch.
/// @return The selected CRLs, or an error if an issuer fingerprint or CRL digest cannot be computed.
[[nodiscard]] score::crypto::Expected<std::vector<ParsedCrl>, common::DaemonErrorCode> SelectCrlsPerIssuer(
    const std::vector<std::shared_ptr<const ::score::crypto::daemon::cert_management::CrlData>>& crls,
    const std::vector<CertSptr>& issuer_candidates,
    std::int64_t verification_time);

/// @brief Tells whether a CRL is fresh at @p verification_time.
///
/// @param times Metadata of the CRL; its thisUpdate and nextUpdate are read.
/// @param verification_time Verification time in seconds since the Unix epoch.
/// @return True if both times are present and @p verification_time lies within thisUpdate to nextUpdate.
[[nodiscard]] bool IsCrlFresh(const score::crypto::CrlMetadata& times, std::int64_t verification_time);

/// @brief Returns the metadata of the selected CRLs that OpenSSL checked a certificate against.
///
/// @param selected CRLs returned by SelectCrlsPerIssuer(), which were added to the verification store.
/// @param used CRLs in the order OpenSSL checked a certificate against them, as recorded by RecordCrlUse().
/// @return Metadata in the order of @p used; a CRL in @p used that is not in @p selected is left out.
[[nodiscard]] std::vector<score::crypto::CrlMetadata> AppliedCrlMetadata(const std::vector<ParsedCrl>& selected,
                                                                         const std::vector<const X509_CRL*>& used);

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_CERT_MANAGEMENT_DETAIL_OPENSSL_CRL_SELECTION_HPP
