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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_path_validator.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_parser.hpp"

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace
{
using score::crypto::CertVerifyResult;
using score::crypto::FormatType;
using score::crypto::RevocationCheckPolicy;
using score::crypto::RevocationCoveragePolicy;
using score::crypto::daemon::cert_management::CertObject;
using score::crypto::daemon::cert_management::CrlData;
using score::crypto::daemon::common::DaemonErrorCode;
using score::crypto::daemon::common::ProviderId;
using score::crypto::daemon::provider::cert_management::PathValidationRequest;
using score::crypto::daemon::provider::score_provider::openssl::OpenSslCertParser;
using score::crypto::daemon::provider::score_provider::openssl::OpenSslCertPathValidator;

// Slack added to the latest notBefore so the verification time lies inside both certificates' validity windows.
constexpr std::int64_t kSlackSeconds{60};

// Reads a PEM vector from the certificate test vectors and parses it. Returns nullptr if parsing fails.
std::shared_ptr<CertObject> ParseVector(OpenSslCertParser& parser, const std::string& relative_path)
{
    std::ifstream input{"score/tests/test_vectors/certificate/" + relative_path};
    const std::string pem(std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{});
    const auto result =
        parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), FormatType::kPem);
    if (!result.has_value())
        return nullptr;
    return *result;
}

// Reads a binary vector (for example a DER CRL) from the certificate test vectors.
std::vector<std::uint8_t> ReadVectorBytes(const std::string& relative_path)
{
    std::ifstream input{"score/tests/test_vectors/certificate/" + relative_path, std::ios::binary};
    const std::string content(std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{});
    return std::vector<std::uint8_t>(content.begin(), content.end());
}

// Wraps DER CRL bytes as the request's CRL input.
std::shared_ptr<const CrlData> MakeDerCrl(std::vector<std::uint8_t> bytes)
{
    auto crl = std::make_shared<CrlData>();
    crl->bytes = std::move(bytes);
    crl->format = FormatType::kDer;
    return crl;
}

struct BasicPair
{
    std::shared_ptr<CertObject> leaf;
    std::shared_ptr<CertObject> root;
};

BasicPair LoadBasicPair(OpenSslCertParser& parser)
{
    return {ParseVector(parser, "basic/certificate_leaf.pem"), ParseVector(parser, "basic/certificate.pem")};
}

// Request for the basic leaf and root, with the verification time inside both validity windows.
PathValidationRequest BasicRequest(const BasicPair& pair)
{
    PathValidationRequest request;
    request.leaf = pair.leaf;
    request.trust_anchors = {pair.root};
    request.verification_time_epoch_s = std::max(pair.leaf->GetNotBefore(), pair.root->GetNotBefore()) + kSlackSeconds;
    return request;
}

// ---------------------------------------------------------------------------
// Generated three-level chain, for CRLs with chosen validity windows
// ---------------------------------------------------------------------------

struct EvpPkeyDeleter
{
    void operator()(EVP_PKEY* p) const noexcept
    {
        EVP_PKEY_free(p);
    }
};
struct X509Deleter
{
    void operator()(X509* p) const noexcept
    {
        X509_free(p);
    }
};
struct X509CrlDeleter
{
    void operator()(X509_CRL* p) const noexcept
    {
        X509_CRL_free(p);
    }
};
struct Asn1TimeDeleter
{
    void operator()(ASN1_TIME* p) const noexcept
    {
        ASN1_TIME_free(p);
    }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using X509CrlPtr = std::unique_ptr<X509_CRL, X509CrlDeleter>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

// Verification time of the generated chain; the certificates are valid one year either side of it.
constexpr std::int64_t kChainTime{1700000000};
constexpr std::int64_t kOneDay{86400};
constexpr std::int64_t kOneYear{365 * kOneDay};

EvpPkeyPtr GenerateRsaKey()
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr),
                                                                    &EVP_PKEY_CTX_free};
    EVP_PKEY* key = nullptr;
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) <= 0 ||
        EVP_PKEY_keygen(ctx.get(), &key) <= 0)
        return {};
    return EvpPkeyPtr{key};
}

// Number of distinct shared keys; different slots hold different keys.
constexpr std::size_t kSharedKeyCount{3U};

// Returns a reference to the RSA-2048 key in @p slot, generated on first use and kept for the rest of the process.
// Key generation dominates the run time, most of all on emulated targets, so the tests share the keys; each test still
// builds its own certificates and CRLs.
EvpPkeyPtr SharedRsaKey(std::size_t slot)
{
    // Not freed on purpose: the keys serve every test, and freeing them during static destruction could run after
    // OpenSSL's own cleanup.
    static std::array<EVP_PKEY*, kSharedKeyCount> keys{};
    if (slot >= keys.size())
        return {};
    if (keys[slot] == nullptr)
        keys[slot] = GenerateRsaKey().release();
    if (keys[slot] == nullptr || EVP_PKEY_up_ref(keys[slot]) != 1)
        return {};
    return EvpPkeyPtr{keys[slot]};
}

// Adds the extension @p nid with the configuration @p value, resolved against @p issuer and @p subject or @p crl.
bool AddExtension(X509* issuer, X509* subject, X509_CRL* crl, int nid, const char* value)
{
    X509V3_CTX v3{};
    X509V3_set_ctx(&v3, issuer, subject, nullptr, crl, 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension{
        X509V3_EXT_conf_nid(nullptr, &v3, nid, value), &X509_EXTENSION_free};
    if (!extension)
        return false;
    return crl != nullptr ? X509_CRL_add_ext(crl, extension.get(), -1) == 1
                          : X509_add_ext(subject, extension.get(), -1) == 1;
}

// Extensions given as an OpenSSL NID and its configuration value, such as "critical,CA:TRUE,pathlen:0".
using Extensions = std::vector<std::pair<int, const char*>>;

// Validity period of a generated certificate, in seconds since the Unix epoch.
struct Validity
{
    std::int64_t not_before;
    std::int64_t not_after;
};

// A validity period that contains kChainTime.
constexpr Validity kCurrentValidity{kChainTime - kOneYear, kChainTime + kOneYear};

// Certificate for @p subject_key named @p common_name, signed by @p issuer_key. A null @p issuer makes it self-signed.
// A CA certificate carries basicConstraints CA:TRUE. Every certificate carries a subject key identifier, and an issued
// one an authority key identifier, so issuers that share a name are told apart by key. @p extensions are added as
// given, and the certificate is valid for @p validity.
X509Ptr MakeCertificate(const char* common_name,
                        long serial,
                        EVP_PKEY* subject_key,
                        X509* issuer,
                        EVP_PKEY* issuer_key,
                        bool is_ca,
                        const Extensions& extensions = {},
                        const Validity& validity = kCurrentValidity)
{
    X509Ptr certificate{X509_new()};
    if (!certificate)
        return {};
    X509_set_version(certificate.get(), 2);  // 2 = X.509 v3 in OpenSSL's enum
    ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial);
    ASN1_TIME_set(X509_getm_notBefore(certificate.get()), static_cast<time_t>(validity.not_before));
    ASN1_TIME_set(X509_getm_notAfter(certificate.get()), static_cast<time_t>(validity.not_after));
    X509_set_pubkey(certificate.get(), subject_key);

    X509_NAME* subject = X509_get_subject_name(certificate.get());
    X509_NAME_add_entry_by_txt(
        subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(common_name), -1, -1, 0);
    X509_set_issuer_name(certificate.get(), issuer == nullptr ? subject : X509_get_subject_name(issuer));

    if (is_ca)
    {
        std::unique_ptr<BASIC_CONSTRAINTS, decltype(&BASIC_CONSTRAINTS_free)> constraints{BASIC_CONSTRAINTS_new(),
                                                                                          &BASIC_CONSTRAINTS_free};
        if (!constraints)
            return {};
        constraints->ca = 0xFF;
        if (X509_add1_ext_i2d(certificate.get(), NID_basic_constraints, constraints.get(), 1, 0) != 1)
            return {};
    }
    X509* signer = issuer == nullptr ? certificate.get() : issuer;
    for (const auto& extension : extensions)
    {
        if (!AddExtension(signer, certificate.get(), nullptr, extension.first, extension.second))
            return {};
    }
    if (!AddExtension(signer, certificate.get(), nullptr, NID_subject_key_identifier, "hash"))
        return {};
    if (issuer != nullptr &&
        !AddExtension(signer, certificate.get(), nullptr, NID_authority_key_identifier, "keyid:always"))
        return {};
    if (X509_sign(certificate.get(), issuer_key, EVP_sha256()) <= 0)
        return {};
    return certificate;
}

// CRL of @p issuer, valid from @p this_update to @p next_update, that lists @p revoked. A null @p revoked gives an
// empty CRL. The CRL carries the issuer's key identifier.
X509CrlPtr MakeRevokingCrl(X509* issuer,
                           EVP_PKEY* issuer_key,
                           std::int64_t this_update,
                           std::int64_t next_update,
                           X509* revoked)
{
    X509CrlPtr crl{X509_CRL_new()};
    if (!crl)
        return {};
    X509_CRL_set_version(crl.get(), 1);  // 1 = CRL v2 in OpenSSL's enum
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer));

    Asn1TimePtr last{ASN1_TIME_set(nullptr, static_cast<time_t>(this_update))};
    Asn1TimePtr next{ASN1_TIME_set(nullptr, static_cast<time_t>(next_update))};
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509_CRL_set1_lastUpdate(crl.get(), last.get());
    X509_CRL_set1_nextUpdate(crl.get(), next.get());
#else
    X509_CRL_set_lastUpdate(crl.get(), last.get());
    X509_CRL_set_nextUpdate(crl.get(), next.get());
#endif

    if (revoked != nullptr)
    {
        X509_REVOKED* entry = X509_REVOKED_new();
        if (entry == nullptr)
            return {};
        if (X509_REVOKED_set_serialNumber(entry, X509_get_serialNumber(revoked)) != 1 ||
            X509_REVOKED_set_revocationDate(entry, last.get()) != 1 || X509_CRL_add0_revoked(crl.get(), entry) != 1)
        {
            X509_REVOKED_free(entry);
            return {};
        }
        X509_CRL_sort(crl.get());
    }
    if (!AddExtension(issuer, nullptr, crl.get(), NID_authority_key_identifier, "keyid:always"))
        return {};
    if (X509_CRL_sign(crl.get(), issuer_key, EVP_sha256()) <= 0)
        return {};
    return crl;
}

// Turns @p crl into a delta CRL of the base CRL numbered @p base_number: adds the CRL number @p crl_number and the
// critical deltaCRLIndicator, then signs the CRL again with @p issuer_key.
bool MakeDelta(X509_CRL* crl, EVP_PKEY* issuer_key, long crl_number, long base_number)
{
    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> number{ASN1_INTEGER_new(), &ASN1_INTEGER_free};
    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> base{ASN1_INTEGER_new(), &ASN1_INTEGER_free};
    if (!number || !base || ASN1_INTEGER_set(number.get(), crl_number) != 1 ||
        ASN1_INTEGER_set(base.get(), base_number) != 1)
        return false;
    if (X509_CRL_add1_ext_i2d(crl, NID_crl_number, number.get(), 0, 0) != 1 ||
        X509_CRL_add1_ext_i2d(crl, NID_delta_crl, base.get(), 1, 0) != 1)
        return false;
    return X509_CRL_sign(crl, issuer_key, EVP_sha256()) > 0;
}

// Adds the CRL number @p crl_number to @p crl, then signs the CRL again with @p issuer_key.
bool AddCrlNumber(X509_CRL* crl, EVP_PKEY* issuer_key, long crl_number)
{
    std::unique_ptr<ASN1_INTEGER, decltype(&ASN1_INTEGER_free)> number{ASN1_INTEGER_new(), &ASN1_INTEGER_free};
    if (!number || ASN1_INTEGER_set(number.get(), crl_number) != 1 ||
        X509_CRL_add1_ext_i2d(crl, NID_crl_number, number.get(), 0, 0) != 1)
        return false;
    return X509_CRL_sign(crl, issuer_key, EVP_sha256()) > 0;
}

// Limits the scope of @p crl with a critical Issuing Distribution Point given as the configuration @p scope, such as
// "onlyuser:TRUE", then signs the CRL again with @p issuer_key.
bool RestrictScope(X509_CRL* crl, X509* issuer, EVP_PKEY* issuer_key, const std::string& scope)
{
    const std::string value = "critical," + scope;
    if (!AddExtension(issuer, nullptr, crl, NID_issuing_distribution_point, value.c_str()))
        return false;
    return X509_CRL_sign(crl, issuer_key, EVP_sha256()) > 0;
}

std::vector<std::uint8_t> CertificateToDer(X509* certificate)
{
    unsigned char* buffer = nullptr;
    const int length = i2d_X509(certificate, &buffer);
    if (length <= 0)
        return {};
    std::vector<std::uint8_t> der(buffer, buffer + length);
    OPENSSL_free(buffer);
    return der;
}

std::vector<std::uint8_t> CrlToDer(X509_CRL* crl)
{
    unsigned char* buffer = nullptr;
    const int length = i2d_X509_CRL(crl, &buffer);
    if (length <= 0)
        return {};
    std::vector<std::uint8_t> der(buffer, buffer + length);
    OPENSSL_free(buffer);
    return der;
}

std::shared_ptr<CertObject> ParseDer(OpenSslCertParser& parser, X509* certificate)
{
    const auto der = CertificateToDer(certificate);
    const auto result = parser.ParseCertificate(der.data(), der.size(), FormatType::kDer);
    if (!result.has_value())
        return nullptr;
    return *result;
}

// Root, intermediate and leaf, each with its own key. The intermediate and the leaf are revocable by the root and
// intermediate CRLs that a test builds.
struct GeneratedChain
{
    EvpPkeyPtr root_key;
    EvpPkeyPtr intermediate_key;
    EvpPkeyPtr leaf_key;
    X509Ptr root;
    X509Ptr intermediate;
    X509Ptr leaf;
};

// Validity periods of a generated chain, leaf first.
using ChainValidity = std::array<Validity, 3U>;

// Chain whose root and intermediate are CAs as @p root_is_ca and @p intermediate_is_ca state, with the extensions
// given for each added. Each certificate is valid for its entry in @p validity, leaf first.
GeneratedChain MakeChain(bool root_is_ca,
                         const Extensions& root_extensions,
                         bool intermediate_is_ca,
                         const Extensions& intermediate_extensions,
                         const ChainValidity& validity = {kCurrentValidity, kCurrentValidity, kCurrentValidity})
{
    GeneratedChain chain;
    chain.root_key = SharedRsaKey(0U);
    chain.intermediate_key = SharedRsaKey(1U);
    chain.leaf_key = SharedRsaKey(2U);
    if (!chain.root_key || !chain.intermediate_key || !chain.leaf_key)
        return chain;
    chain.root = MakeCertificate("Generated Root CA",
                                 1L,
                                 chain.root_key.get(),
                                 nullptr,
                                 chain.root_key.get(),
                                 root_is_ca,
                                 root_extensions,
                                 validity[2]);
    if (!chain.root)
        return chain;
    chain.intermediate = MakeCertificate("Generated Intermediate CA",
                                         2L,
                                         chain.intermediate_key.get(),
                                         chain.root.get(),
                                         chain.root_key.get(),
                                         intermediate_is_ca,
                                         intermediate_extensions,
                                         validity[1]);
    if (!chain.intermediate)
        return chain;
    chain.leaf = MakeCertificate("Generated Leaf",
                                 3L,
                                 chain.leaf_key.get(),
                                 chain.intermediate.get(),
                                 chain.intermediate_key.get(),
                                 false,
                                 {},
                                 validity[0]);
    return chain;
}

// Chain whose root and intermediate are CAs without further constraints.
GeneratedChain MakeChain()
{
    return MakeChain(/*root_is_ca=*/true, {}, /*intermediate_is_ca=*/true, {});
}

// Request for the generated leaf, with the intermediate as an untrusted certificate and the root as the anchor.
PathValidationRequest ChainRequest(OpenSslCertParser& parser, const GeneratedChain& chain)
{
    PathValidationRequest request;
    request.leaf = ParseDer(parser, chain.leaf.get());
    request.untrusted = {ParseDer(parser, chain.intermediate.get())};
    request.trust_anchors = {ParseDer(parser, chain.root.get())};
    request.verification_time_epoch_s = kChainTime;
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    return request;
}

}  // namespace

TEST(OpenSslCertPathValidatorTest, ValidBasicChainValidatesToValid)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_verify_path, comp_req__crypto__cert_verified_chain");
    RecordProperty("Description",
                   "A leaf issued by a trust anchor validates to kValid, and the verified chain is returned leaf "
                   "first.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto leaf = ParseVector(parser, "basic/certificate_leaf.pem");
    const auto root = ParseVector(parser, "basic/certificate.pem");
    ASSERT_NE(leaf, nullptr);
    ASSERT_NE(root, nullptr);

    PathValidationRequest request;
    request.leaf = leaf;
    request.trust_anchors = {root};
    // Pinned so the verdict does not depend on the wall clock.
    request.verification_time_epoch_s = std::max(leaf->GetNotBefore(), root->GetNotBefore()) + kSlackSeconds;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(outcome->chain.size(), 2U);
    EXPECT_EQ(outcome->chain[0], leaf);
    EXPECT_EQ(outcome->chain[1], root);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

// A request without a leaf is an invalid argument.
TEST(OpenSslCertPathValidatorTest, NullLeafIsAnInvalidArgument)
{
    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(PathValidationRequest{});

    ASSERT_FALSE(outcome.has_value());
    EXPECT_EQ(outcome.error(), DaemonErrorCode::kInvalidArgument);
}

TEST(OpenSslCertPathValidatorTest, NoTrustAnchorsGivesNoRootFound)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_verify_result");
    RecordProperty("Description",
                   "A certificate without a reachable trust anchor is reported as the kNoRootFound result, not as an "
                   "error.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors.clear();

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kNoRootFound);
    EXPECT_TRUE(outcome->chain.empty());
}

// A null anchor is counted as skipped. A verdict that does not depend on it is still reported.
TEST(OpenSslCertPathValidatorTest, SkippedNullAnchorDoesNotWithholdValidVerdict)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors = {nullptr, pair.root};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(outcome->chain.size(), 2U);
}

// With only a null anchor the leaf has no issuer in the store. That verdict depends on the skipped input, so it
// is withheld as a parsing failure rather than reported as an incomplete chain.
TEST(OpenSslCertPathValidatorTest, SkippedAnchorWithholdsInputDependentVerdict)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors = {nullptr};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_FALSE(outcome.has_value());
    EXPECT_EQ(outcome.error(), DaemonErrorCode::kCertificateParsingFailed);
}

// Both certificates are expired at this time, so the verdict is kExpired whichever one OpenSSL reports first.
TEST(OpenSslCertPathValidatorTest, DefiniteVerdictIsReportedDespiteSkippedAnchor)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors = {nullptr, pair.root};
    request.verification_time_epoch_s = pair.leaf->GetNotAfter() + 1;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kExpired);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, IntermediateThatIsNotACaIsAConstraintViolation)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_constraints, comp_req__crypto__cert_verify_result");
    RecordProperty("Description",
                   "A path whose intermediate carries no basicConstraints CA:TRUE completes with "
                   "kConstraintViolation.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain(/*root_is_ca=*/true, {}, /*intermediate_is_ca=*/false, {});
    ASSERT_NE(chain.leaf.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_check = RevocationCheckPolicy::kNone;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kConstraintViolation);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, ExceededPathLengthIsAConstraintViolation)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_constraints, comp_req__crypto__cert_verify_result");
    RecordProperty("Description",
                   "A path in which a root limited to path length 0 issues an intermediate CA completes with "
                   "kConstraintViolation.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain(/*root_is_ca=*/false,
                                 {{NID_basic_constraints, "critical,CA:TRUE,pathlen:0"}},
                                 /*intermediate_is_ca=*/true,
                                 {});
    ASSERT_NE(chain.leaf.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_check = RevocationCheckPolicy::kNone;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kConstraintViolation);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, IssuerWithoutCertificateSigningUsageIsAConstraintViolation)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_constraints, comp_req__crypto__cert_verify_result");
    RecordProperty("Description",
                   "A path whose intermediate CA has a key usage without keyCertSign completes with "
                   "kConstraintViolation.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain(/*root_is_ca=*/true,
                                 {},
                                 /*intermediate_is_ca=*/true,
                                 {{NID_key_usage, "critical,digitalSignature"}});
    ASSERT_NE(chain.leaf.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_check = RevocationCheckPolicy::kNone;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kConstraintViolation);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, RevokedLeafIsReportedAsRevokedWithCrlSelected)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revoked");
    RecordProperty("Description",
                   "A leaf listed in its issuer's CRL is reported as kRevoked, and the CRL is reported as selected.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(ReadVectorBytes("basic/certificate.crl.der"))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
    EXPECT_TRUE(outcome->chain.empty());
    EXPECT_EQ(outcome->selected_crl_metadata.size(), 1U);
}

TEST(OpenSslCertPathValidatorTest, RevocationIsNotClearedUnderBestEffort)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revoked");
    RecordProperty("Description", "A revoked leaf is reported as kRevoked under best-effort coverage as well.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kBestEffort;
    request.crls = {MakeDerCrl(ReadVectorBytes("basic/certificate.crl.der"))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
}

TEST(OpenSslCertPathValidatorTest, FreshRevocationIsNotOverriddenByAStaleEntryElsewhere)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revoked");
    RecordProperty("Description",
                   "A leaf revoked by a fresh CRL of its issuer is reported as kRevoked under fail-closed and "
                   "best-effort coverage, although an expired CRL of the root lists the intermediate.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);

    const auto fresh_leaf_crl = MakeRevokingCrl(chain.intermediate.get(),
                                                chain.intermediate_key.get(),
                                                kChainTime - kOneDay,
                                                kChainTime + kOneDay,
                                                chain.leaf.get());
    const auto expired_intermediate_crl = MakeRevokingCrl(chain.root.get(),
                                                          chain.root_key.get(),
                                                          kChainTime - 10 * kOneDay,
                                                          kChainTime - kOneDay,
                                                          chain.intermediate.get());
    ASSERT_NE(fresh_leaf_crl.get(), nullptr);
    ASSERT_NE(expired_intermediate_crl.get(), nullptr);

    for (const auto coverage : {RevocationCoveragePolicy::kFailClosed, RevocationCoveragePolicy::kBestEffort})
    {
        PathValidationRequest request = ChainRequest(parser, chain);
        request.revocation_coverage = coverage;
        request.crls = {MakeDerCrl(CrlToDer(fresh_leaf_crl.get())),
                        MakeDerCrl(CrlToDer(expired_intermediate_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
    }
}

TEST(OpenSslCertPathValidatorTest, ReportsOnlyTheCrlOfTheActualIssuerAmongSameNamedIssuers)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_used_crls");
    RecordProperty("Description",
                   "With two trusted roots of the same name and different keys, each with a CRL, only the CRL of the "
                   "root that issued the leaf is reported.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto issuer_key = SharedRsaKey(0U);
    const auto other_key = SharedRsaKey(1U);
    const auto leaf_key = SharedRsaKey(2U);
    ASSERT_NE(issuer_key.get(), nullptr);
    ASSERT_NE(other_key.get(), nullptr);
    ASSERT_NE(leaf_key.get(), nullptr);
    const auto issuer = MakeCertificate("Shared Root CA", 1L, issuer_key.get(), nullptr, issuer_key.get(), true);
    const auto other = MakeCertificate("Shared Root CA", 2L, other_key.get(), nullptr, other_key.get(), true);
    ASSERT_NE(issuer.get(), nullptr);
    ASSERT_NE(other.get(), nullptr);
    const auto leaf = MakeCertificate("Generated Leaf", 3L, leaf_key.get(), issuer.get(), issuer_key.get(), false);
    ASSERT_NE(leaf.get(), nullptr);

    // The CRLs differ in thisUpdate, which identifies the reported one.
    const std::int64_t issuer_crl_this_update = kChainTime - kOneDay;
    const auto issuer_crl =
        MakeRevokingCrl(issuer.get(), issuer_key.get(), issuer_crl_this_update, kChainTime + kOneDay, nullptr);
    const auto other_crl =
        MakeRevokingCrl(other.get(), other_key.get(), kChainTime - 2 * kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(issuer_crl.get(), nullptr);
    ASSERT_NE(other_crl.get(), nullptr);

    PathValidationRequest request;
    request.leaf = ParseDer(parser, leaf.get());
    request.trust_anchors = {ParseDer(parser, other.get()), ParseDer(parser, issuer.get())};
    request.verification_time_epoch_s = kChainTime;
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(other_crl.get())), MakeDerCrl(CrlToDer(issuer_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(outcome->selected_crl_metadata.size(), 1U);
    EXPECT_EQ(outcome->selected_crl_metadata[0].this_update, issuer_crl_this_update);
}

// After a key rollover, an expired CRL of the other key under the same issuer name lists the leaf's serial. That CRL
// does not apply to the leaf, so the path stays valid under either coverage policy.
TEST(OpenSslCertPathValidatorTest, StaleEntryInTheCrlOfAnotherIssuerKeyDoesNotAffectTheVerdict)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto issuer_key = SharedRsaKey(0U);
    const auto other_key = SharedRsaKey(1U);
    const auto leaf_key = SharedRsaKey(2U);
    ASSERT_NE(issuer_key.get(), nullptr);
    ASSERT_NE(other_key.get(), nullptr);
    ASSERT_NE(leaf_key.get(), nullptr);
    const auto issuer = MakeCertificate("Shared Root CA", 1L, issuer_key.get(), nullptr, issuer_key.get(), true);
    const auto other = MakeCertificate("Shared Root CA", 2L, other_key.get(), nullptr, other_key.get(), true);
    ASSERT_NE(issuer.get(), nullptr);
    ASSERT_NE(other.get(), nullptr);
    const auto leaf = MakeCertificate("Generated Leaf", 3L, leaf_key.get(), issuer.get(), issuer_key.get(), false);
    ASSERT_NE(leaf.get(), nullptr);

    const auto issuer_crl =
        MakeRevokingCrl(issuer.get(), issuer_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto expired_other_crl =
        MakeRevokingCrl(other.get(), other_key.get(), kChainTime - 10 * kOneDay, kChainTime - kOneDay, leaf.get());
    ASSERT_NE(issuer_crl.get(), nullptr);
    ASSERT_NE(expired_other_crl.get(), nullptr);

    for (const auto coverage : {RevocationCoveragePolicy::kFailClosed, RevocationCoveragePolicy::kBestEffort})
    {
        PathValidationRequest request;
        request.leaf = ParseDer(parser, leaf.get());
        request.trust_anchors = {ParseDer(parser, other.get()), ParseDer(parser, issuer.get())};
        request.verification_time_epoch_s = kChainTime;
        request.revocation_check = RevocationCheckPolicy::kCrlOnly;
        request.revocation_coverage = coverage;
        request.crls = {MakeDerCrl(CrlToDer(expired_other_crl.get())), MakeDerCrl(CrlToDer(issuer_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid) << static_cast<int>(coverage);
    }
}

TEST(OpenSslCertPathValidatorTest, CrlFreshAtTheVerificationTimeIsUsedOverALaterCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_fail_closed, comp_req__crypto__cert_used_crls");
    RecordProperty("Description",
                   "Under fail-closed coverage, a CRL that is fresh at the requested verification time is applied "
                   "although the same issuer has a later CRL issued after that time, and the path is reported as "
                   "kValid.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);

    const std::int64_t fresh_this_update = kChainTime - kOneDay;
    const auto fresh_leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), fresh_this_update, kChainTime + kOneDay, nullptr);
    const auto later_leaf_crl = MakeRevokingCrl(chain.intermediate.get(),
                                                chain.intermediate_key.get(),
                                                kChainTime + 2 * kOneDay,
                                                kChainTime + 10 * kOneDay,
                                                nullptr);
    const auto root_crl = MakeRevokingCrl(
        chain.root.get(), chain.root_key.get(), kChainTime - 2 * kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(fresh_leaf_crl.get(), nullptr);
    ASSERT_NE(later_leaf_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(later_leaf_crl.get())),
                    MakeDerCrl(CrlToDer(fresh_leaf_crl.get())),
                    MakeDerCrl(CrlToDer(root_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_FALSE(outcome->selected_crl_metadata.empty());
    EXPECT_EQ(outcome->selected_crl_metadata[0].this_update, fresh_this_update);
}

TEST(OpenSslCertPathValidatorTest, ReportsNoCrlForChecksAfterVerificationStopped)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_used_crls");
    RecordProperty("Description",
                   "When the leaf is revoked, verification stops, and only the CRL that revoked the leaf is reported; "
                   "the CRL of the root, which would cover the intermediate, is not.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);

    const std::int64_t leaf_crl_this_update = kChainTime - kOneDay;
    const auto leaf_crl = MakeRevokingCrl(chain.intermediate.get(),
                                          chain.intermediate_key.get(),
                                          leaf_crl_this_update,
                                          kChainTime + kOneDay,
                                          chain.leaf.get());
    const auto root_crl = MakeRevokingCrl(
        chain.root.get(), chain.root_key.get(), kChainTime - 2 * kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(leaf_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(root_crl.get())), MakeDerCrl(CrlToDer(leaf_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
    ASSERT_EQ(outcome->selected_crl_metadata.size(), 1U);
    EXPECT_EQ(outcome->selected_crl_metadata[0].this_update, leaf_crl_this_update);
}

// A revocation that only an expired CRL reports is indeterminate. Under best-effort the expiry is tolerated, so
// OpenSSL reports the revocation, and the validator reports it as unavailable.
TEST(OpenSslCertPathValidatorTest, RevocationFromAStaleCrlIsUnavailable)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);

    const auto expired_leaf_crl = MakeRevokingCrl(chain.intermediate.get(),
                                                  chain.intermediate_key.get(),
                                                  kChainTime - 10 * kOneDay,
                                                  kChainTime - kOneDay,
                                                  chain.leaf.get());
    const auto fresh_root_crl =
        MakeRevokingCrl(chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(expired_leaf_crl.get(), nullptr);
    ASSERT_NE(fresh_root_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_coverage = RevocationCoveragePolicy::kBestEffort;
    request.crls = {MakeDerCrl(CrlToDer(expired_leaf_crl.get())), MakeDerCrl(CrlToDer(fresh_root_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevocationStatusUnavailable);
}

// The last DER byte lies in the CRL signature. The CRL still parses, but its signature no longer verifies, so
// selection skips it and the leaf has no CRL evidence.
TEST(OpenSslCertPathValidatorTest, TamperedCrlIsNotAppliedAndFailsClosed)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_fail_closed");
    RecordProperty("Description",
                   "A CRL whose signature does not verify is not used as evidence, so fail-closed coverage reports "
                   "kRevocationStatusUnavailable.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    std::vector<std::uint8_t> bytes = ReadVectorBytes("basic/certificate.crl.der");
    ASSERT_FALSE(bytes.empty());
    bytes.back() = static_cast<std::uint8_t>(bytes.back() ^ 0x01U);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(std::move(bytes))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevocationStatusUnavailable);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

TEST(OpenSslCertPathValidatorTest, TamperedCrlIsIgnoredUnderBestEffort)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_best_effort");
    RecordProperty("Description",
                   "A CRL whose signature does not verify is not used as evidence, and best-effort coverage does not "
                   "fail the verification for that.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    std::vector<std::uint8_t> bytes = ReadVectorBytes("basic/certificate.crl.der");
    ASSERT_FALSE(bytes.empty());
    bytes.back() = static_cast<std::uint8_t>(bytes.back() ^ 0x01U);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kBestEffort;
    request.crls = {MakeDerCrl(std::move(bytes))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    EXPECT_EQ(outcome->chain.size(), 2U);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

// OCSP-based revocation policies are refused as an unsupported operation.
TEST(OpenSslCertPathValidatorTest, OcspPoliciesAreUnsupported)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    OpenSslCertPathValidator validator;
    for (const auto policy : {RevocationCheckPolicy::kOcspOnly, RevocationCheckPolicy::kOcspWithCrlFallback})
    {
        PathValidationRequest request = BasicRequest(pair);
        request.revocation_check = policy;

        const auto outcome = validator.Validate(request);
        ASSERT_FALSE(outcome.has_value());
        EXPECT_EQ(outcome.error(), DaemonErrorCode::kUnsupportedOperation);
    }
}

// No CRL means the leaf's revocation status is unknown, which fail-closed reports as unavailable.
TEST(OpenSslCertPathValidatorTest, MissingCrlIsUnavailableUnderFailClosed)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_fail_closed");
    RecordProperty("Description",
                   "Without a CRL for the leaf, fail-closed coverage reports kRevocationStatusUnavailable.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevocationStatusUnavailable);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

TEST(OpenSslCertPathValidatorTest, MissingCrlIsIgnoredUnderBestEffort)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_best_effort");
    RecordProperty("Description", "Without a CRL for the leaf, best-effort coverage reports kValid.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kCrlOnly;
    request.revocation_coverage = RevocationCoveragePolicy::kBestEffort;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    EXPECT_EQ(outcome->chain.size(), 2U);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

// With the leaf as the only anchor, its issuer is absent from the store, so the chain is incomplete.
TEST(OpenSslCertPathValidatorTest, LeafAsOnlyAnchorGivesChainIncomplete)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_root_required");
    RecordProperty("Description",
                   "Under kRootRequired, a path that ends at a trust anchor that is not a self-signed root is not "
                   "accepted.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors = {pair.leaf};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kChainIncomplete);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, LeafAsOnlyAnchorValidatesWhenThePathMayEndAtAnAnchor)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_anchor_terminated");
    RecordProperty("Description",
                   "Under kTrustStoreTerminated, a path that ends at the first trust anchor reached is accepted, even "
                   "when that anchor is not a self-signed root.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.trust_anchors = {pair.leaf};
    request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(outcome->chain.size(), 1U);
    EXPECT_EQ(outcome->chain[0], pair.leaf);
}

TEST(OpenSslCertPathValidatorTest, VerdictFollowsTheRequestedVerificationTime)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_verify_time");
    RecordProperty("Description",
                   "The same chain is reported as kNotYetValid before, kValid within, and kExpired after the validity "
                   "of its certificates at the requested verification time.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);
    OpenSslCertPathValidator validator;

    // Before both certificates are valid.
    PathValidationRequest before = BasicRequest(pair);
    before.verification_time_epoch_s = std::min(pair.leaf->GetNotBefore(), pair.root->GetNotBefore()) - 1;
    const auto not_yet_valid = validator.Validate(before);
    ASSERT_TRUE(not_yet_valid.has_value());
    EXPECT_EQ(not_yet_valid->verdict, CertVerifyResult::kNotYetValid);

    const auto valid = validator.Validate(BasicRequest(pair));
    ASSERT_TRUE(valid.has_value());
    EXPECT_EQ(valid->verdict, CertVerifyResult::kValid);

    // After both certificates have expired.
    PathValidationRequest after = BasicRequest(pair);
    after.verification_time_epoch_s = std::max(pair.leaf->GetNotAfter(), pair.root->GetNotAfter()) + 1;
    const auto expired = validator.Validate(after);
    ASSERT_TRUE(expired.has_value());
    EXPECT_EQ(expired->verdict, CertVerifyResult::kExpired);
}

TEST(OpenSslCertPathValidatorTest, EachCertificateOnThePathIsCheckedForValidity)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_verify_time, comp_req__crypto__cert_verify_result");
    RecordProperty("Description",
                   "A path in which only the leaf, only the intermediate or only the root is outside its validity at "
                   "the requested verification time completes with kNotYetValid before and kExpired after that "
                   "certificate's validity.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    struct Case
    {
        Validity validity;
        CertVerifyResult expected;
    };
    const std::array<Case, 2U> cases{{{{kChainTime + kOneDay, kChainTime + kOneYear}, CertVerifyResult::kNotYetValid},
                                      {{kChainTime - kOneYear, kChainTime - kOneDay}, CertVerifyResult::kExpired}}};
    const std::array<const char*, 3U> positions{"leaf", "intermediate", "root"};

    OpenSslCertParser parser{ProviderId{1U}};
    OpenSslCertPathValidator validator;
    for (std::size_t position = 0U; position < positions.size(); ++position)
    {
        for (const auto& test_case : cases)
        {
            SCOPED_TRACE(std::string{positions[position]} + " " + std::to_string(static_cast<int>(test_case.expected)));
            ChainValidity validity{kCurrentValidity, kCurrentValidity, kCurrentValidity};
            validity[position] = test_case.validity;
            const auto chain = MakeChain(/*root_is_ca=*/true, {}, /*intermediate_is_ca=*/true, {}, validity);
            ASSERT_NE(chain.leaf.get(), nullptr);

            PathValidationRequest request = ChainRequest(parser, chain);
            request.revocation_check = RevocationCheckPolicy::kNone;

            const auto outcome = validator.Validate(request);

            ASSERT_TRUE(outcome.has_value());
            EXPECT_EQ(outcome->verdict, test_case.expected);
            EXPECT_TRUE(outcome->chain.empty());
        }
    }
}

TEST(OpenSslCertPathValidatorTest, CrlIsNotConsultedWithoutARevocationSource)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revocation_sources");
    RecordProperty("Description",
                   "Without a selected revocation source, a CRL that revokes the leaf is not consulted and the leaf is "
                   "reported as kValid.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto pair = LoadBasicPair(parser);
    ASSERT_NE(pair.leaf, nullptr);
    ASSERT_NE(pair.root, nullptr);

    PathValidationRequest request = BasicRequest(pair);
    request.revocation_check = RevocationCheckPolicy::kNone;
    request.crls = {MakeDerCrl(ReadVectorBytes("basic/certificate.crl.der"))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    EXPECT_TRUE(outcome->selected_crl_metadata.empty());
}

// ---------------------------------------------------------------------------
// Revocation scope: certificates below the trust anchor, and the leaf when it is the anchor
// ---------------------------------------------------------------------------

TEST(OpenSslCertPathValidatorTest, IntermediateAnchorNeedsNoCrlOfItsOwn)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__cert_revocation_anchor, comp_req__crypto__cert_fail_closed, "
                   "comp_req__crypto__cert_used_crls");
    RecordProperty("Description",
                   "Under kTrustStoreTerminated and fail-closed coverage, a path that ends at a trusted intermediate "
                   "is reported as kValid with only the intermediate's CRL for the leaf, whether or not the root is "
                   "also trusted, and only that CRL is reported as used.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const std::int64_t leaf_crl_this_update = kChainTime - kOneDay;
    const auto leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), leaf_crl_this_update, kChainTime + kOneDay, nullptr);
    ASSERT_NE(leaf_crl.get(), nullptr);
    const auto intermediate = ParseDer(parser, chain.intermediate.get());
    const auto root = ParseDer(parser, chain.root.get());

    for (const bool root_trusted : {false, true})
    {
        SCOPED_TRACE(root_trusted ? "root also trusted" : "intermediate only");
        PathValidationRequest request = ChainRequest(parser, chain);
        request.untrusted.clear();
        request.trust_anchors = {intermediate};
        if (root_trusted)
            request.trust_anchors.push_back(root);
        request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;
        request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
        request.crls = {MakeDerCrl(CrlToDer(leaf_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
        ASSERT_EQ(outcome->chain.size(), 2U);
        EXPECT_EQ(outcome->chain[1], intermediate);
        ASSERT_EQ(outcome->selected_crl_metadata.size(), 1U);
        EXPECT_EQ(outcome->selected_crl_metadata[0].this_update, leaf_crl_this_update);
    }
}

TEST(OpenSslCertPathValidatorTest, RevocationOfAnIntermediateAnchorIsNotApplied)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revocation_anchor, comp_req__crypto__cert_used_crls");
    RecordProperty("Description",
                   "Under kTrustStoreTerminated, a path that ends at a trusted intermediate is reported as kValid "
                   "although a CRL of the also trusted root lists the intermediate, and that CRL is not reported as "
                   "used.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const std::int64_t leaf_crl_this_update = kChainTime - kOneDay;
    const auto leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), leaf_crl_this_update, kChainTime + kOneDay, nullptr);
    const auto root_crl = MakeRevokingCrl(chain.root.get(),
                                          chain.root_key.get(),
                                          kChainTime - 2 * kOneDay,
                                          kChainTime + kOneDay,
                                          chain.intermediate.get());
    ASSERT_NE(leaf_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.untrusted.clear();
    request.trust_anchors = {ParseDer(parser, chain.intermediate.get()), ParseDer(parser, chain.root.get())};
    request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(root_crl.get())), MakeDerCrl(CrlToDer(leaf_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(outcome->selected_crl_metadata.size(), 1U);
    EXPECT_EQ(outcome->selected_crl_metadata[0].this_update, leaf_crl_this_update);
}

TEST(OpenSslCertPathValidatorTest, RevokedLeafBelowAnIntermediateAnchorIsRevoked)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revocation_scope, comp_req__crypto__cert_revoked");
    RecordProperty("Description",
                   "Under kTrustStoreTerminated, a leaf listed in the CRL of the trusted intermediate that ends its "
                   "path is reported as kRevoked.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf_crl = MakeRevokingCrl(chain.intermediate.get(),
                                          chain.intermediate_key.get(),
                                          kChainTime - kOneDay,
                                          kChainTime + kOneDay,
                                          chain.leaf.get());
    ASSERT_NE(leaf_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.untrusted.clear();
    request.trust_anchors = {ParseDer(parser, chain.intermediate.get())};
    request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(leaf_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
    EXPECT_TRUE(outcome->chain.empty());
}

TEST(OpenSslCertPathValidatorTest, RootRequiredChecksAnIntermediateThatIsAlsoTrusted)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revocation_scope, comp_req__crypto__cert_fail_closed");
    RecordProperty("Description",
                   "Under kRootRequired the trust anchor is the self-signed root, so an intermediate that is also "
                   "trusted still needs the root's CRL, and fail-closed coverage reports kRevocationStatusUnavailable "
                   "without it.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(leaf_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.untrusted.clear();
    request.trust_anchors = {ParseDer(parser, chain.intermediate.get()), ParseDer(parser, chain.root.get())};
    request.chain_termination = score::crypto::ChainTerminationPolicy::kRootRequired;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(leaf_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevocationStatusUnavailable);
}

TEST(OpenSslCertPathValidatorTest, RevocationOfARootAnchorIsNotApplied)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revocation_anchor");
    RecordProperty("Description",
                   "Under kRootRequired, a root CRL that lists the root itself does not revoke the path; the root is "
                   "the trust anchor and outside the revocation scope.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto root_crl = MakeRevokingCrl(
        chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, chain.root.get());
    ASSERT_NE(leaf_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(leaf_crl.get())), MakeDerCrl(CrlToDer(root_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kValid);
    EXPECT_EQ(outcome->chain.size(), 3U);
}

TEST(OpenSslCertPathValidatorTest, PinnedLeafWithoutRevocationEvidenceIsUnavailable)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__cert_revocation_pinned_leaf, comp_req__crypto__cert_fail_closed");
    RecordProperty("Description",
                   "A leaf that is itself the trust anchor is still checked for revocation: without its issuer's CRL, "
                   "fail-closed coverage reports kRevocationStatusUnavailable, with or without the issuer supplied.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf = ParseDer(parser, chain.leaf.get());

    for (const bool issuer_supplied : {false, true})
    {
        SCOPED_TRACE(issuer_supplied ? "issuer supplied" : "leaf only");
        PathValidationRequest request = ChainRequest(parser, chain);
        request.trust_anchors = {leaf};
        if (!issuer_supplied)
            request.untrusted.clear();
        request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;
        request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevocationStatusUnavailable);
    }
}

TEST(OpenSslCertPathValidatorTest, PinnedLeafIsCheckedAgainstItsIssuersCrl)
{
    RecordProperty("PartiallyVerifies",
                   "comp_req__crypto__cert_revocation_pinned_leaf, comp_req__crypto__cert_revoked, "
                   "comp_req__crypto__cert_verified_chain");
    RecordProperty("Description",
                   "A leaf that is itself the trust anchor, with its issuer supplied as an untrusted certificate, is "
                   "reported as kValid with a verified chain of the leaf alone when the issuer's CRL does not list it, "
                   "and as kRevoked when it does.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf = ParseDer(parser, chain.leaf.get());
    const auto empty_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto revoking_crl = MakeRevokingCrl(chain.intermediate.get(),
                                              chain.intermediate_key.get(),
                                              kChainTime - kOneDay,
                                              kChainTime + kOneDay,
                                              chain.leaf.get());
    ASSERT_NE(empty_crl.get(), nullptr);
    ASSERT_NE(revoking_crl.get(), nullptr);

    PathValidationRequest request = ChainRequest(parser, chain);
    request.trust_anchors = {leaf};
    request.chain_termination = score::crypto::ChainTerminationPolicy::kTrustStoreTerminated;
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    OpenSslCertPathValidator validator;

    request.crls = {MakeDerCrl(CrlToDer(empty_crl.get()))};
    const auto valid = validator.Validate(request);
    ASSERT_TRUE(valid.has_value());
    EXPECT_EQ(valid->verdict, CertVerifyResult::kValid);
    ASSERT_EQ(valid->chain.size(), 1U);
    // The leaf and the anchor are separate objects of one certificate; the chain reports the request's leaf.
    EXPECT_EQ(valid->chain[0], request.leaf);
    EXPECT_EQ(valid->selected_crl_metadata.size(), 1U);

    request.crls = {MakeDerCrl(CrlToDer(revoking_crl.get()))};
    const auto revoked = validator.Validate(request);
    ASSERT_TRUE(revoked.has_value());
    EXPECT_EQ(revoked->verdict, CertVerifyResult::kRevoked);
}

// ---------------------------------------------------------------------------
// CRLs that are not usable revocation evidence
// ---------------------------------------------------------------------------

TEST(OpenSslCertPathValidatorTest, DeltaCrlDoesNotHideARevocationInItsBase)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revoked");
    RecordProperty("Description",
                   "A leaf listed in its issuer's CRL is reported as kRevoked although the issuer also has a "
                   "higher-numbered delta CRL that does not list it.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto base_crl = MakeRevokingCrl(chain.intermediate.get(),
                                          chain.intermediate_key.get(),
                                          kChainTime - 2 * kOneDay,
                                          kChainTime + kOneDay,
                                          chain.leaf.get());
    const auto delta_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto root_crl =
        MakeRevokingCrl(chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(base_crl.get(), nullptr);
    ASSERT_NE(delta_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);
    ASSERT_TRUE(AddCrlNumber(base_crl.get(), chain.intermediate_key.get(), 1L));
    ASSERT_TRUE(MakeDelta(delta_crl.get(), chain.intermediate_key.get(), 5L, 1L));

    PathValidationRequest request = ChainRequest(parser, chain);
    request.revocation_coverage = RevocationCoveragePolicy::kFailClosed;
    request.crls = {MakeDerCrl(CrlToDer(delta_crl.get())),
                    MakeDerCrl(CrlToDer(base_crl.get())),
                    MakeDerCrl(CrlToDer(root_crl.get()))};

    OpenSslCertPathValidator validator;
    const auto outcome = validator.Validate(request);

    ASSERT_TRUE(outcome.has_value());
    EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
}

TEST(OpenSslCertPathValidatorTest, CrlOfAnIssuerThatMayNotSignCrlsIsNotUsed)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_fail_closed, comp_req__crypto__cert_best_effort");
    RecordProperty("Description",
                   "A CRL signed by an issuer whose key usage excludes CRL signing is not used as evidence: "
                   "fail-closed coverage reports kRevocationStatusUnavailable, and best-effort coverage reports "
                   "kValid.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain(/*root_is_ca=*/true,
                                 {},
                                 /*intermediate_is_ca=*/true,
                                 {{NID_key_usage, "critical,keyCertSign"}});
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto leaf_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto root_crl =
        MakeRevokingCrl(chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(leaf_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);

    for (const auto& expectation :
         {std::make_pair(RevocationCoveragePolicy::kFailClosed, CertVerifyResult::kRevocationStatusUnavailable),
          std::make_pair(RevocationCoveragePolicy::kBestEffort, CertVerifyResult::kValid)})
    {
        SCOPED_TRACE(static_cast<int>(expectation.first));
        PathValidationRequest request = ChainRequest(parser, chain);
        request.revocation_coverage = expectation.first;
        request.crls = {MakeDerCrl(CrlToDer(leaf_crl.get())), MakeDerCrl(CrlToDer(root_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, expectation.second);
    }
}

TEST(OpenSslCertPathValidatorTest, CrlOfAnotherScopeDoesNotDisplaceTheCrlThatCoversTheLeaf)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_revoked");
    RecordProperty("Description",
                   "A leaf listed in its issuer's CRL for end-entity certificates is reported as kRevoked under both "
                   "coverage policies, although the issuer also has a higher-numbered CRL for CA certificates that "
                   "does not list it.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    const auto user_crl = MakeRevokingCrl(chain.intermediate.get(),
                                          chain.intermediate_key.get(),
                                          kChainTime - kOneDay,
                                          kChainTime + kOneDay,
                                          chain.leaf.get());
    const auto ca_crl = MakeRevokingCrl(
        chain.intermediate.get(), chain.intermediate_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    const auto root_crl =
        MakeRevokingCrl(chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(user_crl.get(), nullptr);
    ASSERT_NE(ca_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);
    ASSERT_TRUE(RestrictScope(user_crl.get(), chain.intermediate.get(), chain.intermediate_key.get(), "onlyuser:TRUE"));
    ASSERT_TRUE(AddCrlNumber(user_crl.get(), chain.intermediate_key.get(), 1L));
    ASSERT_TRUE(RestrictScope(ca_crl.get(), chain.intermediate.get(), chain.intermediate_key.get(), "onlyCA:TRUE"));
    ASSERT_TRUE(AddCrlNumber(ca_crl.get(), chain.intermediate_key.get(), 2L));

    for (const auto coverage : {RevocationCoveragePolicy::kFailClosed, RevocationCoveragePolicy::kBestEffort})
    {
        SCOPED_TRACE(static_cast<int>(coverage));
        PathValidationRequest request = ChainRequest(parser, chain);
        request.revocation_coverage = coverage;
        request.crls = {MakeDerCrl(CrlToDer(user_crl.get())),
                        MakeDerCrl(CrlToDer(ca_crl.get())),
                        MakeDerCrl(CrlToDer(root_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, CertVerifyResult::kRevoked);
    }
}

TEST(OpenSslCertPathValidatorTest, CrlOfAnotherScopeIsNotAppliedToTheLeaf)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto__cert_fail_closed, comp_req__crypto__cert_best_effort");
    RecordProperty("Description",
                   "A CRL whose scope is limited to CA certificates is not evidence about a leaf, even when it lists "
                   "the leaf: fail-closed coverage reports kRevocationStatusUnavailable, and best-effort coverage "
                   "reports kValid with only the root CRL reported as applied.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    OpenSslCertParser parser{ProviderId{1U}};
    const auto chain = MakeChain();
    ASSERT_NE(chain.leaf.get(), nullptr);
    // The CA-only CRL lists the leaf, so applying it to the leaf would turn the verdict into kRevoked.
    const auto ca_crl = MakeRevokingCrl(chain.intermediate.get(),
                                        chain.intermediate_key.get(),
                                        kChainTime - kOneDay,
                                        kChainTime + kOneDay,
                                        chain.leaf.get());
    const auto root_crl =
        MakeRevokingCrl(chain.root.get(), chain.root_key.get(), kChainTime - kOneDay, kChainTime + kOneDay, nullptr);
    ASSERT_NE(ca_crl.get(), nullptr);
    ASSERT_NE(root_crl.get(), nullptr);
    ASSERT_TRUE(RestrictScope(ca_crl.get(), chain.intermediate.get(), chain.intermediate_key.get(), "onlyCA:TRUE"));
    ASSERT_TRUE(AddCrlNumber(ca_crl.get(), chain.intermediate_key.get(), 2L));
    ASSERT_TRUE(AddCrlNumber(root_crl.get(), chain.root_key.get(), 7L));

    for (const auto& expectation :
         {std::make_pair(RevocationCoveragePolicy::kFailClosed, CertVerifyResult::kRevocationStatusUnavailable),
          std::make_pair(RevocationCoveragePolicy::kBestEffort, CertVerifyResult::kValid)})
    {
        SCOPED_TRACE(static_cast<int>(expectation.first));
        PathValidationRequest request = ChainRequest(parser, chain);
        request.revocation_coverage = expectation.first;
        request.crls = {MakeDerCrl(CrlToDer(ca_crl.get())), MakeDerCrl(CrlToDer(root_crl.get()))};

        OpenSslCertPathValidator validator;
        const auto outcome = validator.Validate(request);

        ASSERT_TRUE(outcome.has_value());
        EXPECT_EQ(outcome->verdict, expectation.second);
        if (expectation.first == RevocationCoveragePolicy::kBestEffort)
        {
            ASSERT_EQ(outcome->selected_crl_metadata.size(), 1U);
            EXPECT_EQ(outcome->selected_crl_metadata[0].crl_number, 7U);
        }
    }
}
