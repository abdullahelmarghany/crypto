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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_parser.hpp"

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace
{

using score::crypto::daemon::provider::openssl::detail::CertSptr;
using score::crypto::daemon::provider::openssl::detail::SelectCrlsPerIssuer;
using CrlDataSptr = std::shared_ptr<const score::crypto::daemon::cert_management::CrlData>;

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
struct CrlDeleter
{
    void operator()(X509_CRL* p) const noexcept
    {
        X509_CRL_free(p);
    }
};
struct Asn1IntegerDeleter
{
    void operator()(ASN1_INTEGER* p) const noexcept
    {
        ASN1_INTEGER_free(p);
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
using CrlPtr = std::unique_ptr<X509_CRL, CrlDeleter>;
using Asn1IntegerPtr = std::unique_ptr<ASN1_INTEGER, Asn1IntegerDeleter>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

constexpr std::int64_t kBaseTime{1700000000};
constexpr std::int64_t kOneDay{86400};
// Within the validity of every CRL issued between kBaseTime and kBaseTime + 1000, as each is valid for one day.
constexpr std::int64_t kSelectionTime{kBaseTime + 2000};

EvpPkeyPtr GenerateRsaKey()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (ctx == nullptr)
    {
        return {};
    }
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
        EVP_PKEY_keygen(ctx, &raw) <= 0)
    {
        raw = nullptr;
    }
    EVP_PKEY_CTX_free(ctx);
    return EvpPkeyPtr{raw};
}

// Number of distinct shared keys; different slots hold different keys.
constexpr std::size_t kSharedKeyCount{2U};

// Returns a reference to the RSA-2048 key in @p slot, generated on first use and kept for the rest of the process.
// Key generation dominates the run time, most of all on emulated targets, so the tests share the keys; each test still
// builds its own certificates and CRLs.
EvpPkeyPtr SharedRsaKey(std::size_t slot)
{
    // Not freed on purpose: the keys serve every test, and freeing them during static destruction could run after
    // OpenSSL's own cleanup.
    static std::array<EVP_PKEY*, kSharedKeyCount> keys{};
    if (slot >= keys.size())
    {
        return {};
    }
    if (keys[slot] == nullptr)
    {
        keys[slot] = GenerateRsaKey().release();
    }
    if (keys[slot] == nullptr || EVP_PKEY_up_ref(keys[slot]) != 1)
    {
        return {};
    }
    return EvpPkeyPtr{keys[slot]};
}

// Self-signed CA certificate with subject and issuer CN=crl-selection-ca. A non-null @p key_usage adds a keyUsage
// extension with that configuration value, such as "critical,keyCertSign".
X509Ptr MakeCaCert(EVP_PKEY* key, const char* key_usage = nullptr)
{
    X509Ptr cert{X509_new()};
    if (!cert)
    {
        return {};
    }
    X509_set_version(cert.get(), 2);  // version 3
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365L * 24L * 3600L);
    X509_set_pubkey(cert.get(), key);
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("crl-selection-ca"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);
    if (key_usage != nullptr)
    {
        X509V3_CTX v3{};
        X509V3_set_ctx(&v3, cert.get(), cert.get(), nullptr, nullptr, 0);
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension{
            X509V3_EXT_conf_nid(nullptr, &v3, NID_key_usage, key_usage), &X509_EXTENSION_free};
        if (!extension || X509_add_ext(cert.get(), extension.get(), -1) != 1)
        {
            return {};
        }
    }
    X509_sign(cert.get(), key, EVP_sha256());
    return cert;
}

// CRL issued under the CA's name and signed with @p signer. A null @p crl_number omits the crlNumber extension,
// which makes the CRL unnumbered. @p with_next_update false omits nextUpdate.
CrlPtr MakeCrlWithNumber(X509* ca_cert,
                         EVP_PKEY* signer,
                         std::int64_t this_update,
                         ASN1_INTEGER* crl_number,
                         bool with_next_update)
{
    CrlPtr crl{X509_CRL_new()};
    if (!crl)
    {
        return {};
    }
    X509_CRL_set_version(crl.get(), 1);  // 1 = CRL v2 in OpenSSL's enum
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(ca_cert));

    Asn1TimePtr last{ASN1_TIME_set(nullptr, static_cast<time_t>(this_update))};
    Asn1TimePtr next{ASN1_TIME_set(nullptr, static_cast<time_t>(this_update + kOneDay))};
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509_CRL_set1_lastUpdate(crl.get(), last.get());
    if (with_next_update)
    {
        X509_CRL_set1_nextUpdate(crl.get(), next.get());
    }
#else
    X509_CRL_set_lastUpdate(crl.get(), last.get());
    if (with_next_update)
    {
        X509_CRL_set_nextUpdate(crl.get(), next.get());
    }
#endif

    if (crl_number != nullptr)
    {
        X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, crl_number, 0, 0);
    }

    X509_CRL_sign(crl.get(), signer, EVP_sha256());
    return crl;
}

// As MakeCrlWithNumber(), with the number given as a long. An empty @p crl_number makes the CRL unnumbered.
CrlPtr MakeCrl(X509* ca_cert,
               EVP_PKEY* signer,
               std::int64_t this_update,
               std::optional<long> crl_number,
               bool with_next_update = true)
{
    Asn1IntegerPtr number;
    if (crl_number.has_value())
    {
        number.reset(ASN1_INTEGER_new());
        ASN1_INTEGER_set(number.get(), *crl_number);
    }
    return MakeCrlWithNumber(ca_cert, signer, this_update, number.get(), with_next_update);
}

// As MakeCrlWithNumber(), with the number given in hexadecimal, so that it may be wider than 64 bits.
CrlPtr MakeCrlWithHexNumber(X509* ca_cert, EVP_PKEY* signer, std::int64_t this_update, const char* hex_number)
{
    BIGNUM* value = nullptr;
    if (BN_hex2bn(&value, hex_number) == 0)
    {
        return {};
    }
    Asn1IntegerPtr number{BN_to_ASN1_INTEGER(value, nullptr)};
    BN_free(value);
    if (!number)
    {
        return {};
    }
    return MakeCrlWithNumber(ca_cert, signer, this_update, number.get(), true);
}

// Unnumbered CRL with a crlNumber extension added whose value is an ASN.1 NULL in place of an INTEGER, signed again.
CrlPtr MakeCrlWithUndecodableNumber(X509* ca_cert, EVP_PKEY* signer, std::int64_t this_update)
{
    CrlPtr crl = MakeCrl(ca_cert, signer, this_update, std::nullopt);
    if (!crl)
    {
        return {};
    }
    const unsigned char null_value[]{0x05U, 0x00U};
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> value{ASN1_OCTET_STRING_new(),
                                                                                &ASN1_OCTET_STRING_free};
    if (!value || ASN1_OCTET_STRING_set(value.get(), null_value, sizeof(null_value)) != 1)
    {
        return {};
    }
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension{
        X509_EXTENSION_create_by_NID(nullptr, NID_crl_number, 0, value.get()), &X509_EXTENSION_free};
    if (!extension || X509_CRL_add_ext(crl.get(), extension.get(), -1) != 1)
    {
        return {};
    }
    X509_CRL_sign(crl.get(), signer, EVP_sha256());
    return crl;
}

// CRL numbered @p crl_number that carries the critical deltaCRLIndicator for the base CRL numbered @p base_number.
CrlPtr MakeDeltaCrl(X509* ca_cert, EVP_PKEY* signer, std::int64_t this_update, long crl_number, long base_number)
{
    CrlPtr crl = MakeCrl(ca_cert, signer, this_update, crl_number);
    Asn1IntegerPtr base{ASN1_INTEGER_new()};
    if (!crl || !base || ASN1_INTEGER_set(base.get(), base_number) != 1 ||
        X509_CRL_add1_ext_i2d(crl.get(), NID_delta_crl, base.get(), 1, 0) != 1)
    {
        return {};
    }
    X509_CRL_sign(crl.get(), signer, EVP_sha256());
    return crl;
}

// CRL numbered @p crl_number whose scope a critical Issuing Distribution Point limits, given as the configuration
// @p scope, such as "critical,onlyuser:TRUE".
CrlPtr MakeScopedCrl(X509* ca_cert, EVP_PKEY* signer, std::int64_t this_update, long crl_number, const char* scope)
{
    CrlPtr crl = MakeCrl(ca_cert, signer, this_update, crl_number);
    if (!crl)
    {
        return {};
    }
    X509V3_CTX v3{};
    X509V3_set_ctx(&v3, ca_cert, nullptr, nullptr, crl.get(), 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension{
        X509V3_EXT_conf_nid(nullptr, &v3, NID_issuing_distribution_point, scope), &X509_EXTENSION_free};
    if (!extension || X509_CRL_add_ext(crl.get(), extension.get(), -1) != 1)
    {
        return {};
    }
    X509_CRL_sign(crl.get(), signer, EVP_sha256());
    return crl;
}

std::vector<uint8_t> CrlToDer(X509_CRL* crl)
{
    uint8_t* buf = nullptr;
    const int len = i2d_X509_CRL(crl, &buf);
    if (len <= 0)
    {
        return {};
    }
    std::vector<uint8_t> out(buf, buf + len);
    OPENSSL_free(buf);
    return out;
}

std::vector<uint8_t> X509ToDer(X509* cert)
{
    uint8_t* buf = nullptr;
    const int len = i2d_X509(cert, &buf);
    if (len <= 0)
    {
        return {};
    }
    std::vector<uint8_t> out(buf, buf + len);
    OPENSSL_free(buf);
    return out;
}

CrlDataSptr MakeDerCrlData(const std::vector<uint8_t>& bytes)
{
    auto data = std::make_shared<score::crypto::daemon::cert_management::CrlData>();
    data->bytes = bytes;
    data->format = score::crypto::FormatType::kDer;
    return data;
}

CrlDataSptr MakeDerCrlData(X509_CRL* crl)
{
    return MakeDerCrlData(CrlToDer(crl));
}

}  // namespace

class OpenSslCrlSelectionTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ca_key_ = SharedRsaKey(0U);
        other_key_ = SharedRsaKey(1U);
        ca_cert_ = MakeCaCert(ca_key_.get());
        ASSERT_NE(ca_key_.get(), nullptr);
        ASSERT_NE(other_key_.get(), nullptr);
        ASSERT_NE(ca_cert_.get(), nullptr);

        score::crypto::daemon::provider::score_provider::openssl::OpenSslCertParser parser{
            score::crypto::daemon::common::ProviderId{1U}};
        const auto der = X509ToDer(ca_cert_.get());
        const auto parsed = parser.ParseCertificate(der.data(), der.size(), score::crypto::FormatType::kDer);
        ASSERT_TRUE(parsed.has_value());
        candidates_ = {*parsed};
    }

    EvpPkeyPtr ca_key_;
    EvpPkeyPtr other_key_;
    X509Ptr ca_cert_;
    std::vector<CertSptr> candidates_;
};

TEST_F(OpenSslCrlSelectionTest, EmptyInputGivesEmptySelection)
{
    const auto selected = SelectCrlsPerIssuer({}, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    EXPECT_TRUE(selected->empty());
}

TEST_F(OpenSslCrlSelectionTest, HigherCrlNumberWinsOverNewerThisUpdate)
{
    const auto newer_but_lower = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, 1L);
    const auto older_but_higher = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 2L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(newer_but_lower.get()), MakeDerCrlData(older_but_higher.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 2U);
    EXPECT_EQ((*selected)[0].metadata.this_update, kBaseTime);
}

TEST_F(OpenSslCrlSelectionTest, NumberedCrlBeatsUnnumberedCrl)
{
    const auto unnumbered = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, std::nullopt);
    const auto numbered = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(unnumbered.get()), MakeDerCrlData(numbered.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
}

TEST_F(OpenSslCrlSelectionTest, EqualCrlNumberLatestThisUpdateWins)
{
    const auto earlier = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 7L);
    const auto later = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 60, 7L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(earlier.get()), MakeDerCrlData(later.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 7U);
    EXPECT_EQ((*selected)[0].metadata.this_update, kBaseTime + 60);
}

// 2^64 does not fit the 64-bit metadata value; the encoded number still orders it above 1, whose thisUpdate is newer.
TEST_F(OpenSslCrlSelectionTest, OversizedCrlNumberWinsOverSmallerNumber)
{
    const auto oversized = MakeCrlWithHexNumber(ca_cert_.get(), ca_key_.get(), kBaseTime, "010000000000000000");
    const auto small = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, 1L);
    ASSERT_NE(oversized.get(), nullptr);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(small.get()), MakeDerCrlData(oversized.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.this_update, kBaseTime);
}

// 2^64 + 1 and 2^64 are ordered by value, not by thisUpdate; the larger number has the older thisUpdate.
TEST_F(OpenSslCrlSelectionTest, OversizedCrlNumbersAreOrderedByValue)
{
    const auto larger = MakeCrlWithHexNumber(ca_cert_.get(), ca_key_.get(), kBaseTime, "010000000000000001");
    const auto smaller = MakeCrlWithHexNumber(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, "010000000000000000");
    ASSERT_NE(larger.get(), nullptr);
    ASSERT_NE(smaller.get(), nullptr);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(smaller.get()), MakeDerCrlData(larger.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.this_update, kBaseTime);
}

// A CRL issued after the verification time does not displace one that is fresh at that time, although its number is
// higher.
TEST_F(OpenSslCrlSelectionTest, FreshCrlWinsOverCrlIssuedAfterTheVerificationTime)
{
    const auto fresh = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const auto later = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 2 * kOneDay, 2L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(later.get()), MakeDerCrlData(fresh.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
}

// When no CRL of an issuer is fresh at the verification time, the highest number is kept.
TEST_F(OpenSslCrlSelectionTest, HighestCrlNumberWinsWhenNoCrlIsFresh)
{
    const auto lower = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, 1L);
    const auto higher = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 2L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(lower.get()), MakeDerCrlData(higher.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kBaseTime + 10 * kOneDay);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 2U);
}

// A CRL numbered 0 is numbered, so it beats an unnumbered CRL whose thisUpdate is newer.
TEST_F(OpenSslCrlSelectionTest, CrlNumberedZeroBeatsUnnumberedCrl)
{
    const auto zero = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 0L);
    const auto unnumbered = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 1000, std::nullopt);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(unnumbered.get()), MakeDerCrlData(zero.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.this_update, kBaseTime);
}

// A crlNumber that is not an INTEGER cannot order the CRL, which is skipped.
TEST_F(OpenSslCrlSelectionTest, CrlWithUndecodableNumberIsSkipped)
{
    const auto malformed = MakeCrlWithUndecodableNumber(ca_cert_.get(), ca_key_.get(), kBaseTime);
    ASSERT_NE(malformed.get(), nullptr);

    const auto selected = SelectCrlsPerIssuer({MakeDerCrlData(malformed.get())}, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    EXPECT_TRUE(selected->empty());
}

// The name matches the CA, but the signature does not verify under the CA key.
TEST_F(OpenSslCrlSelectionTest, CrlNotSignedByCandidateIsSkipped)
{
    const auto forged = MakeCrl(ca_cert_.get(), other_key_.get(), kBaseTime, 9L);
    const auto valid = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(forged.get()), MakeDerCrlData(valid.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
}

TEST_F(OpenSslCrlSelectionTest, UnparseableCrlIsSkipped)
{
    const auto valid = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(std::vector<uint8_t>{0x30, 0x03, 0x01, 0x01, 0x00}),
                                        MakeDerCrlData(valid.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
}

// A CRL without nextUpdate has no expiry bound; the check reads the bytes, as no metadata is supplied.
TEST_F(OpenSslCrlSelectionTest, CrlWithoutNextUpdateIsSkipped)
{
    const auto unbounded = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L, /*with_next_update=*/false);

    const auto selected = SelectCrlsPerIssuer({MakeDerCrlData(unbounded.get())}, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    EXPECT_TRUE(selected->empty());
}

// A skipped CRL without nextUpdate does not displace a usable CRL of the same issuer with a lower number.
TEST_F(OpenSslCrlSelectionTest, CrlWithoutNextUpdateDoesNotDisplaceUsableCrl)
{
    const auto unbounded = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 2L, /*with_next_update=*/false);
    const auto bounded = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(unbounded.get()), MakeDerCrlData(bounded.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
    EXPECT_NE((*selected)[0].metadata.next_update, 0);
}

// Metadata supplied with the CRL must describe the CRL bytes; a zeroed fingerprint does not.
TEST_F(OpenSslCrlSelectionTest, CrlWithMismatchedMetadataIsSkipped)
{
    const auto valid = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    auto data = std::make_shared<score::crypto::daemon::cert_management::CrlData>();
    data->bytes = CrlToDer(valid.get());
    data->format = score::crypto::FormatType::kDer;
    data->metadata = score::crypto::CrlMetadata{};

    const auto selected = SelectCrlsPerIssuer({data}, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    EXPECT_TRUE(selected->empty());
}

// Metadata reported by a first selection, when re-supplied with the same bytes, is accepted.
TEST_F(OpenSslCrlSelectionTest, CrlWithMatchingMetadataIsAccepted)
{
    const auto valid = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const std::vector<uint8_t> der = CrlToDer(valid.get());
    const auto first = SelectCrlsPerIssuer({MakeDerCrlData(der)}, candidates_, kSelectionTime);
    ASSERT_TRUE(first.has_value());
    ASSERT_EQ(first->size(), 1U);

    auto data = std::make_shared<score::crypto::daemon::cert_management::CrlData>();
    data->bytes = der;
    data->format = score::crypto::FormatType::kDer;
    data->metadata = (*first)[0].metadata;

    const auto second = SelectCrlsPerIssuer({data}, candidates_, kSelectionTime);

    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->size(), 1U);
}

// A delta CRL lists only the changes since its base CRL, so it is no complete revocation list for its issuer.
TEST_F(OpenSslCrlSelectionTest, DeltaCrlIsSkipped)
{
    const auto delta = MakeDeltaCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 5L, 1L);
    ASSERT_NE(delta.get(), nullptr);

    const auto selected = SelectCrlsPerIssuer({MakeDerCrlData(delta.get())}, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    EXPECT_TRUE(selected->empty());
}

// A delta CRL with a higher number does not displace the base CRL of the same issuer.
TEST_F(OpenSslCrlSelectionTest, DeltaCrlDoesNotDisplaceItsBase)
{
    const auto base = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L);
    const auto delta = MakeDeltaCrl(ca_cert_.get(), ca_key_.get(), kBaseTime + 60, 5L, 1L);
    ASSERT_NE(base.get(), nullptr);
    ASSERT_NE(delta.get(), nullptr);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(delta.get()), MakeDerCrlData(base.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 1U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 1U);
}

// A CRL whose only candidate issuer has a key usage without CRL signing is skipped; one with CRL signing is selected.
TEST_F(OpenSslCrlSelectionTest, CrlIsSelectedOnlyForAnIssuerThatMaySignCrls)
{
    score::crypto::daemon::provider::score_provider::openssl::OpenSslCertParser parser{
        score::crypto::daemon::common::ProviderId{1U}};
    for (const auto& usage :
         {std::make_pair("critical,keyCertSign", false), std::make_pair("critical,keyCertSign,cRLSign", true)})
    {
        SCOPED_TRACE(usage.first);
        const auto issuer = MakeCaCert(ca_key_.get(), usage.first);
        ASSERT_NE(issuer.get(), nullptr);
        const auto der = X509ToDer(issuer.get());
        const auto parsed = parser.ParseCertificate(der.data(), der.size(), score::crypto::FormatType::kDer);
        ASSERT_TRUE(parsed.has_value());
        const auto crl = MakeCrl(issuer.get(), ca_key_.get(), kBaseTime, 1L);
        ASSERT_NE(crl.get(), nullptr);

        const auto selected = SelectCrlsPerIssuer({MakeDerCrlData(crl.get())}, {*parsed}, kSelectionTime);

        ASSERT_TRUE(selected.has_value());
        EXPECT_EQ(selected->size(), usage.second ? 1U : 0U);
    }
}

// CRL numbers order the CRLs of one scope only, so CRLs of one issuer with different scopes are both selected, and
// within one scope the higher number wins.
TEST_F(OpenSslCrlSelectionTest, CrlsOfDifferentScopesAreSelectedIndependently)
{
    const auto user_old = MakeScopedCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 1L, "critical,onlyuser:TRUE");
    const auto user_new = MakeScopedCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 3L, "critical,onlyuser:TRUE");
    const auto ca_only = MakeScopedCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 5L, "critical,onlyCA:TRUE");
    const auto full = MakeCrl(ca_cert_.get(), ca_key_.get(), kBaseTime, 2L);
    ASSERT_NE(user_old.get(), nullptr);
    ASSERT_NE(user_new.get(), nullptr);
    ASSERT_NE(ca_only.get(), nullptr);
    ASSERT_NE(full.get(), nullptr);
    const std::vector<CrlDataSptr> crls{MakeDerCrlData(user_old.get()),
                                        MakeDerCrlData(ca_only.get()),
                                        MakeDerCrlData(user_new.get()),
                                        MakeDerCrlData(full.get())};

    const auto selected = SelectCrlsPerIssuer(crls, candidates_, kSelectionTime);

    ASSERT_TRUE(selected.has_value());
    ASSERT_EQ(selected->size(), 3U);
    EXPECT_EQ((*selected)[0].metadata.crl_number, 5U);
    EXPECT_EQ((*selected)[1].metadata.crl_number, 3U);
    EXPECT_EQ((*selected)[2].metadata.crl_number, 2U);
}
