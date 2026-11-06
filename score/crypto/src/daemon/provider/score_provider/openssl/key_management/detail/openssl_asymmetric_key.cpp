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

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_asymmetric_key.hpp"

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_key_handle.hpp"

#include <openssl/asn1.h>     // ASN1_get_object
#include <openssl/bio.h>      // BIO_new_mem_buf / BIO_get_mem_data
#include <openssl/crypto.h>   // OPENSSL_secure_clear_free
#include <openssl/decoder.h>  // OSSL_DECODER_CTX_new_for_pkey
#include <openssl/err.h>      // ERR_clear_error
#include <openssl/evp.h>      // EVP_PKEY_CTX, EVP_PKEY_generate
#include <openssl/pem.h>      // PEM_read_bio_ex / PEM_write_bio_PUBKEY
#include <openssl/x509.h>     // d2i_AutoPrivateKey / d2i_PUBKEY / i2d_PUBKEY

#include "score/mw/log/logging.h"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace score::crypto::daemon::provider::openssl::detail
{

namespace
{
constexpr std::string_view kLogPrefix = "[OPENSSL_ASYMMETRIC_KEY] ";

constexpr std::string_view kPemBeginMarker = "-----BEGIN ";
constexpr std::string_view kPemLineEnd = "-----";
constexpr std::string_view kPemEncryptedPrivateKeyLabel = "ENCRYPTED PRIVATE KEY";

/// A supported PEM label and the only DER structure its body may hold.
///
/// OpenSSL's key decoders fall back to other encodings of the same key, so the
/// structure is also checked by the tags of the first two elements of its
/// outer SEQUENCE, which tell the four structures apart:
///   PKCS#8 PrivateKeyInfo       { INTEGER, SEQUENCE (AlgorithmIdentifier), ... }
///   SEC1 ECPrivateKey           { INTEGER, OCTET STRING, ... }
///   PKCS#1 RSAPrivateKey        { INTEGER, INTEGER, ... }
///   SubjectPublicKeyInfo        { SEQUENCE (AlgorithmIdentifier), BIT STRING }
struct PemKeyLabel
{
    std::string_view label;
    const char* structure;  ///< OSSL_DECODER input structure.
    const char* key_type;   ///< Key type the structure is bound to, or nullptr for any.
    bool is_private;
    int first_tag;
    int second_tag;
};

constexpr PemKeyLabel kPemKeyLabels[] = {
    {"PRIVATE KEY", "PrivateKeyInfo", nullptr, true, V_ASN1_INTEGER, V_ASN1_SEQUENCE},
    {"EC PRIVATE KEY", "type-specific", "EC", true, V_ASN1_INTEGER, V_ASN1_OCTET_STRING},
    {"RSA PRIVATE KEY", "type-specific", "RSA", true, V_ASN1_INTEGER, V_ASN1_INTEGER},
    {"PUBLIC KEY", "SubjectPublicKeyInfo", nullptr, false, V_ASN1_SEQUENCE, V_ASN1_BIT_STRING},
};

constexpr std::string_view kPemWhitespace = " \t\r\n";

/// Frees a buffer returned by PEM_read_bio_ex with PEM_FLAG_SECURE; a non-zero
/// length also wipes it first.
struct PemSecureFree
{
    long length{0};

    void operator()(void* ptr) const noexcept
    {
        if (length > 0)
        {
            OPENSSL_secure_clear_free(ptr, static_cast<std::size_t>(length));
        }
        else
        {
            OPENSSL_secure_free(ptr);
        }
    }
};

/// Parses DER key material: a PKCS#8 or traditional (SEC1, PKCS#1) private key,
/// or a SubjectPublicKeyInfo. Trailing bytes are rejected.
::score::crypto::Expected<ParsedDerKey, ::score::crypto::daemon::common::DaemonErrorCode> ParseDerBytes(
    const std::uint8_t* data,
    std::size_t size)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    if (size > static_cast<std::size_t>(std::numeric_limits<long>::max()))
    {
        score::mw::log::LogError() << kLogPrefix << "ParseKey: key material is too large";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    const auto der_size = static_cast<long>(size);

    // The d2i_* functions advance the cursor they are given; a cursor short of
    // the end means trailing bytes after the DER structure.
    const auto* end = data + size;
    const unsigned char* cursor = data;
    EvpPkeyPtr pkey{d2i_AutoPrivateKey(nullptr, &cursor, der_size)};
    bool has_private_half = static_cast<bool>(pkey);

    if (pkey && cursor != end)
    {
        score::mw::log::LogError() << kLogPrefix << "ParseKey: private-key DER contains trailing data";
        pkey.reset();
        has_private_half = false;
    }

    if (!pkey)
    {
        // Fall back to a SubjectPublicKeyInfo blob: a verify-only slot legitimately
        // holds just the public half.
        cursor = data;
        pkey.reset(d2i_PUBKEY(nullptr, &cursor, der_size));
        if (!pkey)
        {
            score::mw::log::LogError() << kLogPrefix << "ParseKey: could not parse private or public DER key";
            return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
        }
        if (cursor != end)
        {
            score::mw::log::LogError() << kLogPrefix << "ParseKey: public-key DER contains trailing data";
            return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
        }
    }

    return ParsedDerKey{std::move(pkey), has_private_half};
}

/// True when @p der is a SEQUENCE whose first two elements have the
/// universal tags the label requires.
bool HasOuterShape(const PemKeyLabel& kind, const unsigned char* der, std::size_t der_len) noexcept
{
    if (der_len > static_cast<std::size_t>(std::numeric_limits<long>::max()))
    {
        return false;
    }
    const unsigned char* cursor = der;
    long content_len = 0;
    int tag = 0;
    int tag_class = 0;
    const int outer = ASN1_get_object(&cursor, &content_len, &tag, &tag_class, static_cast<long>(der_len));
    if (((outer & 0x80) != 0) || ((outer & V_ASN1_CONSTRUCTED) == 0) || (tag != V_ASN1_SEQUENCE) ||
        (tag_class != V_ASN1_UNIVERSAL))
    {
        return false;
    }
    const unsigned char* const content_end = cursor + content_len;
    for (const int expected : {kind.first_tag, kind.second_tag})
    {
        long element_len = 0;
        const int element = ASN1_get_object(&cursor, &element_len, &tag, &tag_class, content_end - cursor);
        if (((element & 0x80) != 0) || (tag != expected) || (tag_class != V_ASN1_UNIVERSAL))
        {
            return false;
        }
        cursor += element_len;
    }
    return true;
}

/// Returns the label of the BEGIN line that opens @p text after optional
/// whitespace, or std::nullopt when the first line is not a complete BEGIN line.
std::optional<std::string_view> LeadingPemLabel(std::string_view text) noexcept
{
    const std::size_t first = text.find_first_not_of(kPemWhitespace);
    if (first == std::string_view::npos)
    {
        return std::nullopt;
    }
    std::string_view line = text.substr(first);
    const std::size_t eol = line.find('\n');
    if (eol == std::string_view::npos)
    {
        return std::nullopt;
    }
    // Like PEM_read_bio_ex, ignore trailing whitespace (including CR) on the line.
    line = line.substr(0U, line.find_last_not_of(kPemWhitespace, eol) + 1U);
    if ((line.size() <= (kPemBeginMarker.size() + kPemLineEnd.size())) ||
        (line.substr(0U, kPemBeginMarker.size()) != kPemBeginMarker) ||
        (line.substr(line.size() - kPemLineEnd.size()) != kPemLineEnd))
    {
        return std::nullopt;
    }
    return line.substr(kPemBeginMarker.size(), line.size() - kPemBeginMarker.size() - kPemLineEnd.size());
}

/// Refuses every passphrase request, so an encrypted body is never decrypted.
int RefusePassphrase(char* /*pass*/,
                     std::size_t /*pass_size*/,
                     std::size_t* /*pass_len*/,
                     const OSSL_PARAM /*params*/[],
                     void* /*arg*/)
{
    return 0;
}

/// Decodes a PEM body as exactly the DER structure its label names. Any other
/// structure, an encrypted body or trailing bytes are refused.
::score::crypto::Expected<ParsedDerKey, ::score::crypto::daemon::common::DaemonErrorCode>
DecodePemBody(const PemKeyLabel& kind, const unsigned char* body, std::size_t body_len)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    if (!HasOuterShape(kind, body, body_len))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: body is not a " << std::string{kind.structure}
                                   << " for PEM label '" << kind.label << "'";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }

    EVP_PKEY* raw_pkey = nullptr;
    const int selection = kind.is_private ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    const std::unique_ptr<OSSL_DECODER_CTX, decltype(&OSSL_DECODER_CTX_free)> dctx{
        OSSL_DECODER_CTX_new_for_pkey(&raw_pkey, "DER", kind.structure, kind.key_type, selection, nullptr, nullptr),
        &OSSL_DECODER_CTX_free};
    if (!dctx || (OSSL_DECODER_CTX_set_passphrase_cb(dctx.get(), &RefusePassphrase, nullptr) != 1))
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAllocationFailed);
    }

    const unsigned char* cursor = body;
    std::size_t remaining = body_len;
    const bool decoded = OSSL_DECODER_from_data(dctx.get(), &cursor, &remaining) == 1;
    EvpPkeyPtr pkey{raw_pkey};
    if (!decoded || !pkey)
    {
        ERR_clear_error();
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: body is not a " << std::string{kind.structure}
                                   << " for PEM label '" << kind.label << "'";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    if ((kind.key_type != nullptr) && (EVP_PKEY_is_a(pkey.get(), kind.key_type) != 1))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: PEM label '" << kind.label
                                   << "' does not match the key type";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    if (remaining != 0U)
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: PEM body contains trailing data";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    return ParsedDerKey{std::move(pkey), kind.is_private};
}

/// Parses exactly one unencrypted PEM block labelled PRIVATE KEY, EC PRIVATE KEY,
/// RSA PRIVATE KEY or PUBLIC KEY; its body must be the structure the label names.
::score::crypto::Expected<ParsedDerKey, ::score::crypto::daemon::common::DaemonErrorCode> ParsePemBytes(
    const std::uint8_t* data,
    std::size_t size)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    // PEM_read_bio skips any line before a well-formed BEGIN line, even one that
    // starts with "-----BEGIN ". Require the first line to be a complete BEGIN
    // line, so the input is exactly one PEM block with optional surrounding whitespace.
    const std::string_view text{
        reinterpret_cast<const char*>(data),  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        size};
    const std::size_t first = text.find_first_not_of(kPemWhitespace);
    const auto leading_label = LeadingPemLabel(text);
    if (!leading_label.has_value() || (size > static_cast<std::size_t>(std::numeric_limits<int>::max())))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: input does not start with a PEM BEGIN line";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }

    const std::unique_ptr<BIO, decltype(&BIO_free)> bio{
        BIO_new_mem_buf(text.data() + first, static_cast<int>(size - first)), &BIO_free};
    if (!bio)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAllocationFailed);
    }

    // PEM_FLAG_SECURE keeps the decoded body, which may be a private key, on the
    // secure heap and wipes it, and the base64 scratch buffers, when freed.
    char* name = nullptr;
    char* header = nullptr;
    unsigned char* body = nullptr;
    long body_len = 0;
    if (PEM_read_bio_ex(bio.get(), &name, &header, &body, &body_len, PEM_FLAG_SECURE | PEM_FLAG_EAY_COMPATIBLE) != 1)
    {
        ERR_clear_error();
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: malformed PEM block";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    const std::unique_ptr<char, PemSecureFree> owned_name{name};
    const std::unique_ptr<char, PemSecureFree> owned_header{header};
    const std::unique_ptr<unsigned char, PemSecureFree> owned_body{body, PemSecureFree{body_len}};

    // Anything after the END line other than whitespace (e.g. a second block) is refused.
    char* tail = nullptr;
    const long tail_len = BIO_get_mem_data(bio.get(), &tail);
    if ((tail_len > 0) && (std::string_view{tail, static_cast<std::size_t>(tail_len)}.find_first_not_of(
                               kPemWhitespace) != std::string_view::npos))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: data after the PEM END line";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }

    // RFC 1421 headers (Proc-Type / DEK-Info) only appear on encrypted
    // legacy keys. No passphrase can be supplied through ImportKey, so
    // encrypted PEM of either kind is refused rather than decrypted.
    const std::string_view label{owned_name.get()};
    if (label != leading_label.value())
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: PEM block does not start at the first line";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    if ((owned_header && (owned_header.get()[0] != '\0')) || (label == kPemEncryptedPrivateKeyLabel))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: encrypted PEM keys are not supported";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }

    const auto* const kind =
        std::find_if(std::begin(kPemKeyLabels), std::end(kPemKeyLabels), [label](const PemKeyLabel& known) {
            return known.label == label;
        });
    if (kind == std::end(kPemKeyLabels))
    {
        score::mw::log::LogError() << kLogPrefix << "ParsePemKey: unsupported PEM label '" << label << "'";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }
    return DecodePemBody(*kind, owned_body.get(), static_cast<std::size_t>(body_len));
}
}  // namespace

score::crypto::FormatType ResolveAsymmetricFormat(const key_management::KeyImportRequest& request) noexcept
{
    if (request.format.has_value())
    {
        return request.format.value();
    }
    const std::string_view text{
        reinterpret_cast<const char*>(request.key_data),  // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        request.key_data_size};
    const std::size_t first = text.find_first_not_of(kPemWhitespace);
    if ((first != std::string_view::npos) && (text.substr(first, kPemBeginMarker.size()) == kPemBeginMarker))
    {
        return score::crypto::FormatType::kPem;
    }
    constexpr std::uint8_t kUncompressedPointTag{0x04U};
    if ((request.algorithm.key_type == ::score::crypto::KeyType::kEcc) && (request.key_data_size > 0U) &&
        (request.key_data[0] == kUncompressedPointTag))
    {
        return score::crypto::FormatType::kRaw;
    }
    return score::crypto::FormatType::kDer;
}

void EvpPkeyCtxDeleter::operator()(EVP_PKEY_CTX* ctx) const noexcept
{
    EVP_PKEY_CTX_free(ctx);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
GenerateAsymmetricKey(common::ProviderId provider_id,
                      const key_management::KeyGenerationRequest& request,
                      const KeygenSpec& spec,
                      const std::function<bool(EVP_PKEY_CTX*)>& configure_keygen)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    EvpPkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_name(nullptr, spec.key_type, nullptr)};
    if (!ctx)
    {
        score::mw::log::LogError() << kLogPrefix << std::string{spec.operation}
                                   << ": EVP_PKEY_CTX_new_from_name failed for " << std::string{spec.key_type};
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAllocationFailed);
    }

    if (EVP_PKEY_keygen_init(ctx.get()) != 1)
    {
        score::mw::log::LogError() << kLogPrefix << std::string{spec.operation} << ": EVP_PKEY_keygen_init failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kKeyGenerationFailed);
    }

    if (!configure_keygen(ctx.get()))
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kKeyGenerationFailed);
    }

    EVP_PKEY* pkey = nullptr;
    const bool generated = EVP_PKEY_generate(ctx.get(), &pkey) == 1;

    // Take ownership immediately so every path below is leak-free.
    EvpPkeyPtr owned_pkey{pkey};
    ctx.reset();
    if (!generated || !owned_pkey)
    {
        score::mw::log::LogError() << kLogPrefix << std::string{spec.operation} << ": EVP_PKEY_generate failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kKeyGenerationFailed);
    }

    auto handle = MakeKeyHandle(provider_id, request.algorithm, request.permissions, spec.key_size, owned_pkey.get());

    // One EVP_PKEY holds both halves and one handler serves both the private-
    // and the public-half context, so the public half keeps its own permission set.
    handle.public_key_permissions = request.public_key_permissions;

    score::mw::log::LogDebug() << kLogPrefix << std::string{spec.operation} << ": generated "
                               << std::string{spec.key_type} << " key pair";
    return std::make_shared<OpenSslKeyHandler>(std::move(owned_pkey), handle);
}

::score::crypto::Expected<ParsedDerKey, ::score::crypto::daemon::common::DaemonErrorCode> ParseKey(
    const key_management::KeyImportRequest& request,
    int expected_pkey_type)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    ::score::crypto::Expected<ParsedDerKey, DaemonErrorCode> parsed =
        ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    switch (ResolveAsymmetricFormat(request))
    {
        case score::crypto::FormatType::kDer:
            parsed = ParseDerBytes(request.key_data, request.key_data_size);
            break;
        case score::crypto::FormatType::kPem:
            parsed = ParsePemBytes(request.key_data, request.key_data_size);
            break;
        case score::crypto::FormatType::kRaw:
            score::mw::log::LogError() << kLogPrefix << "ParseKey: only DER or PEM encoded keys are supported here";
            break;
    }
    if (!parsed.has_value())
    {
        return parsed;
    }

    if (EVP_PKEY_get_base_id(parsed.value().pkey.get()) != expected_pkey_type)
    {
        score::mw::log::LogError() << kLogPrefix << "ParseKey: parsed key is not of the type '"
                                   << request.algorithm.name << "' needs";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kIncompatibleKeyType);
    }
    return parsed;
}

::score::crypto::Expected<void, ::score::crypto::daemon::common::DaemonErrorCode> CheckPublicKeyExport(
    const key_management::ProviderKeyHandle& handle)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    if (!handle.is_asymmetric)
    {
        score::mw::log::LogError() << kLogPrefix << "CheckPublicKeyExport: secret keys are not exportable";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kKeyNotExportable);
    }

    const auto public_permissions = handle.public_key_permissions.value_or(score::crypto::KeyOperationPermission::kAll);
    if (!score::crypto::HasPermission(public_permissions, score::crypto::KeyOperationPermission::kExport))
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kKeyNotExportable);
    }
    return {};
}

::score::crypto::Expected<key_management::SecureKeyBytes, ::score::crypto::daemon::common::DaemonErrorCode> EncodeSpki(
    const evp_pkey_st* pkey,
    score::crypto::FormatType format)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    if (format == score::crypto::FormatType::kDer)
    {
        const int der_len = i2d_PUBKEY(pkey, nullptr);
        if (der_len <= 0)
        {
            score::mw::log::LogError() << kLogPrefix << "EncodeSpki: i2d_PUBKEY failed";
            return ::score::crypto::make_unexpected(DaemonErrorCode::kOperationFailed);
        }

        key_management::SecureKeyBytes out{static_cast<std::size_t>(der_len)};
        unsigned char* cursor = out.bytes.data();
        if (i2d_PUBKEY(pkey, &cursor) != der_len)
        {
            score::mw::log::LogError() << kLogPrefix << "EncodeSpki: i2d_PUBKEY failed";
            return ::score::crypto::make_unexpected(DaemonErrorCode::kOperationFailed);
        }
        return out;
    }

    if (format != score::crypto::FormatType::kPem)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kUnsupportedOperation);
    }

    const std::unique_ptr<BIO, decltype(&BIO_free)> bio{BIO_new(BIO_s_mem()), &BIO_free};
    if (!bio)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kAllocationFailed);
    }
    if (PEM_write_bio_PUBKEY(bio.get(), pkey) != 1)
    {
        score::mw::log::LogError() << kLogPrefix << "EncodeSpki: PEM_write_bio_PUBKEY failed";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kOperationFailed);
    }

    char* pem_data = nullptr;
    const long pem_len = BIO_get_mem_data(bio.get(), &pem_data);  // NOLINT(google-runtime-int)
    if ((pem_len <= 0) || (pem_data == nullptr))
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kOperationFailed);
    }

    key_management::SecureKeyBytes out{static_cast<std::size_t>(pem_len)};
    std::copy(pem_data, pem_data + pem_len, out.bytes.begin());
    return out;
}

::score::crypto::Expected<key_management::SecureKeyBytes, ::score::crypto::daemon::common::DaemonErrorCode>
ExportSpkiPublicKey(const key_management::ProviderKeyHandle& handle, std::optional<score::crypto::FormatType> format)
{
    using ::score::crypto::daemon::common::DaemonErrorCode;

    const auto checked = CheckPublicKeyExport(handle);
    if (!checked.has_value())
    {
        return ::score::crypto::make_unexpected(checked.error());
    }

    // The native format of a public key is DER SubjectPublicKeyInfo.
    const auto resolved = format.value_or(score::crypto::FormatType::kDer);
    if (resolved == score::crypto::FormatType::kRaw)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kIncompatibleKeyType);
    }

    if (handle.opaque_id == 0U)
    {
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
    const auto* pkey = reinterpret_cast<const EVP_PKEY*>(static_cast<std::uintptr_t>(handle.opaque_id));
    return EncodeSpki(pkey, resolved);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
CreateImportedAsymmetricKey(common::ProviderId provider_id,
                            const key_management::KeyImportRequest& request,
                            ParsedDerKey parsed,
                            std::size_t key_size)
{
    auto owned_pkey = std::move(parsed.pkey);

    // The grant describes the slot, not the material that arrived in it. A slot
    // allowing kSign may still deploy a bare SubjectPublicKeyInfo blob, and a
    // handle claiming kSign over a key with no private half would satisfy the
    // mediator's check and fail inside OpenSSL instead, where the cause is far
    // less legible.
    const auto permissions =
        parsed.has_private_half ? request.permissions : score::crypto::KeyOperationPermission::kNone;

    auto handle = MakeKeyHandle(provider_id, request.algorithm, permissions, key_size, owned_pkey.get());

    // An import request carries one permission set for whatever material it
    // contains, so it governs both halves. Leaving this nullopt would mean
    // "public half unrestricted", which is the right default for a generated
    // key but would let an imported key ignore its slot's allowed_operations.
    handle.public_key_permissions = request.permissions;
    if (!parsed.has_private_half)
    {
        handle.material_kind = key_management::KeyMaterialKind::kPublicKey;
    }

    return std::make_shared<OpenSslKeyHandler>(std::move(owned_pkey), handle);
}

}  // namespace score::crypto::daemon::provider::openssl::detail
