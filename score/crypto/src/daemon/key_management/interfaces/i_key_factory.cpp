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

#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_slot_handler.hpp"

#include "score/crypto/src/daemon/common/algorithm_info.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"

namespace score::crypto::daemon::key_management
{

Expected<std::size_t, common::DaemonErrorCode> IKeyFactory::GetEncapsulationCiphertextSize(
    const AlgorithmDescriptor&) const
{
    return make_unexpected(common::DaemonErrorCode::kUnsupportedOperation);
}

Expected<ProviderEncapsulationResult, common::DaemonErrorCode> IKeyFactory::EncapsulateKey(
    const KeyEncapsulationRequest&)
{
    return make_unexpected(common::DaemonErrorCode::kUnsupportedOperation);
}

Expected<IKeyHandler::Sptr, common::DaemonErrorCode> IKeyFactory::DecapsulateKey(const KeyDecapsulationRequest&)
{
    return make_unexpected(common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<IKeyHandler::Sptr, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::GenerateKey(
    const KeyGenerationRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<IKeyHandler::Sptr, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::ImportKey(
    const KeyImportRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<IKeyHandler::Sptr, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::DeriveKey(
    const KeyDeriveRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<IKeyHandler::Sptr, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::AgreeKey(
    const KeyAgreeRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<SecureKeyBytes, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::WrapKey(
    const WrapKeyRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<std::size_t, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::GetWrapKeySize(
    const WrapKeyRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<IKeyHandler::Sptr, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::UnwrapKey(
    const UnwrapKeyRequest& /*request*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<SecureKeyBytes, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::ExportKey(
    const ProviderKeyHandle& /*handle*/,
    std::optional<score::crypto::FormatType> /*format*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<std::size_t, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::GetExportKeySize(
    const ProviderKeyHandle& /*handle*/,
    std::optional<score::crypto::FormatType> /*format*/)
{
    return score::crypto::make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> IKeyFactory::GenerateKeyToSlot(
    const KeySlotConfig& slot,
    const KeyGenerationRequest& request,
    IKeySlotHandler& slot_handler)
{
    auto handler_result = GenerateKey(request);
    if (!handler_result.has_value())
    {
        return score::crypto::make_unexpected(handler_result.error());
    }
    return slot_handler.StoreKey(slot, *handler_result.value());
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
IKeyFactory::ImportKeyToSlot(const KeySlotConfig& slot, const KeyImportRequest& request, IKeySlotHandler& slot_handler)
{
    auto handler_result = ImportKey(request);
    if (!handler_result.has_value())
    {
        return score::crypto::make_unexpected(handler_result.error());
    }
    return slot_handler.StoreKey(slot, *handler_result.value());
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
IKeyFactory::DeriveKeyToSlot(const KeySlotConfig& slot, const KeyDeriveRequest& request, IKeySlotHandler& slot_handler)
{
    auto handler_result = DeriveKey(request);
    if (!handler_result.has_value())
    {
        return score::crypto::make_unexpected(handler_result.error());
    }
    return slot_handler.StoreKey(slot, *handler_result.value());
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
IKeyFactory::AgreeKeyToSlot(const KeySlotConfig& slot, const KeyAgreeRequest& request, IKeySlotHandler& slot_handler)
{
    auto handler_result = AgreeKey(request);
    if (!handler_result.has_value())
    {
        return score::crypto::make_unexpected(handler_result.error());
    }
    return slot_handler.StoreKey(slot, *handler_result.value());
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
IKeyFactory::UnwrapKeyToSlot(const KeySlotConfig& slot, const UnwrapKeyRequest& request, IKeySlotHandler& slot_handler)
{
    auto handler_result = UnwrapKey(request);
    if (!handler_result.has_value())
    {
        return score::crypto::make_unexpected(handler_result.error());
    }
    return slot_handler.StoreKey(slot, *handler_result.value());
}

score::crypto::Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
IKeyFactory::ValidateSymmetricImport(const KeyImportRequest& request) noexcept
{
    using score::crypto::daemon::common::DaemonErrorCode;

    const auto& algorithm = request.algorithm;
    const bool is_symmetric_key = ((algorithm.key_type == ::score::crypto::KeyType::kAes) ||
                                   (algorithm.key_type == ::score::crypto::KeyType::kSecret)) &&
                                  ::score::crypto::daemon::common::LookupKeySize(algorithm).has_value();
    if (!is_symmetric_key)
    {
        return score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    // Symmetric keys have no DER or PEM encoding: raw bytes are their native
    // format, so only no format or an explicit kRaw is accepted.
    if (request.format.has_value() && (request.format.value() != score::crypto::FormatType::kRaw))
    {
        return score::crypto::make_unexpected(DaemonErrorCode::kInvalidFormat);
    }

    if (algorithm.key_type == ::score::crypto::KeyType::kAes)
    {
        if (request.key_data_size != ::score::crypto::daemon::common::LookupKeySize(algorithm).value_or(0U))
        {
            return score::crypto::make_unexpected(DaemonErrorCode::kIncompatibleKeyType);
        }
        return std::monostate{};
    }

    // HMAC accepts keys of any length (RFC 2104): shorter keys are zero-padded and
    // longer ones hashed. The digest length is only a recommendation, so a non-empty
    // key is valid; RFC 4231 test case 1 uses a 20-byte key for every SHA-2 HMAC.
    if (request.key_data_size == 0U)
    {
        return score::crypto::make_unexpected(DaemonErrorCode::kIncompatibleKeyType);
    }
    return std::monostate{};
}

}  // namespace score::crypto::daemon::key_management
