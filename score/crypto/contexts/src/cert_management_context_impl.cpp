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

#include "score/crypto/contexts/src/cert_management_context_impl.hpp"

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/common/src/crypto_resource_guard_factory.hpp"
#include "score/crypto/common/src/i_release_callback.hpp"
#include "score/crypto/src/daemon/cert_management/interfaces/cert_management_operations.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/types/certificate.hpp"
#include "score/crypto/types/common.hpp"

#include "score/mw/log/logging.h"
#include "score/result/result.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace score
{

namespace crypto
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
namespace actors = ::score::crypto::daemon::common::actors;
namespace cm_ops = ::score::crypto::daemon::cert_management::operations;

namespace
{

score::Result<proto::ControlRequest> MakeControlRequest(proto::OperationRequestBuilder builder,
                                                        proto::DataNodeId context_id)
{
    auto operation_result = builder.build();
    if (!operation_result.has_value())
    {
        return score::Result<proto::ControlRequest>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build operation request")};
    }

    proto::ControlRequest request{};
    request.operations = operation_result.value();
    request.data_node_id = context_id;
    return request;
}

// Public error code the daemon reported for a failed operation; fallback when the response carries none.
CryptoErrorCode GetResponseError(const proto::ControlResponseValidator& validator,
                                 const CryptoErrorCode fallback = CryptoErrorCode::kOperationFailed) noexcept
{
    return validator.getOperationError().value_or(fallback);
}

// A size or count from a response as std::size_t; empty when the value does not fit.
constexpr std::optional<std::size_t> ToSize(const std::uint64_t value) noexcept
{
    if (value > std::numeric_limits<std::size_t>::max())
    {
        return std::nullopt;
    }
    return static_cast<std::size_t>(value);
}

constexpr bool IsCertSlotId(const CryptoResourceId& id) noexcept
{
    return id.type == ResourceType::kCertSlot;
}

// True for a certificate source: a certificate, or a certificate slot whose stored certificate is used.
constexpr bool IsCertificateSourceId(const CryptoResourceId& id) noexcept
{
    return (id.type == ResourceType::kCertificate) || IsCertSlotId(id);
}

}  // namespace

// ===========================================================================
// ContextReleaseCallbackImpl: sends CTX_CLOSE when the last reference is dropped
// ===========================================================================

class CertManagementContextImpl::ContextReleaseCallbackImpl final : public IReleaseCallback
{
  public:
    ContextReleaseCallbackImpl(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                               proto::DataNodeId context_id,
                               std::chrono::milliseconds operation_timeout)
        : m_connection(std::move(connection)), m_context_id(context_id), m_operation_timeout(operation_timeout)
    {
    }

    ContextReleaseCallbackImpl(const ContextReleaseCallbackImpl&) = delete;
    ContextReleaseCallbackImpl& operator=(const ContextReleaseCallbackImpl&) = delete;
    ContextReleaseCallbackImpl(ContextReleaseCallbackImpl&&) = delete;
    ContextReleaseCallbackImpl& operator=(ContextReleaseCallbackImpl&&) = delete;

    ~ContextReleaseCallbackImpl() override
    {
        if (!m_connection)
        {
            score::mw::log::LogError() << "[API][CertMgmtCtxImpl] ERROR: Connection not initialized during CTX_CLOSE";
            return;
        }
        auto req = proto::ControlRequestBuilder()
                       .forDataNodeId(m_context_id)
                       .operation(score::crypto::daemon::mediator::operations::CloseContext())
                       .build();
        if (!req.has_value())
        {
            score::mw::log::LogError() << "[API][CertMgmtCtxImpl] ERROR: Failed to build CTX_CLOSE request";
            return;
        }
        auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
        auto validator = proto::ControlResponseValidator::FromResult(resp);
        validator.expectOperation(score::crypto::daemon::mediator::operations::CloseContext()).expectSuccess();
        if (!validator.isValid())
        {
            score::mw::log::LogError() << "[API][CertMgmtCtxImpl] ERROR: CTX_CLOSE failed: " << validator.getError();
        }
    }

    score::Result<std::monostate> ReleaseResource(const CryptoResourceId& /*id*/) noexcept override
    {
        return std::monostate{};
    }

  private:
    std::shared_ptr<score::crypto::api::control_plane::IConnection> m_connection;
    proto::DataNodeId m_context_id;
    std::chrono::milliseconds m_operation_timeout;
};

// ===========================================================================
// ReleaseCallbackImpl: sends CERT_RELEASE for guarded resources
// ===========================================================================

class CertManagementContextImpl::ReleaseCallbackImpl final : public IReleaseCallback
{
  public:
    ReleaseCallbackImpl(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                        proto::DataNodeId context_id,
                        std::shared_ptr<IReleaseCallback> context_release_callback,
                        std::chrono::milliseconds operation_timeout)
        : m_connection(std::move(connection)),
          m_context_id(context_id),
          m_context_release_callback(std::move(context_release_callback)),
          m_operation_timeout(operation_timeout)
    {
    }

    score::Result<std::monostate> ReleaseResource(const CryptoResourceId& id) noexcept override
    {
        if (!m_connection)
        {
            return score::Result<std::monostate>{
                score::unexpect,
                MakeError(CryptoErrorCode::kOperationFailed, "Connection not initialized during CERT_RELEASE")};
        }
        const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_RELEASE};
        auto req = proto::ControlRequestBuilder()
                       .forDataNodeId(m_context_id)
                       .operation(op_id)
                       .with_in_val_uint64(id.id)
                       .build();
        if (!req.has_value())
        {
            return score::Result<std::monostate>{
                score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_RELEASE request")};
        }

        auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
        auto validator = proto::ControlResponseValidator::FromResult(resp);
        validator.expectOperation(op_id).expectSuccess();
        if (!validator.isValid())
        {
            return score::Result<std::monostate>{score::unexpect,
                                                 MakeError(GetResponseError(validator), validator.getError())};
        }
        return std::monostate{};
    }

  private:
    std::shared_ptr<score::crypto::api::control_plane::IConnection> m_connection;
    proto::DataNodeId m_context_id;
    std::shared_ptr<IReleaseCallback> m_context_release_callback;
    std::chrono::milliseconds m_operation_timeout;
};

// ===========================================================================
// Construction and destruction
// ===========================================================================

CertManagementContextImpl::CertManagementContextImpl(
    std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
    uint64_t context_id,
    std::shared_ptr<IBufferTranscoder> transcoder,
    std::chrono::milliseconds operation_timeout)
    : m_connection(std::move(connection)),
      m_context_id(context_id),
      m_transcoder(std::move(transcoder)),
      m_operation_timeout(operation_timeout),
      m_context_release_callback(
          std::make_shared<ContextReleaseCallbackImpl>(m_connection, m_context_id, m_operation_timeout)),
      m_release_callback(std::make_shared<ReleaseCallbackImpl>(m_connection,
                                                               m_context_id,
                                                               m_context_release_callback,
                                                               m_operation_timeout))
{
}

CertManagementContextImpl::~CertManagementContextImpl() = default;

// ===========================================================================
// Parsing
// ===========================================================================

score::Result<CryptoResourceGuard> CertManagementContextImpl::ParseCertificate(
    score::cpp::span<const uint8_t> cert_data,
    FormatType format)
{
    // Request: [0]=format (uint8), [1]=certificate bytes (data buffer)
    // Response: [0][0]=uint64 node_id
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_PARSE};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id).with_in_val_uint8(static_cast<std::uint8_t>(format));
    auto tspan_result = m_transcoder->Acquire(cert_data);
    if (!tspan_result.has_value())
    {
        return score::Result<CryptoResourceGuard>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<CryptoResourceGuard>{score::unexpect, request_result.error()};
    }

    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<CryptoResourceGuard>{score::unexpect,
                                                  MakeError(GetResponseError(validator), validator.getError())};
    }

    auto nid_res = validator.getParameterAt<std::uint64_t>(0, 0);
    if (!nid_res.has_value())
    {
        return score::Result<CryptoResourceGuard>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "CERT_PARSE response missing node_id")};
    }

    CryptoResourceId resource_id{};
    resource_id.id = nid_res.value();
    resource_id.type = ResourceType::kCertificate;
    resource_id.persistence = ResourcePersistence::kEphemeral;
    return CryptoResourceGuardFactory::Make(m_release_callback, resource_id);
}

score::Result<std::vector<CryptoResourceGuard>> CertManagementContextImpl::ParseCertificates(
    score::cpp::span<const uint8_t> cert_data,
    FormatType format)
{
    // Request: [0]=format (uint8), [1]=certificate bytes (data buffer)
    // Response: [0][0]=uint64 count, [0][1..N]=uint64 node_id per certificate
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_PARSE_CHAIN};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id).with_in_val_uint8(static_cast<std::uint8_t>(format));
    auto tspan_result = m_transcoder->Acquire(cert_data);
    if (!tspan_result.has_value())
    {
        return score::Result<std::vector<CryptoResourceGuard>>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::vector<CryptoResourceGuard>>{score::unexpect, request_result.error()};
    }

    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::vector<CryptoResourceGuard>>{
            score::unexpect, MakeError(GetResponseError(validator), validator.getError())};
    }

    auto count_res = validator.getParameterAt<std::uint64_t>(0, 0);
    if (!count_res.has_value())
    {
        return score::Result<std::vector<CryptoResourceGuard>>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "CERT_PARSE_CHAIN response missing count")};
    }

    const auto count_size = ToSize(count_res.value());
    if (!count_size.has_value())
    {
        return score::Result<std::vector<CryptoResourceGuard>>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "CERT_PARSE_CHAIN count not representable")};
    }
    const std::size_t count = count_size.value();
    constexpr std::size_t kFirstNodeIdIndex = 1U;

    // Every readable id gets a guard, so on a malformed response the guards release all nodes the response names.
    // The loop is bounded by the entries present, not by the count. isParameterOfType() does not invalidate the
    // validator, so an entry of the wrong type is skipped and later ids are still read.
    std::vector<CryptoResourceGuard> result{};
    bool complete{true};
    for (std::size_t i = 0U; i < count; ++i)
    {
        const std::size_t index = kFirstNodeIdIndex + i;
        const auto is_id = validator.isParameterOfType<std::uint64_t>(0U, index);
        if (!is_id.has_value())
        {
            // No entry at this index, so none follows.
            complete = false;
            break;
        }
        if (!is_id.value())
        {
            complete = false;
            continue;
        }
        auto nid_res = validator.getParameterAt<std::uint64_t>(0U, index);
        if (!nid_res.has_value())
        {
            complete = false;
            continue;
        }

        CryptoResourceId resource_id{};
        resource_id.id = nid_res.value();
        resource_id.type = ResourceType::kCertificate;
        resource_id.persistence = ResourcePersistence::kEphemeral;
        result.push_back(CryptoResourceGuardFactory::Make(m_release_callback, resource_id));
    }
    if (!complete)
    {
        return score::Result<std::vector<CryptoResourceGuard>>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed, "CERT_PARSE_CHAIN response missing node_id entry")};
    }
    return result;
}

// ===========================================================================
// Persistence
// ===========================================================================

score::Result<std::monostate> CertManagementContextImpl::SaveCertificate(const CryptoResourceId& cert,
                                                                         const CryptoResourceId& target_slot)
{
    if (!IsCertificateSourceId(cert) || !IsCertSlotId(target_slot))
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument,
                      "SaveCertificate requires a certificate or certificate slot, and a target slot")};
    }

    // Request: [0]=slot_node_id (uint64), [1]=cert_node_id (uint64)
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_SAVE};
    auto req = proto::ControlRequestBuilder()
                   .forDataNodeId(m_context_id)
                   .operation(op_id)
                   .with_in_val_uint64(target_slot.id)
                   .with_in_val_uint64(cert.id)
                   .build();
    if (!req.has_value())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_SAVE")};
    }
    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

score::Result<std::monostate> CertManagementContextImpl::SaveCertificateWithCrl(const CryptoResourceId& cert,
                                                                                const CryptoResourceId& target_slot)
{
    if (!IsCertificateSourceId(cert) || !IsCertSlotId(target_slot))
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument,
                      "SaveCertificateWithCrl requires a certificate or certificate slot, and a target slot")};
    }

    // Request: [0]=slot_node_id (uint64), [1]=cert_node_id (uint64), [2]=with_crl (uint8)
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_SAVE};
    auto req = proto::ControlRequestBuilder()
                   .forDataNodeId(m_context_id)
                   .operation(op_id)
                   .with_in_val_uint64(target_slot.id)
                   .with_in_val_uint64(cert.id)
                   .with_in_val_uint8(1U)
                   .build();
    if (!req.has_value())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_SAVE")};
    }
    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

// ===========================================================================
// Export
// ===========================================================================

score::Result<std::size_t> CertManagementContextImpl::GetCertificateExportSize(const CryptoResourceId& cert,
                                                                               FormatType format)
{
    if (!IsCertificateSourceId(cert))
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument,
                      "GetCertificateExportSize requires a certificate or certificate slot")};
    }

    // Request: [0]=cert_node_id (uint64), [1]=format (uint8)
    // Response: [0][0]=uint64 size
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_GET_EXPORT_SIZE};
    auto req = proto::ControlRequestBuilder()
                   .forDataNodeId(m_context_id)
                   .operation(op_id)
                   .with_in_val_uint64(cert.id)
                   .with_in_val_uint8(static_cast<std::uint8_t>(format))
                   .build();
    if (!req.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_GET_EXPORT_SIZE")};
    }
    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::size_t>{score::unexpect,
                                          MakeError(GetResponseError(validator), validator.getError())};
    }

    auto size_res = validator.getParameterAt<std::uint64_t>(0, 0);
    if (!size_res.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed, "CERT_GET_EXPORT_SIZE response missing size")};
    }
    const auto size = ToSize(size_res.value());
    if (!size.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed, "CERT_GET_EXPORT_SIZE size not representable")};
    }
    return size.value();
}

score::Result<std::size_t> CertManagementContextImpl::ExportCertificate(const CryptoResourceId& cert,
                                                                        FormatType format,
                                                                        score::cpp::span<uint8_t> output)
{
    if (!IsCertificateSourceId(cert))
    {
        return score::Result<std::size_t>{score::unexpect,
                                          MakeError(CryptoErrorCode::kInvalidArgument,
                                                    "ExportCertificate requires a certificate or certificate slot")};
    }

    // Request: [0]=cert_node_id (uint64), [1]=format (uint8), [2]=output buffer
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_EXPORT};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id).with_in_val_uint64(cert.id).with_in_val_uint8(static_cast<std::uint8_t>(format));
    auto tspan_result = m_transcoder->Acquire(output, /*is_output=*/true);
    if (!tspan_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendOutputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, request_result.error()};
    }
    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::size_t>{score::unexpect,
                                          MakeError(GetResponseError(validator), validator.getError())};
    }
    return m_transcoder->ExtractOutputBuffer(tspan, validator);
}

// ===========================================================================
// Format conversion
// ===========================================================================

score::Result<std::size_t> CertManagementContextImpl::GetConvertedCertificateSize(score::cpp::span<const uint8_t> input,
                                                                                  FormatType input_format,
                                                                                  FormatType output_format)
{
    // Request: [0]=input format (uint8), [1]=output format (uint8), [2]=input bytes (data buffer)
    // Response: [0][0]=uint64 size
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_GET_CONVERT_SIZE};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id)
        .with_in_val_uint8(static_cast<std::uint8_t>(input_format))
        .with_in_val_uint8(static_cast<std::uint8_t>(output_format));
    auto tspan_result = m_transcoder->Acquire(input);
    if (!tspan_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, request_result.error()};
    }
    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::size_t>{score::unexpect,
                                          MakeError(GetResponseError(validator), validator.getError())};
    }

    auto size_res = validator.getParameterAt<std::uint64_t>(0, 0);
    if (!size_res.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed, "CERT_GET_CONVERT_SIZE response missing size")};
    }
    const auto size = ToSize(size_res.value());
    if (!size.has_value())
    {
        return score::Result<std::size_t>{
            score::unexpect,
            MakeError(CryptoErrorCode::kOperationFailed, "CERT_GET_CONVERT_SIZE size not representable")};
    }
    return size.value();
}

score::Result<std::size_t> CertManagementContextImpl::ConvertCertificateFormat(score::cpp::span<const uint8_t> input,
                                                                               FormatType input_format,
                                                                               FormatType output_format,
                                                                               score::cpp::span<uint8_t> output)
{
    // Request: [0]=input format (uint8), [1]=output format (uint8), [2]=input bytes, [3]=output buffer
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_CONVERT};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id)
        .with_in_val_uint8(static_cast<std::uint8_t>(input_format))
        .with_in_val_uint8(static_cast<std::uint8_t>(output_format));
    auto input_tspan_result = m_transcoder->Acquire(input);
    if (!input_tspan_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, input_tspan_result.error()};
    }
    TranscoderSpan input_tspan = std::move(input_tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, input_tspan);

    auto output_tspan_result = m_transcoder->Acquire(output, /*is_output=*/true);
    if (!output_tspan_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, output_tspan_result.error()};
    }
    TranscoderSpan output_tspan = std::move(output_tspan_result.value());
    m_transcoder->AppendOutputBuffer(builder, output_tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::size_t>{score::unexpect, request_result.error()};
    }
    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::size_t>{score::unexpect,
                                          MakeError(GetResponseError(validator), validator.getError())};
    }
    return m_transcoder->ExtractOutputBuffer(output_tspan, validator);
}

// ===========================================================================
// Slot management
// ===========================================================================

score::Result<std::monostate> CertManagementContextImpl::ClearCertificate(const CryptoResourceId& slot)
{
    if (!IsCertSlotId(slot))
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument, "ClearCertificate requires a certificate slot")};
    }

    // Request: [0]=slot_node_id (uint64)
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_CLEAR};
    auto req =
        proto::ControlRequestBuilder().forDataNodeId(m_context_id).operation(op_id).with_in_val_uint64(slot.id).build();
    if (!req.has_value())
    {
        return score::Result<std::monostate>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_CLEAR")};
    }
    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

score::Result<CryptoResourceGuard> CertManagementContextImpl::LoadCertificate(const CryptoResourceId& slot)
{
    if (!IsCertSlotId(slot))
    {
        return score::Result<CryptoResourceGuard>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument, "LoadCertificate requires a certificate slot")};
    }

    // Request: [0]=slot_node_id (uint64)
    // Response: [0][0]=uint64 node_id
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CERT_LOAD};
    auto req =
        proto::ControlRequestBuilder().forDataNodeId(m_context_id).operation(op_id).with_in_val_uint64(slot.id).build();
    if (!req.has_value())
    {
        return score::Result<CryptoResourceGuard>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CERT_LOAD")};
    }

    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<CryptoResourceGuard>{score::unexpect,
                                                  MakeError(GetResponseError(validator), validator.getError())};
    }

    auto node_res = validator.getParameterAt<std::uint64_t>(0, 0);
    if (!node_res.has_value())
    {
        return score::Result<CryptoResourceGuard>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "CERT_LOAD response incomplete")};
    }

    CryptoResourceId resource_id{};
    resource_id.id = node_res.value();
    resource_id.type = ResourceType::kCertificate;
    resource_id.persistence = ResourcePersistence::kEphemeral;
    return CryptoResourceGuardFactory::Make(m_release_callback, resource_id);
}

// ===========================================================================
// Key extraction (not served by the daemon)
// ===========================================================================

score::Result<std::pair<CryptoResourceGuard, AlgorithmId>> CertManagementContextImpl::LoadCertificatePublicKey(
    const CryptoResourceId& /*cert*/)
{
    return score::Result<std::pair<CryptoResourceGuard, AlgorithmId>>{
        score::unexpect,
        MakeError(CryptoErrorCode::kUnsupportedOperation, "Certificate public-key extraction is unavailable")};
}

// ===========================================================================
// CRL management
// ===========================================================================

score::Result<std::monostate> CertManagementContextImpl::ImportCrl(score::cpp::span<const uint8_t> crl_data,
                                                                   FormatType format,
                                                                   const CryptoResourceId& issuer_cert)
{
    if (issuer_cert.type != ResourceType::kCertificate)
    {
        return score::Result<std::monostate>{
            score::unexpect, MakeError(CryptoErrorCode::kInvalidArgument, "ImportCrl requires a certificate")};
    }

    // Request: [0]=certificate_node_id (uint64), [1]=format (uint8), [2]=CRL bytes
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CRL_IMPORT};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id).with_in_val_uint64(issuer_cert.id).with_in_val_uint8(static_cast<std::uint8_t>(format));
    auto tspan_result = m_transcoder->Acquire(crl_data);
    if (!tspan_result.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, request_result.error()};
    }

    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

score::Result<std::monostate> CertManagementContextImpl::ImportCrlToSlot(score::cpp::span<const uint8_t> crl_data,
                                                                         FormatType format,
                                                                         const CryptoResourceId& cert_slot)
{
    if (!IsCertSlotId(cert_slot))
    {
        return score::Result<std::monostate>{
            score::unexpect,
            MakeError(CryptoErrorCode::kInvalidArgument, "ImportCrlToSlot requires a certificate slot")};
    }

    // Request: [0]=slot_node_id (uint64), [1]=format (uint8), [2]=CRL bytes
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CRL_IMPORT_TO_SLOT};
    proto::OperationRequestBuilder builder;
    builder.operation(op_id).with_in_val_uint64(cert_slot.id).with_in_val_uint8(static_cast<std::uint8_t>(format));
    auto tspan_result = m_transcoder->Acquire(crl_data);
    if (!tspan_result.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, tspan_result.error()};
    }
    TranscoderSpan tspan = std::move(tspan_result.value());
    m_transcoder->AppendInputBuffer(builder, tspan);

    auto request_result = MakeControlRequest(std::move(builder), m_context_id);
    if (!request_result.has_value())
    {
        return score::Result<std::monostate>{score::unexpect, request_result.error()};
    }

    auto resp = m_connection->SendRequest(request_result.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

score::Result<std::monostate> CertManagementContextImpl::DeleteCrl(const CryptoResourceId& cert_slot)
{
    if (!IsCertSlotId(cert_slot))
    {
        return score::Result<std::monostate>{
            score::unexpect, MakeError(CryptoErrorCode::kInvalidArgument, "DeleteCrl requires a certificate slot")};
    }

    // Request: [0]=slot_node_id (uint64)
    const proto::OperationIdentifier op_id{actors::OP_ACTOR_CERT_MANAGEMENT, cm_ops::CRL_DELETE};
    auto req = proto::ControlRequestBuilder()
                   .forDataNodeId(m_context_id)
                   .operation(op_id)
                   .with_in_val_uint64(cert_slot.id)
                   .build();
    if (!req.has_value())
    {
        return score::Result<std::monostate>{
            score::unexpect, MakeError(CryptoErrorCode::kOperationFailed, "Failed to build CRL_DELETE")};
    }
    auto resp = m_connection->SendRequest(req.value(), m_operation_timeout);
    auto validator = proto::ControlResponseValidator::FromResult(resp);
    validator.expectOperation(op_id).expectSuccess();
    if (!validator.isValid())
    {
        return score::Result<std::monostate>{score::unexpect,
                                             MakeError(GetResponseError(validator), validator.getError())};
    }
    return std::monostate{};
}

}  // namespace crypto

}  // namespace score
