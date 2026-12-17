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

#include "score/crypto/src/daemon/provider/score_provider/operations/mac/score_mac_handler.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/mac/mac_executor.hpp"

namespace score::crypto::daemon::provider::score_provider::operations::mac
{

using common::DaemonErrorCode;
using common::ResponseParameters;
using common::StreamOperationState;

ScoreMacHandler::ScoreMacHandler(std::unique_ptr<MacExecutor> executor, const AlgorithmDescriptor& algorithm)
    : m_algorithm{algorithm}, m_state{StreamOperationState::IDLE}, m_executor{std::move(executor)}
{
}

Expected<ResponseParameters, DaemonErrorCode> ScoreMacHandler::Execute(const common::OperationIdentifier& operationId,
                                                                       common::RequestParameters& request)
{
    return m_executor->Execute(*this, operationId, request);
}

void ScoreMacHandler::ExtractOperationMode(
    const score::crypto::daemon::common::InitializationParams& init_params) noexcept
{
    const auto mode = common::ExtractContextMode(init_params.context_creation_params);
    if (!mode.has_value())
    {
        return;
    }
    const auto operation_mode = common::ToOperationMode(mode.value());
    if (operation_mode.has_value())
    {
        m_operation_mode = operation_mode.value();
    }
}

Expected<std::monostate, DaemonErrorCode> ScoreMacHandler::InitializeContext(
    const score::crypto::daemon::common::InitializationParams& init_params)
{
    ExtractOperationMode(init_params);
    m_state = StreamOperationState::IDLE;
    return std::monostate{};
}

Expected<std::monostate, DaemonErrorCode> ScoreMacHandler::Reset()
{
    m_state = StreamOperationState::IDLE;
    return std::monostate{};
}

// ---------------------------------------------------------------------------
// Default typed operations — return unsupported unless overridden
// ---------------------------------------------------------------------------

std::size_t ScoreMacHandler::GetMacSize() const noexcept
{
    return 0U;
}

Expected<std::monostate, DaemonErrorCode> ScoreMacHandler::InitMac(
    std::optional<score::cpp::span<const std::uint8_t>> /*iv*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::monostate, DaemonErrorCode> ScoreMacHandler::UpdateMac(score::cpp::span<const std::uint8_t> /*data*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::size_t, DaemonErrorCode> ScoreMacHandler::FinalizeMac(score::cpp::span<std::uint8_t> /*tag*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<bool, DaemonErrorCode> ScoreMacHandler::VerifyMac(score::cpp::span<const std::uint8_t> /*expected_tag*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<std::size_t, DaemonErrorCode> ScoreMacHandler::SingleShotMac(score::cpp::span<const std::uint8_t> /*data*/,
                                                                      score::cpp::span<std::uint8_t> /*tag*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

Expected<bool, DaemonErrorCode> ScoreMacHandler::SingleShotVerifyMac(
    score::cpp::span<const std::uint8_t> /*data*/,
    score::cpp::span<const std::uint8_t> /*expected_tag*/)
{
    return make_unexpected(DaemonErrorCode::kUnsupportedOperation);
}

}  // namespace score::crypto::daemon::provider::score_provider::operations::mac
