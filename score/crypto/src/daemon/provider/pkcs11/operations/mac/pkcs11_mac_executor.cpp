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

#include "score/crypto/src/daemon/provider/pkcs11/operations/mac/pkcs11_mac_executor.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/mac_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/src/handler_utils.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/pkcs11_module.hpp"
#include "score/crypto/types/common.hpp"

#include "score/crypto/src/daemon/common/daemon_error.hpp"

#include <vector>

namespace score::crypto::daemon::provider::pkcs11
{

using common::RequestParameters;
using common::ResponseParameters;
using common::StreamOperationState;
using score::crypto::daemon::common::DaemonErrorCode;
using ::score::crypto::daemon::provider::handler::handler_utils::CheckAndGetSpan;
using ::score::crypto::daemon::provider::handler::handler_utils::ValidateParameterCount;

namespace
{

/// @brief @p data as the non-const CK_BYTE_PTR that PKCS#11 takes for input it does not modify.
CK_BYTE_PTR ToCkBytePtr(const std::uint8_t* data) noexcept
{
    // MISRA C++:2023 Rule 8.2.3 deviation — PKCS#11 declares pData and pSignature non-const for read-only input.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    return const_cast<CK_BYTE_PTR>(static_cast<const CK_BYTE*>(static_cast<const void*>(data)));
}

/// @brief The pData pointer for a single-part PKCS#11 call over @p data.
/// @return The address of @p empty_input when @p data is empty, since a token may refuse a null pData even with
///         length 0.
CK_BYTE_PTR InputPointer(score::cpp::span<const std::uint8_t> data, CK_BYTE& empty_input) noexcept
{
    return data.empty() ? &empty_input : ToCkBytePtr(data.data());
}

/// @brief The MAC_VERIFY response for the result of C_Verify or C_VerifyFinal.
/// @return A bool verdict for CKR_OK or CKR_SIGNATURE_INVALID, kAlgorithmExecutionFailed for any other result.
Expected<ResponseParameters, DaemonErrorCode> VerdictResponse(CK_RV rv)
{
    if ((rv != CKR_OK) && (rv != CKR_SIGNATURE_INVALID))
    {
        return make_unexpected(DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    ResponseParameters response;
    response.push_back(rv == CKR_OK);
    return response;
}

}  // namespace

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

Pkcs11MacExecutor::Pkcs11MacExecutor(const Pkcs11Module& module) noexcept : m_functionList{module.GetFunctionList()} {}

Pkcs11MacExecutor::Pkcs11MacExecutor(CK_FUNCTION_LIST& function_list) noexcept : m_functionList{&function_list} {}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::Execute(
    Pkcs11MacExecutionContext& ctx,
    common::OperationAction operationAction,
    RequestParameters& request,
    StreamOperationState currentState,
    StreamOperationState& nextState) noexcept
{
    namespace ops = handler::mac_handler_operations;
    const bool use_verify = (ctx.operation_mode == score::crypto::OperationMode::kVerify);
    nextState = currentState;

    if (operationAction == ops::MAC_SS)
    {
        if (currentState != StreamOperationState::IDLE)
        {
            return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kOperationInProgress);
        }
        return use_verify ? ExecuteVerifySingleShot(ctx.session, ctx.mechanism, ctx.key_object, ctx.mac_size, request)
                          : ExecuteSignSingleShot(ctx.session, ctx.mechanism, ctx.key_object, ctx.mac_size, request);
    }
    if (operationAction == ops::MAC_INIT)
    {
        return HandleInit(ctx, use_verify, currentState, nextState);
    }
    if (operationAction == ops::MAC_UPDATE)
    {
        return HandleUpdate(ctx, use_verify, currentState, nextState, request);
    }
    if (operationAction == ops::MAC_FINALIZE)
    {
        return HandleFinal(ctx, currentState, nextState, request);
    }
    if (operationAction == ops::MAC_VERIFY)
    {
        return HandleVerify(ctx, use_verify, currentState, nextState, request);
    }

    return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInvalidOperation);
}

// ---------------------------------------------------------------------------
// Per-action helpers
// ---------------------------------------------------------------------------

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::HandleInit(
    Pkcs11MacExecutionContext& ctx,
    bool use_verify,
    StreamOperationState currentState,
    StreamOperationState& nextState) noexcept
{
    if (currentState != StreamOperationState::IDLE)
    {
        const auto ended = Abort(ctx.session, ctx.operation_mode);
        if (!ended.has_value())
        {
            return make_unexpected(ended.error());
        }
    }
    auto init_res = use_verify ? ExecuteVerifyInit(ctx.session, ctx.mechanism, ctx.key_object)
                               : ExecuteSignInit(ctx.session, ctx.mechanism, ctx.key_object);
    if (!init_res.has_value())
    {
        nextState = StreamOperationState::IDLE;
        return make_unexpected(init_res.error());
    }
    nextState = StreamOperationState::STREAM_INITIALIZED;
    return ResponseParameters{};
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::HandleUpdate(
    Pkcs11MacExecutionContext& ctx,
    bool use_verify,
    StreamOperationState currentState,
    StreamOperationState& nextState,
    RequestParameters& request) noexcept
{
    StreamOperationState streamState{currentState};
    const auto validation =
        ValidateStreamTransition(handler::mac_handler_operations::MAC_UPDATE, currentState, streamState);
    if (!validation.has_value())
    {
        return make_unexpected(validation.error());
    }
    const auto countResult = ValidateParameterCount(request, 1U);
    if (!countResult.has_value())
    {
        return make_unexpected(countResult.error());
    }
    const auto inputSpan = CheckAndGetSpan<const uint8_t>(request[0], true);
    if (!inputSpan.has_value())
    {
        return make_unexpected(inputSpan.error());
    }

    auto result = use_verify ? ExecuteVerifyUpdate(ctx.session, inputSpan.value())
                             : ExecuteSignUpdate(ctx.session, inputSpan.value());
    if (!result.has_value())
    {
        nextState = EndFailedOperation(ctx, currentState);
        return make_unexpected(result.error());
    }
    nextState = streamState;
    return ResponseParameters{};
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::HandleFinal(
    Pkcs11MacExecutionContext& ctx,
    StreamOperationState currentState,
    StreamOperationState& nextState,
    RequestParameters& request) noexcept
{
    // A verify-mode context holds a C_Verify* operation, which cannot produce a tag.
    if (ctx.operation_mode == score::crypto::OperationMode::kVerify)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInvalidOperation);
    }
    StreamOperationState streamState{currentState};
    const auto validation =
        ValidateStreamTransition(handler::mac_handler_operations::MAC_FINALIZE, currentState, streamState);
    if (!validation.has_value())
    {
        return make_unexpected(validation.error());
    }
    // request[0] = tag output buffer. Message data arrives only through MAC_UPDATE.
    const auto countResult = ValidateParameterCount(request, 1U);
    if (!countResult.has_value())
    {
        return make_unexpected(countResult.error());
    }
    const auto outputSpan = CheckAndGetSpan<uint8_t>(request[0]);
    if (!outputSpan.has_value())
    {
        return make_unexpected(outputSpan.error());
    }
    if (outputSpan.value().size() < ctx.mac_size)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInsufficientBufferSize);
    }

    auto result = ExecuteSignFinal(ctx.session, outputSpan.value());
    nextState = result.has_value() ? streamState : EndFailedOperation(ctx, currentState);
    return result;
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::HandleVerify(
    Pkcs11MacExecutionContext& ctx,
    bool use_verify,
    StreamOperationState currentState,
    StreamOperationState& nextState,
    RequestParameters& request) noexcept
{
    if (currentState == StreamOperationState::IDLE)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kStreamNotInitialized);
    }
    const auto countResult = ValidateParameterCount(request, 1U);
    if (!countResult.has_value())
    {
        return make_unexpected(countResult.error());
    }
    const auto tagSpan = CheckAndGetSpan<const uint8_t>(request[0]);
    if (!tagSpan.has_value())
    {
        return make_unexpected(tagSpan.error());
    }
    if (tagSpan.value().size() != ctx.mac_size)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInvalidArgument);
    }

    // C_Verify* compares the tag inside the token.
    // C_Sign* computes the tag, and the executor compares it in constant time.
    auto result = use_verify ? ExecuteVerifyFinal(ctx.session, tagSpan.value().data(), tagSpan.value().size())
                             : ExecuteSignVerify(ctx.session, ctx.mac_size, tagSpan.value());
    nextState = result.has_value() ? StreamOperationState::IDLE : EndFailedOperation(ctx, currentState);
    return result;
}

StreamOperationState Pkcs11MacExecutor::EndFailedOperation(Pkcs11MacExecutionContext& ctx,
                                                           StreamOperationState currentState) noexcept
{
    return Abort(ctx.session, ctx.operation_mode).has_value() ? StreamOperationState::IDLE : currentState;
}

// ---------------------------------------------------------------------------
// Abort
// ---------------------------------------------------------------------------

Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::Abort(
    CK_SESSION_HANDLE session,
    score::crypto::OperationMode operation_mode) noexcept
{
    if (m_functionList == nullptr)
    {
        return std::monostate{};
    }

    if (operation_mode == score::crypto::OperationMode::kVerify)
    {
        // C_VerifyFinal with a dummy tag ends the operation whether or not the tag matches.
        constexpr CK_ULONG kDummyTagLen{64U};
        CK_BYTE dummy_tag[kDummyTagLen]{};
        const CK_RV rv = m_functionList->C_VerifyFinal(session, dummy_tag, kDummyTagLen);
        if ((rv == CKR_OK) || (rv == CKR_SIGNATURE_INVALID) || (rv == CKR_SIGNATURE_LEN_RANGE) ||
            (rv == CKR_OPERATION_NOT_INITIALIZED))
        {
            return std::monostate{};
        }
        return make_unexpected(Pkcs11Module::MapErrorReturn(rv));
    }

    // C_SignFinal into a buffer large enough for any HMAC tag ends the operation.
    // The tag is discarded.
    constexpr CK_ULONG kMaxHmacOutputBytes{64U};
    CK_BYTE output[kMaxHmacOutputBytes]{};
    CK_ULONG sig_len{kMaxHmacOutputBytes};
    const CK_RV rv = m_functionList->C_SignFinal(session, output, &sig_len);
    if ((rv == CKR_OK) || (rv == CKR_OPERATION_NOT_INITIALIZED))
    {
        return std::monostate{};
    }
    return make_unexpected(Pkcs11Module::MapErrorReturn(rv));
}

// ---------------------------------------------------------------------------
// State-machine helper
// ---------------------------------------------------------------------------

// static
Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ValidateStreamTransition(
    common::OperationAction action,
    StreamOperationState currentState,
    StreamOperationState& nextState) noexcept
{
    // MAC_INIT is handled by HandleInit() and never reaches this validation.
    const auto op = handler::mac_handler_operations::ToStreamOperation(action);
    if (!op.has_value())
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInvalidOperation);
    }
    // Finalize may follow Init directly: the empty message has a MAC.
    const auto result = handler::handler_utils::ValidateStreamOperationSequence(
        currentState, op.value(), true, score::crypto::daemon::common::DaemonErrorCode::kInvalidStreamOperation);
    if (!result.has_value())
    {
        return make_unexpected(result.error());
    }
    nextState = result.value();
    return std::monostate{};
}

// ---------------------------------------------------------------------------
// PKCS#11 C API wrappers
// ---------------------------------------------------------------------------

Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteSignInit(
    CK_SESSION_HANDLE session,
    CK_MECHANISM& mechanism,
    CK_OBJECT_HANDLE key_object) noexcept
{
    const CK_RV rv = m_functionList->C_SignInit(session, &mechanism, key_object);
    if (rv != CKR_OK)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmInitializationFailed);
    }
    return std::monostate{};
}

Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteSignUpdate(
    CK_SESSION_HANDLE session,
    score::cpp::span<const std::uint8_t> data) noexcept
{
    // An empty chunk adds nothing to the MAC; skipping it spares the token a null pPart.
    if (data.empty())
    {
        return std::monostate{};
    }

    // MISRA C++:2023 Rule 8.2.3 deviation — C_SignUpdate requires non-const pPart;
    // PKCS#11 spec guarantees it will not modify the data.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    CK_BYTE_PTR p = const_cast<CK_BYTE_PTR>(static_cast<const CK_BYTE*>(static_cast<const void*>(data.data())));
    const CK_RV rv = m_functionList->C_SignUpdate(session, p, static_cast<CK_ULONG>(data.size()));
    if (rv != CKR_OK)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteSignFinal(
    CK_SESSION_HANDLE session,
    score::cpp::span<std::uint8_t> tag) noexcept
{
    CK_ULONG sig_len = static_cast<CK_ULONG>(tag.size());
    const CK_RV rv = m_functionList->C_SignFinal(session, static_cast<CK_BYTE_PTR>(tag.data()), &sig_len);
    if (rv != CKR_OK)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(sig_len));
    return response;
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteSignSingleShot(
    CK_SESSION_HANDLE session,
    CK_MECHANISM& mechanism,
    CK_OBJECT_HANDLE key_object,
    std::size_t mac_size,
    RequestParameters& request) noexcept
{
    const auto countResult = ValidateParameterCount(request, 2U);
    if (!countResult.has_value())
    {
        return make_unexpected(countResult.error());
    }

    // The MAC of an empty message is defined, so empty input is valid.
    const auto inputSpan = CheckAndGetSpan<const uint8_t>(request[0], true);
    if (!inputSpan.has_value())
    {
        return make_unexpected(inputSpan.error());
    }

    const auto outputSpan = CheckAndGetSpan<uint8_t>(request[1]);
    if (!outputSpan.has_value())
    {
        return make_unexpected(outputSpan.error());
    }

    if (outputSpan.value().size() < mac_size)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInsufficientBufferSize);
    }

    // The handler is IDLE here, so an operation still open on the token is a leftover that would block C_SignInit.
    const auto leftover = Abort(session, score::crypto::OperationMode::kGenerate);
    if (!leftover.has_value())
    {
        return make_unexpected(leftover.error());
    }
    auto init_res = ExecuteSignInit(session, mechanism, key_object);
    if (!init_res.has_value())
    {
        return make_unexpected(init_res.error());
    }

    CK_BYTE emptyInput{0U};
    CK_ULONG sig_len = static_cast<CK_ULONG>(outputSpan.value().size());
    const CK_RV rv = m_functionList->C_Sign(session,
                                            InputPointer(inputSpan.value(), emptyInput),
                                            static_cast<CK_ULONG>(inputSpan.value().size()),
                                            static_cast<CK_BYTE_PTR>(outputSpan.value().data()),
                                            &sig_len);
    if (rv != CKR_OK)
    {
        // C_Sign keeps the operation after CKR_BUFFER_TOO_SMALL, and a single-shot leaves none behind.
        const auto cleanup = Abort(session, score::crypto::OperationMode::kGenerate);
        if (!cleanup.has_value())
        {
            return make_unexpected(cleanup.error());
        }
        return make_unexpected(Pkcs11Module::MapErrorReturn(rv));
    }

    ResponseParameters response;
    response.push_back(static_cast<std::uint64_t>(sig_len));
    return response;
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteSignVerify(
    CK_SESSION_HANDLE session,
    std::size_t mac_size,
    score::cpp::span<const std::uint8_t> expected_tag) noexcept
{
    std::vector<uint8_t> computed(mac_size, 0U);
    CK_ULONG sig_len = static_cast<CK_ULONG>(mac_size);
    const CK_RV rv = m_functionList->C_SignFinal(session, computed.data(), &sig_len);
    if ((rv != CKR_OK) || (static_cast<std::size_t>(sig_len) != mac_size))
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }

    // Constant-time comparison.
    uint8_t diff{0U};
    for (std::size_t i = 0U; i < mac_size; ++i)
    {
        diff |= computed[i] ^ expected_tag[i];
    }
    ResponseParameters response;
    response.push_back(diff == 0U);
    return response;
}

Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteVerifyInit(
    CK_SESSION_HANDLE session,
    CK_MECHANISM& mechanism,
    CK_OBJECT_HANDLE key_object) noexcept
{
    const CK_RV rv = m_functionList->C_VerifyInit(session, &mechanism, key_object);
    if (rv != CKR_OK)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmInitializationFailed);
    }
    return std::monostate{};
}

Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteVerifyUpdate(
    CK_SESSION_HANDLE session,
    score::cpp::span<const std::uint8_t> data) noexcept
{
    // An empty chunk adds nothing to the MAC; skipping it spares the token a null pPart.
    if (data.empty())
    {
        return std::monostate{};
    }

    // MISRA C++:2023 Rule 8.2.3 deviation — C_VerifyUpdate requires non-const pPart;
    // PKCS#11 spec guarantees it will not modify the data.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    CK_BYTE_PTR p = const_cast<CK_BYTE_PTR>(static_cast<const CK_BYTE*>(static_cast<const void*>(data.data())));
    const CK_RV rv = m_functionList->C_VerifyUpdate(session, p, static_cast<CK_ULONG>(data.size()));
    if (rv != CKR_OK)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kAlgorithmExecutionFailed);
    }
    return std::monostate{};
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteVerifyFinal(
    CK_SESSION_HANDLE session,
    const uint8_t* expected_tag,
    std::size_t tag_len) noexcept
{
    // The token compares the tags, so the computed tag never leaves it.
    return VerdictResponse(
        m_functionList->C_VerifyFinal(session, ToCkBytePtr(expected_tag), static_cast<CK_ULONG>(tag_len)));
}

Expected<ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Pkcs11MacExecutor::ExecuteVerifySingleShot(
    CK_SESSION_HANDLE session,
    CK_MECHANISM& mechanism,
    CK_OBJECT_HANDLE key_object,
    std::size_t mac_size,
    RequestParameters& request) noexcept
{
    // The token compares the tags, so the daemon never computes a tag.
    const auto countResult = ValidateParameterCount(request, 2U);
    if (!countResult.has_value())
    {
        return make_unexpected(countResult.error());
    }

    // The MAC of an empty message is defined, so empty input is valid.
    const auto inputSpan = CheckAndGetSpan<const uint8_t>(request[0], true);
    if (!inputSpan.has_value())
    {
        return make_unexpected(inputSpan.error());
    }

    const auto tagSpan = CheckAndGetSpan<const uint8_t>(request[1]);
    if (!tagSpan.has_value())
    {
        return make_unexpected(tagSpan.error());
    }

    if (tagSpan.value().size() != mac_size)
    {
        return make_unexpected(score::crypto::daemon::common::DaemonErrorCode::kInvalidArgument);
    }

    // The handler is IDLE here, so an operation still open on the token is a leftover that would block C_VerifyInit.
    const auto leftover = Abort(session, score::crypto::OperationMode::kVerify);
    if (!leftover.has_value())
    {
        return make_unexpected(leftover.error());
    }
    auto init_res = ExecuteVerifyInit(session, mechanism, key_object);
    if (!init_res.has_value())
    {
        return make_unexpected(init_res.error());
    }

    CK_BYTE emptyInput{0U};
    // C_Verify ends the operation whatever it returns.
    const CK_RV rv = m_functionList->C_Verify(session,
                                              InputPointer(inputSpan.value(), emptyInput),
                                              static_cast<CK_ULONG>(inputSpan.value().size()),
                                              ToCkBytePtr(tagSpan.value().data()),
                                              static_cast<CK_ULONG>(tagSpan.value().size()));
    if ((rv != CKR_OK) && (rv != CKR_SIGNATURE_INVALID))
    {
        return make_unexpected(Pkcs11Module::MapErrorReturn(rv));
    }
    return VerdictResponse(rv);
}

}  // namespace score::crypto::daemon::provider::pkcs11
