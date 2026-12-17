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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/operations/mac/pkcs11_mac_context.hpp"
#include "score/crypto/types/common.hpp"  // OperationMode

#include <pkcs11.h>

#include <cstddef>
#include <cstdint>

namespace score::crypto::daemon::provider::pkcs11
{

class Pkcs11Module;

/// @brief Executor that maps MAC operation IDs to the C_Sign* or C_Verify* calls the CTX_CREATE ContextMode selects.
///
/// | Action       | Generate mode                           | Verify mode                        |
/// |--------------|-----------------------------------------|------------------------------------|
/// | MAC_INIT     | C_SignInit                              | C_VerifyInit                       |
/// | MAC_UPDATE   | C_SignUpdate                            | C_VerifyUpdate                     |
/// | MAC_FINALIZE | C_SignFinal, writes the tag             | rejected with kInvalidOperation    |
/// | MAC_VERIFY   | C_SignFinal, constant-time tag compare  | C_VerifyFinal, the token compares  |
/// | MAC_SS       | C_SignInit + C_Sign                     | C_VerifyInit + C_Verify            |
/// Generate mode needs CKA_SIGN on the key, and verify mode needs CKA_VERIFY.
/// A key the token refuses fails the first token call, in MAC_INIT or MAC_SS, with kAlgorithmInitializationFailed.
/// STREAM_INITIALIZED and STREAM_ACTIVE both hold a token operation, and MAC_SS runs only in IDLE.
class Pkcs11MacExecutor final
{
  public:
    /// @brief Construct executor with a reference to the initialised PKCS#11 module.
    explicit Pkcs11MacExecutor(const Pkcs11Module& module) noexcept;

    /// @brief Construct executor over an explicit function list, for tests that stub the token.
    explicit Pkcs11MacExecutor(CK_FUNCTION_LIST& function_list) noexcept;

    ~Pkcs11MacExecutor() = default;

    Pkcs11MacExecutor(const Pkcs11MacExecutor&) = delete;
    Pkcs11MacExecutor& operator=(const Pkcs11MacExecutor&) = delete;
    Pkcs11MacExecutor(Pkcs11MacExecutor&&) noexcept = default;
    Pkcs11MacExecutor& operator=(Pkcs11MacExecutor&&) noexcept = default;

    /// @brief Dispatch a MAC operation to the corresponding C_Sign* or C_Verify* call(s).
    ///
    /// @param ctx              Stable per-context parameters (session, mechanism, key, mac_size, mode).
    /// @param operationAction  MAC operation action (MAC_UPDATE, MAC_FINALIZE, etc.).
    /// @param request          Operation config with input/output parameters.
    /// @param currentState     Current streaming state of the handler.
    /// @param nextState        Output: the state the handler moves to.
    ///                         It is set on failure too, since a failed token call may end the operation.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Execute(
        Pkcs11MacExecutionContext& ctx,
        common::OperationAction operationAction,
        common::RequestParameters& request,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState) noexcept;

    /// @brief Abort any active sign or verify operation.
    ///
    /// For the sign path (kGenerate), calls C_SignFinal with a dummy buffer.
    /// For the verify path (kVerify), calls C_VerifyFinal with a dummy tag.
    /// @return Success when the session holds no operation afterwards, including when none was active.
    ///         Otherwise the mapped PKCS#11 error of a failure that may leave the operation open.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Abort(
        CK_SESSION_HANDLE session,
        score::crypto::OperationMode operation_mode) noexcept;

  private:
    /// @brief Validate a streaming action against the current state.
    [[nodiscard]] static Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ValidateStreamTransition(common::OperationAction action,
                             common::StreamOperationState currentState,
                             common::StreamOperationState& nextState) noexcept;

    // --- Per-action dispatch helpers (called from Execute) ---------------------

    /// @brief State after a token call failed in UPDATE, FINALIZE or VERIFY.
    /// @return IDLE when Abort() confirms no operation is left, otherwise @p currentState.
    [[nodiscard]] common::StreamOperationState EndFailedOperation(Pkcs11MacExecutionContext& ctx,
                                                                  common::StreamOperationState currentState) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleInit(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleUpdate(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleFinal(
        Pkcs11MacExecutionContext& ctx,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleVerify(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    /// @brief Call C_SignInit(session, mechanism, key_object).
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignInit(CK_SESSION_HANDLE session, CK_MECHANISM& mechanism, CK_OBJECT_HANDLE key_object) noexcept;

    /// @brief Call C_SignUpdate with @p data.
    ///        An empty chunk makes no token call.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> ExecuteSignUpdate(
        CK_SESSION_HANDLE session,
        score::cpp::span<const std::uint8_t> data) noexcept;

    /// @brief Call C_SignFinal, writing the tag to @p tag.
    /// @pre @p tag holds at least the MAC size.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> ExecuteSignFinal(
        CK_SESSION_HANDLE session,
        score::cpp::span<std::uint8_t> tag) noexcept;

    /// @brief Single-shot MAC with the single-part API: C_SignInit + C_Sign.
    ///        Data in request[0], which may be empty, and the tag output buffer in request[1].
    ///        A sign operation left open on the token is ended before C_SignInit.
    /// @return The tag length C_Sign reports, kInsufficientBufferSize for a buffer below @p mac_size, or the mapped
    ///         token error when C_Sign fails.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignSingleShot(CK_SESSION_HANDLE session,
                          CK_MECHANISM& mechanism,
                          CK_OBJECT_HANDLE key_object,
                          std::size_t mac_size,
                          common::RequestParameters& request) noexcept;

    /// @brief Generate-mode MAC_VERIFY: C_SignFinal ends the stream, then a constant-time compare checks the tag.
    /// @pre @p expected_tag holds exactly @p mac_size bytes.
    /// @return A bool verdict, or kAlgorithmExecutionFailed when C_SignFinal fails or returns a tag of another size.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignVerify(CK_SESSION_HANDLE session,
                      std::size_t mac_size,
                      score::cpp::span<const std::uint8_t> expected_tag) noexcept;

    /// @brief Call C_VerifyInit for a verify-mode MAC_INIT or MAC_SS.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifyInit(CK_SESSION_HANDLE session, CK_MECHANISM& mechanism, CK_OBJECT_HANDLE key_object) noexcept;

    /// @brief Call C_VerifyUpdate with @p data.
    ///        An empty chunk makes no token call.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> ExecuteVerifyUpdate(
        CK_SESSION_HANDLE session,
        score::cpp::span<const std::uint8_t> data) noexcept;

    /// @brief Verify-mode MAC_VERIFY: C_VerifyFinal ends the stream and the token compares the tag.
    /// @pre ExecuteVerifyInit started the operation on @p session.
    /// @return A bool verdict, or kAlgorithmExecutionFailed when C_VerifyFinal fails other than by a mismatch.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifyFinal(CK_SESSION_HANDLE session, const uint8_t* expected_tag, std::size_t tag_len) noexcept;

    /// @brief Single-shot verify with the single-part API: C_VerifyInit + C_Verify.
    ///        Data in request[0], which may be empty, and the expected tag in request[1].
    ///        A verify operation left open on the token is ended before C_VerifyInit.
    /// @return A bool verdict, kInvalidArgument for a tag of another size than @p mac_size, or the mapped token error
    ///         when C_Verify fails for a reason other than a mismatch.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifySingleShot(CK_SESSION_HANDLE session,
                            CK_MECHANISM& mechanism,
                            CK_OBJECT_HANDLE key_object,
                            std::size_t mac_size,
                            common::RequestParameters& request) noexcept;

    CK_FUNCTION_LIST* m_functionList;
};

}  // namespace score::crypto::daemon::provider::pkcs11

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP
