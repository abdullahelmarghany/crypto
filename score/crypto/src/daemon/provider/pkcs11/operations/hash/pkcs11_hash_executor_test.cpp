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

#include "score/crypto/src/daemon/provider/pkcs11/operations/hash/pkcs11_hash_executor.hpp"

#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/hash_handler_operations.hpp"
#include "score/crypto/tests/pkcs11/pkcs11_digest_stub.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

namespace common = score::crypto::daemon::common;
namespace pkcs11 = score::crypto::daemon::provider::pkcs11;
namespace ops = score::crypto::daemon::provider::handler::hash_handler_operations;

namespace
{

using namespace score::crypto::tests::pkcs11;

pkcs11::Pkcs11HashExecutor MakeStubbedHashExecutor(CK_FUNCTION_LIST& functionList)
{
    functionList.C_DigestInit = &DigestInitStub;
    functionList.C_Digest = &DigestStub;
    functionList.C_DigestFinal = &DigestFinalStub;
    functionList.C_DigestUpdate = &DigestUpdateStub;
    return pkcs11::Pkcs11HashExecutor{functionList};
}

pkcs11::Pkcs11HashExecutionContext MakeHashExecutionContext()
{
    pkcs11::Pkcs11HashExecutionContext context{};
    context.session = 1U;
    context.mechanism.mechanism = CKM_SHA256;
    context.digest_size = 32U;
    return context;
}

TEST(Pkcs11HashExecutorErrorTest, AbortNormalizesNoActiveOperationAndPropagatesProviderFailure)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);

    ConfigureDigestFinalStub({CKR_OPERATION_NOT_INITIALIZED});
    EXPECT_TRUE(executor.Abort(1U).has_value());

    ConfigureDigestFinalStub({CKR_DEVICE_ERROR});
    const auto failedAbort = executor.Abort(1U);
    ASSERT_FALSE(failedAbort.has_value());
    EXPECT_EQ(failedAbort.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
}

TEST(Pkcs11HashExecutorErrorTest, InitializationFailureKeepsStreamIdle)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    common::RequestParameters request{};
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestStub(CKR_DEVICE_ERROR);
    const auto result =
        executor.Execute(context, ops::HASH_INIT, request, common::StreamOperationState::IDLE, nextState);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestStubState().init_call_count, 1U);
}

TEST(Pkcs11HashExecutorErrorTest, ReinitializationAbortsThePreviousStream)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    common::RequestParameters request{};
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestStub(CKR_OK);
    ConfigureDigestFinalStub({CKR_OK});
    const auto restarted =
        executor.Execute(context, ops::HASH_INIT, request, common::StreamOperationState::STREAM_ACTIVE, nextState);

    EXPECT_TRUE(restarted.has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_INITIALIZED);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 1U);
    EXPECT_EQ(GetDigestStubState().init_call_count, 1U);

    ConfigureDigestStub(CKR_OK);
    ConfigureDigestFinalStub({CKR_DEVICE_ERROR});
    const auto cleanupFailure =
        executor.Execute(context, ops::HASH_INIT, request, common::StreamOperationState::STREAM_ACTIVE, nextState);

    ASSERT_FALSE(cleanupFailure.has_value());
    EXPECT_EQ(cleanupFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestStubState().init_call_count, 0U);
}

TEST(Pkcs11HashExecutorErrorTest, SingleShotFailureRestoresIdleTokenState)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    const std::array<std::uint8_t, 1U> input{0x42U};
    std::array<std::uint8_t, 32U> output{};
    common::RequestParameters request{
        score::cpp::span<const std::uint8_t>{input.data(), input.size()},
        score::cpp::span<std::uint8_t>{output.data(), output.size()},
    };
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestStub(CKR_OK, CKR_BUFFER_TOO_SMALL);
    ConfigureDigestFinalStub({CKR_OPERATION_NOT_INITIALIZED, CKR_OK});
    const auto recoveredFailure =
        executor.Execute(context, ops::HASH_SS, request, common::StreamOperationState::IDLE, nextState);

    ASSERT_FALSE(recoveredFailure.has_value());
    EXPECT_EQ(recoveredFailure.error(), common::DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestStubState().init_call_count, 1U);
    EXPECT_EQ(GetDigestStubState().digest_call_count, 1U);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 2U);

    ConfigureDigestStub(CKR_OK, CKR_BUFFER_TOO_SMALL);
    ConfigureDigestFinalStub({CKR_OPERATION_NOT_INITIALIZED, CKR_DEVICE_ERROR});
    const auto cleanupFailure =
        executor.Execute(context, ops::HASH_SS, request, common::StreamOperationState::IDLE, nextState);

    ASSERT_FALSE(cleanupFailure.has_value());
    EXPECT_EQ(cleanupFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 2U);
}

TEST(Pkcs11HashExecutorErrorTest, SingleShotIsRejectedWhileAStreamIsOpen)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    const std::array<std::uint8_t, 1U> input{0x42U};
    std::array<std::uint8_t, 32U> output{};
    common::RequestParameters request{
        score::cpp::span<const std::uint8_t>{input.data(), input.size()},
        score::cpp::span<std::uint8_t>{output.data(), output.size()},
    };

    for (const auto openState :
         {common::StreamOperationState::STREAM_INITIALIZED, common::StreamOperationState::STREAM_ACTIVE})
    {
        auto nextState = openState;
        ConfigureDigestStub(CKR_OK, CKR_OK);
        ConfigureDigestFinalStub({});
        const auto result = executor.Execute(context, ops::HASH_SS, request, openState, nextState);

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), common::DaemonErrorCode::kOperationInProgress);
        EXPECT_EQ(nextState, openState);
        EXPECT_EQ(GetDigestFinalStubState().call_count, 0U) << "The open digest must survive the rejection";
        EXPECT_EQ(GetDigestStubState().init_call_count, 0U);
        EXPECT_EQ(GetDigestStubState().digest_call_count, 0U);
    }
}

TEST(Pkcs11HashExecutorErrorTest, ResetOnlyTransitionsToIdleAfterSuccessfulCleanup)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    common::RequestParameters request{};
    auto nextState = common::StreamOperationState::STREAM_ACTIVE;

    ConfigureDigestFinalStub({CKR_DEVICE_ERROR});
    const auto failedReset =
        executor.Execute(context, ops::HASH_RESET, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(failedReset.has_value());
    EXPECT_EQ(failedReset.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);

    ConfigureDigestFinalStub({CKR_OK});
    const auto successfulReset =
        executor.Execute(context, ops::HASH_RESET, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    EXPECT_TRUE(successfulReset.has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
}

TEST(Pkcs11HashExecutorErrorTest, FinalizePreservesOnlyRetryableOperationState)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    std::vector<std::uint8_t> output(32U, 0U);
    common::RequestParameters request{score::cpp::span<std::uint8_t>{output.data(), output.size()}};
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestFinalStub({CKR_BUFFER_TOO_SMALL});
    const auto retryableFailure =
        executor.Execute(context, ops::HASH_FINALIZE, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(retryableFailure.has_value());
    EXPECT_EQ(retryableFailure.error(), common::DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 1U);

    ConfigureDigestFinalStub({CKR_DEVICE_ERROR, CKR_OK});
    const auto recoveredFailure =
        executor.Execute(context, ops::HASH_FINALIZE, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(recoveredFailure.has_value());
    EXPECT_EQ(recoveredFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 2U);

    ConfigureDigestFinalStub({CKR_ARGUMENTS_BAD, CKR_OK});
    const auto providerArgumentFailure =
        executor.Execute(context, ops::HASH_FINALIZE, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(providerArgumentFailure.has_value());
    EXPECT_EQ(providerArgumentFailure.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 2U);

    ConfigureDigestFinalStub({CKR_DEVICE_ERROR, CKR_DEVICE_ERROR});
    const auto unrecoveredFailure =
        executor.Execute(context, ops::HASH_FINALIZE, request, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(unrecoveredFailure.has_value());
    EXPECT_EQ(unrecoveredFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 2U);
}

TEST(Pkcs11HashExecutorErrorTest, UpdatePreservesValidationFailuresAndCleansUpProviderFailures)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestUpdateStub(CKR_OK);
    ConfigureDigestFinalStub({CKR_OK});
    common::RequestParameters invalidRequest{std::uint64_t{1U}};
    const auto validationFailure = executor.Execute(
        context, ops::HASH_UPDATE, invalidRequest, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(validationFailure.has_value());
    EXPECT_EQ(validationFailure.error(), common::DaemonErrorCode::kInvalidDataType);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestUpdateStubState().call_count, 0U);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 0U);

    ConfigureDigestUpdateStub(CKR_DEVICE_ERROR);
    ConfigureDigestFinalStub({CKR_OK});
    const std::vector<std::uint8_t> input{0x01U};
    common::RequestParameters validRequest{score::cpp::span<const std::uint8_t>{input.data(), input.size()}};
    const auto providerFailure = executor.Execute(
        context, ops::HASH_UPDATE, validRequest, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(providerFailure.has_value());
    EXPECT_EQ(providerFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestUpdateStubState().call_count, 1U);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 1U);

    ConfigureDigestUpdateStub(CKR_ARGUMENTS_BAD);
    ConfigureDigestFinalStub({CKR_OK});
    const auto providerArgumentFailure = executor.Execute(
        context, ops::HASH_UPDATE, validRequest, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(providerArgumentFailure.has_value());
    EXPECT_EQ(providerArgumentFailure.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(GetDigestUpdateStubState().call_count, 1U);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 1U);
}

TEST(Pkcs11HashExecutorErrorTest, RejectsUnexpectedHashParametersBeforeCallingToken)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedHashExecutor(functionList);
    auto context = MakeHashExecutionContext();
    auto nextState = common::StreamOperationState::IDLE;

    ConfigureDigestStub(CKR_OK);
    common::RequestParameters invalidInit{std::uint64_t{1U}};
    const auto initResult =
        executor.Execute(context, ops::HASH_INIT, invalidInit, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(initResult.has_value());
    EXPECT_EQ(initResult.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(GetDigestStubState().init_call_count, 0U);

    const std::array<std::uint8_t, 1U> input{0x42U};
    std::array<std::uint8_t, 32U> output{};
    common::RequestParameters invalidSingleShot{
        score::cpp::span<const std::uint8_t>{input.data(), input.size()},
        score::cpp::span<std::uint8_t>{output.data(), output.size()},
        std::uint64_t{1U},
    };
    const auto singleShotResult =
        executor.Execute(context, ops::HASH_SS, invalidSingleShot, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(singleShotResult.has_value());
    EXPECT_EQ(singleShotResult.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(GetDigestStubState().init_call_count, 0U);

    common::RequestParameters invalidReset{std::uint64_t{1U}};
    ConfigureDigestFinalStub({CKR_OK});
    const auto resetResult = executor.Execute(
        context, ops::HASH_RESET, invalidReset, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(resetResult.has_value());
    EXPECT_EQ(resetResult.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 0U);

    common::RequestParameters invalidFinalize{
        score::cpp::span<std::uint8_t>{output.data(), output.size()},
        std::uint64_t{1U},
    };
    ConfigureDigestFinalStub({CKR_OK});
    const auto finalizeResult = executor.Execute(
        context, ops::HASH_FINALIZE, invalidFinalize, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(finalizeResult.has_value());
    EXPECT_EQ(finalizeResult.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetDigestFinalStubState().call_count, 0U);
}

}  // namespace
