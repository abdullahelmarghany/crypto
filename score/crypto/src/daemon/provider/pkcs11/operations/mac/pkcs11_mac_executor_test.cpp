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

#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/mac_handler_operations.hpp"
#include "score/crypto/types/common.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace common = score::crypto::daemon::common;
namespace pkcs11 = score::crypto::daemon::provider::pkcs11;
namespace mac_ops = score::crypto::daemon::provider::handler::mac_handler_operations;

namespace
{

struct MacStub
{
    std::size_t sign_init{0U};
    std::size_t sign_update{0U};
    std::size_t sign_final{0U};
    std::size_t verify_init{0U};
    std::size_t verify_update{0U};
    std::size_t verify_final{0U};
    std::size_t sign{0U};
    std::size_t verify{0U};
    CK_RV init_result{CKR_OK};
    CK_RV update_result{CKR_OK};
    /// Results for successive C_SignFinal or C_VerifyFinal calls, then CKR_OK once exhausted.
    std::vector<CK_RV> final_results{};
    /// Tag length C_SignFinal reports, where 0 keeps the caller's buffer length.
    CK_ULONG sign_final_length{0U};
    /// Tag length C_Sign reports, where 0 keeps the caller's buffer length.
    CK_ULONG sign_length{0U};
    /// Result of the single-part C_Sign or C_Verify call.
    CK_RV single_part_result{CKR_OK};
    /// Whether the last single-part call received a non-null pData.
    bool single_part_data_non_null{false};
    /// pData length of the last single-part call.
    CK_ULONG single_part_data_length{0U};

    CK_RV NextFinal()
    {
        if (final_results.empty())
        {
            return CKR_OK;
        }
        const CK_RV rv = final_results.front();
        final_results.erase(final_results.begin());
        return rv;
    }
};

MacStub& GetMacStub()
{
    static MacStub stub{};
    return stub;
}

CK_DEFINE_FUNCTION(CK_RV, SignInitStub)
(CK_SESSION_HANDLE /*session*/, CK_MECHANISM_PTR /*mechanism*/, CK_OBJECT_HANDLE /*key*/)
{
    ++GetMacStub().sign_init;
    return GetMacStub().init_result;
}

CK_DEFINE_FUNCTION(CK_RV, SignUpdateStub)
(CK_SESSION_HANDLE /*session*/, CK_BYTE_PTR /*data*/, CK_ULONG /*data_length*/)
{
    ++GetMacStub().sign_update;
    return GetMacStub().update_result;
}

CK_DEFINE_FUNCTION(CK_RV, SignFinalStub)
(CK_SESSION_HANDLE /*session*/, CK_BYTE_PTR /*signature*/, CK_ULONG_PTR signature_length)
{
    auto& stub = GetMacStub();
    ++stub.sign_final;
    if (stub.sign_final_length != 0U)
    {
        *signature_length = stub.sign_final_length;
    }
    return stub.NextFinal();
}

CK_DEFINE_FUNCTION(CK_RV, VerifyInitStub)
(CK_SESSION_HANDLE /*session*/, CK_MECHANISM_PTR /*mechanism*/, CK_OBJECT_HANDLE /*key*/)
{
    ++GetMacStub().verify_init;
    return GetMacStub().init_result;
}

CK_DEFINE_FUNCTION(CK_RV, VerifyUpdateStub)
(CK_SESSION_HANDLE /*session*/, CK_BYTE_PTR /*data*/, CK_ULONG /*data_length*/)
{
    ++GetMacStub().verify_update;
    return GetMacStub().update_result;
}

CK_DEFINE_FUNCTION(CK_RV, VerifyFinalStub)
(CK_SESSION_HANDLE /*session*/, CK_BYTE_PTR /*signature*/, CK_ULONG /*signature_length*/)
{
    ++GetMacStub().verify_final;
    return GetMacStub().NextFinal();
}

CK_DEFINE_FUNCTION(CK_RV, SignStub)
(CK_SESSION_HANDLE /*session*/,
 CK_BYTE_PTR data,
 CK_ULONG data_length,
 CK_BYTE_PTR /*signature*/,
 CK_ULONG_PTR signature_length)
{
    auto& stub = GetMacStub();
    ++stub.sign;
    if (stub.sign_length != 0U)
    {
        *signature_length = stub.sign_length;
    }
    stub.single_part_data_non_null = (data != nullptr);
    stub.single_part_data_length = data_length;
    return stub.single_part_result;
}

CK_DEFINE_FUNCTION(CK_RV, VerifyStub)
(CK_SESSION_HANDLE /*session*/,
 CK_BYTE_PTR data,
 CK_ULONG data_length,
 CK_BYTE_PTR /*signature*/,
 CK_ULONG /*signature_length*/)
{
    auto& stub = GetMacStub();
    ++stub.verify;
    stub.single_part_data_non_null = (data != nullptr);
    stub.single_part_data_length = data_length;
    return stub.single_part_result;
}

pkcs11::Pkcs11MacExecutor MakeStubbedMacExecutor(CK_FUNCTION_LIST& functionList)
{
    GetMacStub() = MacStub{};
    functionList.C_SignInit = &SignInitStub;
    functionList.C_SignUpdate = &SignUpdateStub;
    functionList.C_SignFinal = &SignFinalStub;
    functionList.C_VerifyInit = &VerifyInitStub;
    functionList.C_VerifyUpdate = &VerifyUpdateStub;
    functionList.C_VerifyFinal = &VerifyFinalStub;
    functionList.C_Sign = &SignStub;
    functionList.C_Verify = &VerifyStub;
    return pkcs11::Pkcs11MacExecutor{functionList};
}

pkcs11::Pkcs11MacExecutionContext MakeMacExecutionContext(const score::crypto::OperationMode mode)
{
    pkcs11::Pkcs11MacExecutionContext context{};
    context.session = 1U;
    context.mechanism.mechanism = CKM_SHA256_HMAC;
    context.key_object = 2U;
    context.mac_size = 32U;
    context.operation_mode = mode;
    return context;
}

TEST(Pkcs11MacExecutorTest, InitStartsTheTokenOperationAndReportsARefusedKey)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto& stub = GetMacStub();
    common::RequestParameters init{};
    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    auto nextState = common::StreamOperationState::IDLE;

    ASSERT_TRUE(executor.Execute(signContext, mac_ops::MAC_INIT, init, common::StreamOperationState::IDLE, nextState)
                    .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_INITIALIZED);
    EXPECT_EQ(stub.sign_init, 1U);
    EXPECT_EQ(stub.sign_final, 0U);

    // A second MAC_INIT ends the open operation before starting a new one.
    ASSERT_TRUE(
        executor
            .Execute(signContext, mac_ops::MAC_INIT, init, common::StreamOperationState::STREAM_INITIALIZED, nextState)
            .has_value());
    EXPECT_EQ(stub.sign_final, 1U);
    EXPECT_EQ(stub.sign_init, 2U);

    ASSERT_TRUE(executor.Execute(verifyContext, mac_ops::MAC_INIT, init, common::StreamOperationState::IDLE, nextState)
                    .has_value());
    EXPECT_EQ(stub.verify_init, 1U);

    stub.init_result = CKR_KEY_FUNCTION_NOT_PERMITTED;
    const auto refused =
        executor.Execute(signContext, mac_ops::MAC_INIT, init, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(refused.has_value());
    EXPECT_EQ(refused.error(), common::DaemonErrorCode::kAlgorithmInitializationFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.sign_final, 2U) << "The earlier operation is ended before the new C_SignInit";
    EXPECT_EQ(stub.sign_init, 3U);

    const auto refusedVerify =
        executor.Execute(verifyContext, mac_ops::MAC_INIT, init, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(refusedVerify.has_value());
    EXPECT_EQ(refusedVerify.error(), common::DaemonErrorCode::kAlgorithmInitializationFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.verify_init, 2U);
}

TEST(Pkcs11MacExecutorTest, InitKeepsTheStreamWhenTheEarlierOperationCannotBeEnded)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    common::RequestParameters init{};
    auto nextState = common::StreamOperationState::STREAM_ACTIVE;

    GetMacStub().final_results = {CKR_DEVICE_ERROR};
    const auto result =
        executor.Execute(context, mac_ops::MAC_INIT, init, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(GetMacStub().sign_init, 0U);
}

TEST(Pkcs11MacExecutorTest, SingleShotRunsOnlyWhileNoStreamIsOpen)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 32U> tag{};
    const common::RequestParameters singleShot{
        score::cpp::span<const std::uint8_t>{data.data(), data.size()},
        score::cpp::span<std::uint8_t>{tag.data(), tag.size()},
    };

    for (const auto openState :
         {common::StreamOperationState::STREAM_INITIALIZED, common::StreamOperationState::STREAM_ACTIVE})
    {
        auto request = singleShot;
        auto nextState = openState;
        const auto result = executor.Execute(context, mac_ops::MAC_SS, request, openState, nextState);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), common::DaemonErrorCode::kOperationInProgress);
        EXPECT_EQ(nextState, openState);
    }
    const auto& stub = GetMacStub();
    EXPECT_EQ(stub.sign_init + stub.sign + stub.sign_final, 0U) << "The open operation must survive";

    auto request = singleShot;
    auto nextState = common::StreamOperationState::IDLE;
    ASSERT_TRUE(
        executor.Execute(context, mac_ops::MAC_SS, request, common::StreamOperationState::IDLE, nextState).has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.sign_init, 1U);
    EXPECT_EQ(stub.sign, 1U);
    EXPECT_EQ(stub.sign_update, 0U) << "A single-shot uses the single-part API";
    EXPECT_EQ(stub.sign_final, 1U) << "Only the leftover check before C_SignInit calls C_SignFinal";
}

TEST(Pkcs11MacExecutorTest, SingleShotReportsTheTagLengthTheTokenWrote)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 64U> buffer{};
    GetMacStub().sign_length = 32U;

    common::RequestParameters singleShot{score::cpp::span<const std::uint8_t>{data.data(), data.size()},
                                         score::cpp::span<std::uint8_t>{buffer.data(), buffer.size()}};
    auto nextState = common::StreamOperationState::IDLE;
    const auto result =
        executor.Execute(context, mac_ops::MAC_SS, singleShot, common::StreamOperationState::IDLE, nextState);
    ASSERT_TRUE(result.has_value());
    const auto* length = std::get_if<std::uint64_t>(&result.value().front());
    ASSERT_NE(length, nullptr);
    EXPECT_EQ(*length, 32U) << "The response carries the C_Sign length, not the buffer size";
}

TEST(Pkcs11MacExecutorTest, SingleShotUsesTheSinglePartApiAndAcceptsAnEmptyMessage)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    const auto& stub = GetMacStub();
    std::array<std::uint8_t, 32U> tag{};
    const score::cpp::span<const std::uint8_t> empty{};

    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    common::RequestParameters sign{empty, score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    auto nextState = common::StreamOperationState::IDLE;
    const auto signed_ =
        executor.Execute(signContext, mac_ops::MAC_SS, sign, common::StreamOperationState::IDLE, nextState);
    ASSERT_TRUE(signed_.has_value());
    const auto* length = std::get_if<std::uint64_t>(&signed_.value().front());
    ASSERT_NE(length, nullptr);
    EXPECT_EQ(*length, tag.size());
    EXPECT_EQ(stub.sign, 1U);
    EXPECT_TRUE(stub.single_part_data_non_null) << "A token may refuse a null pData even with length 0";
    EXPECT_EQ(stub.single_part_data_length, 0U);

    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    for (const CK_RV tokenResult : {CK_RV{CKR_OK}, CK_RV{CKR_SIGNATURE_INVALID}})
    {
        GetMacStub().single_part_result = tokenResult;
        common::RequestParameters verify{empty, score::cpp::span<const std::uint8_t>{tag.data(), tag.size()}};
        const auto verdict =
            executor.Execute(verifyContext, mac_ops::MAC_SS, verify, common::StreamOperationState::IDLE, nextState);
        ASSERT_TRUE(verdict.has_value());
        const auto* matches = std::get_if<bool>(&verdict.value().front());
        ASSERT_NE(matches, nullptr) << "The verdict is a bool, as for MAC_VERIFY";
        EXPECT_EQ(*matches, tokenResult == CKR_OK);
        EXPECT_TRUE(stub.single_part_data_non_null) << "A token may refuse a null pData even with length 0";
        EXPECT_EQ(stub.single_part_data_length, 0U);
    }
    EXPECT_EQ(stub.verify, 2U);
    EXPECT_EQ(stub.verify_update, 0U);
    EXPECT_EQ(stub.verify_final, 2U) << "Only the leftover checks before C_VerifyInit call C_VerifyFinal";
}

TEST(Pkcs11MacExecutorTest, SingleShotReportsATokenFailure)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto& stub = GetMacStub();
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 32U> tag{};
    const score::cpp::span<const std::uint8_t> input{data.data(), data.size()};
    stub.single_part_result = CKR_DEVICE_ERROR;
    stub.final_results = {CKR_OPERATION_NOT_INITIALIZED, CKR_OPERATION_NOT_INITIALIZED};

    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    common::RequestParameters sign{input, score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    auto nextState = common::StreamOperationState::IDLE;
    const auto signFailure =
        executor.Execute(signContext, mac_ops::MAC_SS, sign, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(signFailure.has_value());
    EXPECT_EQ(signFailure.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(stub.sign_final, 2U) << "The leftover check and the abort after the failed C_Sign";
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);

    stub.single_part_result = CKR_ARGUMENTS_BAD;
    stub.final_results = {CKR_OPERATION_NOT_INITIALIZED};
    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    common::RequestParameters verify{input, score::cpp::span<const std::uint8_t>{tag.data(), tag.size()}};
    const auto verifyFailure =
        executor.Execute(verifyContext, mac_ops::MAC_SS, verify, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(verifyFailure.has_value());
    EXPECT_EQ(verifyFailure.error(), common::DaemonErrorCode::kInvalidArgument) << "The token error is mapped";
    EXPECT_EQ(stub.verify_final, 1U) << "C_Verify ends the operation, so only the leftover check ran";
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
}

TEST(Pkcs11MacExecutorTest, SingleShotReportsAFailedCleanupAndRecoversOnTheNextCall)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto& stub = GetMacStub();
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 32U> tag{};
    const common::RequestParameters singleShot{score::cpp::span<const std::uint8_t>{data.data(), data.size()},
                                               score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};

    // C_Sign keeps the operation after CKR_BUFFER_TOO_SMALL, and the abort that should end it fails.
    stub.single_part_result = CKR_BUFFER_TOO_SMALL;
    stub.final_results = {CKR_OPERATION_NOT_INITIALIZED, CKR_DEVICE_ERROR};
    auto request = singleShot;
    auto nextState = common::StreamOperationState::IDLE;
    const auto failed =
        executor.Execute(context, mac_ops::MAC_SS, request, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(failed.has_value());
    EXPECT_EQ(failed.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed) << "The cleanup error is returned";

    // The leftover check of the next single-shot ends the operation the failed cleanup left open.
    stub.single_part_result = CKR_OK;
    request = singleShot;
    EXPECT_TRUE(
        executor.Execute(context, mac_ops::MAC_SS, request, common::StreamOperationState::IDLE, nextState).has_value());

    // A leftover that cannot be ended fails the single-shot before C_SignInit.
    stub.final_results = {CKR_DEVICE_ERROR};
    const std::size_t initsBefore = stub.sign_init;
    request = singleShot;
    const auto blocked =
        executor.Execute(context, mac_ops::MAC_SS, request, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(blocked.has_value());
    EXPECT_EQ(blocked.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(stub.sign_init, initsBefore);
}

TEST(Pkcs11MacExecutorTest, FinalizeTakesOnlyTheTagBuffer)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 32U> tag{};

    common::RequestParameters withChunk{score::cpp::span<std::uint8_t>{tag.data(), tag.size()},
                                        score::cpp::span<const std::uint8_t>{data.data(), data.size()}};
    auto nextState = common::StreamOperationState::STREAM_ACTIVE;
    const auto chunk = executor.Execute(
        context, mac_ops::MAC_FINALIZE, withChunk, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(chunk.has_value());
    EXPECT_EQ(chunk.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);

    common::RequestParameters none{};
    const auto empty =
        executor.Execute(context, mac_ops::MAC_FINALIZE, none, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(empty.has_value());
    EXPECT_EQ(empty.error(), common::DaemonErrorCode::kInsufficientParameters);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);

    const auto& stub = GetMacStub();
    EXPECT_EQ(stub.sign_update + stub.sign_final, 0U) << "Both requests are rejected before any token call";
}

TEST(Pkcs11MacExecutorTest, UpdateRequiresInitAndUsesTheOpenOperation)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    const auto& stub = GetMacStub();
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    const common::RequestParameters update{score::cpp::span<const std::uint8_t>{data.data(), data.size()}};

    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    auto request = update;
    auto nextState = common::StreamOperationState::IDLE;
    const auto withoutInit =
        executor.Execute(signContext, mac_ops::MAC_UPDATE, request, common::StreamOperationState::IDLE, nextState);
    ASSERT_FALSE(withoutInit.has_value());
    EXPECT_EQ(withoutInit.error(), common::DaemonErrorCode::kInvalidStreamOperation);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.sign_init + stub.sign_update + stub.sign_final, 0U);

    request = update;
    nextState = common::StreamOperationState::STREAM_INITIALIZED;
    ASSERT_TRUE(
        executor
            .Execute(
                signContext, mac_ops::MAC_UPDATE, request, common::StreamOperationState::STREAM_INITIALIZED, nextState)
            .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(stub.sign_update, 1U);
    EXPECT_EQ(stub.sign_init, 0U);

    common::RequestParameters malformed{std::uint64_t{1U}};
    nextState = common::StreamOperationState::STREAM_INITIALIZED;
    const auto rejected = executor.Execute(
        signContext, mac_ops::MAC_UPDATE, malformed, common::StreamOperationState::STREAM_INITIALIZED, nextState);
    ASSERT_FALSE(rejected.has_value());
    EXPECT_EQ(rejected.error(), common::DaemonErrorCode::kInvalidDataType);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_INITIALIZED);
    EXPECT_EQ(stub.sign_final, 0U) << "A rejected request leaves the operation open";

    common::RequestParameters twoChunks{score::cpp::span<const std::uint8_t>{data.data(), data.size()},
                                        score::cpp::span<const std::uint8_t>{data.data(), data.size()}};
    nextState = common::StreamOperationState::STREAM_INITIALIZED;
    const auto extra = executor.Execute(
        signContext, mac_ops::MAC_UPDATE, twoChunks, common::StreamOperationState::STREAM_INITIALIZED, nextState);
    ASSERT_FALSE(extra.has_value());
    EXPECT_EQ(extra.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_INITIALIZED);
    EXPECT_EQ(stub.sign_update, 1U) << "A request with a second chunk makes no token call";

    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    request = update;
    ASSERT_TRUE(executor
                    .Execute(verifyContext,
                             mac_ops::MAC_UPDATE,
                             request,
                             common::StreamOperationState::STREAM_INITIALIZED,
                             nextState)
                    .has_value());
    EXPECT_EQ(stub.verify_update, 1U);
    EXPECT_EQ(stub.verify_init, 0U);
}

TEST(Pkcs11MacExecutorTest, TokenFailureEndsTheStreamOnlyWhenTheOperationIsGone)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto& stub = GetMacStub();
    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    std::array<std::uint8_t, 32U> tag{};
    const common::RequestParameters update{score::cpp::span<const std::uint8_t>{data.data(), data.size()}};

    stub.update_result = CKR_DEVICE_ERROR;
    stub.final_results = {CKR_OPERATION_NOT_INITIALIZED};
    auto request = update;
    auto nextState = common::StreamOperationState::STREAM_INITIALIZED;
    const auto failedUpdate = executor.Execute(
        signContext, mac_ops::MAC_UPDATE, request, common::StreamOperationState::STREAM_INITIALIZED, nextState);
    ASSERT_FALSE(failedUpdate.has_value());
    EXPECT_EQ(failedUpdate.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.sign_final, 1U);

    stub.update_result = CKR_OK;
    common::RequestParameters singleShot{score::cpp::span<const std::uint8_t>{data.data(), data.size()},
                                         score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    EXPECT_TRUE(
        executor.Execute(signContext, mac_ops::MAC_SS, singleShot, common::StreamOperationState::IDLE, nextState)
            .has_value())
        << "A single-shot runs once the failed stream has ended";

    stub.update_result = CKR_DEVICE_ERROR;
    stub.final_results = {CKR_DEVICE_ERROR};
    request = update;
    nextState = common::StreamOperationState::STREAM_ACTIVE;
    ASSERT_FALSE(
        executor
            .Execute(signContext, mac_ops::MAC_UPDATE, request, common::StreamOperationState::STREAM_ACTIVE, nextState)
            .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE) << "An unconfirmed abort keeps the stream";

    stub.final_results = {CKR_DEVICE_ERROR, CKR_OPERATION_NOT_INITIALIZED};
    common::RequestParameters finalize{score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    ASSERT_FALSE(
        executor
            .Execute(
                signContext, mac_ops::MAC_FINALIZE, finalize, common::StreamOperationState::STREAM_ACTIVE, nextState)
            .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);

    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    stub.final_results = {CKR_DEVICE_ERROR, CKR_OPERATION_NOT_INITIALIZED};
    common::RequestParameters verify{score::cpp::span<const std::uint8_t>{tag.data(), tag.size()}};
    nextState = common::StreamOperationState::STREAM_ACTIVE;
    ASSERT_FALSE(
        executor
            .Execute(verifyContext, mac_ops::MAC_VERIFY, verify, common::StreamOperationState::STREAM_ACTIVE, nextState)
            .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
}

TEST(Pkcs11MacExecutorTest, FinalizeAndVerifyAfterInitUseTheOperationInitStarted)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    const auto& stub = GetMacStub();
    std::array<std::uint8_t, 32U> tag{};

    auto signContext = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    auto nextState = common::StreamOperationState::STREAM_INITIALIZED;
    common::RequestParameters finalize{score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    ASSERT_TRUE(executor
                    .Execute(signContext,
                             mac_ops::MAC_FINALIZE,
                             finalize,
                             common::StreamOperationState::STREAM_INITIALIZED,
                             nextState)
                    .has_value());
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.sign_init, 0U);
    EXPECT_EQ(stub.sign_final, 1U);

    auto verifyContext = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    nextState = common::StreamOperationState::STREAM_INITIALIZED;
    common::RequestParameters verify{score::cpp::span<const std::uint8_t>{tag.data(), tag.size()}};
    const auto verdict = executor.Execute(
        verifyContext, mac_ops::MAC_VERIFY, verify, common::StreamOperationState::STREAM_INITIALIZED, nextState);
    ASSERT_TRUE(verdict.has_value());
    const auto* matches = std::get_if<bool>(&verdict.value().front());
    ASSERT_NE(matches, nullptr) << "The client reads the MAC_VERIFY verdict as a bool";
    EXPECT_TRUE(*matches);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.verify_init, 0U);
    EXPECT_EQ(stub.verify_final, 1U);
}

TEST(Pkcs11MacExecutorTest, StreamingVerifyReportsAMismatchAsAVerdict)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto& stub = GetMacStub();
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kVerify);
    const std::array<std::uint8_t, 32U> tag{};

    common::RequestParameters withExtra{score::cpp::span<const std::uint8_t>{tag.data(), tag.size()},
                                        std::uint64_t{1U}};
    auto nextState = common::StreamOperationState::STREAM_ACTIVE;
    const auto extra = executor.Execute(
        context, mac_ops::MAC_VERIFY, withExtra, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(extra.has_value());
    EXPECT_EQ(extra.error(), common::DaemonErrorCode::kInvalidArgument);
    EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE);
    EXPECT_EQ(stub.verify_final, 0U);

    stub.final_results = {CKR_SIGNATURE_INVALID};
    common::RequestParameters verify{score::cpp::span<const std::uint8_t>{tag.data(), tag.size()}};
    const auto verdict =
        executor.Execute(context, mac_ops::MAC_VERIFY, verify, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_TRUE(verdict.has_value()) << "A mismatch is a verdict, not an error";
    const auto* matches = std::get_if<bool>(&verdict.value().front());
    ASSERT_NE(matches, nullptr);
    EXPECT_FALSE(*matches);
    EXPECT_EQ(nextState, common::StreamOperationState::IDLE);
    EXPECT_EQ(stub.verify_final, 1U) << "C_VerifyFinal ended the operation, so no abort follows";
}

TEST(Pkcs11MacExecutorTest, SignVerifyRejectsATokenTagOfAnotherSize)
{
    CK_FUNCTION_LIST functionList{};
    auto executor = MakeStubbedMacExecutor(functionList);
    auto context = MakeMacExecutionContext(score::crypto::OperationMode::kGenerate);
    const std::array<std::uint8_t, 32U> expected{};

    GetMacStub().sign_final_length = 16U;
    common::RequestParameters verify{score::cpp::span<const std::uint8_t>{expected.data(), expected.size()}};
    auto nextState = common::StreamOperationState::STREAM_ACTIVE;
    const auto result =
        executor.Execute(context, mac_ops::MAC_VERIFY, verify, common::StreamOperationState::STREAM_ACTIVE, nextState);
    ASSERT_FALSE(result.has_value()) << "A 16-byte prefix must not pass as a match";
    EXPECT_EQ(result.error(), common::DaemonErrorCode::kAlgorithmExecutionFailed);
}

TEST(Pkcs11MacExecutorTest, WrongLengthTagIsRejectedBeforeAnyTokenCall)
{
    const std::array<std::uint8_t, 3U> data{'a', 'b', 'c'};
    const std::array<std::uint8_t, 33U> longTag{};
    const auto tagOf = [&longTag](std::size_t size) {
        return score::cpp::span<const std::uint8_t>{longTag.data(), size};
    };

    for (const auto mode : {score::crypto::OperationMode::kGenerate, score::crypto::OperationMode::kVerify})
    {
        CK_FUNCTION_LIST functionList{};
        auto executor = MakeStubbedMacExecutor(functionList);
        auto context = MakeMacExecutionContext(mode);

        for (const std::size_t size : {std::size_t{31U}, std::size_t{33U}})
        {
            auto nextState = common::StreamOperationState::STREAM_ACTIVE;
            common::RequestParameters verify{tagOf(size)};
            const auto result = executor.Execute(
                context, mac_ops::MAC_VERIFY, verify, common::StreamOperationState::STREAM_ACTIVE, nextState);
            ASSERT_FALSE(result.has_value());
            EXPECT_EQ(result.error(), common::DaemonErrorCode::kInvalidArgument) << "tag size " << size;
            EXPECT_EQ(nextState, common::StreamOperationState::STREAM_ACTIVE) << "The operation is still open";
        }

        if (mode == score::crypto::OperationMode::kVerify)
        {
            auto nextState = common::StreamOperationState::IDLE;
            for (const std::size_t size : {std::size_t{31U}, std::size_t{33U}})
            {
                common::RequestParameters singleShot{score::cpp::span<const std::uint8_t>{data.data(), data.size()},
                                                     tagOf(size)};
                const auto result = executor.Execute(
                    context, mac_ops::MAC_SS, singleShot, common::StreamOperationState::IDLE, nextState);
                ASSERT_FALSE(result.has_value());
                EXPECT_EQ(result.error(), common::DaemonErrorCode::kInvalidArgument) << "tag size " << size;
            }
        }

        const auto& calls = GetMacStub();
        EXPECT_EQ(
            calls.sign_init + calls.sign_final + calls.sign + calls.verify_init + calls.verify_final + calls.verify,
            0U);
    }
}

}  // namespace
