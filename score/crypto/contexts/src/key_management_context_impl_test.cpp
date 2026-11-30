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

/// @file key_management_context_impl_test.cpp
/// @brief GetKeySlotInfo() request encoding and response decoding.

#include "score/crypto/contexts/src/key_management_context_impl.hpp"

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/key_management/interfaces/key_management_operations.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
namespace actors = ::score::crypto::daemon::common::actors;
namespace km_ops = ::score::crypto::daemon::key_management::operations;
using ::score::crypto::daemon::common::OwnedString;
using ::score::crypto::daemon::common::ResponseParameters;

constexpr std::uint64_t kContextId = 42U;
constexpr std::uint64_t kSlotId = 0x1234U;
constexpr proto::OperationIdentifier kSlotInfo{actors::OP_ACTOR_KEY_MANAGEMENT, km_ops::KEY_SLOT_INFO};

/// Records slot info requests and answers each with the same canned response.
class FakeConnection final : public api::control_plane::IConnection
{
  public:
    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request) override
    {
        return SendRequest(request, std::chrono::milliseconds::max());
    }

    Expected<proto::ControlResponse, CryptoErrorCode> SendRequest(proto::ControlRequest& request,
                                                                  std::chrono::milliseconds /*timeout*/) override
    {
        if (!request.operations.empty() &&
            (request.operations.front().operationId.operationAction == kSlotInfo.operationAction))
        {
            requests.push_back(request);
        }
        return response;
    }

    proto::DataNodeId GetConnectionNodeId() const override
    {
        return 0U;
    }

    std::vector<proto::ControlRequest> requests;
    Expected<proto::ControlResponse, CryptoErrorCode> response{make_unexpected(CryptoErrorCode::kInternalError)};
};

/// Response parameters of a well-formed reply: state, occupied, permissions,
/// algorithm and primary provider, followed by the compatible provider ids.
ResponseParameters SlotInfoParameters(std::uint64_t state = static_cast<std::uint64_t>(KeySlotState::kOccupied),
                                      std::string algorithm = "HMAC-SHA256")
{
    return {state,
            std::uint64_t{1U},
            static_cast<std::uint64_t>(KeyOperationPermission::kMac),
            OwnedString{std::move(algorithm)},
            std::uint16_t{3U}};
}

proto::ControlResponse Reply(ResponseParameters parameters)
{
    proto::ControlResponse response{};
    response.operations.push_back(
        proto::SingleOperationResponse{kSlotInfo, proto::OPERATION_RESULT_SUCCESS, std::move(parameters)});
    return response;
}

class GetKeySlotInfoTest : public ::testing::Test
{
  protected:
    static CryptoResourceId Slot()
    {
        CryptoResourceId slot{};
        slot.type = ResourceType::kKeySlot;
        slot.id = kSlotId;
        return slot;
    }

    void ExpectMalformed(ResponseParameters parameters)
    {
        connection_->response = Reply(std::move(parameters));

        const auto info = key_mgmt_.GetKeySlotInfo(Slot());

        ASSERT_FALSE(info.has_value());
        EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kOperationFailed));
    }

    std::shared_ptr<FakeConnection> connection_{std::make_shared<FakeConnection>()};
    KeyManagementContextImpl key_mgmt_{connection_, kContextId};
};

TEST_F(GetKeySlotInfoTest, SendsTheSlotIdAndDecodesTheMetadata)
{
    connection_->response = Reply(SlotInfoParameters());

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().state, KeySlotState::kOccupied);
    EXPECT_EQ(std::string_view{info.value().algorithm}, "HMAC-SHA256");
    EXPECT_EQ(info.value().permitted_operations, KeyOperationPermission::kMac);
    EXPECT_EQ(info.value().primary_provider, 3U);
    EXPECT_EQ(info.value().compatible_provider_count, 0U);

    ASSERT_EQ(connection_->requests.size(), 1U);
    const auto& request = connection_->requests.front();
    EXPECT_EQ(request.data_node_id, kContextId);
    ASSERT_EQ(request.operations.size(), 1U);
    ASSERT_EQ(request.operations.front().parameters.size(), 1U);
    const auto* const slot_id = std::get_if<std::uint64_t>(&request.operations.front().parameters.front());
    ASSERT_NE(slot_id, nullptr);
    EXPECT_EQ(*slot_id, kSlotId);
}

TEST_F(GetKeySlotInfoTest, EmptySlotWithoutAlgorithmIsDecoded)
{
    connection_->response = Reply(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kEmpty), ""));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().state, KeySlotState::kEmpty);
    EXPECT_TRUE(std::string_view{info.value().algorithm}.empty());
}

TEST_F(GetKeySlotInfoTest, PermissionsOutsideTheKnownBitsAreDropped)
{
    auto parameters = SlotInfoParameters();
    parameters.at(2) = static_cast<std::uint64_t>(KeyOperationPermission::kMac) | (std::uint64_t{1U} << 40U);
    connection_->response = Reply(std::move(parameters));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info.value().permitted_operations, KeyOperationPermission::kMac);
}

TEST_F(GetKeySlotInfoTest, CompatibleProvidersUpToCapacityAreDecoded)
{
    auto parameters = SlotInfoParameters();
    for (std::size_t i = 0U; i < KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        parameters.push_back(static_cast<std::uint16_t>(10U + i));
    }
    connection_->response = Reply(std::move(parameters));

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_TRUE(info.has_value());
    ASSERT_EQ(info.value().compatible_provider_count, KeySlotInfo::kMaxCompatibleProviders);
    for (std::size_t i = 0U; i < KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        EXPECT_EQ(info.value().compatible_providers.at(i), 10U + i);
    }
}

TEST_F(GetKeySlotInfoTest, MoreCompatibleProvidersThanCapacityAreRejected)
{
    auto parameters = SlotInfoParameters();
    for (std::size_t i = 0U; i <= KeySlotInfo::kMaxCompatibleProviders; ++i)
    {
        parameters.push_back(static_cast<std::uint16_t>(10U + i));
    }
    ExpectMalformed(std::move(parameters));
}

TEST_F(GetKeySlotInfoTest, MistypedCompatibleProviderIsRejected)
{
    auto parameters = SlotInfoParameters();
    parameters.push_back(std::uint16_t{10U});
    parameters.push_back(std::uint64_t{11U});
    ExpectMalformed(std::move(parameters));
}

TEST_F(GetKeySlotInfoTest, MissingParametersAreRejected)
{
    for (std::size_t count = 0U; count < SlotInfoParameters().size(); ++count)
    {
        SCOPED_TRACE(count);
        auto parameters = SlotInfoParameters();
        parameters.resize(count);
        ExpectMalformed(std::move(parameters));
    }
}

TEST_F(GetKeySlotInfoTest, MistypedParametersAreRejected)
{
    const std::vector<std::pair<std::size_t, ResponseParameters::value_type>> mistyped{
        {0U, std::uint16_t{1U}},  // state
        {2U, std::uint16_t{1U}},  // permissions
        {3U, std::uint64_t{1U}},  // algorithm
        {4U, std::uint64_t{3U}},  // primary provider
    };
    for (const auto& [index, value] : mistyped)
    {
        SCOPED_TRACE(index);
        auto parameters = SlotInfoParameters();
        parameters.at(index) = value;
        ExpectMalformed(std::move(parameters));
    }
}

TEST_F(GetKeySlotInfoTest, UnknownSlotStateIsRejected)
{
    ExpectMalformed(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kLocked) + 1U));
}

TEST_F(GetKeySlotInfoTest, AlgorithmNameBeyondAlgorithmIdCapacityIsRejected)
{
    ExpectMalformed(SlotInfoParameters(static_cast<std::uint64_t>(KeySlotState::kOccupied),
                                       std::string(AlgorithmId::max_capacity + 1U, 'A')));
}

TEST_F(GetKeySlotInfoTest, DaemonErrorIsForwarded)
{
    proto::ControlResponse response{};
    response.operations.push_back(proto::SingleOperationResponse{
        kSlotInfo, static_cast<proto::OperationResult>(CryptoErrorCode::kProviderNotAvailable), {}});
    connection_->response = response;

    const auto info = key_mgmt_.GetKeySlotInfo(Slot());

    ASSERT_FALSE(info.has_value());
    EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kProviderNotAvailable));
}

TEST_F(GetKeySlotInfoTest, NonSlotResourceIsRejectedWithoutARequest)
{
    CryptoResourceId key{};
    key.type = ResourceType::kKey;

    const auto info = key_mgmt_.GetKeySlotInfo(key);

    ASSERT_FALSE(info.has_value());
    EXPECT_EQ(*info.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kInvalidArgument));
    EXPECT_TRUE(connection_->requests.empty());
}

}  // namespace
}  // namespace score::crypto
