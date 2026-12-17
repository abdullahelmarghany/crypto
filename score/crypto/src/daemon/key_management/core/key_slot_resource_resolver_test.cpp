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

#include "score/crypto/src/daemon/key_management/core/key_slot_resource_resolver.hpp"

#include "score/crypto/src/daemon/config/inc/config.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_slot_config.hpp"
#include "score/crypto/src/daemon/key_management/slot/slot_registry.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace score::crypto::daemon::key_management
{
namespace
{

namespace protocol = control_plane::protocol;

class KeySlotResourceResolverTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        data_manager_ = std::make_shared<data_manager::DataManager>();
        slot_registry_ = std::make_shared<SlotRegistry>();
        provider_manager_ = std::make_shared<provider::ProviderManager>(config::ProviderRoutingPolicy{});
        key_management_service_ =
            std::make_shared<KeyManagementService>(data_manager_, provider_manager_, slot_registry_);
        resolver_ = std::make_unique<KeySlotResourceResolver>(key_management_service_);
    }

    void RegisterSlot(std::vector<common::ProviderId> provider_ids)
    {
        KeySlotConfig config{};
        config.slot_name = kSlotName;
        config.provider_ids = std::move(provider_ids);
        config.access_policy.allowed_uids = {kUid};
        const auto slot_handle = slot_registry_->RegisterSlot(std::move(config));
        ASSERT_TRUE(slot_handle.IsValid());
        slot_registry_->RegisterAppResource(kUid, kResourceName, kSlotName);
    }

    std::vector<protocol::SingleOperationResponse> ResolveSlot()
    {
        protocol::OperationResponseBuilder builder;
        const common::OperationIdentifier operation_id{};
        EXPECT_TRUE(resolver_->Resolve(kClientId, 0U, kResourceName, operation_id, builder));

        auto response = builder.build();
        EXPECT_TRUE(response.has_value());
        return response.has_value() ? std::move(response).value()
                                    : std::vector<protocol::SingleOperationResponse>{};
    }

    static constexpr std::uint32_t kPid{42U};
    static constexpr std::uint32_t kUid{1000U};
    static constexpr data_manager::ClientId kClientId{common::MakeClientId(kPid, kUid)};
    static constexpr char kResourceName[]{"application-key"};
    static constexpr char kSlotName[]{"slot/application-key"};

    std::shared_ptr<data_manager::DataManager> data_manager_;
    SlotRegistry::Sptr slot_registry_;
    provider::ProviderManager::Sptr provider_manager_;
    KeyManagementService::Sptr key_management_service_;
    std::unique_ptr<KeySlotResourceResolver> resolver_;
};

TEST_F(KeySlotResourceResolverTest, ReturnsResolvedPrimaryProviderAndPersistentLifetime)
{
    constexpr common::ProviderId kPrimaryProvider{42U};
    RegisterSlot({kPrimaryProvider});

    const auto response = ResolveSlot();

    ASSERT_EQ(response.size(), 1U);
    const auto& operation = response.front();
    const auto resource_type = operation.getParameter<std::uint8_t>(1U);
    const auto is_persistent = operation.getParameter<bool>(2U);
    const auto provider_id = operation.getParameter<std::uint16_t>(3U);

    EXPECT_EQ(operation.result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_TRUE(resource_type.has_value());
    ASSERT_TRUE(is_persistent.has_value());
    ASSERT_TRUE(provider_id.has_value());
    EXPECT_EQ(resource_type.value(), static_cast<std::uint8_t>(ResourceType::kKeySlot));
    EXPECT_TRUE(is_persistent.value());
    EXPECT_EQ(provider_id.value(), kPrimaryProvider);
}

TEST_F(KeySlotResourceResolverTest, PreservesProviderZeroAsAResolvedPrimaryProvider)
{
    RegisterSlot({0U});

    const auto response = ResolveSlot();

    ASSERT_EQ(response.size(), 1U);
    const auto provider_id = response.front().getParameter<std::uint16_t>(3U);
    ASSERT_TRUE(provider_id.has_value());
    EXPECT_EQ(provider_id.value(), 0U);
}

TEST_F(KeySlotResourceResolverTest, KeepsResolutionSuccessfulWhenSlotHasNoPrimaryProvider)
{
    RegisterSlot({});

    const auto response = ResolveSlot();

    ASSERT_EQ(response.size(), 1U);
    const auto& operation = response.front();
    const auto provider_id = operation.getParameter<std::uint16_t>(3U);
    EXPECT_EQ(operation.result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_TRUE(provider_id.has_value());
    EXPECT_EQ(provider_id.value(), common::kInvalidProviderId);
}

}  // namespace
}  // namespace score::crypto::daemon::key_management
