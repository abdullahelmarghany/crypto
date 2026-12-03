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

#include "score/crypto/src/daemon/cert_management/context/management/context_factory.hpp"

#include "score/crypto/src/daemon/cert_management/core/cert_management_service.hpp"
#include "score/crypto/src/daemon/cert_management/slot/cert_slot_manager.hpp"
#include "score/crypto/src/daemon/cert_management/slot/slot_handler_factory.hpp"
#include "score/crypto/src/daemon/cert_management/truststore/trust_store_manager.hpp"
#include "score/crypto/src/daemon/common/context/context_types.hpp"
#include "score/crypto/src/daemon/config/inc/config.hpp"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace
{
namespace cert = score::crypto::daemon::cert_management;
namespace provider = score::crypto::daemon::provider;
namespace cert_provider = score::crypto::daemon::provider::cert_management;
namespace common = score::crypto::daemon::common;
namespace dm = score::crypto::daemon::data_manager;
using Error = common::DaemonErrorCode;
using common::CryptoProviderType;

class FakeParser final : public cert_provider::ICertParser
{
  public:
    score::crypto::Expected<cert::CertObject::Sptr, Error> ParseCertificate(const std::uint8_t*,
                                                                            std::size_t,
                                                                            score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<std::vector<cert::CertObject::Sptr>, Error>
    ParseCertificates(const std::uint8_t*, std::size_t, score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<std::vector<std::uint8_t>, Error> EncodeCertificate(const cert::CertObject&,
                                                                                score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<score::crypto::CrlMetadata, Error> ValidateCrl(const cert::CrlData&,
                                                                           const std::uint8_t*,
                                                                           std::size_t,
                                                                           score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }
};

// Serves the canonical certificate parser.
class FakeParserProvider final : public provider::IProvider
{
  public:
    bool Initialize(const provider::ProviderInitContext& ctx) override
    {
        m_id = ctx.numeric_id;
        m_name = ctx.name;
        m_initialized = true;
        return true;
    }

    void Shutdown() override
    {
        m_initialized = false;
    }

    [[nodiscard]] bool IsInitialized() const override
    {
        return m_initialized;
    }

    common::ProviderId GetProviderId() const override
    {
        return m_id;
    }

    const common::ProviderName& GetProviderName() const override
    {
        return m_name;
    }

    [[nodiscard]] common::ProviderCapability GetProviderCapabilities() override
    {
        return common::ProviderCapability::kCertManagement;
    }

    std::shared_ptr<cert_provider::ICertParser> GetCertParser() override
    {
        return m_parser;
    }

  private:
    std::shared_ptr<cert_provider::ICertParser> m_parser{std::make_shared<FakeParser>()};
    bool m_initialized{false};
    common::ProviderId m_id{0};
    common::ProviderName m_name;
};

std::shared_ptr<cert::CertManagementContextFactory> MakeFactory(provider::ProviderManager::Sptr provider_manager)
{
    auto parser_source = std::make_shared<cert::SlotHandlerFactory>(provider_manager);
    auto registry = std::make_shared<cert::CertSlotRegistry>();
    auto service =
        std::make_shared<cert::CertManagementService>(std::make_shared<dm::DataManager>(),
                                                      registry,
                                                      std::make_shared<cert::TrustStoreManager>(),
                                                      std::make_shared<cert::CertSlotManager>(registry, parser_source));
    return std::make_shared<cert::CertManagementContextFactory>(parser_source, service);
}

common::ContextCreationRequest MakeRequest(const common::ProviderTypePreference preference)
{
    common::ContextCreationRequest request{};
    request.context_type = common::context_types::kCertManagement;
    request.provider_type_preference = preference;
    return request;
}

// A request without a provider type creates a handler.
TEST(CertManagementContextFactoryTest, NoProviderType_CreatesAHandler)
{
    auto provider_manager =
        std::make_shared<provider::ProviderManager>(score::crypto::daemon::config::ProviderInitConfig{});
    ASSERT_TRUE(provider_manager->RegisterProvider(
        "CERT_PROVIDER", std::make_shared<FakeParserProvider>(), CryptoProviderType::SOFTWARE));
    ASSERT_TRUE(provider_manager->Initialize());
    auto factory = MakeFactory(provider_manager);

    const auto created = factory->Create(MakeRequest({CryptoProviderType::DEFAULT, std::nullopt}));
    ASSERT_TRUE(created.has_value());
    EXPECT_NE(created.value(), nullptr);
}

// A request naming a provider type is refused before the parser is resolved; the factory's parser cannot be
// resolved, so a request that passed the check would fail with the parser error instead.
TEST(CertManagementContextFactoryTest, ProviderType_IsRefusedBeforeTheParserIsResolved)
{
    auto factory = MakeFactory(nullptr);
    const std::array<common::ProviderTypePreference, 4U> preferences{{
        {CryptoProviderType::HARDWARE, std::nullopt},
        {CryptoProviderType::SOFTWARE, std::nullopt},
        {CryptoProviderType::HARDWARE, CryptoProviderType::SOFTWARE},
        {CryptoProviderType::SOFTWARE, CryptoProviderType::HARDWARE},
    }};

    for (const auto& preference : preferences)
    {
        const auto created = factory->Create(MakeRequest(preference));
        ASSERT_FALSE(created.has_value());
        EXPECT_EQ(created.error(), Error::kProviderNotAvailable);
    }
}

}  // namespace
