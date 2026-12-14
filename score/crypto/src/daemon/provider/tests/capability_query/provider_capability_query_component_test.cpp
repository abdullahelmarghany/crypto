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

// Unit tests for the PROVIDER_INFO, QUERY_CAPABILITIES and SYSTEM_CAPABILITIES
// mediator operations, driven through processRequest() with stub providers. The
// mediator is built by MediatorFactory with provider::ProviderQueryRegistrar, as
// the daemon builds it, so the tests also cover registration and dispatch.

#include "score/crypto/src/daemon/mediator/mediator_factory.hpp"

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/config/inc/config.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_management_operations.hpp"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/i_crypto_handler_factory.hpp"
#include "score/crypto/src/daemon/provider/i_provider.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"
#include "score/crypto/src/daemon/provider/provider_query_registrar.hpp"
#include "score/crypto/src/ipc/protocol/flatbuffer_codec.h"
#include "score/crypto/src/ipc/protocol/protocol_config.h"
#include "score/crypto/types/common.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace score::crypto::daemon::mediator
{
namespace
{

namespace protocol = control_plane::protocol;
using score::crypto::Algorithm;

constexpr auto kInvalidArgument = static_cast<protocol::OperationResult>(CryptoErrorCode::kInvalidArgument);

/// Reports support for a fixed set of (context type, algorithm) pairs.
class FakeHandlerFactory final : public provider::handler::ICryptoHandlerFactory
{
  public:
    explicit FakeHandlerFactory(std::set<std::pair<std::string, Algorithm>> supported)
        : m_supported{std::move(supported)}
    {
    }

    ::score::Result<common::Handler::Sptr> CreateHandler(const common::HandlerId& /*handlerId*/,
                                                         const AlgorithmDescriptor& /*algorithm*/) override
    {
        return ::score::Result<common::Handler::Sptr>{::score::unexpect,
                                                      MakeError(CryptoErrorCode::kUnsupportedOperation)};
    }

    ::score::Result<common::Handler::Sptr> CreateKeyManagementHandler() override
    {
        return ::score::Result<common::Handler::Sptr>{::score::unexpect,
                                                      MakeError(CryptoErrorCode::kUnsupportedOperation)};
    }

    Expected<bool, common::DaemonErrorCode> IsAlgorithmSupported(const common::HandlerId& handlerId,
                                                                 const AlgorithmDescriptor& algorithm) const override
    {
        const auto key = std::make_pair(std::string{handlerId}, algorithm.id);
        ++m_calls[key];
        const auto error = m_errors.find(key);
        if (error != m_errors.end())
        {
            return make_unexpected(error->second);
        }
        return m_supported.count(key) != 0U;
    }

    void Fail(std::string context,
              Algorithm algorithm,
              common::DaemonErrorCode error = common::DaemonErrorCode::kInternalError)
    {
        m_errors[{std::move(context), algorithm}] = error;
    }

    void Recover(std::string_view context, Algorithm algorithm)
    {
        m_errors.erase({std::string{context}, algorithm});
    }

    std::size_t Calls(std::string_view context, Algorithm algorithm) const
    {
        const auto it = m_calls.find({std::string{context}, algorithm});
        return (it == m_calls.end()) ? 0U : it->second;
    }

    std::size_t Calls() const
    {
        std::size_t total = 0U;
        for (const auto& entry : m_calls)
        {
            total += entry.second;
        }
        return total;
    }

  private:
    std::set<std::pair<std::string, Algorithm>> m_supported;
    std::map<std::pair<std::string, Algorithm>, common::DaemonErrorCode> m_errors;
    mutable std::map<std::pair<std::string, Algorithm>, std::size_t> m_calls;
};

/// Reports key generation support for a fixed set of algorithms.
class FakeKeyFactory final : public key_management::IKeyFactory
{
  public:
    explicit FakeKeyFactory(std::set<Algorithm> supported) : m_supported{std::move(supported)} {}

    Expected<bool, common::DaemonErrorCode> IsOperationSupported(common::OperationAction operation,
                                                                 const AlgorithmDescriptor& algorithm) const override
    {
        ++m_calls[algorithm.id];
        if (m_failed.count(algorithm.id) != 0U)
        {
            return make_unexpected(common::DaemonErrorCode::kInternalError);
        }
        return (operation == key_management::operations::KEY_GENERATE) && (m_supported.count(algorithm.id) != 0U);
    }

    void Fail(Algorithm algorithm)
    {
        m_failed.insert(algorithm);
    }

    void Recover(Algorithm algorithm)
    {
        m_failed.erase(algorithm);
    }

    std::size_t Calls(Algorithm algorithm) const
    {
        const auto it = m_calls.find(algorithm);
        return (it == m_calls.end()) ? 0U : it->second;
    }

  private:
    std::set<Algorithm> m_supported;
    std::set<Algorithm> m_failed;
    mutable std::map<Algorithm, std::size_t> m_calls;
};

/// Accepts every context type and algorithm, for the largest possible listing.
class AcceptAllHandlerFactory final : public provider::handler::ICryptoHandlerFactory
{
  public:
    ::score::Result<common::Handler::Sptr> CreateHandler(const common::HandlerId& /*handlerId*/,
                                                         const AlgorithmDescriptor& /*algorithm*/) override
    {
        return ::score::Result<common::Handler::Sptr>{::score::unexpect,
                                                      MakeError(CryptoErrorCode::kUnsupportedOperation)};
    }

    ::score::Result<common::Handler::Sptr> CreateKeyManagementHandler() override
    {
        return ::score::Result<common::Handler::Sptr>{::score::unexpect,
                                                      MakeError(CryptoErrorCode::kUnsupportedOperation)};
    }

    Expected<bool, common::DaemonErrorCode> IsAlgorithmSupported(
        const common::HandlerId& /*handlerId*/,
        const AlgorithmDescriptor& /*algorithm*/) const override
    {
        ++m_calls;
        return true;
    }

    std::size_t Calls() const
    {
        return m_calls;
    }

  private:
    mutable std::size_t m_calls{0U};
};

class StubProvider final : public provider::IProvider
{
  public:
    StubProvider(std::string name,
                 common::ProviderId id,
                 std::shared_ptr<provider::handler::ICryptoHandlerFactory> handler_factory,
                 std::shared_ptr<key_management::IKeyFactory> key_factory = nullptr,
                 bool fail_init = false,
                 common::ProviderCapability capabilities = common::ProviderCapability::kCrypto |
                                                           common::ProviderCapability::kKeyManagement)
        : m_name{std::move(name)},
          m_id{id},
          m_handler_factory{std::move(handler_factory)},
          m_key_factory{std::move(key_factory)},
          m_capabilities{capabilities},
          m_fail_init{fail_init}
    {
    }

    bool Initialize(const provider::ProviderInitContext& /*ctx*/) override
    {
        ++m_init_attempts;
        m_initialized = !m_fail_init;
        return m_initialized;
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

    common::ProviderCapability GetProviderCapabilities() override
    {
        return m_capabilities;
    }

    std::shared_ptr<provider::handler::ICryptoHandlerFactory> GetCryptoHandlerFactory() override
    {
        ++m_handler_factory_queries;
        return m_handler_factory;
    }

    std::shared_ptr<key_management::IKeyFactory> GetKeyFactory() override
    {
        ++m_key_factory_queries;
        return m_key_factory;
    }

    std::size_t InitAttempts() const
    {
        return m_init_attempts;
    }

    void SetFailInit(bool fail_init)
    {
        m_fail_init = fail_init;
    }

    std::size_t HandlerFactoryQueries() const
    {
        return m_handler_factory_queries;
    }

    std::size_t KeyFactoryQueries() const
    {
        return m_key_factory_queries;
    }

  private:
    std::string m_name;
    common::ProviderId m_id;
    std::shared_ptr<provider::handler::ICryptoHandlerFactory> m_handler_factory;
    std::shared_ptr<key_management::IKeyFactory> m_key_factory;
    common::ProviderCapability m_capabilities;
    bool m_fail_init;
    bool m_initialized{false};
    std::size_t m_init_attempts{0U};
    std::size_t m_handler_factory_queries{0U};
    std::size_t m_key_factory_queries{0U};
};

std::string ToString(const common::ResponseParameter& parameter)
{
    const auto& bytes = std::get<common::OwnedBuffer>(parameter);
    return std::string{bytes.begin(), bytes.end()};
}

class MediatorCapabilitiesTest : public ::testing::Test
{
  protected:
    /// Registers a provider; the manager assigns ids in registration order.
    void Register(const std::string& name,
                  common::CryptoProviderType type,
                  std::shared_ptr<provider::handler::ICryptoHandlerFactory> handler_factory,
                  std::shared_ptr<key_management::IKeyFactory> key_factory = nullptr,
                  bool fail_init = false)
    {
        const auto id = m_next_id++;
        ASSERT_TRUE(m_manager->RegisterProvider(
            name,
            std::make_shared<StubProvider>(name, id, std::move(handler_factory), std::move(key_factory), fail_init),
            type));
    }

    /// Creates the mediator as the daemon does, with the provider subsystem's queries registered.
    IMediator& MakeMediator()
    {
        (void)m_manager->Initialize();
        auto mediator = MediatorFactory::Create(std::make_shared<data_manager::DataManager>(),
                                                m_manager,
                                                nullptr,
                                                {std::make_shared<provider::ProviderQueryRegistrar>(m_manager)});
        EXPECT_TRUE(mediator.has_value());
        m_mediator = std::move(mediator).value();
        return *m_mediator;
    }

    template <typename BuildOperation>
    static protocol::ControlResponse Send(IMediator& mediator, BuildOperation&& build_operation)
    {
        protocol::ControlRequestBuilder builder;
        builder.forDataNodeId(1U);
        build_operation(builder);
        auto request = builder.build();
        EXPECT_TRUE(request.has_value());
        return mediator.processRequest(request.value());
    }

    static protocol::ControlResponse ProviderInfo(IMediator& mediator, std::uint64_t id)
    {
        return Send(mediator, [id](auto& b) {
            b.operation(operations::GetProviderInfo()).with_in_val_uint64(id);
        });
    }

    static protocol::ControlResponse QueryCapabilities(IMediator& mediator, std::string_view name)
    {
        return Send(mediator, [name](auto& b) {
            b.operation(operations::QueryCapabilities()).with_in_string(name);
        });
    }

    static protocol::ControlResponse SystemCapabilities(IMediator& mediator,
                                                        std::uint16_t cursor = 0U,
                                                        std::uint16_t generation = 0U)
    {
        return Send(mediator, [cursor, generation](auto& b) {
            b.operation(operations::QuerySystemCapabilities())
                .with_in_val_uint16(cursor)
                .with_in_val_uint16(generation);
        });
    }

    /// Reads every SYSTEM_CAPABILITIES page and returns the provider names listed.
    static std::vector<std::string> ListedProviders(IMediator& mediator)
    {
        std::vector<std::string> names;
        std::uint16_t cursor = 0U;
        std::uint16_t generation = 0U;
        do
        {
            const auto response = SystemCapabilities(mediator, cursor, generation);
            const auto& op = OnlyOperation(response);
            EXPECT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
            if (op.result != protocol::OPERATION_RESULT_SUCCESS)
            {
                break;
            }
            std::size_t i = 0U;
            cursor = std::get<std::uint16_t>(op.parameters.at(i++));
            generation = std::get<std::uint16_t>(op.parameters.at(i++));
            const auto count = std::get<std::uint16_t>(op.parameters.at(i++));
            for (std::uint16_t n = 0U; n < count; ++n)
            {
                i += 2U;
                names.push_back(ToString(op.parameters.at(i++)));
            }
        } while (cursor != operations::kSystemCapabilitiesDone);
        return names;
    }

    /// Reads an operation count and that many names, starting at @p index.
    static std::vector<std::string> ReadOperations(const protocol::SingleOperationResponse& op, std::size_t& index)
    {
        std::vector<std::string> names;
        const auto count = std::get<std::uint16_t>(op.parameters.at(index++));
        for (std::uint16_t n = 0U; n < count; ++n)
        {
            names.push_back(ToString(op.parameters.at(index++)));
        }
        return names;
    }

    static std::vector<std::string> OnlyOperations(const protocol::SingleOperationResponse& op)
    {
        std::size_t index = 0U;
        auto names = ReadOperations(op, index);
        EXPECT_EQ(index, op.parameters.size());
        return names;
    }

    static const protocol::SingleOperationResponse& OnlyOperation(const protocol::ControlResponse& response)
    {
        EXPECT_EQ(response.operations.size(), 1U);
        return response.operations.front();
    }

    std::shared_ptr<provider::ProviderManager> m_manager{
        std::make_shared<provider::ProviderManager>(config::Config{}.GetProviderRoutingPolicy())};
    common::ProviderId m_next_id{0U};
    std::shared_ptr<IMediator> m_mediator;
};

// ---------------------------------------------------------------------------
// PROVIDER_INFO
// ---------------------------------------------------------------------------

TEST_F(MediatorCapabilitiesTest, ProviderInfoReportsIdWireTypeAndName)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    Register("HW_PROV", common::CryptoProviderType::HARDWARE, nullptr);
    Register("SPECIAL_PROV", common::CryptoProviderType::SPECIALIZED, nullptr);
    auto& mediator = MakeMediator();

    const std::vector<std::tuple<std::uint16_t, std::uint8_t, std::string>> expected{
        {0U, 2U, "SW_PROV"}, {1U, 1U, "HW_PROV"}, {2U, 0U, "SPECIAL_PROV"}};
    for (const auto& [id, wire_type, name] : expected)
    {
        const auto response = ProviderInfo(mediator, id);
        const auto& op = OnlyOperation(response);
        ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS) << name;
        ASSERT_EQ(op.parameters.size(), 3U);
        EXPECT_EQ(std::get<std::uint16_t>(op.parameters[0]), id);
        EXPECT_EQ(std::get<std::uint8_t>(op.parameters[1]), wire_type);
        EXPECT_EQ(ToString(op.parameters[2]), name);
    }
}

TEST_F(MediatorCapabilitiesTest, ProviderInfoRejectsUnknownAndOutOfRangeIds)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    auto& mediator = MakeMediator();

    for (const std::uint64_t id : {std::uint64_t{1U},
                                   std::uint64_t{common::kInvalidProviderId},
                                   std::uint64_t{0x10000U},  // would alias id 0 if truncated to 16 bits
                                   std::numeric_limits<std::uint64_t>::max()})
    {
        const auto response = ProviderInfo(mediator, id);
        const auto& op = OnlyOperation(response);
        EXPECT_EQ(op.result, kInvalidArgument) << id;
        EXPECT_TRUE(op.parameters.empty()) << id;
    }
}

TEST_F(MediatorCapabilitiesTest, ProviderInfoReportsRegisteredProviderWithoutInitializingIt)
{
    auto broken = std::make_shared<StubProvider>("BROKEN", 0U, nullptr, nullptr, /*fail_init=*/true);
    ASSERT_TRUE(m_manager->RegisterProvider("BROKEN", broken, common::CryptoProviderType::HARDWARE));
    auto& mediator = MakeMediator();
    const auto init_attempts = broken->InitAttempts();

    const auto response = ProviderInfo(mediator, 0U);
    const auto& op = OnlyOperation(response);
    EXPECT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(broken->InitAttempts(), init_attempts);
    EXPECT_EQ(broken->HandlerFactoryQueries(), 0U);
    EXPECT_EQ(broken->KeyFactoryQueries(), 0U);
    ASSERT_EQ(op.parameters.size(), 3U);
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[0]), 0U);
    EXPECT_EQ(std::get<std::uint8_t>(op.parameters[1]), 1U);
    EXPECT_EQ(ToString(op.parameters[2]), "BROKEN");
    EXPECT_TRUE(ListedProviders(mediator).empty());
}

TEST_F(MediatorCapabilitiesTest, ProviderInfoRejectsMissingOrMistypedId)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    auto& mediator = MakeMediator();

    const auto missing = Send(mediator, [](auto& b) {
        b.operation(operations::GetProviderInfo());
    });
    EXPECT_EQ(OnlyOperation(missing).result, kInvalidArgument);

    const auto as_uint16 = Send(mediator, [](auto& b) {
        b.operation(operations::GetProviderInfo()).with_in_val_uint16(0U);
    });
    EXPECT_EQ(OnlyOperation(as_uint16).result, kInvalidArgument);
}

TEST_F(MediatorCapabilitiesTest, FailedProviderInfoStopsTheBatch)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    auto& mediator = MakeMediator();

    const auto response = Send(mediator, [](auto& b) {
        b.operation(operations::GetProviderInfo())
            .with_in_val_uint64(7U)
            .operation(operations::QuerySystemCapabilities())
            .with_in_val_uint16(0U)
            .with_in_val_uint16(0U);
    });
    ASSERT_EQ(response.operations.size(), 1U);
    EXPECT_EQ(response.operations[0].result, kInvalidArgument);
}

// ---------------------------------------------------------------------------
// QUERY_CAPABILITIES
// ---------------------------------------------------------------------------

class MediatorCapabilityMaskTest
    : public MediatorCapabilitiesTest,
      public ::testing::WithParamInterface<std::tuple<common::ProviderCapability, std::vector<std::string>>>
{
};

TEST_P(MediatorCapabilityMaskTest, BothQueriesRespectServiceCapabilitiesBeforeAccessingFactories)
{
    const auto& [capabilities, expected] = GetParam();
    auto test_provider = std::make_shared<StubProvider>(
        "MASKED",
        0U,
        std::make_shared<FakeHandlerFactory>(
            std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}}),
        std::make_shared<FakeKeyFactory>(std::set<Algorithm>{Algorithm::kHmacSha256}),
        false,
        capabilities);
    ASSERT_TRUE(m_manager->RegisterProvider("MASKED", test_provider, common::CryptoProviderType::SOFTWARE));
    auto& mediator = MakeMediator();

    const auto single = QueryCapabilities(mediator, "HMAC-SHA256");
    const auto& single_op = OnlyOperation(single);
    ASSERT_EQ(single_op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(single_op), expected);

    const auto system = SystemCapabilities(mediator);
    const auto& system_op = OnlyOperation(system);
    ASSERT_EQ(system_op.result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_GE(system_op.parameters.size(), 7U);
    EXPECT_EQ(std::get<std::uint16_t>(system_op.parameters[0]), operations::kSystemCapabilitiesDone);
    EXPECT_EQ(std::get<std::uint16_t>(system_op.parameters[2]), 1U);
    EXPECT_EQ(ToString(system_op.parameters[5]), "MASKED");
    const auto algorithm_count = std::get<std::uint16_t>(system_op.parameters[6]);
    EXPECT_EQ(algorithm_count, expected.empty() ? 0U : 1U);
    if (expected.empty())
    {
        EXPECT_EQ(system_op.parameters.size(), 7U);
    }
    else
    {
        ASSERT_GE(system_op.parameters.size(), 9U);
        EXPECT_EQ(ToString(system_op.parameters[7]), "HMAC-SHA256");
        std::size_t index = 8U;
        EXPECT_EQ(ReadOperations(system_op, index), expected);
        EXPECT_EQ(index, system_op.parameters.size());
    }
    EXPECT_EQ(test_provider->HandlerFactoryQueries() > 0U,
              common::HasCapability(capabilities, common::ProviderCapability::kCrypto));
    EXPECT_EQ(test_provider->KeyFactoryQueries() > 0U,
              common::HasCapability(capabilities, common::ProviderCapability::kKeyManagement));
}

INSTANTIATE_TEST_SUITE_P(
    ServiceCapabilities,
    MediatorCapabilityMaskTest,
    ::testing::Values(std::make_tuple(common::ProviderCapability::kNone, std::vector<std::string>{}),
                      std::make_tuple(common::ProviderCapability::kCertManagement, std::vector<std::string>{}),
                      std::make_tuple(common::ProviderCapability::kCrypto, std::vector<std::string>{"MAC"}),
                      std::make_tuple(common::ProviderCapability::kKeyManagement,
                                      std::vector<std::string>{"GENERATE_KEY"}),
                      std::make_tuple(common::ProviderCapability::kCrypto | common::ProviderCapability::kKeyManagement,
                                      std::vector<std::string>{"MAC", "GENERATE_KEY"})));

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesUnionsOperationsAcrossProviders)
{
    Register("MAC_PROV",
             common::CryptoProviderType::SOFTWARE,
             std::make_shared<FakeHandlerFactory>(
                 std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}}));
    Register("KEYGEN_PROV",
             common::CryptoProviderType::HARDWARE,
             nullptr,
             std::make_shared<FakeKeyFactory>(std::set<Algorithm>{Algorithm::kHmacSha256}));
    auto& mediator = MakeMediator();

    const auto response = QueryCapabilities(mediator, "HMAC-SHA256");
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(op), (std::vector<std::string>{"MAC", "GENERATE_KEY"}));
}

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesReportsEveryContextTypeInFixedOrder)
{
    const std::vector<std::string> contexts{"HASH", "MAC", "CIPHER", "SIGN", "VERIFY", "RANDOM"};
    std::set<std::pair<std::string, Algorithm>> supported;
    for (const auto& context : contexts)
    {
        supported.insert({context, Algorithm::kSha256});
    }
    Register("ALL", common::CryptoProviderType::SOFTWARE, std::make_shared<FakeHandlerFactory>(supported));
    auto& mediator = MakeMediator();

    const auto response = QueryCapabilities(mediator, "SHA256");
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(op), contexts);
}

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesWithEmptyNameAsksForDefaultGenerator)
{
    Register("RNG",
             common::CryptoProviderType::SOFTWARE,
             std::make_shared<FakeHandlerFactory>(
                 std::set<std::pair<std::string, Algorithm>>{{"RANDOM", Algorithm::kCtrDrbg}}));
    auto& mediator = MakeMediator();

    const auto response = QueryCapabilities(mediator, "");
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(op), (std::vector<std::string>{"RANDOM"}));
}

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesReportsNoOperationsForUnknownOrUnservedAlgorithm)
{
    Register("HASH_PROV",
             common::CryptoProviderType::SOFTWARE,
             std::make_shared<FakeHandlerFactory>(
                 std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}}));
    auto& mediator = MakeMediator();

    for (const std::string_view name : {"NOT-AN-ALGORITHM", "SHA512"})
    {
        const auto response = QueryCapabilities(mediator, name);
        const auto& op = OnlyOperation(response);
        ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS) << name;
        EXPECT_TRUE(OnlyOperations(op).empty()) << name;
    }
}

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesIgnoresProviderThatFailedToInitialize)
{
    Register(
        "BROKEN",
        common::CryptoProviderType::HARDWARE,
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}}),
        nullptr,
        /*fail_init=*/true);
    auto& mediator = MakeMediator();

    const auto response = QueryCapabilities(mediator, "SHA256");
    EXPECT_TRUE(OnlyOperations(OnlyOperation(response)).empty());
}

TEST_F(MediatorCapabilitiesTest, QueryCapabilitiesRejectsMissingOrMistypedName)
{
    auto& mediator = MakeMediator();

    const auto missing = Send(mediator, [](auto& b) {
        b.operation(operations::QueryCapabilities());
    });
    EXPECT_EQ(OnlyOperation(missing).result, kInvalidArgument);
    EXPECT_TRUE(OnlyOperation(missing).parameters.empty());

    const auto as_number = Send(mediator, [](auto& b) {
        b.operation(operations::QueryCapabilities()).with_in_val_uint64(4U);
    });
    EXPECT_EQ(OnlyOperation(as_number).result, kInvalidArgument);
}

// ---------------------------------------------------------------------------
// SYSTEM_CAPABILITIES
// ---------------------------------------------------------------------------

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesKeepHealthyProviderSupport)
{
    const auto healthy =
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}});
    const auto failed = std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{});
    failed->Fail("HASH", Algorithm::kSha256);
    Register("FAILED", common::CryptoProviderType::HARDWARE, failed);
    Register("HEALTHY", common::CryptoProviderType::SOFTWARE, healthy);
    auto& mediator = MakeMediator();

    const auto response = QueryCapabilities(mediator, "SHA256");
    ASSERT_EQ(OnlyOperation(response).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(response)), std::vector<std::string>{"HASH"});
    EXPECT_EQ(healthy->Calls("HASH", Algorithm::kSha256), 1U);
    const auto healthy_calls = healthy->Calls();
    const auto repeated = QueryCapabilities(mediator, "SHA256");
    ASSERT_EQ(OnlyOperation(repeated).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(repeated)), std::vector<std::string>{"HASH"});
    EXPECT_EQ(healthy->Calls(), healthy_calls);
    EXPECT_EQ(failed->Calls("HASH", Algorithm::kSha256), 2U);
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesDoNotConfuseUnknownWithUnsupported)
{
    const auto factory =
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}});
    factory->Fail("MAC", Algorithm::kHmacSha256);
    Register("PROVIDER", common::CryptoProviderType::SOFTWARE, factory);
    auto& mediator = MakeMediator();

    const auto supported = QueryCapabilities(mediator, "SHA256");
    ASSERT_EQ(OnlyOperation(supported).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(supported)), std::vector<std::string>{"HASH"});

    const auto unknown = QueryCapabilities(mediator, "HMAC-SHA256");
    EXPECT_EQ(OnlyOperation(unknown).result, static_cast<protocol::OperationResult>(CryptoErrorCode::kInternalError));
    EXPECT_TRUE(OnlyOperation(unknown).parameters.empty());

    for (const auto name : {"SHA384", "NOT-IN-CATALOG"})
    {
        const auto unsupported = QueryCapabilities(mediator, name);
        ASSERT_EQ(OnlyOperation(unsupported).result, protocol::OPERATION_RESULT_SUCCESS);
        EXPECT_TRUE(OnlyOperations(OnlyOperation(unsupported)).empty());
    }
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesRetryOnlyFailedProbes)
{
    const auto healthy =
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}});
    const auto failed = std::make_shared<FakeHandlerFactory>(
        std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}});
    failed->Fail("MAC", Algorithm::kHmacSha256);
    Register("HEALTHY", common::CryptoProviderType::SOFTWARE, healthy);
    Register("FAILED", common::CryptoProviderType::HARDWARE, failed);
    auto& mediator = MakeMediator();

    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    const auto healthy_calls = healthy->Calls();
    const auto failed_calls = failed->Calls();
    EXPECT_EQ(failed->Calls("MAC", Algorithm::kHmacSha256), 1U);
    EXPECT_EQ(failed->Calls("HASH", Algorithm::kSha384), 1U);

    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(healthy->Calls(), healthy_calls);
    EXPECT_EQ(failed->Calls(), failed_calls + 1U);
    EXPECT_EQ(failed->Calls("HASH", Algorithm::kSha384), 1U);

    failed->Recover("MAC", Algorithm::kHmacSha256);
    const auto recovered = QueryCapabilities(mediator, "HMAC-SHA256");
    ASSERT_EQ(OnlyOperation(recovered).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(recovered)), std::vector<std::string>{"MAC"});
    EXPECT_EQ(failed->Calls("MAC", Algorithm::kHmacSha256), 3U);
    const auto recovered_calls = failed->Calls();
    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(healthy->Calls(), healthy_calls);
    EXPECT_EQ(failed->Calls(), recovered_calls);
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesTreatPermanentErrorsAsUnsupported)
{
    std::vector<std::shared_ptr<FakeHandlerFactory>> factories;
    for (const auto error : {common::DaemonErrorCode::kUnsupportedOperation,
                             common::DaemonErrorCode::kUnsupportedAlgorithm,
                             common::DaemonErrorCode::kInvalidArgument})
    {
        factories.push_back(std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{}));
        factories.back()->Fail("MAC", Algorithm::kHmacSha256, error);
        Register(
            "PERMANENT" + std::to_string(factories.size()), common::CryptoProviderType::HARDWARE, factories.back());
    }
    auto& mediator = MakeMediator();

    for (int query = 0; query < 2; ++query)
    {
        const auto response = QueryCapabilities(mediator, "HMAC-SHA256");
        ASSERT_EQ(OnlyOperation(response).result, protocol::OPERATION_RESULT_SUCCESS);
        EXPECT_TRUE(OnlyOperations(OnlyOperation(response)).empty());
    }
    for (const auto& factory : factories)
    {
        EXPECT_EQ(factory->Calls("MAC", Algorithm::kHmacSha256), 1U);
    }
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesRetryTransientErrorsOnly)
{
    const auto permanent = std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{});
    const auto transient = std::make_shared<FakeHandlerFactory>(
        std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}});
    permanent->Fail("MAC", Algorithm::kHmacSha256, common::DaemonErrorCode::kUnsupportedOperation);
    // A removed PKCS#11 device maps to kAlgorithmExecutionFailed.
    transient->Fail("MAC", Algorithm::kHmacSha256, common::DaemonErrorCode::kAlgorithmExecutionFailed);
    Register("PERMANENT", common::CryptoProviderType::HARDWARE, permanent);
    Register("TRANSIENT", common::CryptoProviderType::HARDWARE, transient);
    auto& mediator = MakeMediator();

    for (int query = 0; query < 2; ++query)
    {
        const auto response = QueryCapabilities(mediator, "HMAC-SHA256");
        EXPECT_EQ(OnlyOperation(response).result,
                  static_cast<protocol::OperationResult>(CryptoErrorCode::kOperationFailed));
    }
    EXPECT_EQ(permanent->Calls("MAC", Algorithm::kHmacSha256), 1U);
    EXPECT_EQ(transient->Calls("MAC", Algorithm::kHmacSha256), 2U);

    transient->Recover("MAC", Algorithm::kHmacSha256);
    const auto recovered = QueryCapabilities(mediator, "HMAC-SHA256");
    ASSERT_EQ(OnlyOperation(recovered).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(recovered)), std::vector<std::string>{"MAC"});
    EXPECT_EQ(permanent->Calls("MAC", Algorithm::kHmacSha256), 1U);
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesCacheKeyProbesIndependently)
{
    const auto handler = std::make_shared<FakeHandlerFactory>(
        std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}});
    const auto keys = std::make_shared<FakeKeyFactory>(std::set<Algorithm>{Algorithm::kHmacSha256});
    keys->Fail(Algorithm::kHmacSha256);
    Register("PROVIDER", common::CryptoProviderType::SOFTWARE, handler, keys);
    auto& mediator = MakeMediator();

    const auto partial = QueryCapabilities(mediator, "HMAC-SHA256");
    ASSERT_EQ(OnlyOperation(partial).result, static_cast<protocol::OperationResult>(CryptoErrorCode::kInternalError));
    EXPECT_TRUE(OnlyOperation(partial).parameters.empty());
    const auto handler_calls = handler->Calls();
    EXPECT_EQ(keys->Calls(Algorithm::kHmacSha256), 1U);
    EXPECT_EQ(keys->Calls(Algorithm::kSha384), 1U);

    keys->Recover(Algorithm::kHmacSha256);
    const auto recovered = QueryCapabilities(mediator, "HMAC-SHA256");
    ASSERT_EQ(OnlyOperation(recovered).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(recovered)), (std::vector<std::string>{"MAC", "GENERATE_KEY"}));
    EXPECT_EQ(handler->Calls(), handler_calls);
    EXPECT_EQ(keys->Calls(Algorithm::kHmacSha256), 2U);
    EXPECT_EQ(keys->Calls(Algorithm::kSha384), 1U);
}

TEST_F(MediatorCapabilitiesTest, SelectiveSystemListingReturnsConfirmedSupport)
{
    const auto factory =
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}});
    factory->Fail("MAC", Algorithm::kHmacSha256);
    Register("PROVIDER", common::CryptoProviderType::SOFTWARE, factory);
    auto& mediator = MakeMediator();

    const auto response = SystemCapabilities(mediator);
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_EQ(op.parameters.size(), 10U);
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[6]), 1U);
    EXPECT_EQ(ToString(op.parameters[7]), "SHA256");
    std::size_t index = 8U;
    EXPECT_EQ(ReadOperations(op, index), std::vector<std::string>{"HASH"});
    EXPECT_EQ(index, op.parameters.size());
}

TEST_F(MediatorCapabilitiesTest, SelectiveSystemListingDoesNotReportUnknownAsEmpty)
{
    const auto factory = std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{});
    factory->Fail("HASH", Algorithm::kSha256);
    Register("PROVIDER", common::CryptoProviderType::SOFTWARE, factory);
    auto& mediator = MakeMediator();

    const auto response = SystemCapabilities(mediator);
    EXPECT_EQ(OnlyOperation(response).result, static_cast<protocol::OperationResult>(CryptoErrorCode::kInternalError));
    EXPECT_TRUE(OnlyOperation(response).parameters.empty());
    factory->Recover("HASH", Algorithm::kSha256);
    const auto recovered = SystemCapabilities(mediator);
    ASSERT_EQ(OnlyOperation(recovered).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(std::get<std::uint16_t>(OnlyOperation(recovered).parameters[6]), 0U);
}

TEST_F(MediatorCapabilitiesTest, SelectiveSystemPagesKeepGenerationWhenUnionIsUnchanged)
{
    const auto failed = std::make_shared<FakeHandlerFactory>(
        std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}});
    failed->Fail("MAC", Algorithm::kHmacSha256);
    Register("FAILED", common::CryptoProviderType::HARDWARE, failed);
    for (std::size_t p = 1U; p < ::score::crypto::SystemCapabilities::kMaxProviders; ++p)
    {
        Register(
            "P" + std::to_string(p), common::CryptoProviderType::SOFTWARE, std::make_shared<AcceptAllHandlerFactory>());
    }
    auto& mediator = MakeMediator();

    const auto first = SystemCapabilities(mediator);
    ASSERT_EQ(OnlyOperation(first).result, protocol::OPERATION_RESULT_SUCCESS);
    const auto next = std::get<std::uint16_t>(OnlyOperation(first).parameters[0]);
    const auto generation = std::get<std::uint16_t>(OnlyOperation(first).parameters[1]);
    ASSERT_NE(next, operations::kSystemCapabilitiesDone);
    const auto second = SystemCapabilities(mediator, next, generation);
    ASSERT_EQ(OnlyOperation(second).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(std::get<std::uint16_t>(OnlyOperation(second).parameters[1]), generation);
    EXPECT_EQ(failed->Calls("MAC", Algorithm::kHmacSha256), 2U);

    failed->Recover("MAC", Algorithm::kHmacSha256);
    const auto recovered = SystemCapabilities(mediator, next, generation);
    ASSERT_EQ(OnlyOperation(recovered).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(std::get<std::uint16_t>(OnlyOperation(recovered).parameters[1]), generation);
    EXPECT_EQ(failed->Calls("MAC", Algorithm::kHmacSha256), 3U);
}

TEST_F(MediatorCapabilitiesTest, SelectiveSystemPagesRejectGenerationWhenRetryAddsSupport)
{
    const auto failed = std::make_shared<FakeHandlerFactory>(
        std::set<std::pair<std::string, Algorithm>>{{"MAC", Algorithm::kHmacSha256}});
    failed->Fail("MAC", Algorithm::kHmacSha256);
    Register("FAILED", common::CryptoProviderType::HARDWARE, failed);
    std::set<std::pair<std::string, Algorithm>> hashes;
    for (const auto& row : ::score::crypto::kAlgorithmCatalog)
    {
        hashes.emplace("HASH", row.id);
    }
    for (std::size_t p = 1U; p < ::score::crypto::SystemCapabilities::kMaxProviders; ++p)
    {
        Register("P" + std::to_string(p),
                 common::CryptoProviderType::SOFTWARE,
                 std::make_shared<FakeHandlerFactory>(hashes));
    }
    auto& mediator = MakeMediator();

    const auto first = SystemCapabilities(mediator);
    ASSERT_EQ(OnlyOperation(first).result, protocol::OPERATION_RESULT_SUCCESS);
    const auto next = std::get<std::uint16_t>(OnlyOperation(first).parameters[0]);
    const auto generation = std::get<std::uint16_t>(OnlyOperation(first).parameters[1]);
    ASSERT_NE(next, operations::kSystemCapabilitiesDone);

    failed->Recover("MAC", Algorithm::kHmacSha256);
    const auto replaced = SystemCapabilities(mediator, next, generation);
    EXPECT_EQ(OnlyOperation(replaced).result,
              static_cast<protocol::OperationResult>(CryptoErrorCode::kInvalidOperation));
    const auto restarted = SystemCapabilities(mediator);
    ASSERT_EQ(OnlyOperation(restarted).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_NE(std::get<std::uint16_t>(OnlyOperation(restarted).parameters[1]), generation);
}

TEST_F(MediatorCapabilitiesTest, SelectiveQueriesRetainCacheWhenProviderInitializes)
{
    const auto healthy = std::make_shared<AcceptAllHandlerFactory>();
    Register("HEALTHY", common::CryptoProviderType::SOFTWARE, healthy);
    const auto late = std::make_shared<StubProvider>(
        "LATE",
        m_next_id,
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}}),
        nullptr,
        true);
    ASSERT_TRUE(m_manager->RegisterProvider("LATE", late, common::CryptoProviderType::HARDWARE));
    auto& mediator = MakeMediator();
    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    const auto calls = healthy->Calls();

    late->SetFailInit(false);
    ASSERT_NE(m_manager->GetProvider("LATE"), nullptr);
    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(healthy->Calls(), calls);
}

TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesListsProvidersByIdThenSupportedCatalogRows)
{
    Register("ZETA",
             common::CryptoProviderType::SOFTWARE,
             std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{
                 {"HASH", Algorithm::kSha256}, {"RANDOM", Algorithm::kCtrDrbg}}));
    Register("ALPHA",
             common::CryptoProviderType::HARDWARE,
             nullptr,
             std::make_shared<FakeKeyFactory>(std::set<Algorithm>{Algorithm::kHmacSha256}));
    Register("MIDDLE", common::CryptoProviderType::SPECIALIZED, nullptr);
    auto& mediator = MakeMediator();

    const auto response = SystemCapabilities(mediator);
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);

    std::size_t i = 0U;
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[i++]), operations::kSystemCapabilitiesDone);
    EXPECT_NE(std::get<std::uint16_t>(op.parameters[i++]), 0U);
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[i++]), 3U);
    const std::vector<std::tuple<std::uint16_t, std::uint8_t, std::string>> providers{
        {0U, 2U, "ZETA"}, {1U, 1U, "ALPHA"}, {2U, 0U, "MIDDLE"}};
    for (const auto& [id, wire_type, name] : providers)
    {
        EXPECT_EQ(std::get<std::uint16_t>(op.parameters[i++]), id);
        EXPECT_EQ(std::get<std::uint8_t>(op.parameters[i++]), wire_type);
        EXPECT_EQ(ToString(op.parameters[i++]), name);
    }

    // Catalog order; rows no provider serves are omitted.
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[i++]), 3U);
    const std::vector<std::pair<std::string, std::vector<std::string>>> algorithms{
        {"SHA256", {"HASH"}}, {"HMAC-SHA256", {"GENERATE_KEY"}}, {"CTR-DRBG", {"RANDOM"}}};
    for (const auto& [name, ops] : algorithms)
    {
        EXPECT_EQ(ToString(op.parameters.at(i++)), name);
        EXPECT_EQ(ReadOperations(op, i), ops) << name;
    }
    EXPECT_EQ(i, op.parameters.size());
}

TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesLeavesOutProviderThatFailedToInitialize)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    Register(
        "BROKEN",
        common::CryptoProviderType::HARDWARE,
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}}),
        nullptr,
        /*fail_init=*/true);
    auto& mediator = MakeMediator();

    const auto response = SystemCapabilities(mediator);
    const auto& op = OnlyOperation(response);
    ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_EQ(op.parameters.size(), 1U + 1U + 1U + 3U + 1U);
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[0]), operations::kSystemCapabilitiesDone);
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[2]), 1U);
    EXPECT_EQ(ToString(op.parameters[5]), "SW_PROV");
    EXPECT_EQ(std::get<std::uint16_t>(op.parameters[6]), 0U);
}

TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesRefusesMoreProvidersThanTheClientHolds)
{
    for (std::size_t i = 0U; i <= ::score::crypto::SystemCapabilities::kMaxProviders; ++i)
    {
        Register("P" + std::to_string(i), common::CryptoProviderType::SOFTWARE, nullptr);
    }
    auto& mediator = MakeMediator();

    const auto response = SystemCapabilities(mediator);
    const auto& op = OnlyOperation(response);
    EXPECT_EQ(op.result, static_cast<protocol::OperationResult>(CryptoErrorCode::kInsufficientBufferSize));
    EXPECT_TRUE(op.parameters.empty());
}

TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesRejectsMissingOrOutOfRangeCursor)
{
    Register("SW_PROV", common::CryptoProviderType::SOFTWARE, nullptr);
    auto& mediator = MakeMediator();

    const auto missing = Send(mediator, [](auto& b) {
        b.operation(operations::QuerySystemCapabilities());
    });
    EXPECT_EQ(OnlyOperation(missing).result, kInvalidArgument);

    const auto missing_generation = Send(mediator, [](auto& b) {
        b.operation(operations::QuerySystemCapabilities()).with_in_val_uint16(0U);
    });
    EXPECT_EQ(OnlyOperation(missing_generation).result, kInvalidArgument);

    const auto generation = std::get<std::uint16_t>(OnlyOperation(SystemCapabilities(mediator)).parameters.at(1));
    const auto past_end = SystemCapabilities(mediator, std::numeric_limits<std::uint16_t>::max(), generation);
    EXPECT_EQ(OnlyOperation(past_end).result, kInvalidArgument);
}

// The largest listing the client accepts: kMaxProviders providers with
// maximum-length names, each serving every catalog row with every operation.
// Every page must serialize within the IPC frame, and the pages together must
// list everything exactly once.
TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesPagesFitTheIpcFrameAndListEverything)
{
    std::set<Algorithm> every_algorithm;
    for (const auto& row : ::score::crypto::kAlgorithmCatalog)
    {
        every_algorithm.insert(row.id);
    }
    for (std::size_t p = 0U; p < ::score::crypto::SystemCapabilities::kMaxProviders; ++p)
    {
        auto name = "P" + std::to_string(p);
        name.resize(common::kMaxProviderNameLength, 'x');
        Register(name,
                 common::CryptoProviderType::SOFTWARE,
                 std::make_shared<AcceptAllHandlerFactory>(),
                 std::make_shared<FakeKeyFactory>(every_algorithm));
    }
    auto& mediator = MakeMediator();
    const ipc::protocol::FlatBufferCodec codec;

    std::vector<std::string> providers;
    std::vector<std::string> algorithms;
    std::size_t pages = 0U;
    std::uint16_t cursor = 0U;
    std::uint16_t generation = 0U;
    do
    {
        const auto response = SystemCapabilities(mediator, cursor, generation);
        const auto& op = OnlyOperation(response);
        ASSERT_EQ(op.result, protocol::OPERATION_RESULT_SUCCESS) << "cursor " << cursor;
        const auto bytes = codec.SerializeResponse(response);
        ASSERT_TRUE(bytes.has_value()) << "page at cursor " << cursor << " exceeds the IPC frame";
        EXPECT_LE(bytes.value().size(), ipc::protocol_config::kMaxSerializedBytes);

        std::size_t i = 0U;
        const auto next = std::get<std::uint16_t>(op.parameters.at(i++));
        const auto page_generation = std::get<std::uint16_t>(op.parameters.at(i++));
        if (cursor != 0U)
        {
            EXPECT_EQ(page_generation, generation);
        }
        generation = page_generation;
        const auto provider_count = std::get<std::uint16_t>(op.parameters.at(i++));
        for (std::uint16_t n = 0U; n < provider_count; ++n)
        {
            i += 2U;
            providers.push_back(ToString(op.parameters.at(i++)));
        }
        const auto algorithm_count = std::get<std::uint16_t>(op.parameters.at(i++));
        for (std::uint16_t n = 0U; n < algorithm_count; ++n)
        {
            algorithms.push_back(ToString(op.parameters.at(i++)));
            EXPECT_FALSE(ReadOperations(op, i).empty());
        }
        EXPECT_EQ(i, op.parameters.size());
        ASSERT_TRUE((next == operations::kSystemCapabilitiesDone) || (next > cursor));
        cursor = next;
        ++pages;
    } while (cursor != operations::kSystemCapabilitiesDone);

    EXPECT_GT(pages, 1U);
    EXPECT_EQ(providers.size(), ::score::crypto::SystemCapabilities::kMaxProviders);
    ASSERT_EQ(algorithms.size(), std::size(::score::crypto::kAlgorithmCatalog));
    for (std::size_t n = 0U; n < algorithms.size(); ++n)
    {
        EXPECT_EQ(algorithms[n], ::score::crypto::kAlgorithmCatalog[n].name);
    }
}

// A client must not be able to make the daemon ask the backends again, or
// retry a provider that failed to initialize, by repeating queries.
TEST_F(MediatorCapabilitiesTest, RepeatedQueriesDoNotAskTheProvidersAgain)
{
    const auto factory = std::make_shared<AcceptAllHandlerFactory>();
    const auto broken = std::make_shared<StubProvider>("BROKEN", 0U, nullptr, nullptr, /*fail_init=*/true);
    ASSERT_TRUE(m_manager->RegisterProvider("BROKEN", broken, common::CryptoProviderType::HARDWARE));
    ASSERT_TRUE(m_manager->RegisterProvider(
        "SW_PROV", std::make_shared<StubProvider>("SW_PROV", 1U, factory), common::CryptoProviderType::SOFTWARE));
    m_next_id = 2U;
    auto& mediator = MakeMediator();
    EXPECT_EQ(factory->Calls(), 0U);

    ASSERT_EQ(OnlyOperation(QueryCapabilities(mediator, "SHA256")).result, protocol::OPERATION_RESULT_SUCCESS);
    const auto calls = factory->Calls();
    const auto init_attempts = broken->InitAttempts();
    EXPECT_GT(calls, 0U);

    for (int round = 0; round < 3; ++round)
    {
        EXPECT_EQ(ListedProviders(mediator), std::vector<std::string>{"SW_PROV"});
        EXPECT_EQ(OnlyOperation(QueryCapabilities(mediator, "AES-128-GCM")).result, protocol::OPERATION_RESULT_SUCCESS);
        EXPECT_EQ(OnlyOperation(ProviderInfo(mediator, 0U)).result, protocol::OPERATION_RESULT_SUCCESS);
        EXPECT_EQ(OnlyOperation(ProviderInfo(mediator, 1U)).result, protocol::OPERATION_RESULT_SUCCESS);
    }

    EXPECT_EQ(factory->Calls(), calls);
    EXPECT_EQ(broken->InitAttempts(), init_attempts);
}

// A provider that failed at startup and was initialized later, here by a
// lookup as a context creation retry does, is reported from then on.
TEST_F(MediatorCapabilitiesTest, CapabilitiesAppearAfterProviderInitializes)
{
    const auto late = std::make_shared<StubProvider>(
        "LATE",
        0U,
        std::make_shared<FakeHandlerFactory>(std::set<std::pair<std::string, Algorithm>>{{"HASH", Algorithm::kSha256}}),
        nullptr,
        /*fail_init=*/true);
    ASSERT_TRUE(m_manager->RegisterProvider("LATE", late, common::CryptoProviderType::HARDWARE));
    auto& mediator = MakeMediator();

    EXPECT_EQ(OnlyOperation(ProviderInfo(mediator, 0U)).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_TRUE(OnlyOperations(OnlyOperation(QueryCapabilities(mediator, "SHA256"))).empty());
    EXPECT_TRUE(ListedProviders(mediator).empty());

    late->SetFailInit(false);
    ASSERT_NE(m_manager->GetProvider("LATE"), nullptr);

    EXPECT_EQ(OnlyOperation(ProviderInfo(mediator, 0U)).result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_EQ(OnlyOperations(OnlyOperation(QueryCapabilities(mediator, "SHA256"))), std::vector<std::string>{"HASH"});
    EXPECT_EQ(ListedProviders(mediator), std::vector<std::string>{"LATE"});
}

// A listing never mixes two snapshots: a later page asked for with the
// generation of a replaced snapshot is refused, and the first page of a new
// listing reports the new generation.
TEST_F(MediatorCapabilitiesTest, SystemCapabilitiesRefusesPageOfReplacedSnapshot)
{
    for (std::size_t p = 0U; p < ::score::crypto::SystemCapabilities::kMaxProviders - 1U; ++p)
    {
        Register(
            "P" + std::to_string(p), common::CryptoProviderType::SOFTWARE, std::make_shared<AcceptAllHandlerFactory>());
    }
    const auto late = std::make_shared<StubProvider>("LATE", m_next_id, nullptr, nullptr, /*fail_init=*/true);
    ASSERT_TRUE(m_manager->RegisterProvider("LATE", late, common::CryptoProviderType::HARDWARE));
    auto& mediator = MakeMediator();

    const auto first = SystemCapabilities(mediator);
    const auto& first_op = OnlyOperation(first);
    ASSERT_EQ(first_op.result, protocol::OPERATION_RESULT_SUCCESS);
    const auto next = std::get<std::uint16_t>(first_op.parameters.at(0));
    const auto generation = std::get<std::uint16_t>(first_op.parameters.at(1));
    ASSERT_NE(next, operations::kSystemCapabilitiesDone);

    EXPECT_EQ(OnlyOperation(SystemCapabilities(mediator, next, generation)).result, protocol::OPERATION_RESULT_SUCCESS);

    late->SetFailInit(false);
    ASSERT_NE(m_manager->GetProvider("LATE"), nullptr);

    EXPECT_EQ(OnlyOperation(SystemCapabilities(mediator, next, generation)).result,
              static_cast<protocol::OperationResult>(CryptoErrorCode::kInvalidOperation));
    const auto restarted = SystemCapabilities(mediator);
    const auto& restarted_op = OnlyOperation(restarted);
    ASSERT_EQ(restarted_op.result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_NE(std::get<std::uint16_t>(restarted_op.parameters.at(1)), generation);
    EXPECT_EQ(ListedProviders(mediator).size(), ::score::crypto::SystemCapabilities::kMaxProviders);
}

}  // namespace
}  // namespace score::crypto::daemon::mediator
