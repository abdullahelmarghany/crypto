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

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <variant>
#include <vector>

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"
#include "score/crypto/src/daemon/provider/handler/i_crypto_handler_factory.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/mac_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/i_provider.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/provider_openssl.hpp"
#include "score/crypto/types/key.hpp"
#include "score/tests/utility/test_utility.hpp"

namespace common = score::crypto::daemon::common;
namespace key_management = score::crypto::daemon::key_management;
namespace provider = score::crypto::daemon::provider;
namespace handler = score::crypto::daemon::provider::handler;
namespace mac_ops = handler::mac_handler_operations;

namespace
{

using Bytes = std::vector<std::uint8_t>;
using ExecuteResult = score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>;

constexpr std::size_t kTagSize = 32U;

/// Reads @p name from the shared MAC test vectors, which score/tests/test_vectors/mac/reference.md describes.
Bytes ReadVector(const char* name)
{
    return tests::utility::read_bin(std::string{"score/tests/test_vectors/mac/"} + name);
}

/// The HMAC-SHA256 key every vector uses.
const Bytes& KeyBytes()
{
    static const Bytes bytes = ReadVector("key_aes_256.key");
    return bytes;
}

/// "Hello, World!"
const Bytes& Message()
{
    static const Bytes bytes = ReadVector("input_hello_world.bin");
    return bytes;
}

/// HMAC-SHA256(KeyBytes(), Message()).
const Bytes& MessageTag()
{
    static const Bytes bytes = ReadVector("hmac_sha256_hello_world.bin");
    return bytes;
}

/// HMAC-SHA256(KeyBytes(), "").
const Bytes& EmptyTag()
{
    static const Bytes bytes = ReadVector("hmac_sha256_empty.bin");
    return bytes;
}

score::cpp::span<const std::uint8_t> In(const std::uint8_t* data, std::size_t size)
{
    return score::cpp::span<const std::uint8_t>{data, size};
}

score::cpp::span<const std::uint8_t> In(const Bytes& buffer)
{
    return In(buffer.data(), buffer.size());
}

score::cpp::span<std::uint8_t> Out(Bytes& buffer)
{
    return score::cpp::span<std::uint8_t>{buffer.data(), buffer.size()};
}

/// Asserts a one-element uint64_t response and returns its value.
void ExpectSize(const ExecuteResult& result, std::uint64_t expected)
{
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* value = std::get_if<std::uint64_t>(&result.value().front());
    ASSERT_NE(value, nullptr);
    EXPECT_EQ(*value, expected);
}

void ExpectVerdict(const ExecuteResult& result, bool expected)
{
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result.value().size(), 1U);
    const auto* value = std::get_if<bool>(&result.value().front());
    ASSERT_NE(value, nullptr);
    EXPECT_EQ(*value, expected);
}

void ExpectError(const ExecuteResult& result, common::DaemonErrorCode expected)
{
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), expected);
}

class ProviderMacTest : public ::testing::Test
{
  protected:
    static void SetUpTestSuite()
    {
        provider_ = std::make_shared<provider::score_provider::openssl::OpenSSL>();
        ASSERT_TRUE(provider_->Initialize(provider::ProviderInitContext{0, "OPENSSL"}));
        auto key_factory = provider_->GetKeyFactory();
        ASSERT_NE(key_factory, nullptr);

        key_management::KeyImportRequest request{};
        ASSERT_FALSE(KeyBytes().empty());
        request.key_data = KeyBytes().data();
        request.key_data_size = KeyBytes().size();
        request.algorithm = Algorithm();
        request.permissions = score::crypto::KeyOperationPermission::kMac;
        auto imported = key_factory->ImportKey(request);
        ASSERT_TRUE(imported.has_value());
        key_ = std::move(imported.value());
    }

    static void TearDownTestSuite()
    {
        if (key_ != nullptr)
        {
            static_cast<void>(key_->Release());
            key_.reset();
        }
        if (provider_ != nullptr)
        {
            provider_->Shutdown();
            provider_.reset();
        }
    }

    void SetUp() override
    {
        // A missing vector file reads as empty, and the tests index into the message and the tags.
        ASSERT_EQ(KeyBytes().size(), 32U);
        ASSERT_GT(Message().size(), 1U);
        ASSERT_EQ(MessageTag().size(), kTagSize);
        ASSERT_EQ(EmptyTag().size(), kTagSize);
        mac_ = CreateHandler();
        ASSERT_NE(mac_, nullptr);
        ASSERT_TRUE(mac_->InitializeContext(BoundKeyParams()).has_value());
    }

    static score::crypto::AlgorithmDescriptor Algorithm()
    {
        return score::crypto::GetAlgorithmDescriptor("HMAC-SHA256").value();
    }

    static common::Handler::Sptr CreateHandler()
    {
        auto factory = provider_->GetCryptoHandlerFactory();
        EXPECT_NE(factory, nullptr);
        auto created = factory->CreateHandler("MAC", Algorithm());
        EXPECT_TRUE(created.has_value());
        return created.has_value() ? created.value() : nullptr;
    }

    static common::InitializationParams BoundKeyParams()
    {
        common::InitializationParams params;
        params.provider_id = provider_->GetProviderId();
        params.context_node_id = 1U;
        params.key_node_id = 1U;
        params.bound_key_handler = key_.get();
        return params;
    }

    /// BoundKeyParams() with the CTX_CREATE ContextMode byte for @p mode at common::kContextModeParamIndex.
    static common::InitializationParams BoundKeyParams(score::crypto::OperationMode mode)
    {
        auto params = BoundKeyParams();
        params.context_creation_params.assign(common::kContextModeParamIndex, std::uint64_t{0U});
        params.context_creation_params.push_back(static_cast<std::uint8_t>(common::ToContextMode(mode)));
        return params;
    }

    static ExecuteResult Execute(common::Handler& mac,
                                 common::OperationAction action,
                                 common::RequestParameters request = {})
    {
        return mac.Execute({common::actors::OP_ACTOR_MAC_HANDLER, action}, request);
    }

    ExecuteResult Execute(common::OperationAction action, common::RequestParameters request = {})
    {
        return Execute(*mac_, action, std::move(request));
    }

    /// Runs INIT, UPDATE(Message()) and FINALIZE on @p mac and expects MessageTag().
    static void ExpectStreamProducesKnownTag(common::Handler& mac)
    {
        ASSERT_TRUE(Execute(mac, mac_ops::MAC_INIT).has_value());
        ASSERT_TRUE(Execute(mac, mac_ops::MAC_UPDATE, {In(Message())}).has_value());
        Bytes tag(kTagSize);
        ExpectSize(Execute(mac, mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
        EXPECT_EQ(tag, MessageTag());
    }

    static std::shared_ptr<provider::IProvider> provider_;
    static key_management::IKeyHandler::Sptr key_;
    common::Handler::Sptr mac_;
};

std::shared_ptr<provider::IProvider> ProviderMacTest::provider_;
key_management::IKeyHandler::Sptr ProviderMacTest::key_;

TEST_F(ProviderMacTest, SingleShotProducesKnownTag)
{
    Bytes tag(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_SS, {In(Message()), Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, SingleShotOverEmptyMessageProducesKnownTag)
{
    Bytes tag(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_SS, {In(nullptr, 0U), Out(tag)}), kTagSize);
    EXPECT_EQ(tag, EmptyTag());
}

TEST_F(ProviderMacTest, StreamingAcrossChunksProducesKnownTag)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message().data(), 1U)}).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message().data() + 1U, Message().size() - 1U)}).has_value());

    Bytes tag(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, FinalizeRejectsADataChunkAndKeepsStream)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());

    Bytes tag(kTagSize);
    ExpectError(Execute(mac_ops::MAC_FINALIZE, {Out(tag), In(Message())}), common::DaemonErrorCode::kInvalidArgument);

    ExpectSize(Execute(mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, FinalizeRejectsShortTagAndKeepsStream)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());

    Bytes short_tag(kTagSize - 1U);
    ExpectError(Execute(mac_ops::MAC_FINALIZE, {Out(short_tag)}), common::DaemonErrorCode::kInsufficientBufferSize);

    Bytes tag(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, VerifyAcceptsMatchingTagAndRejectsTamperedTag)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());
    ExpectVerdict(Execute(mac_ops::MAC_VERIFY, {In(MessageTag())}), true);

    auto tampered = MessageTag();
    tampered[0U] ^= 0x01U;
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());
    ExpectVerdict(Execute(mac_ops::MAC_VERIFY, {In(tampered)}), false);
}

TEST_F(ProviderMacTest, VerifyRejectsWrongLengthTagAndKeepsStream)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());

    const Bytes short_tag(MessageTag().begin(), MessageTag().end() - 1);
    Bytes long_tag = MessageTag();
    long_tag.push_back(0x00U);
    ExpectError(Execute(mac_ops::MAC_VERIFY, {In(short_tag)}), common::DaemonErrorCode::kInvalidArgument);
    ExpectError(Execute(mac_ops::MAC_VERIFY, {In(long_tag)}), common::DaemonErrorCode::kInvalidArgument);

    ExpectVerdict(Execute(mac_ops::MAC_VERIFY, {In(MessageTag())}), true);
}

TEST_F(ProviderMacTest, GetSizeReportsTagLength)
{
    ExpectSize(Execute(mac_ops::MAC_GET_SIZE), kTagSize);
}

TEST_F(ProviderMacTest, SingleShotRejectsMalformedRequests)
{
    Bytes tag(kTagSize);
    Bytes short_tag(kTagSize - 1U);

    ExpectError(Execute(mac_ops::MAC_SS, {In(Message())}), common::DaemonErrorCode::kInsufficientParameters);
    ExpectError(Execute(mac_ops::MAC_SS, {In(Message()), In(tag)}), common::DaemonErrorCode::kInvalidDataType);
    ExpectError(Execute(mac_ops::MAC_SS, {In(Message()), Out(short_tag)}),
                common::DaemonErrorCode::kInsufficientBufferSize);
}

TEST_F(ProviderMacTest, RejectsMalformedStreamingRequestsAndKeepsStream)
{
    Bytes tag(kTagSize);
    const std::uint64_t scalar{1U};

    ExpectError(Execute(mac_ops::MAC_INIT, {In(Message()), In(Message())}), common::DaemonErrorCode::kInvalidArgument);
    ExpectError(Execute(mac_ops::MAC_INIT, {scalar}), common::DaemonErrorCode::kInvalidDataType);
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());

    ExpectError(Execute(mac_ops::MAC_UPDATE, {In(Message()), In(Message())}),
                common::DaemonErrorCode::kInvalidArgument);
    ExpectError(Execute(mac_ops::MAC_UPDATE, {scalar}), common::DaemonErrorCode::kInvalidDataType);
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());

    ExpectError(Execute(mac_ops::MAC_FINALIZE, {}), common::DaemonErrorCode::kInsufficientParameters);
    ExpectError(Execute(mac_ops::MAC_FINALIZE, {Out(tag), In(Message()), In(Message())}),
                common::DaemonErrorCode::kInvalidArgument);
    ExpectError(Execute(mac_ops::MAC_FINALIZE, {In(tag)}), common::DaemonErrorCode::kInvalidDataType);
    ExpectError(Execute(mac_ops::MAC_FINALIZE, {Out(tag), scalar}), common::DaemonErrorCode::kInvalidArgument);

    ExpectError(Execute(mac_ops::MAC_VERIFY, {}), common::DaemonErrorCode::kInsufficientParameters);
    ExpectError(Execute(mac_ops::MAC_VERIFY, {scalar}), common::DaemonErrorCode::kInvalidDataType);

    ExpectSize(Execute(mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, SingleShotIsRejectedWhileAStreamIsOpenAndLeavesTheStreamIntact)
{
    Bytes tag(kTagSize);
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ExpectError(Execute(mac_ops::MAC_SS, {In(Message()), Out(tag)}), common::DaemonErrorCode::kOperationInProgress);

    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());
    ExpectError(Execute(mac_ops::MAC_SS, {In(Message()), Out(tag)}), common::DaemonErrorCode::kOperationInProgress);

    ExpectSize(Execute(mac_ops::MAC_FINALIZE, {Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
}

TEST_F(ProviderMacTest, UpdateWithoutInitIsRejected)
{
    ExpectError(Execute(mac_ops::MAC_UPDATE, {In(Message())}), common::DaemonErrorCode::kInvalidStreamOperation);
}

TEST_F(ProviderMacTest, ResetEndsTheStreamAndKeepsTheKey)
{
    ASSERT_TRUE(Execute(mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_UPDATE, {In(Message())}).has_value());
    ASSERT_TRUE(Execute(mac_ops::MAC_RESET).has_value());

    Bytes tag(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_SS, {In(Message()), Out(tag)}), kTagSize);
    EXPECT_EQ(tag, MessageTag());
    ExpectStreamProducesKnownTag(*mac_);
}

TEST_F(ProviderMacTest, SingleShotThenStreamingOnSameHandler)
{
    Bytes first(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_SS, {In(Message()), Out(first)}), kTagSize);
    EXPECT_EQ(first, MessageTag());

    Bytes second(kTagSize);
    ExpectSize(Execute(mac_ops::MAC_SS, {In(Message()), Out(second)}), kTagSize);
    EXPECT_EQ(second, MessageTag());

    ExpectStreamProducesKnownTag(*mac_);
}

TEST_F(ProviderMacTest, WithoutBoundKeyIsRejectedAndResetDoesNotBindOne)
{
    auto unbound = CreateHandler();
    ASSERT_NE(unbound, nullptr);
    common::InitializationParams params;
    params.provider_id = provider_->GetProviderId();
    ASSERT_TRUE(unbound->InitializeContext(params).has_value());

    Bytes tag(kTagSize);
    ExpectError(Execute(*unbound, mac_ops::MAC_SS, {In(Message()), Out(tag)}), common::DaemonErrorCode::kKeySlotEmpty);

    ASSERT_TRUE(Execute(*unbound, mac_ops::MAC_RESET).has_value());
    ExpectError(Execute(*unbound, mac_ops::MAC_INIT), common::DaemonErrorCode::kKeySlotEmpty);
    ExpectError(Execute(*unbound, mac_ops::MAC_SS, {In(Message()), Out(tag)}), common::DaemonErrorCode::kKeySlotEmpty);
}

TEST_F(ProviderMacTest, VerifyModeSingleShotReturnsAVerdictAndFinalizeIsRejected)
{
    auto verifier = CreateHandler();
    ASSERT_NE(verifier, nullptr);
    ASSERT_TRUE(verifier->InitializeContext(BoundKeyParams(score::crypto::OperationMode::kVerify)).has_value());

    auto tampered = MessageTag();
    tampered[0U] ^= 0x01U;
    ExpectVerdict(Execute(*verifier, mac_ops::MAC_SS, {In(Message()), In(MessageTag())}), true);
    ExpectVerdict(Execute(*verifier, mac_ops::MAC_SS, {In(nullptr, 0U), In(EmptyTag())}), true);
    ExpectVerdict(Execute(*verifier, mac_ops::MAC_SS, {In(Message()), In(tampered)}), false);

    const Bytes short_tag(MessageTag().begin(), MessageTag().end() - 1);
    ExpectError(Execute(*verifier, mac_ops::MAC_SS, {In(Message()), In(short_tag)}),
                common::DaemonErrorCode::kInvalidArgument);
    ExpectError(Execute(*verifier, mac_ops::MAC_SS, {In(Message())}), common::DaemonErrorCode::kInsufficientParameters);

    ASSERT_TRUE(Execute(*verifier, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*verifier, mac_ops::MAC_UPDATE, {In(Message())}).has_value());
    Bytes tag(kTagSize);
    ExpectError(Execute(*verifier, mac_ops::MAC_FINALIZE, {Out(tag)}), common::DaemonErrorCode::kInvalidOperation);
    EXPECT_EQ(tag, Bytes(kTagSize)) << "A verify-mode context hands out no tag";
    ExpectVerdict(Execute(*verifier, mac_ops::MAC_VERIFY, {In(MessageTag())}), true);

    // Reset keeps the operation mode.
    ASSERT_TRUE(Execute(*verifier, mac_ops::MAC_RESET).has_value());
    ExpectVerdict(Execute(*verifier, mac_ops::MAC_SS, {In(Message()), In(MessageTag())}), true);
}

TEST_F(ProviderMacTest, HmacInitRejectsIv)
{
    const Bytes iv(16U, 0x00U);
    ExpectError(Execute(mac_ops::MAC_INIT, {In(iv)}), common::DaemonErrorCode::kInvalidArgument);
}

}  // namespace
