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
#include <string_view>

#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_management_operations.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"
#include "score/crypto/src/daemon/mediator/mediator_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/hash_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/mac_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/i_provider.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/operations/hash/pkcs11_hash_executor.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/operations/hash/pkcs11_hash_handler.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/operations/mac/pkcs11_mac_executor.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/pkcs11_module.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/pkcs11_provider.hpp"
#include "score/crypto/src/daemon/provider/provider_capability_query.hpp"
#include "score/crypto/tests/pkcs11/pkcs11_digest_stub.hpp"
#include "score/crypto/tests/pkcs11/pkcs11_test_env_setup.hpp"
#include "score/tests/utility/test_utility.hpp"

namespace common = score::crypto::daemon::common;
namespace provider = score::crypto::daemon::provider;
namespace pkcs11 = score::crypto::daemon::provider::pkcs11;
namespace handler = score::crypto::daemon::provider::handler;
namespace key_management = score::crypto::daemon::key_management;
namespace ops = score::crypto::daemon::provider::handler::hash_handler_operations;
namespace mac_ops = score::crypto::daemon::provider::handler::mac_handler_operations;

namespace
{

using score::crypto::tests::pkcs11::ConfigureDigestFinalStub;
using score::crypto::tests::pkcs11::DigestFinalStub;

/// Catalog row of @p name; the daemon resolves names before a provider sees them.
score::crypto::AlgorithmDescriptor Row(std::string_view name)
{
    const auto row = score::crypto::GetAlgorithmDescriptor(name);
    EXPECT_TRUE(row.has_value()) << "not in the catalog: " << name;
    return row.value_or(score::crypto::AlgorithmDescriptor{});
}

/// Helper to build an OperationIdentifier for hash operations.
common::OperationIdentifier MakeHashOp(common::OperationAction action)
{
    common::OperationIdentifier id{};
    id.operationActor = common::actors::OP_ACTOR_HASH_HANDLER;
    id.operationAction = action;
    return id;
}

/// @brief Helper to extract the digest bytes from response.
/// New protocol: response contains uint64_t size, data is already in the output buffer provided to Execute().
/// Old protocol (fallback): response contains OwnedBuffer or span with the data.
std::vector<std::uint8_t> ExtractDigest(const common::ResponseParameters& response,
                                        const std::vector<std::uint8_t>& outputBuffer)
{
    for (const auto& param : response)
    {
        // New protocol: uint64_t size (data already written to outputBuffer by handler)
        if (const auto* size_ptr = std::get_if<std::uint64_t>(&param))
        {
            const auto size = static_cast<std::size_t>(*size_ptr);
            if (size > outputBuffer.size())
            {
                return {};
            }
            return {outputBuffer.begin(), outputBuffer.begin() + size};
        }
        // Old protocol: full data in response (backward compatibility)
        if (const auto buf = std::get_if<common::OwnedBuffer>(&param))
        {
            return *buf;
        }
        if (const auto* buf = std::get_if<score::cpp::span<const uint8_t>>(&param))
        {
            return {buf->data(), buf->data() + buf->size()};
        }
    }
    return {};
}

struct HashAlgorithmTestData
{
    const char* algorithm;
    std::size_t digest_size;
    const char* hello_digest_path;
    const char* complete_digest_path;
    const char* empty_digest_path;
    const char* abc_digest_path;
};

struct HashVector
{
    const char* input_path;
    const char* digest_path;
};

/// @brief Test fixture that initialises a PKCS#11 token before each test.
///
/// The fixture sets up a temporary token directory for both SoftHSM and Rust Cryptoki,
/// initialises the token with a vendor-neutral label, and sets the user PIN. The
/// Pkcs11Provider is then constructed and initialised on top of that token.
class Pkcs11ProviderHashTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        // Create an isolated token directory and set up backend environments.
        const std::string testDir = tests::pkcs11::env::UniqueTestDirectory("pkcs11_provider_test");
        ASSERT_TRUE(tests::pkcs11::env::PrepareBackendEnvironments(testDir));

        // -- Raw PKCS#11 bootstrap to create a token with a user PIN ----------
        CK_FUNCTION_LIST_PTR fl{nullptr};
        CK_RV rv = C_GetFunctionList(&fl);
        ASSERT_EQ(rv, CKR_OK);
        ASSERT_NE(fl, nullptr);

        rv = fl->C_Initialize(nullptr);
        // If already initialized by a prior test in the same process, finalize and re-initialize
        // to guarantee the newly prepared isolated token environment is loaded cleanly.
        if (rv == CKR_CRYPTOKI_ALREADY_INITIALIZED)
        {
            fl->C_Finalize(nullptr);
            rv = fl->C_Initialize(nullptr);
        }
        ASSERT_EQ(rv, CKR_OK) << "C_Initialize failed: " << rv;

        // Get first available slot (without token).
        CK_ULONG slotCount{0U};
        rv = fl->C_GetSlotList(CK_FALSE, nullptr, &slotCount);
        ASSERT_EQ(rv, CKR_OK);
        ASSERT_GT(slotCount, 0U);

        std::vector<CK_SLOT_ID> slots(slotCount);
        rv = fl->C_GetSlotList(CK_FALSE, slots.data(), &slotCount);
        ASSERT_EQ(rv, CKR_OK);
        slotId_ = slots[0];

        // Init token (label must be padded to 32 chars per PKCS#11 standard).
        std::string label = "TestToken";
        label.resize(32U, ' ');
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) -- PKCS#11 C API
        auto* labelPtr = reinterpret_cast<CK_UTF8CHAR_PTR>(label.data());

        CK_UTF8CHAR soPin[] = "12345678";
        constexpr CK_ULONG kSoPinLen{8U};
        rv = fl->C_InitToken(slotId_, soPin, kSoPinLen, labelPtr);
        // Token should be initializable since tokenDir is fresh (cleaned up above).
        ASSERT_EQ(rv, CKR_OK) << "C_InitToken failed: " << rv;

        // Open a RW session, login as SO, and set the user PIN.
        CK_SESSION_HANDLE tmpSession{CK_INVALID_HANDLE};
        rv = fl->C_OpenSession(slotId_, CKF_SERIAL_SESSION | CKF_RW_SESSION, nullptr, nullptr, &tmpSession);
        ASSERT_EQ(rv, CKR_OK);

        rv = fl->C_Login(tmpSession, CKU_SO, soPin, kSoPinLen);
        ASSERT_EQ(rv, CKR_OK);

        CK_UTF8CHAR userPin[] = "1234";
        constexpr CK_ULONG kUserPinLen{4U};
        rv = fl->C_InitPIN(tmpSession, userPin, kUserPinLen);
        ASSERT_EQ(rv, CKR_OK);

        rv = fl->C_Logout(tmpSession);
        ASSERT_EQ(rv, CKR_OK);
        rv = fl->C_CloseSession(tmpSession);
        ASSERT_EQ(rv, CKR_OK);

        // NOTE: Do NOT call C_Finalize here — the provider manages module lifecycle.
        // The provider's Pkcs11Module will finalize when it's destroyed.

        // -- Construct and initialise the PKCS#11 provider under test ---------
        pkcs11::Pkcs11ProviderConfig cfg{};
        // Use kSlotIdAutoDetect — Initialize() resolves slot via FindSlotByToken.
        // cfg.slotId is kSlotIdAutoDetect by default.
        cfg.tokenLabel = "TestToken";
        cfg.userPin = "1234";
        cfg.providerName = "PKCS11_TEST";
        // Override session limits to allow concurrent handler creation.
        // SoftHSM may report very small limits; we ensure at least 32 sessions available.
        cfg.maxRoSessionsOverride = 32U;
        cfg.maxRwSessionsOverride = 16U;
        cfg.cleanupStrategy = CleanupStrategy();
        // sessionType removed: session type is now per-handler via kRequirements

        provider_ = std::make_shared<pkcs11::Pkcs11Provider>(std::move(cfg));
        provider::ProviderInitContext ctx{1, "PKCS11_TEST"};
        ASSERT_TRUE(provider_->Initialize(ctx));
    }

    [[nodiscard]] virtual pkcs11::Pkcs11SessionCleanupStrategy CleanupStrategy() const noexcept
    {
        // Hard cleanup isolates the functional hash tests from token-specific
        // soft-cleanup behavior. Dedicated tests below exercise soft cleanup.
        return pkcs11::Pkcs11SessionCleanupStrategy::kHardCleanup;
    }

    void TearDown() override
    {
        if (provider_ != nullptr)
        {
            provider_->Shutdown();
            provider_.reset();
        }
        tests::pkcs11::env::CleanupBackendEnvironments();
    }

    CK_SLOT_ID slotId_{0U};
    std::shared_ptr<pkcs11::Pkcs11Provider> provider_;
};

TEST_F(Pkcs11ProviderHashTest, ConcurrentLazyKeyFactories)
{
    using KeyFactory = score::crypto::daemon::key_management::IKeyFactory;
    using SlotHandler = score::crypto::daemon::key_management::IKeySlotHandler;
    constexpr std::size_t kWorkers{32U};
    std::array<std::shared_ptr<KeyFactory>, kWorkers> key_factories{};
    std::array<std::shared_ptr<SlotHandler>, kWorkers> slot_handlers{};
    std::mutex start_mutex;
    std::condition_variable start_condition;
    std::size_t waiting{0U};
    bool start{false};
    std::vector<std::thread> workers;
    workers.reserve(kWorkers);

    for (std::size_t index = 0U; index < kWorkers; ++index)
    {
        workers.emplace_back([&, index] {
            {
                std::unique_lock<std::mutex> lock(start_mutex);
                ++waiting;
                start_condition.notify_all();
                start_condition.wait(lock, [&] {
                    return start;
                });
            }
            if ((index % 2U) == 0U)
            {
                key_factories[index] = provider_->GetKeyFactory();
                slot_handlers[index] = provider_->GetKeySlotHandler({});
            }
            else
            {
                slot_handlers[index] = provider_->GetKeySlotHandler({});
                key_factories[index] = provider_->GetKeyFactory();
            }
        });
    }
    {
        std::unique_lock<std::mutex> lock(start_mutex);
        start_condition.wait(lock, [&] {
            return waiting == kWorkers;
        });
        start = true;
    }
    start_condition.notify_all();
    for (auto& worker : workers)
    {
        worker.join();
    }

    const auto expected = provider_->GetKeyFactory();
    ASSERT_NE(expected, nullptr);
    std::set<SlotHandler*> distinct_slot_handlers;
    for (std::size_t index = 0U; index < kWorkers; ++index)
    {
        EXPECT_EQ(key_factories[index], expected) << index;
        EXPECT_NE(slot_handlers[index], nullptr) << index;
        EXPECT_TRUE(distinct_slot_handlers.insert(slot_handlers[index].get()).second) << index;
    }
}

class Pkcs11ProviderSoftCleanupHashTest : public Pkcs11ProviderHashTest
{
  protected:
    [[nodiscard]] pkcs11::Pkcs11SessionCleanupStrategy CleanupStrategy() const noexcept override
    {
        return pkcs11::Pkcs11SessionCleanupStrategy::kSoftCleanup;
    }
};

TEST_F(Pkcs11ProviderSoftCleanupHashTest, DiscardsSessionWhenHandlerCleanupFails)
{
    const auto sessionResult = provider_->AcquireSession(pkcs11::Pkcs11HashHandler::kRequirements);
    ASSERT_TRUE(sessionResult.has_value());
    const CK_SESSION_HANDLE session = sessionResult.value();

    CK_FUNCTION_LIST functionList{};
    functionList.C_DigestFinal = &DigestFinalStub;
    ConfigureDigestFinalStub({CKR_DEVICE_ERROR});
    {
        auto executor = std::make_unique<pkcs11::Pkcs11HashExecutor>(functionList);
        pkcs11::Pkcs11HashHandler hashHandler{std::move(executor), session, Row("SHA256"), provider_.get()};
    }

    EXPECT_FALSE(provider_->ValidateSession(session));

    const auto replacement = provider_->AcquireSession(pkcs11::Pkcs11HashHandler::kRequirements);
    ASSERT_TRUE(replacement.has_value());
    EXPECT_TRUE(provider_->ValidateSession(replacement.value()));
    provider_->ReleaseSession(replacement.value(), pkcs11::Pkcs11HashHandler::kRequirements);
}

TEST_F(Pkcs11ProviderSoftCleanupHashTest, ReusesSessionWhenHandlerCleanupSucceeds)
{
    const auto sessionResult = provider_->AcquireSession(pkcs11::Pkcs11HashHandler::kRequirements);
    ASSERT_TRUE(sessionResult.has_value());
    const CK_SESSION_HANDLE session = sessionResult.value();

    CK_FUNCTION_LIST functionList{};
    functionList.C_DigestFinal = &DigestFinalStub;
    ConfigureDigestFinalStub({CKR_OPERATION_NOT_INITIALIZED});
    {
        auto executor = std::make_unique<pkcs11::Pkcs11HashExecutor>(functionList);
        pkcs11::Pkcs11HashHandler hashHandler{std::move(executor), session, Row("SHA256"), provider_.get()};
    }

    EXPECT_TRUE(provider_->ValidateSession(session));
    const auto reused = provider_->AcquireSession(pkcs11::Pkcs11HashHandler::kRequirements);
    ASSERT_TRUE(reused.has_value());
    EXPECT_EQ(reused.value(), session);
    provider_->ReleaseSession(reused.value(), pkcs11::Pkcs11HashHandler::kRequirements);
}

// ---------------------------------------------------------------------------
// SHA-2 algorithm coverage
// ---------------------------------------------------------------------------

class Pkcs11ProviderHashAlgorithmTest : public Pkcs11ProviderHashTest,
                                        public ::testing::WithParamInterface<HashAlgorithmTestData>
{
};

TEST_P(Pkcs11ProviderHashAlgorithmTest, SupportsSingleShotStreamingResetAndDigestSize)
{
    const auto& testData = GetParam();
    auto cryptoOps = provider_->GetCryptoHandlerFactory();
    ASSERT_NE(cryptoOps, nullptr);

    auto handlerResult = cryptoOps->CreateHandler("HASH", Row(testData.algorithm));
    ASSERT_TRUE(handlerResult.has_value()) << "Failed to create HASH/" << testData.algorithm;
    auto hashHandler = handlerResult.value();
    ASSERT_NE(hashHandler, nullptr);
    ASSERT_TRUE(hashHandler->InitializeContext(score::crypto::daemon::common::InitializationParams{}).has_value());

    const std::vector<HashVector> vectors{
        {"score/tests/test_vectors/hash/input_hello_world.bin", testData.hello_digest_path},
        {"score/tests/test_vectors/hash/input_complete_data.bin", testData.complete_digest_path},
        {"score/tests/test_vectors/hash/input_empty.bin", testData.empty_digest_path},
        {"score/tests/test_vectors/hash/input_abc.bin", testData.abc_digest_path},
    };

    for (const auto& vector : vectors)
    {
        SCOPED_TRACE(std::string{testData.algorithm} + " / " + vector.input_path);
        const auto input = tests::utility::read_bin(vector.input_path);
        const auto expectedDigest = tests::utility::read_bin(vector.digest_path);
        ASSERT_EQ(expectedDigest.size(), testData.digest_size);

        std::vector<std::uint8_t> output(testData.digest_size, 0U);
        common::RequestParameters request{
            score::cpp::span<const std::uint8_t>{input.data(), input.size()},
            score::cpp::span<std::uint8_t>{output.data(), output.size()},
        };

        const auto result = hashHandler->Execute(MakeHashOp(ops::HASH_SS), request);
        ASSERT_TRUE(result.has_value()) << "Single-shot hash failed";
        EXPECT_EQ(ExtractDigest(result.value(), output), expectedDigest);
    }

    common::RequestParameters digestSizeRequest{};
    const auto digestSizeResult = hashHandler->Execute(MakeHashOp(ops::HASH_GET_DIGEST_SIZE), digestSizeRequest);
    ASSERT_TRUE(digestSizeResult.has_value());
    ASSERT_EQ(digestSizeResult.value().size(), 1U);
    const auto* digestSize = std::get_if<std::uint64_t>(&digestSizeResult.value().front());
    ASSERT_NE(digestSize, nullptr);
    EXPECT_EQ(*digestSize, testData.digest_size);

    common::RequestParameters initRequest{};
    const auto empty = tests::utility::read_bin("score/tests/test_vectors/hash/input_empty.bin");
    const auto expectedEmpty = tests::utility::read_bin(testData.empty_digest_path);
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());
    common::RequestParameters emptyUpdate{
        score::cpp::span<const std::uint8_t>{empty.data(), empty.size()},
    };
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), emptyUpdate).has_value());
    std::vector<std::uint8_t> emptyStreamingOutput(testData.digest_size, 0U);
    common::RequestParameters emptyFinalize{
        score::cpp::span<std::uint8_t>{emptyStreamingOutput.data(), emptyStreamingOutput.size()},
    };
    const auto emptyStreamingResult = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), emptyFinalize);
    ASSERT_TRUE(emptyStreamingResult.has_value());
    EXPECT_EQ(ExtractDigest(emptyStreamingResult.value(), emptyStreamingOutput), expectedEmpty);

    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());
    std::vector<std::uint8_t> zeroUpdateOutput(testData.digest_size, 0U);
    common::RequestParameters zeroUpdateFinalize{
        score::cpp::span<std::uint8_t>{zeroUpdateOutput.data(), zeroUpdateOutput.size()},
    };
    const auto zeroUpdateResult = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), zeroUpdateFinalize);
    ASSERT_TRUE(zeroUpdateResult.has_value());
    EXPECT_EQ(ExtractDigest(zeroUpdateResult.value(), zeroUpdateOutput), expectedEmpty)
        << "Init followed directly by Finalize must hash empty input";

    const auto hello = tests::utility::read_bin("score/tests/test_vectors/hash/input_hello_world.bin");
    const auto expectedHello = tests::utility::read_bin(testData.hello_digest_path);
    ASSERT_FALSE(hello.empty());
    ASSERT_EQ(expectedHello.size(), testData.digest_size);

    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());

    const auto split = static_cast<std::ptrdiff_t>(hello.size() / 2U);
    const std::vector<std::uint8_t> firstChunk{hello.begin(), hello.begin() + split};
    const std::vector<std::uint8_t> secondChunk{hello.begin() + split, hello.end()};
    common::RequestParameters firstUpdate{
        score::cpp::span<const std::uint8_t>{firstChunk.data(), firstChunk.size()},
    };
    common::RequestParameters secondUpdate{
        score::cpp::span<const std::uint8_t>{secondChunk.data(), secondChunk.size()},
    };
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), firstUpdate).has_value());
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), secondUpdate).has_value());

    std::vector<std::uint8_t> streamingOutput(testData.digest_size, 0U);
    common::RequestParameters finalizeRequest{
        score::cpp::span<std::uint8_t>{streamingOutput.data(), streamingOutput.size()},
    };
    const auto streamingResult = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), finalizeRequest);
    ASSERT_TRUE(streamingResult.has_value());
    EXPECT_EQ(ExtractDigest(streamingResult.value(), streamingOutput), expectedHello);

    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), firstUpdate).has_value());
    common::RequestParameters resetRequest{};
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_RESET), resetRequest).has_value());

    const auto complete = tests::utility::read_bin("score/tests/test_vectors/hash/input_complete_data.bin");
    const auto expectedComplete = tests::utility::read_bin(testData.complete_digest_path);
    ASSERT_FALSE(complete.empty());
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());
    common::RequestParameters completeUpdate{
        score::cpp::span<const std::uint8_t>{complete.data(), complete.size()},
    };
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), completeUpdate).has_value());
    std::vector<std::uint8_t> resetOutput(testData.digest_size, 0U);
    common::RequestParameters resetFinalize{
        score::cpp::span<std::uint8_t>{resetOutput.data(), resetOutput.size()},
    };
    const auto resetResult = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), resetFinalize);
    ASSERT_TRUE(resetResult.has_value());
    EXPECT_EQ(ExtractDigest(resetResult.value(), resetOutput), expectedComplete);

    std::vector<std::uint8_t> undersizedOutput(testData.digest_size - 1U, 0U);
    common::RequestParameters undersizedRequest{
        score::cpp::span<const std::uint8_t>{hello.data(), hello.size()},
        score::cpp::span<std::uint8_t>{undersizedOutput.data(), undersizedOutput.size()},
    };
    const auto undersizedSingleShot = hashHandler->Execute(MakeHashOp(ops::HASH_SS), undersizedRequest);
    ASSERT_FALSE(undersizedSingleShot.has_value());
    EXPECT_EQ(undersizedSingleShot.error(), common::DaemonErrorCode::kInsufficientBufferSize);

    // PKCS#11 keeps a digest operation active after CKR_BUFFER_TOO_SMALL.
    // Verify the handler preserves that retry contract and its stream state.
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());
    common::RequestParameters retryUpdate{
        score::cpp::span<const std::uint8_t>{hello.data(), hello.size()},
    };
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), retryUpdate).has_value());
    common::RequestParameters undersizedFinalize{
        score::cpp::span<std::uint8_t>{undersizedOutput.data(), undersizedOutput.size()},
    };
    const auto failedFinalize = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), undersizedFinalize);
    ASSERT_FALSE(failedFinalize.has_value());
    EXPECT_EQ(failedFinalize.error(), common::DaemonErrorCode::kInsufficientBufferSize);

    std::vector<std::uint8_t> retryOutput(testData.digest_size, 0U);
    common::RequestParameters retryFinalize{
        score::cpp::span<std::uint8_t>{retryOutput.data(), retryOutput.size()},
    };
    const auto retryResult = hashHandler->Execute(MakeHashOp(ops::HASH_FINALIZE), retryFinalize);
    ASSERT_TRUE(retryResult.has_value()) << "Finalize retry failed after an undersized output buffer";
    EXPECT_EQ(ExtractDigest(retryResult.value(), retryOutput), expectedHello);
}

TEST_F(Pkcs11ProviderHashTest, RejectsUnsupportedAlgorithm)
{
    auto cryptoOps = provider_->GetCryptoHandlerFactory();
    ASSERT_NE(cryptoOps, nullptr);
    for (const char* algorithm : {"SHA1", "MD5"})
    {
        const auto result = cryptoOps->CreateHandler("HASH", Row(algorithm));
        ASSERT_FALSE(result.has_value()) << "Unexpectedly accepted hash algorithm: " << algorithm;
        EXPECT_EQ(*result.error(),
                  static_cast<score::result::ErrorCode>(score::crypto::CryptoErrorCode::kUnsupportedAlgorithm));
    }
}

TEST_F(Pkcs11ProviderHashTest, CapabilitySnapshotRetriesAfterMechanismQueryFailure)
{
    CK_FUNCTION_LIST_PTR functions{nullptr};
    ASSERT_EQ(C_GetFunctionList(&functions), CKR_OK);
    ASSERT_NE(functions, nullptr);
    struct RestoreMechanismQuery
    {
        CK_FUNCTION_LIST& functions;
        CK_C_GetMechanismInfo original;
        ~RestoreMechanismQuery()
        {
            functions.C_GetMechanismInfo = original;
        }
    } restore{*functions, functions->C_GetMechanismInfo};

    auto manager = std::make_shared<provider::ProviderManager>();
    ASSERT_TRUE(manager->RegisterProvider("PKCS11_TEST", provider_, common::CryptoProviderType::HARDWARE));
    ASSERT_TRUE(manager->Initialize());
    provider::AlgorithmCapabilitiesQuery query{std::make_shared<const provider::ProviderCapabilitySnapshot>(manager)};
    namespace protocol = score::crypto::daemon::control_plane::protocol;
    protocol::ControlRequestBuilder request_builder;
    request_builder.forDataNodeId(1U)
        .operation(score::crypto::daemon::mediator::operations::QueryCapabilities())
        .with_in_string("SHA256");
    const auto request = request_builder.build();
    ASSERT_TRUE(request.has_value());

    functions->C_GetMechanismInfo = [](CK_SLOT_ID, CK_MECHANISM_TYPE, CK_MECHANISM_INFO_PTR) -> CK_RV {
        return CKR_DEVICE_ERROR;
    };
    protocol::OperationResponseBuilder failed_builder;
    EXPECT_FALSE(query.Handle(request.value(), request->operations.front(), failed_builder));
    const auto failed = failed_builder.build();
    ASSERT_TRUE(failed.has_value());
    ASSERT_EQ(failed->size(), 1U);
    EXPECT_NE(failed->front().result, protocol::OPERATION_RESULT_SUCCESS);
    EXPECT_TRUE(failed->front().parameters.empty());

    functions->C_GetMechanismInfo = restore.original;
    protocol::OperationResponseBuilder recovered_builder;
    EXPECT_TRUE(query.Handle(request.value(), request->operations.front(), recovered_builder));
    const auto recovered = recovered_builder.build();
    ASSERT_TRUE(recovered.has_value());
    ASSERT_EQ(recovered->size(), 1U);
    ASSERT_EQ(recovered->front().result, protocol::OPERATION_RESULT_SUCCESS);
    ASSERT_EQ(recovered->front().parameters.size(), 2U);
    EXPECT_EQ(std::get<std::uint16_t>(recovered->front().parameters[0]), 1U);
    const auto& name = std::get<common::OwnedBuffer>(recovered->front().parameters[1]);
    EXPECT_EQ(std::string(name.begin(), name.end()), "HASH");
}

TEST_F(Pkcs11ProviderHashTest, QueriesSelectedTokenMechanisms)
{
    const auto sha256 = provider_->SupportsMechanism(CKM_SHA256, CKF_DIGEST);
    ASSERT_TRUE(sha256.has_value());
    EXPECT_TRUE(sha256.value());

    const auto sha256Encryption = provider_->SupportsMechanism(CKM_SHA256, CKF_ENCRYPT);
    ASSERT_TRUE(sha256Encryption.has_value());
    EXPECT_FALSE(sha256Encryption.value()) << "SHA-256 must not be accepted for an unsupported operation flag";

    constexpr CK_MECHANISM_TYPE kUnknownVendorMechanism{CKM_VENDOR_DEFINED | 0x0053434FUL};
    const auto unknown = provider_->SupportsMechanism(kUnknownVendorMechanism, CKF_DIGEST);
    ASSERT_TRUE(unknown.has_value());
    EXPECT_FALSE(unknown.value());

    const auto hmac_sha256 = provider_->SupportsMechanism(CKM_SHA256_HMAC, CKF_SIGN | CKF_VERIFY);
    ASSERT_TRUE(hmac_sha256.has_value());
    EXPECT_TRUE(hmac_sha256.value());
}

TEST_F(Pkcs11ProviderHashTest, ReadsTokenKeyGenerationRanges)
{
    const auto aes_gen = provider_->GetMechanismInfo(CKM_AES_KEY_GEN);
    ASSERT_TRUE(aes_gen.has_value());
    ASSERT_TRUE(aes_gen.value().has_value());
    EXPECT_NE(aes_gen.value()->flags & CKF_GENERATE, 0U);
    EXPECT_LE(aes_gen.value()->ulMinKeySize, aes_gen.value()->ulMaxKeySize);

    constexpr CK_MECHANISM_TYPE kUnknownVendorMechanism{CKM_VENDOR_DEFINED | 0x0053434FUL};
    const auto unknown = provider_->GetMechanismInfo(kUnknownVendorMechanism);
    ASSERT_TRUE(unknown.has_value());
    EXPECT_FALSE(unknown.value().has_value());
}

TEST_F(Pkcs11ProviderHashTest, KeyGenerationSupportFollowsTheTokenKeySizeRange)
{
    const auto key_factory = provider_->GetKeyFactory();
    ASSERT_NE(key_factory, nullptr);
    const auto aes_gen = provider_->GetMechanismInfo(CKM_AES_KEY_GEN);
    ASSERT_TRUE(aes_gen.has_value() && aes_gen.value().has_value());

    // AES ranges are in bytes; the token's own range decides each key length.
    for (const auto [algorithm, bytes] : {std::pair{score::crypto::Algorithm::kAes128, CK_ULONG{16U}},
                                          std::pair{score::crypto::Algorithm::kAes192, CK_ULONG{24U}},
                                          std::pair{score::crypto::Algorithm::kAes256, CK_ULONG{32U}}})
    {
        const bool in_range = (aes_gen.value()->ulMinKeySize <= bytes) && (bytes <= aes_gen.value()->ulMaxKeySize);
        const auto supported =
            key_factory->IsOperationSupported(score::crypto::daemon::key_management::operations::KEY_GENERATE,
                                              *score::crypto::GetAlgorithmDescriptor(algorithm));
        ASSERT_TRUE(supported.has_value()) << bytes;
        EXPECT_EQ(supported.value(), in_range) << bytes;
    }
}

TEST_F(Pkcs11ProviderHashTest, ReportsExecutorUpdateFailure)
{
    auto cryptoOps = provider_->GetCryptoHandlerFactory();
    ASSERT_NE(cryptoOps, nullptr);

    auto handlerResult = cryptoOps->CreateHandler("HASH", Row("SHA256"));
    ASSERT_TRUE(handlerResult.has_value());
    auto hashHandler = handlerResult.value();
    ASSERT_TRUE(hashHandler->InitializeContext(score::crypto::daemon::common::InitializationParams{}).has_value());

    common::RequestParameters initRequest{};
    ASSERT_TRUE(hashHandler->Execute(MakeHashOp(ops::HASH_INIT), initRequest).has_value());

    common::RequestParameters invalidUpdate{std::uint64_t{1U}};
    EXPECT_FALSE(hashHandler->Execute(MakeHashOp(ops::HASH_UPDATE), invalidUpdate).has_value());
}

// ---------------------------------------------------------------------------
// Stream state violation test
// ---------------------------------------------------------------------------

TEST_F(Pkcs11ProviderHashTest, StreamStateViolation)
{
    auto cryptoOps = provider_->GetCryptoHandlerFactory();
    ASSERT_NE(cryptoOps, nullptr);

    auto handlerResult = cryptoOps->CreateHandler("HASH", Row("SHA256"));
    ASSERT_TRUE(handlerResult.has_value());
    auto handler = handlerResult.value();
    ASSERT_NE(handler, nullptr);

    auto initCtxResult = handler->InitializeContext(score::crypto::daemon::common::InitializationParams{});
    ASSERT_TRUE(initCtxResult.has_value()) << "InitializeContext failed";

    // HASH_UPDATE without prior HASH_INIT should fail.
    const std::string data = "test";
    std::vector<std::uint8_t> dataBuf(data.begin(), data.end());

    common::RequestParameters updateOp{};
    updateOp.push_back(score::cpp::span<const uint8_t>{dataBuf.data(), dataBuf.size()});

    auto updateResult = handler->Execute(MakeHashOp(ops::HASH_UPDATE), updateOp);
    ASSERT_FALSE(updateResult.has_value()) << "HASH_UPDATE without HASH_INIT should fail";
    EXPECT_EQ(updateResult.error(), common::DaemonErrorCode::kStreamNotInitialized);

    // HASH_FINALIZE without HASH_INIT should also fail.
    std::vector<std::uint8_t> outBuf(32U);

    common::RequestParameters finishOp{};
    finishOp.push_back(score::cpp::span<uint8_t>{outBuf.data(), outBuf.size()});

    auto finishResult = handler->Execute(MakeHashOp(ops::HASH_FINALIZE), finishOp);
    ASSERT_FALSE(finishResult.has_value()) << "HASH_FINALIZE without active stream should fail";
    EXPECT_EQ(finishResult.error(), common::DaemonErrorCode::kStreamNotInitialized);

    common::RequestParameters initOp{};
    ASSERT_TRUE(handler->Execute(MakeHashOp(ops::HASH_INIT), initOp).has_value());
    EXPECT_TRUE(handler->Execute(MakeHashOp(ops::HASH_INIT), initOp).has_value())
        << "Init on an active stream must restart it";
}

// ---------------------------------------------------------------------------
// True concurrent streaming: two handlers active simultaneously on separate sessions
// ---------------------------------------------------------------------------

TEST_F(Pkcs11ProviderHashTest, TrueConcurrentStreamingOnSeparateSessions)
{
    // This test validates the core session-pool requirement: two simultaneous
    // streaming digest operations must each have their own PKCS#11 session so
    // neither interferes with the other's active C_DigestInit/Update/Final state.

    auto cryptoOps = provider_->GetCryptoHandlerFactory();
    ASSERT_NE(cryptoOps, nullptr);

    // Create handler A (SHA256) -- acquires session A from pool
    auto handlerResultA = cryptoOps->CreateHandler("HASH", Row("SHA256"));
    ASSERT_TRUE(handlerResultA.has_value());
    auto handlerA = handlerResultA.value();
    ASSERT_NE(handlerA, nullptr);

    // Create handler B (SHA384) -- acquires session B from pool (different from A)
    auto handlerResultB = cryptoOps->CreateHandler("HASH", Row("SHA384"));
    ASSERT_TRUE(handlerResultB.has_value());
    auto handlerB = handlerResultB.value();
    ASSERT_NE(handlerB, nullptr);

    // INTERLEAVED streaming: A and B both active simultaneously.
    common::RequestParameters initOpA{};
    auto initA = handlerA->Execute(MakeHashOp(ops::HASH_INIT), initOpA);
    ASSERT_TRUE(initA.has_value()) << "HASH_INIT A failed";

    common::RequestParameters initOpB{};
    auto initB = handlerB->Execute(MakeHashOp(ops::HASH_INIT), initOpB);
    ASSERT_TRUE(initB.has_value()) << "HASH_INIT B failed";

    // Feed "Hello, " into A, "World!" into B -- interleaved
    const std::string chunk1A = "Hello, ";
    std::vector<std::uint8_t> bufA1(chunk1A.begin(), chunk1A.end());
    common::RequestParameters updateA1{};
    updateA1.push_back(score::cpp::span<const uint8_t>{bufA1.data(), bufA1.size()});
    auto updA1 = handlerA->Execute(MakeHashOp(ops::HASH_UPDATE), updateA1);
    ASSERT_TRUE(updA1.has_value()) << "HASH_UPDATE A1 failed";

    const std::string chunk1B = "Hello, ";
    std::vector<std::uint8_t> bufB1(chunk1B.begin(), chunk1B.end());
    common::RequestParameters updateB1{};
    updateB1.push_back(score::cpp::span<const uint8_t>{bufB1.data(), bufB1.size()});
    auto updB1 = handlerB->Execute(MakeHashOp(ops::HASH_UPDATE), updateB1);
    ASSERT_TRUE(updB1.has_value()) << "HASH_UPDATE B1 failed";

    const std::string chunk2A = "World!";
    std::vector<std::uint8_t> bufA2(chunk2A.begin(), chunk2A.end());
    common::RequestParameters updateA2{};
    updateA2.push_back(score::cpp::span<const uint8_t>{bufA2.data(), bufA2.size()});
    auto updA2 = handlerA->Execute(MakeHashOp(ops::HASH_UPDATE), updateA2);
    ASSERT_TRUE(updA2.has_value()) << "HASH_UPDATE A2 failed";

    const std::string chunk2B = "World!";
    std::vector<std::uint8_t> bufB2(chunk2B.begin(), chunk2B.end());
    common::RequestParameters updateB2{};
    updateB2.push_back(score::cpp::span<const uint8_t>{bufB2.data(), bufB2.size()});
    auto updB2 = handlerB->Execute(MakeHashOp(ops::HASH_UPDATE), updateB2);
    ASSERT_TRUE(updB2.has_value()) << "HASH_UPDATE B2 failed";

    // Finalize both -- A and B both complete "Hello, World!" but in different algorithms
    constexpr std::size_t kSha256Len{32U};
    std::vector<std::uint8_t> outA(kSha256Len);
    common::RequestParameters finishA{};
    finishA.push_back(score::cpp::span<uint8_t>{outA.data(), outA.size()});
    auto finA = handlerA->Execute(MakeHashOp(ops::HASH_FINALIZE), finishA);
    ASSERT_TRUE(finA.has_value()) << "HASH_FINALIZE A failed";

    constexpr std::size_t kSha384Len{48U};
    std::vector<std::uint8_t> outB(kSha384Len);
    common::RequestParameters finishB{};
    finishB.push_back(score::cpp::span<uint8_t>{outB.data(), outB.size()});
    auto finB = handlerB->Execute(MakeHashOp(ops::HASH_FINALIZE), finishB);
    ASSERT_TRUE(finB.has_value()) << "HASH_FINALIZE B failed";

    // Both handlers digested "Hello, World!" -- verify correctness
    const auto digestA = ExtractDigest(finA.value(), outA);
    const auto expectedSha256 = tests::utility::read_bin("score/tests/test_vectors/hash/sha256_hello_world.bin");
    ASSERT_EQ(expectedSha256.size(), kSha256Len);
    EXPECT_EQ(digestA, expectedSha256) << "Interleaved SHA-256 stream produced wrong digest";

    const auto digestB = ExtractDigest(finB.value(), outB);
    const auto expectedSha384 = tests::utility::read_bin("score/tests/test_vectors/hash/sha384_hello_world.bin");
    ASSERT_EQ(expectedSha384.size(), kSha384Len);
    EXPECT_EQ(digestB, expectedSha384) << "Interleaved SHA-384 stream produced wrong digest";

    // Destroying handlerA and handlerB releases sessions back to pool.
    handlerA.reset();
    handlerB.reset();
}

class Pkcs11ProviderMacTest : public Pkcs11ProviderHashTest
{
  protected:
    using ExecuteResult = score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>;

    void SetUp() override
    {
        Pkcs11ProviderHashTest::SetUp();
        // A missing vector file reads as empty, and the tests index into the tags.
        ASSERT_EQ(ReadMacVector("key_aes_256.key").size(), 32U);
        ASSERT_FALSE(data_.empty());
        ASSERT_EQ(dataTag_.size(), 32U);
        ASSERT_EQ(emptyTag_.size(), 32U);
    }

    key_management::IKeyHandler::Sptr ImportHmacKey(score::crypto::KeyOperationPermission permissions)
    {
        auto keyFactory = provider_->GetKeyFactory();
        EXPECT_NE(keyFactory, nullptr);
        static const std::vector<std::uint8_t> kKey = ReadMacVector("key_aes_256.key");
        EXPECT_FALSE(kKey.empty());
        key_management::KeyImportRequest request{};
        request.key_data = kKey.data();
        request.key_data_size = kKey.size();
        request.algorithm = Row("HMAC-SHA256");
        request.permissions = permissions;
        auto imported = keyFactory->ImportKey(request);
        EXPECT_TRUE(imported.has_value());
        return imported.has_value() ? std::move(imported.value()) : nullptr;
    }

    /// Reads @p name from the shared MAC test vectors, which score/tests/test_vectors/mac/reference.md describes.
    static std::vector<std::uint8_t> ReadMacVector(const char* name)
    {
        return tests::utility::read_bin(std::string{"score/tests/test_vectors/mac/"} + name);
    }

    common::Handler::Sptr CreateBoundMacHandler(
        const key_management::IKeyHandler& key,
        score::crypto::OperationMode mode = score::crypto::OperationMode::kGenerate)
    {
        auto created = provider_->GetCryptoHandlerFactory()->CreateHandler("MAC", Row("HMAC-SHA256"));
        EXPECT_TRUE(created.has_value());
        if (!created.has_value())
        {
            return nullptr;
        }
        common::InitializationParams params{};
        params.provider_id = provider_->GetProviderId();
        params.bound_key_handler = &key;
        // The CTX_CREATE ContextMode byte sits at common::kContextModeParamIndex.
        params.context_creation_params.assign(common::kContextModeParamIndex, std::uint64_t{0U});
        params.context_creation_params.push_back(static_cast<std::uint8_t>(common::ToContextMode(mode)));
        EXPECT_TRUE(created.value()->InitializeContext(params).has_value());
        return created.value();
    }

    static ExecuteResult Execute(common::Handler& mac,
                                 common::OperationAction action,
                                 common::RequestParameters request = {})
    {
        return mac.Execute({common::actors::OP_ACTOR_MAC_HANDLER, action}, request);
    }

    /// "Hello, World!"
    const std::vector<std::uint8_t> data_ = ReadMacVector("input_hello_world.bin");
    /// HMAC-SHA256 of data_ under the vector key.
    const std::vector<std::uint8_t> dataTag_ = ReadMacVector("hmac_sha256_hello_world.bin");
    /// HMAC-SHA256 of the empty message under the vector key.
    const std::vector<std::uint8_t> emptyTag_ = ReadMacVector("hmac_sha256_empty.bin");

    score::cpp::span<const std::uint8_t> Data() const
    {
        return score::cpp::span<const std::uint8_t>{data_.data(), data_.size()};
    }
};

TEST_F(Pkcs11ProviderMacTest, SingleShotProducesTheKnownTagsIncludingTheEmptyMessage)
{
    auto key = ImportHmacKey(score::crypto::KeyOperationPermission::kMac);
    ASSERT_NE(key, nullptr);
    auto mac = CreateBoundMacHandler(*key);
    ASSERT_NE(mac, nullptr);

    std::vector<std::uint8_t> tag(32U);
    const auto overData =
        Execute(*mac, mac_ops::MAC_SS, {Data(), score::cpp::span<std::uint8_t>{tag.data(), tag.size()}});
    ASSERT_TRUE(overData.has_value());
    EXPECT_EQ(tag, dataTag_);

    std::vector<std::uint8_t> emptyTag(32U);
    const auto overEmpty = Execute(
        *mac,
        mac_ops::MAC_SS,
        {score::cpp::span<const std::uint8_t>{}, score::cpp::span<std::uint8_t>{emptyTag.data(), emptyTag.size()}});
    ASSERT_TRUE(overEmpty.has_value()) << "The MAC of an empty message is defined";
    EXPECT_EQ(emptyTag, emptyTag_);

    mac.reset();
    static_cast<void>(key->Release());
}

TEST_F(Pkcs11ProviderMacTest, VerifyModeChecksTagsInTheToken)
{
    auto key = ImportHmacKey(score::crypto::KeyOperationPermission::kVerify);
    ASSERT_NE(key, nullptr);
    auto mac = CreateBoundMacHandler(*key, score::crypto::OperationMode::kVerify);
    ASSERT_NE(mac, nullptr);

    const auto verdictOf = [](const ExecuteResult& result) -> std::optional<bool> {
        if (!result.has_value() || result.value().size() != 1U)
        {
            return std::nullopt;
        }
        const auto* matches = std::get_if<bool>(&result.value().front());
        return (matches == nullptr) ? std::nullopt : std::optional<bool>{*matches};
    };
    const auto tagSpan = [](const std::vector<std::uint8_t>& tag) {
        return score::cpp::span<const std::uint8_t>{tag.data(), tag.size()};
    };

    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_SS, {Data(), tagSpan(dataTag_)})), std::optional<bool>{true});
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_SS, {score::cpp::span<const std::uint8_t>{}, tagSpan(emptyTag_)})),
              std::optional<bool>{true});
    auto tampered = dataTag_;
    tampered[0U] ^= 0x01U;
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_SS, {Data(), tagSpan(tampered)})), std::optional<bool>{false});

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_VERIFY, {tagSpan(dataTag_)})), std::optional<bool>{true});

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_VERIFY, {tagSpan(tampered)})), std::optional<bool>{false});
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_SS, {Data(), tagSpan(dataTag_)})), std::optional<bool>{true})
        << "A mismatch ends the stream";

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    std::array<std::uint8_t, 32U> notWritten{};
    const auto finalize =
        Execute(*mac, mac_ops::MAC_FINALIZE, {score::cpp::span<std::uint8_t>{notWritten.data(), notWritten.size()}});
    ASSERT_FALSE(finalize.has_value());
    EXPECT_EQ(finalize.error(), common::DaemonErrorCode::kInvalidOperation);
    EXPECT_EQ(notWritten, (std::array<std::uint8_t, 32U>{})) << "A verify-mode context writes no tag";

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_RESET).has_value());
    EXPECT_EQ(verdictOf(Execute(*mac, mac_ops::MAC_SS, {Data(), tagSpan(dataTag_)})), std::optional<bool>{true})
        << "MAC_RESET keeps the key and the verify mode";

    mac.reset();
    static_cast<void>(key->Release());
}

TEST_F(Pkcs11ProviderMacTest, WithoutBoundKeyIsRejectedAndResetDoesNotBindOne)
{
    auto created = provider_->GetCryptoHandlerFactory()->CreateHandler("MAC", Row("HMAC-SHA256"));
    ASSERT_TRUE(created.has_value());
    auto mac = created.value();
    common::InitializationParams params{};
    params.provider_id = provider_->GetProviderId();
    ASSERT_TRUE(mac->InitializeContext(params).has_value());

    std::array<std::uint8_t, 32U> tag{};
    const common::RequestParameters singleShot{Data(), score::cpp::span<std::uint8_t>{tag.data(), tag.size()}};
    const auto beforeReset = Execute(*mac, mac_ops::MAC_SS, singleShot);
    ASSERT_FALSE(beforeReset.has_value());
    EXPECT_EQ(beforeReset.error(), common::DaemonErrorCode::kKeySlotEmpty);
    const auto init = Execute(*mac, mac_ops::MAC_INIT);
    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(init.error(), common::DaemonErrorCode::kKeySlotEmpty);

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_RESET).has_value());
    const auto afterReset = Execute(*mac, mac_ops::MAC_SS, singleShot);
    ASSERT_FALSE(afterReset.has_value());
    EXPECT_EQ(afterReset.error(), common::DaemonErrorCode::kKeySlotEmpty);
}

TEST_F(Pkcs11ProviderMacTest, SingleShotRunsOnlyWhileNoStreamIsOpen)
{
    auto key = ImportHmacKey(score::crypto::KeyOperationPermission::kMac);
    ASSERT_NE(key, nullptr);
    auto mac = CreateBoundMacHandler(*key);
    ASSERT_NE(mac, nullptr);

    std::array<std::uint8_t, 32U> singleShotTag{};
    const auto singleShot = Execute(
        *mac, mac_ops::MAC_SS, {Data(), score::cpp::span<std::uint8_t>{singleShotTag.data(), singleShotTag.size()}});
    ASSERT_TRUE(singleShot.has_value()) << "A new context is IDLE";

    const auto updateWithoutInit = Execute(*mac, mac_ops::MAC_UPDATE, {Data()});
    ASSERT_FALSE(updateWithoutInit.has_value());
    EXPECT_EQ(updateWithoutInit.error(), common::DaemonErrorCode::kInvalidStreamOperation);

    std::array<std::uint8_t, 32U> scratch{};
    const common::RequestParameters rejectedSingleShot{Data(),
                                                       score::cpp::span<std::uint8_t>{scratch.data(), scratch.size()}};
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    const auto afterInit = Execute(*mac, mac_ops::MAC_SS, rejectedSingleShot);
    ASSERT_FALSE(afterInit.has_value());
    EXPECT_EQ(afterInit.error(), common::DaemonErrorCode::kOperationInProgress);
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    const auto afterUpdate = Execute(*mac, mac_ops::MAC_SS, rejectedSingleShot);
    ASSERT_FALSE(afterUpdate.has_value());
    EXPECT_EQ(afterUpdate.error(), common::DaemonErrorCode::kOperationInProgress);

    std::array<std::uint8_t, 32U> streamTag{};
    ASSERT_TRUE(
        Execute(*mac, mac_ops::MAC_FINALIZE, {score::cpp::span<std::uint8_t>{streamTag.data(), streamTag.size()}})
            .has_value());
    EXPECT_EQ(streamTag, singleShotTag) << "The rejected single-shots left the stream intact";
    EXPECT_EQ(std::vector<std::uint8_t>(singleShotTag.begin(), singleShotTag.end()), dataTag_);

    mac.reset();
    static_cast<void>(key->Release());
}

TEST_F(Pkcs11ProviderMacTest, ResetEndsTheStreamAndKeepsTheKey)
{
    auto key = ImportHmacKey(score::crypto::KeyOperationPermission::kMac);
    ASSERT_NE(key, nullptr);
    auto mac = CreateBoundMacHandler(*key);
    ASSERT_NE(mac, nullptr);

    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_RESET).has_value());

    std::vector<std::uint8_t> singleShotTag(32U);
    ASSERT_TRUE(Execute(*mac,
                        mac_ops::MAC_SS,
                        {Data(), score::cpp::span<std::uint8_t>{singleShotTag.data(), singleShotTag.size()}})
                    .has_value())
        << "MAC_RESET leaves the context IDLE";
    EXPECT_EQ(singleShotTag, dataTag_);

    std::vector<std::uint8_t> streamTag(32U);
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_INIT).has_value());
    ASSERT_TRUE(Execute(*mac, mac_ops::MAC_UPDATE, {Data()}).has_value());
    ASSERT_TRUE(
        Execute(*mac, mac_ops::MAC_FINALIZE, {score::cpp::span<std::uint8_t>{streamTag.data(), streamTag.size()}})
            .has_value());
    EXPECT_EQ(streamTag, dataTag_) << "The stream after MAC_RESET carries none of the data fed before it";

    mac.reset();
    static_cast<void>(key->Release());
}

TEST_F(Pkcs11ProviderMacTest, InitReportsAKeyTheTokenRefusesAndLeavesTheContextIdle)
{
    auto key = ImportHmacKey(score::crypto::KeyOperationPermission::kVerify);
    ASSERT_NE(key, nullptr);
    auto mac = CreateBoundMacHandler(*key);
    ASSERT_NE(mac, nullptr);

    const auto init = Execute(*mac, mac_ops::MAC_INIT);
    ASSERT_FALSE(init.has_value()) << "The key has CKA_SIGN=false, so C_SignInit refuses it";
    EXPECT_EQ(init.error(), common::DaemonErrorCode::kAlgorithmInitializationFailed);

    const auto update = Execute(*mac, mac_ops::MAC_UPDATE, {Data()});
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), common::DaemonErrorCode::kInvalidStreamOperation) << "The context stays IDLE";

    std::array<std::uint8_t, 32U> tag{};
    const auto singleShot =
        Execute(*mac, mac_ops::MAC_SS, {Data(), score::cpp::span<std::uint8_t>{tag.data(), tag.size()}});
    ASSERT_FALSE(singleShot.has_value());
    EXPECT_NE(singleShot.error(), common::DaemonErrorCode::kOperationInProgress);

    mac.reset();
    static_cast<void>(key->Release());
}

INSTANTIATE_TEST_SUITE_P(
    Sha2Algorithms,
    Pkcs11ProviderHashAlgorithmTest,
    ::testing::Values(HashAlgorithmTestData{"SHA256",
                                            32U,
                                            "score/tests/test_vectors/hash/sha256_hello_world.bin",
                                            "score/tests/test_vectors/hash/sha256_complete_data.bin",
                                            "score/tests/test_vectors/hash/sha256_empty.bin",
                                            "score/tests/test_vectors/hash/sha256_abc.bin"},
                      HashAlgorithmTestData{"SHA384",
                                            48U,
                                            "score/tests/test_vectors/hash/sha384_hello_world.bin",
                                            "score/tests/test_vectors/hash/sha384_complete_data.bin",
                                            "score/tests/test_vectors/hash/sha384_empty.bin",
                                            "score/tests/test_vectors/hash/sha384_abc.bin"},
                      HashAlgorithmTestData{"SHA512",
                                            64U,
                                            "score/tests/test_vectors/hash/sha512_hello_world.bin",
                                            "score/tests/test_vectors/hash/sha512_complete_data.bin",
                                            "score/tests/test_vectors/hash/sha512_empty.bin",
                                            "score/tests/test_vectors/hash/sha512_abc.bin"}),
    [](const ::testing::TestParamInfo<HashAlgorithmTestData>& info) {
        return info.param.algorithm;
    });

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
