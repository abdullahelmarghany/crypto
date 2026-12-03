/*******************************************************************************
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
 *******************************************************************************/
// Unit tests for CertManagementExecutor.

#include "score/crypto/src/daemon/cert_management/context/management/executor.hpp"
#include "score/crypto/src/daemon/cert_management/core/cert_management_service.hpp"
#include "score/crypto/src/daemon/cert_management/interfaces/cert_management_operations.hpp"
#include "score/crypto/src/daemon/cert_management/slot/cert_slot_manager.hpp"
#include "score/crypto/src/daemon/cert_management/slot/slot_handler_factory.hpp"
#include "score/crypto/src/daemon/cert_management/truststore/trust_store_manager.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/storage/kv/kv_deployment_writer.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/data_manager/data_node.hpp"
#include "score/crypto/src/daemon/data_manager/data_node_accessor.hpp"
#include "score/crypto/src/daemon/data_manager/i_data_manager.hpp"
#include "score/crypto/src/daemon/provider/cert_management/i_cert_parser.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_parser.hpp"
#include "score/tests/utility/test_utility.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
namespace cert = score::crypto::daemon::cert_management;
namespace cm_ops = score::crypto::daemon::cert_management::operations;
namespace dm = score::crypto::daemon::data_manager;
namespace config = score::crypto::daemon::config;
namespace provider = score::crypto::daemon::provider;
namespace common = score::crypto::daemon::common;
namespace openssl_ns = score::crypto::daemon::provider::score_provider::openssl;
namespace storage = score::crypto::daemon::common::storage;

using Response = score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>;

class TestParserProvider final : public provider::IProvider
{
  public:
    explicit TestParserProvider(std::shared_ptr<openssl_ns::OpenSslCertParser> parser) : m_parser{std::move(parser)} {}

    bool Initialize(const provider::ProviderInitContext& context) override
    {
        m_provider_id = context.numeric_id;
        m_provider_name = context.name;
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
        return m_provider_id;
    }

    const common::ProviderName& GetProviderName() const override
    {
        return m_provider_name;
    }

    provider::cert_management::ICertParser::Sptr GetCertParser() override
    {
        return m_parser;
    }

    [[nodiscard]] common::ProviderCapability GetProviderCapabilities() override
    {
        return common::ProviderCapability::kCertManagement;
    }

  private:
    std::shared_ptr<openssl_ns::OpenSslCertParser> m_parser;
    common::ProviderId m_provider_id{common::kInvalidProviderId};
    common::ProviderName m_provider_name;
    bool m_initialized{false};
};

// Forwards to a real data manager. Records the child nodes it adds, and refuses the child-node registration at a
// chosen position, so that a registration can fail partway through a bundle.
class RecordingDataManager final : public dm::IDataManager
{
  public:
    explicit RecordingDataManager(std::shared_ptr<dm::DataManager> inner) : m_inner{std::move(inner)} {}

    // Clears the record and refuses the child-node registration at the given zero-based position, if any.
    void Reset(std::optional<std::size_t> refused_position = std::nullopt)
    {
        m_attempts = 0U;
        m_added.clear();
        m_refused_position = refused_position;
    }

    std::size_t ChildNodeAttempts() const
    {
        return m_attempts;
    }

    const std::vector<dm::DataNodeId>& AddedChildNodes() const
    {
        return m_added;
    }

    score::crypto::Expected<dm::DataNodeId, common::DaemonErrorCode> addNode(
        dm::ClientId client_id,
        std::shared_ptr<dm::DataNode> node) override
    {
        return m_inner->addNode(client_id, std::move(node));
    }

    score::crypto::Expected<dm::DataNodeId, common::DaemonErrorCode>
    addChildNode(dm::ClientId client_id, dm::DataNodeId parent_id, std::shared_ptr<dm::DataNode> node) override
    {
        const auto position = m_attempts++;
        if (m_refused_position.has_value() && (position == m_refused_position.value()))
        {
            return score::crypto::make_unexpected(common::DaemonErrorCode::kQuotaExceeded);
        }
        auto added = m_inner->addChildNode(client_id, parent_id, std::move(node));
        if (added.has_value())
        {
            m_added.push_back(added.value());
        }
        return added;
    }

    score::crypto::Expected<dm::DataNodeId, common::DaemonErrorCode>
    addSiblingNode(dm::ClientId client_id, dm::DataNodeId sibling_id, std::shared_ptr<dm::DataNode> node) override
    {
        return m_inner->addSiblingNode(client_id, sibling_id, std::move(node));
    }

    score::crypto::Expected<std::monostate, common::DaemonErrorCode> deleteNode(dm::ClientId client_id,
                                                                                dm::DataNodeId node_id) override
    {
        return m_inner->deleteNode(client_id, node_id);
    }

    score::crypto::Expected<std::monostate, common::DaemonErrorCode> deleteClientNodes(dm::ClientId client_id,
                                                                                       bool ignore_missing) override
    {
        return m_inner->deleteClientNodes(client_id, ignore_missing);
    }

    score::crypto::Expected<std::monostate, common::DaemonErrorCode> releaseNodeAccessor(
        dm::ClientId client_id,
        dm::DataNodeId node_id) const override
    {
        return m_inner->releaseNodeAccessor(client_id, node_id);
    }

    score::crypto::Expected<dm::DataNodeAccessor<dm::DataNode>, common::DaemonErrorCode> getNodeAccessor(
        dm::ClientId client_id,
        dm::DataNodeId node_id) const override
    {
        return m_inner->getNodeAccessor(client_id, node_id);
    }

  private:
    std::shared_ptr<dm::DataManager> m_inner;
    std::size_t m_attempts{0U};
    std::vector<dm::DataNodeId> m_added;
    std::optional<std::size_t> m_refused_position;
};

// client_id layout: upper 32 bits = UID, lower 32 bits = PID. UID 0 matches the slots' writer and resource mappings.
constexpr dm::ClientId kClient = 1ULL;
constexpr auto kPem = score::crypto::FormatType::kPem;

constexpr std::string_view kSourceSlot = "test/source";
constexpr std::string_view kTargetSlot = "test/target";
constexpr std::string_view kSourceResource = "source";
constexpr std::string_view kTargetResource = "target";
constexpr std::string_view kSubjectUpdated = "CN=cert-management-updated,O=Eclipse";

// Number of certificate node ids that fit the response together with the leading count.
constexpr std::size_t kMaxBundleCertificates = (common::kMaxResponsePayloadBytes / sizeof(std::uint64_t)) - 1U;

std::vector<std::uint8_t> ReadTestVector(std::string_view relative_path)
{
    std::ifstream file(::tests::utility::TestVectorPath(std::string{relative_path}), std::ios::binary);
    return std::vector<std::uint8_t>{std::istreambuf_iterator<char>(file), {}};
}

// PEM bundle that holds the given certificate the given number of times.
std::vector<std::uint8_t> RepeatPem(const std::vector<std::uint8_t>& pem, std::size_t count)
{
    std::vector<std::uint8_t> bundle;
    bundle.reserve(pem.size() * count);
    for (std::size_t i = 0U; i < count; ++i)
    {
        bundle.insert(bundle.end(), pem.begin(), pem.end());
    }
    return bundle;
}

score::cpp::span<const std::uint8_t> AsSpan(const std::vector<std::uint8_t>& bytes)
{
    return score::cpp::span<const std::uint8_t>{bytes.data(), bytes.size()};
}

bool SameBytes(score::crypto::span<const std::uint8_t> left, score::crypto::span<const std::uint8_t> right)
{
    return std::equal(left.begin(), left.end(), right.begin(), right.end());
}

// Parser that overwrites the client's request buffer at the start of each parse, as a client writing to its shared
// memory during the call would, then records whether its own input still holds the original bytes and parses it.
class ClientWritingParser final : public score::crypto::daemon::provider::cert_management::ICertParser
{
  public:
    ClientWritingParser(std::shared_ptr<ICertParser> parser, std::vector<std::uint8_t>& client_buffer)
        : m_parser{std::move(parser)}, m_client_buffer{client_buffer}, m_original{client_buffer}
    {
    }

    score::crypto::Expected<cert::CertObject::Sptr, common::DaemonErrorCode>
    ParseCertificate(const std::uint8_t* bytes, std::size_t size, score::crypto::FormatType format) override
    {
        OverwriteClientBuffer();
        RecordInput(bytes, size);
        return m_parser->ParseCertificate(bytes, size, format);
    }

    score::crypto::Expected<std::vector<cert::CertObject::Sptr>, common::DaemonErrorCode>
    ParseCertificates(const std::uint8_t* bytes, std::size_t size, score::crypto::FormatType format) override
    {
        OverwriteClientBuffer();
        RecordInput(bytes, size);
        return m_parser->ParseCertificates(bytes, size, format);
    }

    score::crypto::Expected<std::vector<std::uint8_t>, common::DaemonErrorCode> EncodeCertificate(
        const cert::CertObject& certificate,
        score::crypto::FormatType format) override
    {
        return m_parser->EncodeCertificate(certificate, format);
    }

    score::crypto::Expected<score::crypto::CrlMetadata, common::DaemonErrorCode> ValidateCrl(
        const cert::CrlData& crl,
        const std::uint8_t* issuer,
        std::size_t issuer_size,
        score::crypto::FormatType issuer_format) override
    {
        return m_parser->ValidateCrl(crl, issuer, issuer_size, issuer_format);
    }

    bool InputUnchanged() const noexcept
    {
        return m_input_unchanged;
    }

  private:
    void OverwriteClientBuffer()
    {
        std::fill(m_client_buffer.begin(), m_client_buffer.end(), std::uint8_t{0x00U});
    }

    void RecordInput(const std::uint8_t* bytes, std::size_t size)
    {
        m_input_unchanged = (bytes != nullptr) && (size == m_original.size()) &&
                            std::equal(m_original.begin(), m_original.end(), bytes);
    }

    std::shared_ptr<ICertParser> m_parser;
    std::vector<std::uint8_t>& m_client_buffer;
    const std::vector<std::uint8_t> m_original;
    bool m_input_unchanged{false};
};

// Common fixture: a source slot holding certificate.pem, an empty target slot, and the executor over them.
class CertManagementExecutorTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        ::tests::utility::ConfigureTestLogging();
        m_dir = ::tests::utility::TempDirectory("score_cert_mgmt_executor");
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);

        m_certificate = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate.pem");
        m_certificate_updated = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate_updated.pem");
        m_crl = ReadTestVector("score/tests/test_vectors/certificate/basic/certificate.crl.pem");
        ASSERT_FALSE(m_certificate.empty());
        ASSERT_FALSE(m_certificate_updated.empty());
        ASSERT_FALSE(m_crl.empty());

        const auto source_cert_path = m_dir / "source.pem";
        ASSERT_TRUE(std::filesystem::copy_file(
            ::tests::utility::TestVectorPath("score/tests/test_vectors/certificate/basic/certificate.pem"),
            source_cert_path,
            std::filesystem::copy_options::overwrite_existing));

        storage::DeploymentDescriptor source_descriptor;
        source_descriptor.Set("certificate", "cert_path", source_cert_path.string());
        source_descriptor.Set("certificate", "cert_format", "pem");
        ASSERT_TRUE(storage::KvDeploymentWriter{}.Write((m_dir / "source.kv").string(), source_descriptor).has_value());

        // No certificate path: the target slot is empty until a certificate is saved to it.
        storage::DeploymentDescriptor target_descriptor;
        target_descriptor.Set("certificate", "cert_format", "pem");
        ASSERT_TRUE(storage::KvDeploymentWriter{}.Write((m_dir / "target.kv").string(), target_descriptor).has_value());

        m_parser = std::make_shared<openssl_ns::OpenSslCertParser>(common::ProviderId{0U});
        m_provider_manager = std::make_shared<provider::ProviderManager>(config::ProviderInitConfig{});
        ASSERT_TRUE(m_provider_manager->RegisterProvider(
            "OPENSSL", std::make_shared<TestParserProvider>(m_parser), common::CryptoProviderType::SOFTWARE));
        ASSERT_TRUE(m_provider_manager->Initialize());

        m_registry = std::make_shared<cert::CertSlotRegistry>();
        m_source_slot = RegisterSlot(kSourceSlot, kSourceResource, m_dir / "source.kv");
        m_target_slot = RegisterSlot(kTargetSlot, kTargetResource, m_dir / "target.kv");

        m_real_data_manager = std::make_shared<dm::DataManager>();
        m_data_manager = std::make_shared<RecordingDataManager>(m_real_data_manager);
        m_slot_manager = std::make_shared<cert::CertSlotManager>(
            m_registry, std::make_shared<cert::SlotHandlerFactory>(m_provider_manager));
        m_service = std::make_shared<cert::CertManagementService>(
            m_data_manager, m_registry, std::make_shared<cert::TrustStoreManager>(), m_slot_manager);
        m_executor = std::make_unique<cert::CertManagementExecutor>(m_parser, m_service);

        const auto context_node = m_data_manager->addNode(kClient, std::make_shared<dm::DataNode>());
        ASSERT_TRUE(context_node.has_value());
        m_ctx.client_id = kClient;
        m_ctx.context_node_id = context_node.value();

        const auto source_node = m_service->ResolveCertSlotNode(std::string{kSourceResource}, kClient);
        const auto target_node = m_service->ResolveCertSlotNode(std::string{kTargetResource}, kClient);
        ASSERT_TRUE(source_node.has_value());
        ASSERT_TRUE(target_node.has_value());
        m_source_node = source_node.value();
        m_target_node = target_node.value();

        m_data_manager->Reset();
    }

    void TearDown() override
    {
        static_cast<void>(m_real_data_manager->deleteClientNodes(kClient));
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

    cert::CertSlotHandle RegisterSlot(std::string_view name,
                                      std::string_view resource,
                                      const std::filesystem::path& descriptor)
    {
        cert::CertSlotConfig slot_cfg;
        slot_cfg.slot_name = std::string{name};
        slot_cfg.storage_backend = "DEFAULT";
        slot_cfg.deployment_path = descriptor.string();
        slot_cfg.deployment_format = "kv";
        slot_cfg.access_policy.allowed_write_uids = {0U};
        const auto handle = m_registry->RegisterSlot(slot_cfg);
        m_registry->RegisterAppResource(0U, std::string{resource}, std::string{name});
        return handle;
    }

    Response Execute(common::OperationAction action, common::RequestParameters request)
    {
        common::OperationIdentifier operation{};
        operation.operationAction = action;
        return m_executor->Execute(m_ctx, operation, request);
    }

    Response ParseChain(const std::vector<std::uint8_t>& bundle)
    {
        return Execute(cm_ops::CERT_PARSE_CHAIN,
                       {static_cast<std::uint8_t>(score::crypto::FormatType::kPem), AsSpan(bundle)});
    }

    // Node id of the parsed certificate; 0 on failure.
    dm::DataNodeId Parse(const std::vector<std::uint8_t>& pem)
    {
        const auto response =
            Execute(cm_ops::CERT_PARSE, {static_cast<std::uint8_t>(score::crypto::FormatType::kPem), AsSpan(pem)});
        return response.has_value() ? std::get<std::uint64_t>(response.value().at(0U)) : 0U;
    }

    // Node id of the certificate loaded from the slot node; 0 on failure.
    dm::DataNodeId Load(dm::DataNodeId slot_node)
    {
        const auto response = Execute(cm_ops::CERT_LOAD, {static_cast<std::uint64_t>(slot_node)});
        return response.has_value() ? std::get<std::uint64_t>(response.value().at(0U)) : 0U;
    }

    Response Save(dm::DataNodeId slot_node, dm::DataNodeId cert_node, bool with_crl)
    {
        return Execute(cm_ops::CERT_SAVE,
                       {static_cast<std::uint64_t>(slot_node),
                        static_cast<std::uint64_t>(cert_node),
                        static_cast<std::uint8_t>(with_crl ? 1U : 0U)});
    }

    Response ImportCrlToSlot(dm::DataNodeId slot_node)
    {
        return Execute(cm_ops::CRL_IMPORT_TO_SLOT,
                       {static_cast<std::uint64_t>(slot_node),
                        static_cast<std::uint8_t>(score::crypto::FormatType::kPem),
                        AsSpan(m_crl)});
    }

    bool SlotHasCrl(cert::CertSlotHandle slot)
    {
        const auto has_crl = m_slot_manager->HasCrl(slot, kClient);
        EXPECT_TRUE(has_crl.has_value());
        return has_crl.has_value() && has_crl.value();
    }

    std::filesystem::path m_dir;
    std::vector<std::uint8_t> m_certificate;
    std::vector<std::uint8_t> m_certificate_updated;
    std::vector<std::uint8_t> m_crl;
    std::shared_ptr<openssl_ns::OpenSslCertParser> m_parser;
    provider::ProviderManager::Sptr m_provider_manager;
    cert::CertSlotRegistry::Sptr m_registry;
    cert::CertSlotHandle m_source_slot;
    cert::CertSlotHandle m_target_slot;
    std::shared_ptr<dm::DataManager> m_real_data_manager;
    std::shared_ptr<RecordingDataManager> m_data_manager;
    cert::CertSlotManager::Sptr m_slot_manager;
    cert::CertManagementService::Sptr m_service;
    std::unique_ptr<cert::CertManagementExecutor> m_executor;
    cert::CertExecutionContext m_ctx{};
    dm::DataNodeId m_source_node{0U};
    dm::DataNodeId m_target_node{0U};
};

// ---------------------------------------------------------------------------
// Certificate bundles
// ---------------------------------------------------------------------------

// A bundle whose node ids exactly fill the response budget is registered, and each returned id resolves.
TEST_F(CertManagementExecutorTest, ParseChain_LargestBundleThatFitsTheResponse_IsRegistered)
{
    const auto response = ParseChain(RepeatPem(m_certificate, kMaxBundleCertificates));

    ASSERT_TRUE(response.has_value());
    ASSERT_EQ(response.value().size(), 1U + kMaxBundleCertificates);
    EXPECT_EQ(std::get<std::uint64_t>(response.value().at(0U)), kMaxBundleCertificates);
    for (std::size_t index = 1U; index < response.value().size(); ++index)
    {
        EXPECT_TRUE(
            m_service->ResolveCertObject(kClient, std::get<std::uint64_t>(response.value().at(index))).has_value());
    }
}

// A bundle whose node ids exceed the response budget is refused before any certificate is registered.
TEST_F(CertManagementExecutorTest, ParseChain_BundleBeyondTheResponseBudget_IsRefusedBeforeRegistration)
{
    const auto response = ParseChain(RepeatPem(m_certificate, kMaxBundleCertificates + 1U));

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kResponseTooLarge);
    EXPECT_EQ(m_data_manager->ChildNodeAttempts(), 0U);
}

// A registration failure partway through a bundle releases the certificates registered before it.
TEST_F(CertManagementExecutorTest, ParseChain_RegistrationFailurePartway_ReleasesTheCertificatesAlreadyRegistered)
{
    m_data_manager->Reset(2U);

    const auto response = ParseChain(RepeatPem(m_certificate, 3U));

    ASSERT_FALSE(response.has_value());
    ASSERT_EQ(m_data_manager->AddedChildNodes().size(), 2U);
    for (const auto node_id : m_data_manager->AddedChildNodes())
    {
        EXPECT_FALSE(m_service->ResolveCertObject(kClient, node_id).has_value());
    }
}

// ---------------------------------------------------------------------------
// Saving with a CRL
// ---------------------------------------------------------------------------

TEST_F(CertManagementExecutorTest, SaveWithCrl_BackToTheCertificatesSourceSlot_KeepsTheSlotCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "Saving a certificate with its CRL to the slot it was loaded from leaves that slot with the same "
                   "CRL.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    ASSERT_TRUE(ImportCrlToSlot(m_source_node).has_value());
    const auto cert_node = Load(m_source_node);
    ASSERT_NE(cert_node, 0U);

    ASSERT_TRUE(Save(m_source_node, cert_node, /*with_crl=*/true).has_value());

    ASSERT_TRUE(SlotHasCrl(m_source_slot));
    const auto crl = m_slot_manager->LoadCrlData(m_source_slot, kClient);
    ASSERT_TRUE(crl.has_value());
    ASSERT_NE(crl.value(), nullptr);
    EXPECT_EQ(crl.value()->bytes, m_crl);
}

TEST_F(CertManagementExecutorTest, SaveWithCrl_SourceSlotCrlOfAnotherCertificate_StoresTheCertificateWithoutCrl)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "When the source slot of a certificate holds a CRL issued by a different certificate, saving the "
                   "certificate with its CRL stores the certificate without a CRL.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    // The certificate is loaded from the source slot ...
    const auto updated_node = Parse(m_certificate_updated);
    ASSERT_NE(updated_node, 0U);
    ASSERT_TRUE(Save(m_source_node, updated_node, /*with_crl=*/false).has_value());
    const auto loaded_node = Load(m_source_node);
    ASSERT_NE(loaded_node, 0U);

    // ... which then receives a different certificate and that certificate's CRL.
    const auto replacement_node = Parse(m_certificate);
    ASSERT_NE(replacement_node, 0U);
    ASSERT_TRUE(Save(m_source_node, replacement_node, /*with_crl=*/false).has_value());
    ASSERT_TRUE(ImportCrlToSlot(m_source_node).has_value());

    ASSERT_TRUE(Save(m_target_node, loaded_node, /*with_crl=*/true).has_value());

    const auto stored = m_slot_manager->LoadCertificate(m_target_slot, kClient);
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored.value()->GetSubject(), kSubjectUpdated);
    EXPECT_FALSE(SlotHasCrl(m_target_slot));
}

// ---------------------------------------------------------------------------
// CRL import to a slot
// ---------------------------------------------------------------------------

TEST_F(CertManagementExecutorTest, CrlImportToSlot_EmptySlot_ReportsTheSlotAsEmpty)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__persistence");
    RecordProperty("Description",
                   "Refuses to import a CRL to a slot that holds no certificate, reporting the slot as empty, and "
                   "stores no CRL.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto response = ImportCrlToSlot(m_target_node);

    ASSERT_FALSE(response.has_value());
    EXPECT_EQ(response.error(), common::DaemonErrorCode::kKeySlotEmpty);
    EXPECT_FALSE(SlotHasCrl(m_target_slot));
}

// ---------------------------------------------------------------------------
// Certificate input in client memory
// ---------------------------------------------------------------------------

TEST_F(CertManagementExecutorTest, Parse_ClientBufferOverwrittenDuringParse_RegistersTheOriginalCertificate)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__parse");
    RecordProperty("Description",
                   "Parses certificate input from daemon-owned memory, so a client overwriting its request buffer "
                   "during the parse leaves the registered certificate's bytes and metadata from the original input.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    const auto expected = m_parser->ParseCertificate(m_certificate.data(), m_certificate.size(), kPem);
    ASSERT_TRUE(expected.has_value());
    auto client_buffer = m_certificate;
    auto parser = std::make_shared<ClientWritingParser>(m_parser, client_buffer);
    cert::CertManagementExecutor executor{parser, m_service};
    common::OperationIdentifier operation{};
    operation.operationAction = cm_ops::CERT_PARSE;
    common::RequestParameters request{static_cast<std::uint8_t>(kPem), AsSpan(client_buffer)};

    const auto response = executor.Execute(m_ctx, operation, request);

    EXPECT_TRUE(parser->InputUnchanged());
    ASSERT_TRUE(response.has_value());
    const auto registered = m_service->ResolveCertObject(kClient, std::get<std::uint64_t>(response.value().at(0U)));
    ASSERT_TRUE(registered.has_value());
    EXPECT_TRUE(SameBytes(registered.value()->GetRawBytes(), AsSpan(m_certificate)));
    EXPECT_TRUE(SameBytes(registered.value()->GetFingerprint(), expected.value()->GetFingerprint()));
}

TEST_F(CertManagementExecutorTest, ParseChain_ClientBufferOverwrittenDuringParse_RegistersTheOriginalCertificates)
{
    RecordProperty("PartiallyVerifies", "comp_req__crypto_cert_management__parse");
    RecordProperty("Description",
                   "Parses a DER certificate sequence from daemon-owned memory, so a client overwriting its request "
                   "buffer during the parse leaves each registered certificate's bytes and metadata from the original "
                   "input.");
    RecordProperty("TestType", "requirements-based");
    RecordProperty("DerivationTechnique", "requirements-analysis");

    std::vector<std::uint8_t> der_sequence;
    for (const auto* pem : {&m_certificate, &m_certificate_updated})
    {
        const auto parsed = m_parser->ParseCertificate(pem->data(), pem->size(), kPem);
        ASSERT_TRUE(parsed.has_value());
        const auto der = m_parser->EncodeCertificate(*parsed.value(), score::crypto::FormatType::kDer);
        ASSERT_TRUE(der.has_value());
        der_sequence.insert(der_sequence.end(), der.value().begin(), der.value().end());
    }
    const auto expected =
        m_parser->ParseCertificates(der_sequence.data(), der_sequence.size(), score::crypto::FormatType::kDer);
    ASSERT_TRUE(expected.has_value());
    ASSERT_EQ(expected.value().size(), 2U);
    auto client_buffer = der_sequence;
    auto parser = std::make_shared<ClientWritingParser>(m_parser, client_buffer);
    cert::CertManagementExecutor executor{parser, m_service};
    common::OperationIdentifier operation{};
    operation.operationAction = cm_ops::CERT_PARSE_CHAIN;
    common::RequestParameters request{static_cast<std::uint8_t>(score::crypto::FormatType::kDer),
                                      AsSpan(client_buffer)};

    const auto response = executor.Execute(m_ctx, operation, request);

    EXPECT_TRUE(parser->InputUnchanged());
    ASSERT_TRUE(response.has_value());
    ASSERT_EQ(std::get<std::uint64_t>(response.value().at(0U)), expected.value().size());
    for (std::size_t i = 0U; i < expected.value().size(); ++i)
    {
        const auto node = std::get<std::uint64_t>(response.value().at(1U + i));
        const auto registered = m_service->ResolveCertObject(kClient, node);
        ASSERT_TRUE(registered.has_value());
        EXPECT_TRUE(SameBytes(registered.value()->GetRawBytes(), expected.value()[i]->GetRawBytes()));
        EXPECT_TRUE(SameBytes(registered.value()->GetFingerprint(), expected.value()[i]->GetFingerprint()));
    }
}

}  // namespace
