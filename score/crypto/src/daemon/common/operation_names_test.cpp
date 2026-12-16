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

/// @file operation_names_test.cpp
/// @brief Pins the actor and action names the mediator prints on a failed operation.
///
/// A missing entry degrades silently: the operation still runs, and only the
/// error log loses the symbolic name. These cases make that visible instead.

#include "score/crypto/src/daemon/common/operation_names.hpp"

#include "score/crypto/src/daemon/cert_management/interfaces/cert_management_operations.hpp"
#include "score/crypto/src/daemon/cert_management/interfaces/cert_verification_operations.hpp"
#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/cipher_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/random_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/sign_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/verify_handler_operations.hpp"

#include <gtest/gtest.h>

namespace
{

namespace common = score::crypto::daemon::common;
namespace actors = score::crypto::daemon::common::actors;
namespace cipher_ops = score::crypto::daemon::provider::handler::cipher_handler_operations;
namespace sign_ops = score::crypto::daemon::provider::handler::sign_handler_operations;
namespace verify_ops = score::crypto::daemon::provider::handler::verify_handler_operations;
namespace random_ops = score::crypto::daemon::provider::handler::random_handler_operations;
namespace cert_ops = score::crypto::daemon::cert_management::operations;

/// Every actor the daemon registers resolves to a name.
TEST(OperationNamesTest, EveryRegisteredActorIsNamed)
{
    for (const auto actor : {actors::OP_ACTOR_CONTROL,
                             actors::OP_ACTOR_MEDIATOR,
                             actors::OP_ACTOR_PROVIDER,
                             actors::OP_ACTOR_HASH_HANDLER,
                             actors::OP_ACTOR_KEY_MANAGEMENT,
                             actors::OP_ACTOR_MAC_HANDLER,
                             actors::OP_ACTOR_CIPHER_HANDLER,
                             actors::OP_ACTOR_SIGN_HANDLER,
                             actors::OP_ACTOR_VERIFY_HANDLER,
                             actors::OP_ACTOR_RANDOM_HANDLER,
                             actors::OP_ACTOR_CERT_MANAGEMENT,
                             actors::OP_ACTOR_CERT_VERIFICATION})
    {
        EXPECT_NE(common::ActorName(actor), "<unknown_actor>")
            << "actor " << static_cast<std::uint32_t>(actor) << " has no name";
    }
}

/// An actor outside the registered set still prints something, not a crash.
TEST(OperationNamesTest, UnregisteredActorFallsBack)
{
    EXPECT_EQ(common::ActorName(actors::CUSTOM_ACTOR_START), "<unknown_actor>");
}

/// The cipher, sign, verify and random actions all resolve within their actor.
TEST(OperationNamesTest, EveryActionOfTheNewActorsIsNamed)
{
    const auto named = [](common::OperationActor actor, common::OperationAction action) {
        const auto name = common::ActionName(actor, action);
        return (name.find("<unknown") == std::string_view::npos);
    };

    for (const auto action : {cipher_ops::CIPHER_INIT,
                              cipher_ops::CIPHER_UPDATE,
                              cipher_ops::CIPHER_FINALIZE,
                              cipher_ops::CIPHER_SS,
                              cipher_ops::CIPHER_GET_MAX_OUTPUT_SIZE,
                              cipher_ops::CIPHER_RESET,
                              cipher_ops::CIPHER_GET_IV_SIZE})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_CIPHER_HANDLER, action)) << "cipher action " << action;
    }

    for (const auto action : {sign_ops::SIGN_INIT,
                              sign_ops::SIGN_UPDATE,
                              sign_ops::SIGN_FINALIZE,
                              sign_ops::SIGN_SS,
                              sign_ops::SIGN_GET_SIZE,
                              sign_ops::SIGN_RESET})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_SIGN_HANDLER, action)) << "sign action " << action;
    }

    for (const auto action : {verify_ops::VERIFY_INIT,
                              verify_ops::VERIFY_UPDATE,
                              verify_ops::VERIFY_FINALIZE,
                              verify_ops::VERIFY_SS,
                              verify_ops::VERIFY_GET_SIZE,
                              verify_ops::VERIFY_RESET})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_VERIFY_HANDLER, action)) << "verify action " << action;
    }

    for (const auto action : {random_ops::RANDOM_GENERATE, random_ops::RANDOM_SEED})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_RANDOM_HANDLER, action)) << "random action " << action;
    }
}

/// Every certificate-management, trust-store and certificate-verification action resolves within its actor.
TEST(OperationNamesTest, EveryCertificateActionIsNamed)
{
    const auto named = [](common::OperationActor actor, common::OperationAction action) {
        const auto name = common::ActionName(actor, action);
        return (name.find("<unknown") == std::string_view::npos);
    };

    for (const auto action : {cert_ops::CERT_PARSE,
                              cert_ops::CERT_PARSE_CHAIN,
                              cert_ops::CERT_SAVE,
                              cert_ops::CERT_LOAD,
                              cert_ops::CERT_EXPORT,
                              cert_ops::CERT_GET_EXPORT_SIZE,
                              cert_ops::CERT_CONVERT,
                              cert_ops::CERT_GET_CONVERT_SIZE,
                              cert_ops::CERT_CLEAR,
                              cert_ops::CERT_LOAD_PUBLIC_KEY,
                              cert_ops::CRL_IMPORT,
                              cert_ops::CRL_DELETE,
                              cert_ops::CRL_IMPORT_TO_SLOT,
                              cert_ops::OCSP_REQUEST,
                              cert_ops::TRUST_STORE_ADD_CERT,
                              cert_ops::TRUST_STORE_REMOVE_CERT,
                              cert_ops::TRUST_STORE_ENABLE_CERT,
                              cert_ops::TRUST_STORE_DISABLE_CERT,
                              cert_ops::TRUST_STORE_ACK_UPDATE,
                              cert_ops::TRUST_STORE_REMOVE_CERT_BY_ID,
                              cert_ops::TRUST_STORE_IMPORT_CRL_FOR_MEMBER,
                              cert_ops::TRUST_STORE_DELETE_CRL_FOR_MEMBER,
                              cert_ops::CERT_RELEASE})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_CERT_MANAGEMENT, action)) << "cert management action " << action;
    }

    for (const auto action : {cert_ops::CERT_VERIFY_SET_LEAF,
                              cert_ops::CERT_VERIFY_SET_CHAIN,
                              cert_ops::CERT_VERIFY_SET_TRUST_STORE,
                              cert_ops::CERT_VERIFY_SET_TRUSTED,
                              cert_ops::CERT_VERIFY_SET_POLICY,
                              cert_ops::CERT_VERIFY_SET_UNTRUSTED,
                              cert_ops::CERT_VERIFY_SET_VERIFICATION_TIME,
                              cert_ops::CERT_VERIFY_SET_REVOCATION_POLICY,
                              cert_ops::CERT_VERIFY_SET_EVIDENCE_MODE,
                              cert_ops::CERT_VERIFY_SET_REVOCATION_COVERAGE_POLICY,
                              cert_ops::CERT_VERIFY,
                              cert_ops::CERT_GET_VERIFIED_CHAIN_EXPORT_SIZE,
                              cert_ops::CERT_EXPORT_VERIFIED_CHAIN,
                              cert_ops::CERT_GET_VERIFIED_CERT_EXPORT_SIZE,
                              cert_ops::CERT_EXPORT_VERIFIED_CERT,
                              cert_ops::CERT_GET_SELECTED_CRL_METADATA})
    {
        EXPECT_TRUE(named(actors::OP_ACTOR_CERT_VERIFICATION, action)) << "cert verification action " << action;
    }
}

/// The same action integer means different things under different actors.
TEST(OperationNamesTest, ActionNamesAreScopedToTheirActor)
{
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_SIGN_HANDLER, sign_ops::SIGN_FINALIZE), "SIGN_FINALIZE");
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_VERIFY_HANDLER, verify_ops::VERIFY_FINALIZE), "VERIFY_FINALIZE");
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_CIPHER_HANDLER, cipher_ops::CIPHER_FINALIZE), "CIPHER_FINALIZE");
}

/// An action outside an actor's range is reported against that actor.
TEST(OperationNamesTest, UnknownActionNamesItsActor)
{
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_RANDOM_HANDLER, 99U), "<unknown_random_op>");
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_SIGN_HANDLER, 99U), "<unknown_sign_op>");
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_CERT_MANAGEMENT, 0xFFU), "<unknown_cert_mgmt_op>");
    EXPECT_EQ(common::ActionName(actors::OP_ACTOR_CERT_VERIFICATION, 0xFFU), "<unknown_cert_verify_op>");
}

}  // namespace
