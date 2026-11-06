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

#ifndef SCORE_CRYPTO_SRC_DAEMON_KEY_MANAGEMENT_CORE_KEY_MANAGEMENT_AUTHORIZATION_HPP
#define SCORE_CRYPTO_SRC_DAEMON_KEY_MANAGEMENT_CORE_KEY_MANAGEMENT_AUTHORIZATION_HPP

#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"

namespace score::crypto::daemon::key_management
{

/// @brief Select the permission set applicable to an operation; this does not authorize it.
///
/// Public-key resources use public_key_permissions, restricted to operations
/// that can be performed with public material.
/// For other asymmetric resources, verify, encrypt and wrap use the public
/// half's permissions; other operations use permissions. Symmetric keys and
/// shared secrets use permissions. Unset public-key permissions are unrestricted.
[[nodiscard]] inline score::crypto::KeyOperationPermission PermissionSetForOperation(
    const ProviderKeyHandle& handle,
    score::crypto::KeyOperationPermission required) noexcept
{
    using Permission = score::crypto::KeyOperationPermission;

    constexpr Permission kPublicHalfOperations = Permission::kVerify | Permission::kEncrypt | Permission::kWrap;
    if (handle.material_kind == KeyMaterialKind::kPublicKey)
    {
        // KEM encapsulation uses kAgree and needs only the public key.
        constexpr Permission kPublicKeyOperations = kPublicHalfOperations | Permission::kAgree | Permission::kExport;
        return handle.public_key_permissions.value_or(Permission::kAll) & kPublicKeyOperations;
    }

    if (handle.is_asymmetric && score::crypto::HasPermission(kPublicHalfOperations, required))
    {
        return handle.public_key_permissions.value_or(Permission::kAll);
    }
    return handle.permissions;
}

/// @brief Select permissions for the material represented by a key export.
/// An asymmetric export contains only public material in every format, so it
/// uses public-key permissions. Symmetric keys and shared secrets use
/// permissions; the exporter refuses their plaintext material.
[[nodiscard]] inline score::crypto::KeyOperationPermission PermissionSetForExport(
    const ProviderKeyHandle& handle) noexcept
{
    if (handle.material_kind == KeyMaterialKind::kPublicKey)
    {
        return PermissionSetForOperation(handle, score::crypto::KeyOperationPermission::kExport);
    }
    if (handle.is_asymmetric && handle.material_kind != KeyMaterialKind::kSymmetricKey &&
        handle.material_kind != KeyMaterialKind::kSharedSecret)
    {
        return handle.public_key_permissions.value_or(score::crypto::KeyOperationPermission::kAll);
    }
    return handle.permissions;
}

}  // namespace score::crypto::daemon::key_management

#endif  // SCORE_CRYPTO_SRC_DAEMON_KEY_MANAGEMENT_CORE_KEY_MANAGEMENT_AUTHORIZATION_HPP
