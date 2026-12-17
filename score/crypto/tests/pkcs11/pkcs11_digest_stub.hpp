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

#ifndef SCORE_CRYPTO_TESTS_PKCS11_PKCS11_DIGEST_STUB_HPP
#define SCORE_CRYPTO_TESTS_PKCS11_PKCS11_DIGEST_STUB_HPP

#include <pkcs11.h>

#include <cstddef>
#include <initializer_list>
#include <vector>

/// Stand-ins for the PKCS#11 digest functions, so a test can make the token fail on demand.
/// Each stub records its calls in a process-wide state that the matching Configure function resets.
namespace score::crypto::tests::pkcs11
{

struct DigestFinalStubState
{
    std::vector<CK_RV> results{};
    std::size_t call_count{0U};
};

struct DigestUpdateStubState
{
    CK_RV result{CKR_OK};
    std::size_t call_count{0U};
};

struct DigestStubState
{
    CK_RV init_result{CKR_OK};
    CK_RV digest_result{CKR_OK};
    std::size_t init_call_count{0U};
    std::size_t digest_call_count{0U};
};

inline DigestFinalStubState& GetDigestFinalStubState()
{
    static DigestFinalStubState state{};
    return state;
}

inline DigestUpdateStubState& GetDigestUpdateStubState()
{
    static DigestUpdateStubState state{};
    return state;
}

inline DigestStubState& GetDigestStubState()
{
    static DigestStubState state{};
    return state;
}

inline void ConfigureDigestFinalStub(std::initializer_list<CK_RV> results)
{
    auto& state = GetDigestFinalStubState();
    state.results.assign(results);
    state.call_count = 0U;
}

inline void ConfigureDigestUpdateStub(const CK_RV result)
{
    auto& state = GetDigestUpdateStubState();
    state.result = result;
    state.call_count = 0U;
}

inline void ConfigureDigestStub(const CK_RV initResult, const CK_RV digestResult = CKR_OK)
{
    auto& state = GetDigestStubState();
    state.init_result = initResult;
    state.digest_result = digestResult;
    state.init_call_count = 0U;
    state.digest_call_count = 0U;
}

inline CK_DEFINE_FUNCTION(CK_RV, DigestFinalStub)(CK_SESSION_HANDLE /*session*/,
                                                  CK_BYTE_PTR /*digest*/,
                                                  CK_ULONG_PTR /*digest_length*/)
{
    auto& state = GetDigestFinalStubState();
    if (state.call_count >= state.results.size())
    {
        return CKR_GENERAL_ERROR;
    }
    return state.results[state.call_count++];
}

inline CK_DEFINE_FUNCTION(CK_RV, DigestUpdateStub)(CK_SESSION_HANDLE /*session*/,
                                                   CK_BYTE_PTR /*data*/,
                                                   CK_ULONG /*data_length*/)
{
    auto& state = GetDigestUpdateStubState();
    ++state.call_count;
    return state.result;
}

inline CK_DEFINE_FUNCTION(CK_RV, DigestInitStub)(CK_SESSION_HANDLE /*session*/, CK_MECHANISM_PTR /*mechanism*/)
{
    auto& state = GetDigestStubState();
    ++state.init_call_count;
    return state.init_result;
}

inline CK_DEFINE_FUNCTION(CK_RV, DigestStub)(CK_SESSION_HANDLE /*session*/,
                                             CK_BYTE_PTR /*data*/,
                                             CK_ULONG /*data_length*/,
                                             CK_BYTE_PTR /*digest*/,
                                             CK_ULONG_PTR /*digest_length*/)
{
    auto& state = GetDigestStubState();
    ++state.digest_call_count;
    return state.digest_result;
}

}  // namespace score::crypto::tests::pkcs11

#endif  // SCORE_CRYPTO_TESTS_PKCS11_PKCS11_DIGEST_STUB_HPP
