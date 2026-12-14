# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_test")

cc_test(
    name = "provider_capability_query_component_test",
    srcs = ["provider_capability_query_component_test.cpp"],
    deps = [
        "//score/crypto/common:crypto_common",
        "//score/crypto/src/daemon/common:algorithm_catalog",
        "//score/crypto/src/daemon/config",
        "//score/crypto/src/daemon/control_plane:request_handler_hdr",
        "//score/crypto/src/daemon/data_manager",
        "//score/crypto/src/daemon/key_management:key_management_headers",
        "//score/crypto/src/daemon/mediator",
        "//score/crypto/src/daemon/mediator:mediator_operations",
        "//score/crypto/src/daemon/provider:provider_capability_query",
        "//score/crypto/src/daemon/provider:provider_headers",
        "//score/crypto/src/daemon/provider:provider_manager",
        "//score/crypto/src/daemon/provider/handler:crypto_handler_factory_headers",
        "//score/crypto/src/ipc/protocol",
        "//score/crypto/src/ipc/protocol:protocol_config",
        "//score/crypto/types",
        "@googletest//:gtest_main",
    ],
)
