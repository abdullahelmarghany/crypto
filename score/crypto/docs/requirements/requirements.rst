..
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

Crypto Requirements
###################

.. document:: Crypto Requirements
   :id: doc__crypto_crypto_requirements
   :version: 1
   :status: draft
   :safety: QM
   :security: YES
   :realizes: wp__requirements_comp[version==1]

Hash Functionality
==================

The requirements in this section specify behavior provided by the Crypto
component's hash API. They do not make qualification claims about a complete
deployed system.

.. comp_req:: Support SHA-2 hash algorithms
   :id: comp_req__crypto__hash_algorithms
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing_algo_sha2
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall provide SHA-256, SHA-384, and SHA-512 hash
   operations.

.. comp_req:: Provide streaming hash operation
   :id: comp_req__crypto__hash_streaming
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall support incremental hashing through the ordered
   ``Init()``, zero or more ``Update()``, and ``Finalize()`` operations.

.. comp_req:: Provide single-shot hash operation
   :id: comp_req__crypto__hash_single_shot
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall support hashing an input buffer through
   ``SingleShot()`` and shall produce the same digest as the corresponding
   streaming operation.

.. comp_req:: Report hash digest size
   :id: comp_req__crypto__hash_digest_size
   :version: 1
   :reqtype: Interface
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   For each supported hash algorithm, the Crypto component shall expose through
   the hash interface the digest output size, in bytes, required by that
   algorithm.

.. comp_req:: Reject undersized hash output buffers
   :id: comp_req__crypto__hash_output_buffer
   :version: 1
   :reqtype: Interface
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall reject a hash operation when the caller-provided
   output buffer is smaller than the digest size of the configured algorithm.

.. comp_req:: Preserve hash state after output-buffer validation
   :id: comp_req__crypto__hash_output_buffer_retry
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When streaming hash finalization reports that the output buffer is too small,
   the Crypto component shall preserve the active hash state so that
   ``Finalize()`` can be retried with a sufficient output buffer.

.. comp_req:: Reject unsupported hash algorithms
   :id: comp_req__crypto__hash_unsupported_algorithm
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report an unsupported-algorithm error when a hash
   algorithm cannot be resolved by the selected provider and shall not substitute
   a digest size or another algorithm.

.. comp_req:: Maintain provider-independent hash results
   :id: comp_req__crypto__hash_provider_parity
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   For each supported hash algorithm, the Crypto stack shall return identical
   digests for identical input bytes independent of the selected provider.

Provider Selection
==================

.. comp_req:: Honor preferred-provider fallback for context creation
   :id: comp_req__crypto__provider_fallback
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__sw_fallback
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When context creation requests a preferred provider category, the Crypto
   component shall use the corresponding fallback category only if the preferred
   provider is unavailable or does not support the requested operation.

Certificate Verification
========================

.. comp_req:: Build a certification path to a trust anchor
   :id: comp_req__crypto__cert_verify_path
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall verify a certificate by building a path from it
   through the presented and untrusted certificates to a trust anchor.

.. comp_req:: Verify at the requested time
   :id: comp_req__crypto__cert_verify_time
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall evaluate certificate validity at the requested
   verification time, and at the current time when none is requested.

.. comp_req:: Report a completed verification as a result
   :id: comp_req__crypto__cert_verify_result
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report a completed verification, including a
   rejected certificate, as a ``CertVerifyResult``, and shall report an error
   only when the verification could not be performed.

.. comp_req:: Terminate at a self-signed root
   :id: comp_req__crypto__cert_root_required
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``ChainTerminationPolicy::kRootRequired``, the Crypto component shall
   accept a path only when it ends at a self-signed root among the trust
   anchors.

.. comp_req:: Terminate at the first trust anchor
   :id: comp_req__crypto__cert_anchor_terminated
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``ChainTerminationPolicy::kTrustStoreTerminated``, the Crypto
   component shall accept a path that ends at the first trust anchor reached,
   including an intermediate certificate.

.. comp_req:: Provide the verified chain
   :id: comp_req__crypto__cert_verified_chain
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   After a ``kValid`` result, the Crypto component shall provide the verified
   chain from the leaf to the trust anchor.

.. comp_req:: Use the selected revocation sources
   :id: comp_req__crypto__cert_revocation_sources
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall check revocation using only the sources
   selected by ``RevocationCheckPolicy``.

.. comp_req:: Report a revoked certificate
   :id: comp_req__crypto__cert_revoked
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report ``kRevoked`` for a certificate that
   available revocation evidence identifies as revoked.

.. comp_req:: Fail closed without revocation evidence
   :id: comp_req__crypto__cert_fail_closed
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``RevocationCoveragePolicy::kFailClosed``, the Crypto component shall
   report ``kRevocationStatusUnavailable`` for a certificate that needs
   checking and has no fresh applicable revocation evidence.

.. comp_req:: Continue without revocation evidence
   :id: comp_req__crypto__cert_best_effort
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``RevocationCoveragePolicy::kBestEffort``, the Crypto component shall
   not fail a verification only because fresh revocation evidence is missing.

.. comp_req:: Check revocation below the trust anchor
   :id: comp_req__crypto__cert_revocation_scope
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When a revocation source is selected, the Crypto component shall check the
   revocation of every certificate of the path below the trust anchor that
   ends the path.

.. comp_req:: Check revocation of a pinned leaf
   :id: comp_req__crypto__cert_revocation_pinned_leaf
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   When a revocation source is selected and the leaf is the trust anchor, the
   Crypto component shall check the revocation of the leaf.

.. comp_req:: Exclude the trust anchor from revocation checking
   :id: comp_req__crypto__cert_revocation_anchor
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall exclude from revocation checking the trust anchor
   that ends the path, unless it is the leaf, and every certificate above that
   trust anchor.

.. comp_req:: Report a violated path constraint
   :id: comp_req__crypto__cert_constraints
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall report ``kConstraintViolation`` for a path in
   which a certificate violates its basic constraints, its key usage for
   certificate signing, or the name or policy constraints of the path.

.. comp_req:: Report the CRLs used
   :id: comp_req__crypto__cert_used_crls
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__cert_management
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   With ``VerificationEvidenceMode::kChainAndCrl``, the Crypto component shall
   report the metadata of exactly the CRLs that a certificate of the path was
   checked against, in the order of use.

Hash Context Lifecycle
======================

.. comp_req:: Reset reusable hash contexts
   :id: comp_req__crypto__hash_context_reset
   :version: 1
   :reqtype: Functional
   :derived_from: feat_req__crypto__hashing
   :security: YES
   :safety: QM
   :status: valid
   :satisfied_by: comp__crypto

   The Crypto component shall allow an initialized or completed hash context to
   be reset to the idle state without changing its algorithm or provider binding.

.. needextend:: "c.this_doc()"
   :+tags: crypto
