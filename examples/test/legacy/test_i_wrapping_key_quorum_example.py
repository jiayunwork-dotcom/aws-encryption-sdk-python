# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the wrapping-key quorum usage example (offline raw keys)."""

import pytest

from ...src.legacy.wrapping_key_quorum_example import demonstrate_quorum_decryption, main

pytestmark = [pytest.mark.examples]


def test_demonstrate_quorum_decryption():
    plaintext, ciphertext = demonstrate_quorum_decryption()
    assert plaintext
    assert ciphertext != plaintext


def test_main_runs():
    main()
