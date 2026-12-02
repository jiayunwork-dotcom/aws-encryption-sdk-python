# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Example of reserve-and-settle byte accounting with data key caching.

When a streaming encryption declares ``source_length=N`` but the actual plaintext is
shorter than ``N``, ``CachingCryptoMaterialsManager(stream_byte_accounting=True)``
reserves ``N`` bytes against the cached data key's quota and returns the unused bytes
when the stream finishes.  This example uses an offline raw master key provider, so it
runs without AWS credentials.
"""
import io
import os

import aws_encryption_sdk
from aws_encryption_sdk.identifiers import CommitmentPolicy, EncryptionKeyType, WrappingAlgorithm
from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
from aws_encryption_sdk.key_providers.raw import RawMasterKeyProvider


class StaticRawMasterKeyProvider(RawMasterKeyProvider):
    """Raw master key provider that wraps a static 256-bit key for one key id."""

    provider_id = "stream-byte-accounting-example"

    def __init__(self, **kwargs):  # pylint: disable=unused-argument
        """Initializes the static key map with one random 256-bit key."""
        self._static_keys = {b"example-key-id": os.urandom(32)}

    def _get_raw_key(self, key_id):
        return WrappingKey(
            wrapping_algorithm=WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING,
            wrapping_key=self._static_keys[key_id],
            wrapping_key_type=EncryptionKeyType.SYMMETRIC,
        )


def encrypt_with_stream_byte_accounting(plaintext, declared_length, frame_length=4096):
    """Encrypts ``plaintext`` through an accounting-enabled caching CMM.

    :param bytes plaintext: The actual plaintext bytes to encrypt.
    :param int declared_length: Explicit non-negative byte upper bound (``source_length``).
    :param int frame_length: Framed message frame length in bytes (must be > 0).
    :returns: Tuple of ``(ciphertext, cache_entry)`` where ``cache_entry`` is the
        encryption cache entry after the stream settled.
    :rtype: tuple(bytes, aws_encryption_sdk.caches.CryptoMaterialsCacheEntry)
    """
    key_provider = StaticRawMasterKeyProvider()
    key_provider.add_master_key(b"example-key-id")

    cache = aws_encryption_sdk.LocalCryptoMaterialsCache(capacity=100)
    caching_cmm = aws_encryption_sdk.CachingCryptoMaterialsManager(
        master_key_provider=key_provider,
        cache=cache,
        max_age=3600.0,
        max_messages_encrypted=1000,
        max_bytes_encrypted=1024 * 1024 * 1024,
        stream_byte_accounting=True,
    )
    client = aws_encryption_sdk.EncryptionSDKClient(commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT)

    ciphertext = bytearray()
    with client.stream(
        mode="e",
        source=io.BytesIO(plaintext),
        materials_manager=caching_cmm,
        source_length=declared_length,
        frame_length=frame_length,
    ) as encryptor:
        for chunk in encryptor:
            ciphertext.extend(chunk)

    cache_entry = next(
        entry
        for entry in cache._cache.values()  # pylint: disable=protected-access
        if isinstance(entry.value, aws_encryption_sdk.materials_managers.EncryptionMaterials)
    )

    # Decrypt with the same caching CMM to demonstrate the format is unchanged.
    decrypted = client.decrypt(source=bytes(ciphertext), materials_manager=caching_cmm)[0]
    assert decrypted == plaintext

    return bytes(ciphertext), cache_entry


def main():
    """Runs the example and verifies that only the actual bytes are counted."""
    actual_plaintext = b"stream-byte-accounting-example" * 32  # 960 actual bytes
    declared_length = 4096  # caller declares a larger upper bound

    _ciphertext, cache_entry = encrypt_with_stream_byte_accounting(
        plaintext=actual_plaintext, declared_length=declared_length
    )

    assert cache_entry.messages_encrypted == 1
    assert cache_entry.bytes_encrypted == len(actual_plaintext)
    assert cache_entry.reserved_bytes == 0
    assert cache_entry.active_stream_leases == 0


if __name__ == "__main__":
    main()
