# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Example of decrypting with a wrapping-key quorum policy.

A message encrypted to several raw custodian MasterKeys contains one wrapped data
key per custodian.  Being able to unwrap with *one* key only proves that one
custodian holds the data key; the ``wrapping_key_quorum`` policy asks the SDK to
independently collect agreeing proofs from at least ``n`` of the listed
custodians before the message header (and, for committing suites, the key
commitment) is accepted.

This example uses offline raw AES master keys, so it runs without AWS
credentials or network access.  The same policy works with any existing
:class:`aws_encryption_sdk.key_providers.base.MasterKey` objects (for example
KMS master keys), passed as the objects themselves rather than key IDs.
"""
import hashlib
import io

import aws_encryption_sdk
from aws_encryption_sdk.exceptions import DecryptKeyError
from aws_encryption_sdk.identifiers import EncryptionKeyType, WrappingAlgorithm
from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
from aws_encryption_sdk.key_providers.raw import RawMasterKey, RawMasterKeyProvider

PROVIDER_ID = "wrapping-key-quorum-example"
WRAPPING_ALGORITHM = WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING


class CustodianRawKeyProvider(RawMasterKeyProvider):
    """Raw master key provider with one static AES-256 key per custodian id."""

    provider_id = PROVIDER_ID

    def _get_raw_key(self, key_id):
        return WrappingKey(
            wrapping_algorithm=WRAPPING_ALGORITHM,
            wrapping_key=self._secrets[key_id],
            wrapping_key_type=EncryptionKeyType.SYMMETRIC,
        )


def build_custodian_keys(key_ids):
    """Builds a provider with one distinct static wrapping key per ``key_ids``.

    :returns: Tuple of ``(client, provider, master_keys)`` where ``master_keys``
        are the existing MasterKey objects that should go into the quorum policy.
    """
    secrets = {key_id: hashlib.sha256(b"wrapping-key-quorum-example-secret-" + key_id).digest() for key_id in key_ids}
    provider = CustodianRawKeyProvider()
    provider._secrets = secrets  # pylint: disable=protected-access
    provider.add_master_keys_from_list(list(key_ids))
    master_keys = tuple(provider._members)  # pylint: disable=protected-access
    client = aws_encryption_sdk.EncryptionSDKClient()
    return client, provider, master_keys


def build_unlisted_key(key_id=b"unlisted-custodian"):
    """Builds a raw MasterKey that is not one of the message's custodians."""
    secret = hashlib.sha256(b"wrapping-key-quorum-example-unlisted").digest()
    return RawMasterKey(
        key_id=key_id,
        provider_id=PROVIDER_ID,
        wrapping_key=WrappingKey(
            wrapping_algorithm=WRAPPING_ALGORITHM,
            wrapping_key=secret,
            wrapping_key_type=EncryptionKeyType.SYMMETRIC,
        ),
    )


def demonstrate_quorum_decryption():
    """Encrypts to three custodians and decrypts under a 2-of-3 quorum."""
    key_ids = [b"custodian-alice", b"custodian-bob", b"custodian-carol"]
    client, provider, custodian_keys = build_custodian_keys(key_ids)
    assert len(custodian_keys) == 3

    plaintext = b"the archive key was handed to enough designated custodians" * 8

    # Encrypt exactly as usual: the provider wraps the same data key once per
    # custodian, so the header carries three wrapped data keys.
    ciphertext, encryptor_header = client.encrypt(
        source=plaintext,
        key_provider=provider,
        frame_length=1024,
    )
    assert len(encryptor_header.encrypted_data_keys) == 3

    # Policy: need 2 agreeing proofs out of the 3 listed MasterKey objects.
    policy = (2, custodian_keys)

    # One-shot entry point.
    decrypted, decryptor_header = client.decrypt(source=ciphertext, wrapping_key_quorum=policy)
    assert decrypted == plaintext
    assert decryptor_header.algorithm == encryptor_header.algorithm

    # Streaming entry point: ``.header`` and ``read()`` share the single quorum
    # decision for this stream.
    streamed = bytearray()
    with client.stream(mode="d", source=io.BytesIO(ciphertext), wrapping_key_quorum=policy) as decryptor:
        header = decryptor.header  # quorum decision runs here
        assert header is not None
        for chunk in decryptor:
            streamed.extend(chunk)
    assert bytes(streamed) == plaintext

    # A policy naming only a key that cannot claim any wrapped item cannot reach
    # the quorum: DecryptKeyError is raised, and the failure is sticky on that
    # stream (further .header/read calls raise the same error without unwrapping).
    stranger = build_unlisted_key()
    try:
        client.decrypt(source=ciphertext, wrapping_key_quorum=(1, (stranger,)))
    except DecryptKeyError as error:
        print("Expected quorum failure for unlisted key: {0}".format(error))
    else:  # pragma: no cover - the example asserts the failure path
        raise AssertionError("Expected DecryptKeyError for an unlisted custodian")

    print("wrapping-key quorum example completed successfully")
    return plaintext, ciphertext


def main():
    """Runs the example end to end."""
    demonstrate_quorum_decryption()


if __name__ == "__main__":
    main()
