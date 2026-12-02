# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Common functions and structures for use in cryptographic materials caches.

.. versionadded:: 1.3.0
"""
import time
from threading import Lock

import attr
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

from ..exceptions import NotSupportedError
from ..internal.formatting.encryption_context import serialize_encryption_context
from ..internal.formatting.serialize import serialize_encrypted_data_key
from ..materials_managers import DecryptionMaterials, EncryptionMaterials


def _new_cache_key_hasher():
    """Builds a new instance of the hasher used for building cache keys.

    :rtype: cryptography.hazmat.primitives.hashes.Hash
    """
    return hashes.Hash(hashes.SHA512(), backend=default_backend())


def _partition_name_hash(hasher, partition_name):
    """Generates the expected hash for the provided partition name.

    :param hasher: Existing hasher to use
    :type hasher: cryptography.hazmat.primitives.hashes.Hash
    :param bytes partition_name: Partition name to hash
    :returns: Complete hash
    :rtype: bytes
    """
    hasher.update(partition_name)
    return hasher.finalize()


def _encryption_context_hash(hasher, encryption_context):
    """Generates the expected hash for the provided encryption context.

    :param hasher: Existing hasher to use
    :type hasher: cryptography.hazmat.primitives.hashes.Hash
    :param dict encryption_context: Encryption context to hash
    :returns: Complete hash
    :rtype: bytes
    """
    serialized_encryption_context = serialize_encryption_context(encryption_context)
    hasher.update(serialized_encryption_context)
    return hasher.finalize()


def build_encryption_materials_cache_key(partition, request):
    """Generates a cache key for an encrypt request.

    :param bytes partition: Partition name for which to generate key
    :param request: Request for which to generate key
    :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
    :returns: cache key
    :rtype: bytes
    """
    if request.algorithm is None:
        _algorithm_info = b"\x00"
    else:
        _algorithm_info = b"\x01" + request.algorithm.id_as_bytes()

    hasher = _new_cache_key_hasher()
    _partition_hash = _partition_name_hash(hasher=hasher.copy(), partition_name=partition)
    _ec_hash = _encryption_context_hash(hasher=hasher.copy(), encryption_context=request.encryption_context)

    hasher.update(_partition_hash)
    hasher.update(_algorithm_info)
    hasher.update(_ec_hash)
    return hasher.finalize()


def _encrypted_data_keys_hash(hasher, encrypted_data_keys):
    """Generates the expected hash for the provided encrypted data keys.

    :param hasher: Existing hasher to use
    :type hasher: cryptography.hazmat.primitives.hashes.Hash
    :param iterable encrypted_data_keys: Encrypted data keys to hash
    :returns: Concatenated, sorted, list of all hashes
    :rtype: bytes
    """
    hashed_keys = []
    for edk in encrypted_data_keys:
        serialized_edk = serialize_encrypted_data_key(edk)
        _hasher = hasher.copy()
        _hasher.update(serialized_edk)
        hashed_keys.append(_hasher.finalize())
    return b"".join(sorted(hashed_keys))


# 512 bits of 0 for padding between hashes in decryption materials cache ID generation.
_512_BIT_PAD = b"\x00" * 64


def build_decryption_materials_cache_key(partition, request):
    """Generates a cache key for a decrypt request.

    :param bytes partition: Partition name for which to generate key
    :param request: Request for which to generate key
    :type request: aws_encryption_sdk.materials_managers.DecryptionMaterialsRequest
    :returns: cache key
    :rtype: bytes
    """
    hasher = _new_cache_key_hasher()
    _partition_hash = _partition_name_hash(hasher=hasher.copy(), partition_name=partition)
    _algorithm_info = request.algorithm.id_as_bytes()
    _edks_hash = _encrypted_data_keys_hash(hasher=hasher.copy(), encrypted_data_keys=request.encrypted_data_keys)
    _ec_hash = _encryption_context_hash(hasher=hasher.copy(), encryption_context=request.encryption_context)

    hasher.update(_partition_hash)
    hasher.update(_algorithm_info)
    hasher.update(_edks_hash)
    hasher.update(_512_BIT_PAD)
    hasher.update(_ec_hash)
    return hasher.finalize()


@attr.s(hash=False)
class CryptoMaterialsCacheEntryHints(object):
    """Optional metadata to associate with cryptographic materials cache entries.

    :param float lifetime: Number of seconds to retain entry in cache (optional)
    """

    lifetime = attr.ib(default=None, validator=attr.validators.optional(attr.validators.instance_of(float)))


@attr.s(hash=False)
class CryptoMaterialsCacheEntry(object):
    # pylint: disable=too-many-instance-attributes
    """Value and metadata store for cryptographic materials cache entries.

    :param bytes cache_key: Identifier for entries in cache
    :param value: Value to store in cache entry
    :param hints: Metadata to associate with entry (optional)
    :type hints: aws_encryption_sdk.caches.CryptoMaterialsCacheEntryHints
    """

    cache_key = attr.ib(validator=attr.validators.instance_of(bytes))
    value = attr.ib(validator=attr.validators.instance_of((EncryptionMaterials, DecryptionMaterials)))
    hints = attr.ib(
        default=attr.Factory(CryptoMaterialsCacheEntryHints),
        validator=attr.validators.optional(attr.validators.instance_of(CryptoMaterialsCacheEntryHints)),
    )

    def __attrs_post_init__(self):
        """Prepares initial values."""
        self.creation_time = time.time()
        self.bytes_encrypted = 0
        self.messages_encrypted = 0
        # Bytes declared by active byte-accounted streams but not yet settled.
        # Each active stream reserves its declared byte cap here; settlement moves
        # the actually-encrypted bytes into ``bytes_encrypted`` and releases the
        # reservation.  Message slots are consumed immediately when a stream starts
        # (a message is counted from the moment its header encryption begins), so
        # there is no separate message reservation counter.
        self.reserved_bytes = 0
        # Number of currently active byte-accounted stream leases bound to this entry.
        self.active_stream_leases = 0
        self.valid = True
        self._lock = Lock()

        # Enables setattr whitelist restriction
        # Must always be the final line in this method
        self._init_completed = True

    def __setattr__(self, name, value):
        """Disable setting of attributes after __attrs_post_init__ has run.  This provides a bit
        more certainty that usage values have not been modified.
        """
        if hasattr(self, "_init_completed"):
            raise NotSupportedError("Attributes may not be set on CryptoMaterialsCacheEntry objects")
        return super(CryptoMaterialsCacheEntry, self).__setattr__(name, value)

    @property
    def age(self):
        """Returns this entry's current age in seconds.

        :rtype: float
        """
        return time.time() - self.creation_time

    def is_too_old(self):
        """Determines if if this entry's lifetime has passed.

        :rtype: bool
        """
        if self.hints is None or self.hints.lifetime is None:
            return False
        return self.age > self.hints.lifetime

    def _update_with_message_bytes_encrypted(self, bytes_encrypted):
        """Updates this cache entry's usage metadata to reflect one more message of size
        `bytes_encrypted` having been encrypted with this entry.

        :param int bytes_encrypted: Number of bytes encrypted in registered use.
        """
        with self._lock:
            super(CryptoMaterialsCacheEntry, self).__setattr__("messages_encrypted", self.messages_encrypted + 1)
            super(CryptoMaterialsCacheEntry, self).__setattr__(
                "bytes_encrypted", self.bytes_encrypted + bytes_encrypted
            )

    def _quota_allows(self, additional_bytes, max_bytes_encrypted, max_messages_encrypted):
        """Checks whether one more message and ``additional_bytes`` bytes (on top of the
        bytes already used and the bytes currently reserved by active streams) fit within
        the configured security limits.

        Callers must hold ``self._lock``.

        :param int additional_bytes: Bytes to account for in the new claim.
        :param int max_bytes_encrypted: Maximum used-plus-reserved bytes allowed.
        :param int max_messages_encrypted: Maximum used messages allowed.
        :rtype: bool
        """
        if self.messages_encrypted + 1 > max_messages_encrypted:
            return False
        if self.bytes_encrypted + self.reserved_bytes + additional_bytes > max_bytes_encrypted:
            return False
        return True

    def reserve_stream_usage(self, declared_bytes, max_bytes_encrypted, max_messages_encrypted):
        """Atomically reserves a byte cap and one message slot for an accounting-enabled
        stream against this entry.

        The message slot is counted as used immediately (the message starts at header
        encryption); the declared byte cap is held as a reservation until the stream
        settles with the number of bytes actually handed to the framing encryptor.

        :param int declared_bytes: Declared non-negative byte upper bound (``source_length``).
        :param int max_bytes_encrypted: Maximum used-plus-reserved bytes allowed per entry.
        :param int max_messages_encrypted: Maximum messages allowed per entry.
        :rtype: bool
        :returns: ``True`` if the reservation was admitted, ``False`` if the entry's quota
            cannot accommodate the claim.
        """
        with self._lock:
            if not self._quota_allows(declared_bytes, max_bytes_encrypted, max_messages_encrypted):
                return False
            super(CryptoMaterialsCacheEntry, self).__setattr__("messages_encrypted", self.messages_encrypted + 1)
            super(CryptoMaterialsCacheEntry, self).__setattr__("reserved_bytes", self.reserved_bytes + declared_bytes)
            super(CryptoMaterialsCacheEntry, self).__setattr__("active_stream_leases", self.active_stream_leases + 1)
            return True

    def record_direct_usage(self, plaintext_length, max_bytes_encrypted, max_messages_encrypted):
        """Atomically records a direct ``get_encryption_materials`` call: one message and
        ``plaintext_length`` bytes are counted immediately, sharing the same used-plus-
        reserved quota as accounting-enabled streams.

        :param int plaintext_length: Declared length of the plaintext for this direct call.
        :param int max_bytes_encrypted: Maximum used-plus-reserved bytes allowed per entry.
        :param int max_messages_encrypted: Maximum messages allowed per entry.
        :rtype: bool
        :returns: ``True`` if the usage was admitted, ``False`` if the entry's quota is full.
        """
        with self._lock:
            if not self._quota_allows(plaintext_length, max_bytes_encrypted, max_messages_encrypted):
                return False
            super(CryptoMaterialsCacheEntry, self).__setattr__("messages_encrypted", self.messages_encrypted + 1)
            super(CryptoMaterialsCacheEntry, self).__setattr__(
                "bytes_encrypted", self.bytes_encrypted + plaintext_length
            )
            return True

    def settle_stream_reservation(self, declared_bytes, actual_bytes):
        """Settles one stream reservation: releases the reserved declared cap and records
        the bytes actually encrypted.  Only the unused portion of the reservation is
        returned to the entry's quota.

        This method always mutates this specific entry object; a stream that outlives an
        expiry, clear, or eviction therefore never touches a newer entry that happens to
        share the same cache key.

        :param int declared_bytes: The byte cap that was reserved at claim time.
        :param int actual_bytes: Bytes actually handed to the framing encryptor.
        """
        with self._lock:
            super(CryptoMaterialsCacheEntry, self).__setattr__("reserved_bytes", self.reserved_bytes - declared_bytes)
            super(CryptoMaterialsCacheEntry, self).__setattr__("bytes_encrypted", self.bytes_encrypted + actual_bytes)
            super(CryptoMaterialsCacheEntry, self).__setattr__(
                "active_stream_leases", max(0, self.active_stream_leases - 1)
            )

    def invalidate(self):
        """Marks a cache entry as invalidated."""
        with self._lock:
            super(CryptoMaterialsCacheEntry, self).__setattr__("valid", False)
