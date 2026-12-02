# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Caching crypto material manager."""
import logging
import uuid

import attr
import six

from ..caches import (
    CryptoMaterialsCacheEntryHints,
    build_decryption_materials_cache_key,
    build_encryption_materials_cache_key,
)
from ..caches.base import CryptoMaterialsCache
from ..caches.local import LocalCryptoMaterialsCache
from ..exceptions import CacheKeyError
from ..internal.defaults import MAX_BYTES_PER_KEY, MAX_MESSAGES_PER_KEY
from ..internal.str_ops import to_bytes
from ..key_providers.base import MasterKeyProvider
from . import EncryptionMaterialsRequest, StreamByteAccounting
from .base import CryptoMaterialsManager
from .default import DefaultCryptoMaterialsManager

_LOGGER = logging.getLogger(__name__)


@attr.s(hash=False)
class CachingCryptoMaterialsManager(CryptoMaterialsManager):
    """Crypto material manager which caches results from an underlying material manager.

    .. versionadded:: 1.3.0

    >>> import aws_encryption_sdk
    >>> kms_key_provider = aws_encryption_sdk.KMSMasterKeyProvider(key_ids=[
    ...     'arn:aws:kms:us-east-1:2222222222222:key/22222222-2222-2222-2222-222222222222',
    ...     'arn:aws:kms:us-east-1:3333333333333:key/33333333-3333-3333-3333-333333333333'
    ... ])
    >>> local_cache = aws_encryption_sdk.LocalCryptoMaterialsCache(capacity=100)
    >>> caching_materials_manager = aws_encryption_sdk.CachingCryptoMaterialsManager(
    ...     master_key_provider=kms_key_provider,
    ...     cache=local_cache,
    ...     max_age=600.0,
    ...     max_messages_encrypted=10
    ... )

    .. note::
        The partition name is used to enable a single cache instance to be used by multiple
        material manager instances by partitioning the entries in that cache based on this
        value.  If no partition name is provided, a random UUID will be used.

    .. note::
        Either `backing_materials_manager` or `master_key_provider` must be provided.
        `backing_materials_manager` will always be used if present.

    :param cache: Crypto cache to use with material manager
    :type cache: aws_encryption_sdk.caches.base.CryptoMaterialsCache
    :param backing_materials_manager: Crypto material manager to back this caching material manager
        (either `backing_materials_manager` or `master_key_provider` required)
    :type backing_materials_manager: aws_encryption_sdk.materials_managers.base.CryptoMaterialsManager
    :param master_key_provider: Master key provider to use (either `backing_materials_manager` or
        `master_key_provider` required)
    :type master_key_provider: aws_encryption_sdk.key_providers.base.MasterKeyProvider
    :param float max_age: Maximum time in seconds that a cache entry may be kept in the cache
    :param int max_messages_encrypted: Maximum number of messages that may be encrypted under
        a cache entry (optional)
    :param int max_bytes_encrypted: Maximum number of bytes that a cache entry may be used
        to process (optional)
    :param bytes partition_name: Partition name to use for this instance (optional)
    :param bool stream_byte_accounting: Enable reserve-and-settle byte accounting for
        streaming encryption requests that explicitly declare ``source_length`` with a
        positive ``frame_length``.  When ``True``, ``cache`` must be a
        :class:`aws_encryption_sdk.caches.local.LocalCryptoMaterialsCache`; any other
        cache raises :class:`TypeError`.  Enabled streams reserve the declared byte cap
        and one message slot when materials are claimed and return the unused bytes when
        the stream reaches EOF, is closed, or fails.  Direct
        :meth:`get_encryption_materials` calls share the same per-entry quota and count
        their declared bytes and one message immediately.  Defaults to ``False``, which
        preserves the historical caching behavior exactly.
    """

    cache = attr.ib(validator=attr.validators.instance_of(CryptoMaterialsCache))
    max_age = attr.ib(validator=attr.validators.instance_of(float))
    max_messages_encrypted = attr.ib(
        default=MAX_MESSAGES_PER_KEY, validator=attr.validators.instance_of(six.integer_types)
    )
    max_bytes_encrypted = attr.ib(default=MAX_BYTES_PER_KEY, validator=attr.validators.instance_of(six.integer_types))
    partition_name = attr.ib(
        default=None, converter=to_bytes, validator=attr.validators.optional(attr.validators.instance_of(bytes))
    )
    master_key_provider = attr.ib(
        default=None, validator=attr.validators.optional(attr.validators.instance_of(MasterKeyProvider))
    )
    backing_materials_manager = attr.ib(
        default=None, validator=attr.validators.optional(attr.validators.instance_of(CryptoMaterialsManager))
    )
    stream_byte_accounting = attr.ib(default=False, validator=attr.validators.instance_of(bool))

    def __attrs_post_init__(self):
        """Applies post-processing which cannot be handled by attrs."""
        if self.stream_byte_accounting and not isinstance(self.cache, LocalCryptoMaterialsCache):
            raise TypeError(
                "stream_byte_accounting=True requires a LocalCryptoMaterialsCache cache instance; "
                "received {cache_type}".format(cache_type=type(self.cache).__name__)
            )

        if self.max_messages_encrypted < 1:
            raise ValueError("max_messages_encrypted cannot be less than 1")

        if self.max_bytes_encrypted < 0:
            raise ValueError("max_bytes_encrypted cannot be less than 0")

        if self.max_messages_encrypted > MAX_MESSAGES_PER_KEY:
            raise ValueError("max_messages_encrypted cannot exceed {}".format(MAX_MESSAGES_PER_KEY))

        if self.max_bytes_encrypted > MAX_BYTES_PER_KEY:
            raise ValueError("max_bytes_encrypted cannot exceed {}".format(MAX_BYTES_PER_KEY))

        if self.max_age <= 0.0:
            raise ValueError("max_age cannot be less than or equal to 0")

        if self.backing_materials_manager is None:
            if self.master_key_provider is None:
                raise TypeError("Either backing_materials_manager or master_key_provider must be defined")
            self.backing_materials_manager = DefaultCryptoMaterialsManager(self.master_key_provider)

        if self.partition_name is None:
            self.partition_name = to_bytes(str(uuid.uuid4()))

    def _cache_entry_has_encrypted_too_many_bytes(self, entry):
        """Determines if a cache entry has exceeded the max allowed bytes encrypted.

        :param entry: Entry to evaluate
        :type entry: aws_encryption_sdk.caches.CryptoCacheEntry
        :rtype: bool
        """
        return entry.bytes_encrypted > self.max_bytes_encrypted

    def _cache_entry_has_encrypted_too_many_messages(self, entry):
        """Determines if a cache entry has exceeded the max allowed messages encrypted.

        :param entry: Entry to evaluate
        :type entry: aws_encryption_sdk.caches.CryptoCacheEntry
        :rtype: bool
        """
        return entry.messages_encrypted > self.max_messages_encrypted

    def _cache_entry_is_too_old(self, entry):
        """Determines if a cache entry has exceeded the max allowed age.

        :param entry: Entry to evaluate
        :type entry: aws_encryption_sdk.caches.CryptoCacheEntry
        :rtype: bool
        """
        return entry.age > self.max_age

    def _cache_entry_has_exceeded_limits(self, entry):
        """Determines if a cache entry has exceeded any security limits.

        :param entry: Entry to evaluate
        :type entry: aws_encryption_sdk.caches.CryptoCacheEntry
        :rtype: bool
        """
        return (
            self._cache_entry_is_too_old(entry)
            or self._cache_entry_has_encrypted_too_many_messages(entry)
            or self._cache_entry_has_encrypted_too_many_bytes(entry)
        )

    def _should_cache_encryption_request(self, request):
        """Determines whether the encryption materials request should be cached.

        :param request: Encryption materials request
        :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        :rtype: bool
        """
        if request.plaintext_length is None:
            _LOGGER.debug("Encryption materials request not cached because plaintext length is unknown")
            return False

        if request.algorithm is not None and not request.algorithm.safe_to_cache():
            _LOGGER.debug("Encryption materials request not cached because algorithm suite is not safe to cache")
            return False

        return True

    def _build_inner_encryption_request(self, request):
        """Builds the cache-key/backing request that strips per-message plaintext info.

        The resulting encryption materials may be used to encrypt multiple plaintexts.

        :param request: Original encryption materials request
        :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        :rtype: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        """
        return EncryptionMaterialsRequest(
            encryption_context=request.encryption_context,
            frame_length=request.frame_length,
            algorithm=request.algorithm,
            commitment_policy=request.commitment_policy,
        )

    def get_encryption_materials(self, request):
        """Provides encryption materials appropriate for the request.

        When ``stream_byte_accounting`` is disabled (the default), this behaves exactly
        as the historical caching CMM.  When enabled, requests carrying a
        :class:`~aws_encryption_sdk.materials_managers.StreamByteAccounting` handle for a
        stream that explicitly declared a non-negative ``source_length`` with
        ``frame_length > 0`` use the reserve-and-settle protocol; other stream requests
        always receive fresh, uncached materials; and direct calls share the same
        per-entry quota with immediate one-shot accounting.

        :param request: Encryption materials request
        :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        :returns: encryption materials
        :rtype: aws_encryption_sdk.materials_managers.EncryptionMaterials
        """
        if not self.stream_byte_accounting:
            return self._get_encryption_materials_legacy(request)

        accounting = getattr(request, "byte_accounting", None)
        if isinstance(accounting, StreamByteAccounting) and accounting.eligible:
            return self._get_accounted_stream_materials(request, accounting)
        if isinstance(accounting, StreamByteAccounting):
            # A stream without an explicit non-negative byte cap or with frame_length=0
            # does not participate in byte accounting reuse: always use fresh materials
            # and never populate the cache for it.
            _LOGGER.debug("Stream request is not eligible for byte accounting; using fresh materials")
            return self.backing_materials_manager.get_encryption_materials(request)

        return self._get_direct_accounted_materials(request)

    def _get_encryption_materials_legacy(self, request):
        """Historical cache-first encryption materials acquisition (flag disabled)."""
        if not self._should_cache_encryption_request(request):
            return self.backing_materials_manager.get_encryption_materials(request)

        # Inner request strips any information about the plaintext from the actual request.
        # This is done because the resulting encryption materials may be used to encrypt
        #  multiple plaintexts.
        inner_request = self._build_inner_encryption_request(request)
        cache_key = build_encryption_materials_cache_key(partition=self.partition_name, request=inner_request)

        # Attempt to retrieve from cache
        try:
            cache_entry = self.cache.get_encryption_materials(
                cache_key=cache_key, plaintext_length=request.plaintext_length
            )
        except CacheKeyError:
            pass
        else:
            if self._cache_entry_has_exceeded_limits(cache_entry):
                self.cache.remove(cache_entry)
            else:
                return cache_entry.value

        # Nothing found in cache: try the material manager
        new_result = self.backing_materials_manager.get_encryption_materials(inner_request)

        if not new_result.algorithm.safe_to_cache() or request.plaintext_length >= self.max_bytes_encrypted:
            return new_result

        # Add results into cache
        self.cache.put_encryption_materials(
            cache_key=cache_key,
            encryption_materials=new_result,
            plaintext_length=request.plaintext_length,
            entry_hints=CryptoMaterialsCacheEntryHints(lifetime=self.max_age),
        )
        return new_result

    def _bind_stream_settlement(self, accounting, entry, declared_bytes):
        """Binds a stream accounting handle to settlement of a specific cache entry.

        The settlement callback closes over the exact entry object claimed, so a later
        expiry, clear, or eviction (and a newer entry reusing the same cache key) cannot
        redirect the stream's settlement.

        :param StreamByteAccounting accounting: Per-stream accounting handle
        :param CryptoMaterialsCacheEntry entry: The exact entry that admitted the stream
        :param int declared_bytes: The reserved byte cap (``source_length``)
        """

        def settle(actual_bytes):
            entry.settle_stream_reservation(declared_bytes=declared_bytes, actual_bytes=actual_bytes)

        accounting.activate(settle_callback=settle)

    def _get_accounted_stream_materials(self, request, accounting):
        """Acquires materials for an eligible byte-accounted stream.

        The stream reserves its declared byte cap and one message slot against an
        admissible cache entry.  If no entry can admit the reservation, fresh materials
        are fetched from the backing CMM; the commit step decides whether the new
        materials may be cached based on the current entry's active streams and on cache
        generations around the (potentially slow) backing lookup.

        :param request: Encryption materials request
        :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        :param StreamByteAccounting accounting: The stream's accounting handle
        :returns: encryption materials
        :rtype: aws_encryption_sdk.materials_managers.EncryptionMaterials
        """
        declared_bytes = accounting.declared_length
        inner_request = self._build_inner_encryption_request(request)
        cache_key = build_encryption_materials_cache_key(partition=self.partition_name, request=inner_request)

        # Fast path: reserve against the current entry without calling the backing CMM.
        cache_entry = self.cache.try_claim_stream(
            cache_key=cache_key,
            declared_bytes=declared_bytes,
            max_bytes_encrypted=self.max_bytes_encrypted,
            max_messages_encrypted=self.max_messages_encrypted,
            max_age=self.max_age,
        )
        if cache_entry is not None:
            self._bind_stream_settlement(accounting, cache_entry, declared_bytes)
            return cache_entry.value

        # Quota miss / cache miss / expired: fetch fresh materials outside any cache lock
        # so other threads can claim materials or clear the cache while we wait.
        generation = self.cache.generation
        new_result = self.backing_materials_manager.get_encryption_materials(inner_request)

        if not new_result.algorithm.safe_to_cache():
            accounting.activate(settle_callback=None)
            return new_result

        committed_entry, status = self.cache.commit_stream_claim(
            cache_key=cache_key,
            encryption_materials=new_result,
            declared_bytes=declared_bytes,
            max_bytes_encrypted=self.max_bytes_encrypted,
            max_messages_encrypted=self.max_messages_encrypted,
            max_age=self.max_age,
            entry_hints=CryptoMaterialsCacheEntryHints(lifetime=self.max_age),
            expected_generation=generation,
        )
        if committed_entry is not None:
            self._bind_stream_settlement(accounting, committed_entry, declared_bytes)
            return committed_entry.value

        # Cache was cleared during the backing lookup, the displaced entry still has active
        # streams, or the cap exceeds the byte limit: the fresh materials serve this
        # stream only and no quota is settled against a cache entry.
        _LOGGER.debug("Stream materials used one-shot without cache accounting: %s", status)
        accounting.activate(settle_callback=None)
        return new_result

    def _get_direct_accounted_materials(self, request):
        """Acquires materials for a direct ``get_encryption_materials`` call in accounting mode.

        The declared ``plaintext_length`` bytes and one message are counted immediately
        against the same used-plus-reserved quota that accounting streams consume.  When
        the current entry cannot admit the use, fresh materials are fetched and committed
        under the same active-stream / clear-generation rules as stream claims.

        :param request: Encryption materials request
        :type request: aws_encryption_sdk.materials_managers.EncryptionMaterialsRequest
        :returns: encryption materials
        :rtype: aws_encryption_sdk.materials_managers.EncryptionMaterials
        """
        if not self._should_cache_encryption_request(request):
            return self.backing_materials_manager.get_encryption_materials(request)

        declared_length = request.plaintext_length
        inner_request = self._build_inner_encryption_request(request)
        cache_key = build_encryption_materials_cache_key(partition=self.partition_name, request=inner_request)

        cache_entry = self.cache.try_record_direct(
            cache_key=cache_key,
            plaintext_length=declared_length,
            max_bytes_encrypted=self.max_bytes_encrypted,
            max_messages_encrypted=self.max_messages_encrypted,
            max_age=self.max_age,
        )
        if cache_entry is not None:
            return cache_entry.value

        generation = self.cache.generation
        new_result = self.backing_materials_manager.get_encryption_materials(inner_request)

        if not new_result.algorithm.safe_to_cache():
            return new_result

        committed_entry, _status = self.cache.commit_direct_claim(
            cache_key=cache_key,
            encryption_materials=new_result,
            plaintext_length=declared_length,
            max_bytes_encrypted=self.max_bytes_encrypted,
            max_messages_encrypted=self.max_messages_encrypted,
            max_age=self.max_age,
            entry_hints=CryptoMaterialsCacheEntryHints(lifetime=self.max_age),
            expected_generation=generation,
        )
        if committed_entry is not None:
            # COMMITTED: the new entry wraps new_result.  COMMIT_CLAIMED (a concurrent
            # caller populated/admitted the entry while we fetched): use that entry's
            # materials so the returned materials match the quota that was recorded.
            return committed_entry.value
        # Cleared during the lookup, blocked by active streams, or over the byte limit:
        # the fresh materials are used for this direct call only.
        return new_result

    def decrypt_materials(self, request):
        """Provides decryption materials appropriate for the request.

        :param request: decrypt materials request
        :type request: aws_encryption_sdk.materials_managers.DecryptionMaterialsRequest
        :returns: decryption materials
        :rtype: aws_encryption_sdk.materials_managers.DecryptionMaterials
        """
        cache_key = build_decryption_materials_cache_key(partition=self.partition_name, request=request)

        # Attempt to retrieve from cache
        try:
            cache_entry = self.cache.get_decryption_materials(cache_key)
        except CacheKeyError:
            pass
        else:
            if self._cache_entry_is_too_old(cache_entry):
                self.cache.remove(cache_entry)
            else:
                return cache_entry.value

        # Nothing found in cache: try the material manager
        new_result = self.backing_materials_manager.decrypt_materials(request)

        # Add results into cache
        self.cache.put_decryption_materials(cache_key=cache_key, decryption_materials=new_result)
        return new_result
