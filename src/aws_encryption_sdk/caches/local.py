# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Local, in-memory, LRU, cryptographic materials cache for use with caching cryptographic materials providers."""
import logging
import weakref
from collections import OrderedDict, deque
from threading import RLock

import attr
import six

from ..exceptions import CacheKeyError, NotSupportedError
from . import CryptoMaterialsCacheEntry
from .base import CryptoMaterialsCache

_OPPORTUNISTIC_EVICTION_ROUNDS = 10
_LOGGER = logging.getLogger(__name__)

# Outcomes of committing freshly fetched materials for a quota-miss accounting claim.
COMMIT_CLAIMED = "claimed"
COMMIT_COMMITTED = "committed"
COMMIT_NOT_CACHED_CLEARED = "cleared"
COMMIT_NOT_CACHED_ACTIVE_STREAMS = "active_streams"
COMMIT_NOT_CACHED_QUOTA = "quota"


@attr.s(hash=False)
class LocalCryptoMaterialsCache(CryptoMaterialsCache):
    """Local, in-memory, LRU, cache for use with caching cryptographic materials providers.

    .. versionadded:: 1.3.0

    :param int capacity: Maximum number of entries to retain in cache at once
    """

    capacity = attr.ib(validator=attr.validators.instance_of(six.integer_types))

    def __attrs_post_init__(self):
        """Prepares initial values not handled by attrs."""
        if self.capacity < 1:
            raise ValueError("LocalCryptoMaterialsCache capacity cannot be less than 1")
        self._cache_lock = RLock()
        self._cache = OrderedDict()  # Maps each cache key to the active entry for that key
        self._lre_deque = deque()  # Tracks references to recently evaluated entries
        # Monotonic generation counter incremented on every clear().  A backing-materials
        # fetch that started before a clear captures the generation and must not commit
        # its result into the cache once the generation has changed.
        self._generation = 0
        # The LRE deque is a rotating index of references to entries in the internal cache.
        #  _OPPORTUNISTIC_EVICTION_ROUNDS of these references are evaluated on each read/
        #  write operation to the cache.

        # Enables setattr whitelist restriction
        # Must always be the final line in this method
        self._init_completed = True

    @property
    def generation(self):
        """Returns the current clear-generation of this cache.

        The generation starts at zero and is incremented each time :meth:`clear` runs.
        Callers performing a slow backing-materials lookup can capture the generation
        before the lookup and refuse to insert the result if it changed while they were
        waiting.

        :rtype: int
        """
        return self._generation

    def __setattr__(self, name, value):
        """Disable setting of capacity after __attrs_post_init__ has run."""
        if hasattr(self, "_init_completed") and name == "capacity":
            raise NotSupportedError("capacity may not be modified on LocalCryptoMaterialsCache instances")
        return super(LocalCryptoMaterialsCache, self).__setattr__(name, value)

    def _try_to_evict_one_entry(self):
        """Checks the least recently evaluated entry and evicts it from the cache if it is expired."""
        with self._cache_lock:
            try:
                entry_ref = self._lre_deque.pop()
            except IndexError:
                # LRE deque is empty
                return
            actual_entry = entry_ref()
            if actual_entry is None:
                # actual entry has already been removed
                return
            if not actual_entry.valid or actual_entry.is_too_old():
                # remove from cache
                actual_entry.invalidate()
                try:
                    del self._cache[actual_entry.cache_key]
                except KeyError:
                    # Catches a race condition where entries removed by _prune
                    # may not be garbage collected as quickly as manually removed
                    # entries
                    pass
                return
            # entry is still active and valid: add back to start of LRE
            self._lre_deque.appendleft(entry_ref)

    def _try_to_evict_some_entries(self):
        """Tries to evict a set number of the least recently evaluated cache entries."""
        for _ in range(_OPPORTUNISTIC_EVICTION_ROUNDS):
            self._try_to_evict_one_entry()

    def _prune(self):
        """Prunes internal cache until internal cache is within the defined limit."""
        while len(self._cache) > self.capacity:
            _, value = self._cache.popitem(last=False)
            value.invalidate()
            # See comment in remove()
            self._try_to_evict_one_entry()

    def _add_value_to_cache(self, value):
        """Adds a value to the cache data and control structures.

        :param value: Value to add to cache
        :type value: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        """
        with self._cache_lock:
            reference = weakref.ref(value)
            self._cache[value.cache_key] = value
            self._lre_deque.appendleft(reference)
            self._prune()

    def put_encryption_materials(self, cache_key, encryption_materials, plaintext_length, entry_hints=None):
        """Adds encryption materials to the cache.

        :param bytes cache_key: Identifier for entries in cache
        :param encryption_materials: Encryption materials to add to cache
        :type encryption_materials: aws_encryption_sdk.materials_managers.EncryptionMaterials
        :param int plaintext_length: Length of plaintext associated with this request to the cache
        :param entry_hints: Metadata to associate with entry (optional)
        :type entry_hints: aws_encryption_sdk.caches.CryptoCacheEntryHints
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        """
        entry = CryptoMaterialsCacheEntry(cache_key=cache_key, value=encryption_materials, hints=entry_hints)
        entry._update_with_message_bytes_encrypted(plaintext_length)  # pylint: disable=protected-access
        with self._cache_lock:
            self._try_to_evict_some_entries()
            self._add_value_to_cache(entry)
        return entry

    def put_decryption_materials(self, cache_key, decryption_materials):
        """Adds decryption materials to the cache

        :param bytes cache_key: Identifier for entries in cache
        :param decryption_materials: Decryption materials to add to cache
        :type decryption_materials: aws_encryption_sdk.materials_managers.DecryptionMaterials
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        """
        entry = CryptoMaterialsCacheEntry(cache_key=cache_key, value=decryption_materials)
        with self._cache_lock:
            self._try_to_evict_some_entries()
            self._add_value_to_cache(entry)
        return entry

    def remove(self, value):
        """Removes a value from the cache.

        :param value: Value to add to cache
        :type value: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        :raises CacheKeyError: if value not found in cache
        """
        with self._cache_lock:
            try:
                value.invalidate()
                del self._cache[value.cache_key]
                # Because removing the now-dead reference from _lre_deque is an O(n)
                # operation, for n <= _OPPORTUNISTIC_EVICTION_ROUNDS it is always more
                # efficient to simply run through a few eviction attempts to clear out
                # dead references.
            except KeyError:
                raise CacheKeyError("Key not found in cache")
            finally:
                self._try_to_evict_some_entries()

    def _get_single_entry(self, cache_key):
        """Locates exactly one available cache entry for the specified cache_key.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        :raises CacheKeyError: if no values found in cache for cache_key
        """
        with self._cache_lock:
            try:
                cache_entry = self._cache[cache_key]
            except KeyError:
                raise CacheKeyError("Key not found in cache")

            if not cache_entry.valid:
                self.remove(cache_entry)
                raise CacheKeyError("Key not found in cache")

            return cache_entry

    def get_encryption_materials(self, cache_key, plaintext_length):
        """Locates exactly one available encryption materials cache entry for the specified cache_key,
        incrementing the entry's usage stats prior to returning it to the caller.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :param int plaintext_length: Length of plaintext associated with this request to the cache
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        :raises CacheKeyError: if no values found in cache for cache_key
        """
        _LOGGER.debug("Looking in cache for encryption materials to encrypt %d bytes.", plaintext_length)
        with self._cache_lock:
            entry = self._get_single_entry(cache_key)
            entry._update_with_message_bytes_encrypted(plaintext_length)  # pylint: disable=protected-access
            return entry

    def get_decryption_materials(self, cache_key):
        """Locates exactly one available decryption materials cache entry for the specified cache_key.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry
        :raises CacheKeyError: if no values found in cache for cache_key
        """
        with self._cache_lock:
            return self._get_single_entry(cache_key)

    def clear(self):
        """Clears the cache."""
        with self._cache_lock:
            self._cache = OrderedDict()
            self._lre_deque = deque()
            self._generation += 1

    def _current_entry_locked(self, cache_key):
        """Returns the current entry for ``cache_key`` while the cache lock is held.

        Invalid entries are removed, mirroring :meth:`_get_single_entry`.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry or None
        """
        cache_entry = self._cache.get(cache_key)
        if cache_entry is None:
            return None
        if not cache_entry.valid:
            self.remove(cache_entry)
            return None
        return cache_entry

    def try_claim_stream(self, cache_key, declared_bytes, max_bytes_encrypted, max_messages_encrypted, max_age):
        """Atomically attempts to reserve a byte cap and one message slot for an
        accounting-enabled stream against the current entry for ``cache_key``.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :param int declared_bytes: Declared non-negative byte upper bound (``source_length``)
        :param int max_bytes_encrypted: Maximum used-plus-reserved bytes allowed per entry
        :param int max_messages_encrypted: Maximum messages allowed per entry
        :param float max_age: Maximum entry age in seconds before it is considered expired
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry or None
        :returns: The entry on success (reservation already applied), or ``None`` when
            there is no current entry, the entry is expired, or quota cannot admit the claim.
        """
        with self._cache_lock:
            entry = self._current_entry_locked(cache_key)
            if entry is None or entry.age > max_age:
                return None
            if not entry.reserve_stream_usage(
                declared_bytes=declared_bytes,
                max_bytes_encrypted=max_bytes_encrypted,
                max_messages_encrypted=max_messages_encrypted,
            ):
                return None
            return entry

    def try_record_direct(self, cache_key, plaintext_length, max_bytes_encrypted, max_messages_encrypted, max_age):
        """Atomically attempts to record a direct ``get_encryption_materials`` use
        (one message and ``plaintext_length`` bytes) against the current entry.

        :param bytes cache_key: Cache ID for which to locate cache entries
        :param int plaintext_length: Declared plaintext length for the direct request
        :param int max_bytes_encrypted: Maximum used-plus-reserved bytes allowed per entry
        :param int max_messages_encrypted: Maximum messages allowed per entry
        :param float max_age: Maximum entry age in seconds before it is considered expired
        :rtype: aws_encryption_sdk.caches.CryptoMaterialsCacheEntry or None
        :returns: The entry on success (usage already recorded), or ``None`` when no
            admissible entry exists.
        """
        with self._cache_lock:
            entry = self._current_entry_locked(cache_key)
            if entry is None or entry.age > max_age:
                return None
            if not entry.record_direct_usage(
                plaintext_length=plaintext_length,
                max_bytes_encrypted=max_bytes_encrypted,
                max_messages_encrypted=max_messages_encrypted,
            ):
                return None
            return entry

    def commit_stream_claim(
        self,
        cache_key,
        encryption_materials,
        declared_bytes,
        max_bytes_encrypted,
        max_messages_encrypted,
        max_age,
        entry_hints,
        expected_generation,
    ):
        """Commits a stream claim after the backing materials manager produced fresh
        materials, applying the same reservation protocol atomically.

        The decision is made under the cache lock so that a concurrent :meth:`clear`
        cannot race the insert.  If the cache generation changed since the backing lookup
        started, the fresh materials are not inserted.  If the current entry can still
        admit the reservation (reservations may have been released by settling streams),
        the claim is applied to that entry instead of the freshly fetched materials.
        Otherwise, an entry that still has active stream leases blocks replacement: the
        fresh materials are returned as a one-shot result.  An entry without active
        streams is replaced per the normal cache rules.

        :returns: ``(entry, status)`` where ``entry`` is the entry the caller must settle
            against (or ``None`` for a one-shot detached result) and ``status`` is one of
            the ``COMMIT_*`` constants.
        :rtype: tuple(aws_encryption_sdk.caches.CryptoMaterialsCacheEntry or None, str)
        """
        with self._cache_lock:
            if self._generation != expected_generation:
                _LOGGER.debug("Not caching stream materials: cache was cleared during backing lookup")
                return None, COMMIT_NOT_CACHED_CLEARED

            entry = self._current_entry_locked(cache_key)
            entry_is_expired = entry is not None and entry.age > max_age

            if entry is not None and not entry_is_expired:
                # The current entry is still live: retry admission because reservations
                # may have been released by streams that settled while we fetched.
                if entry.reserve_stream_usage(
                    declared_bytes=declared_bytes,
                    max_bytes_encrypted=max_bytes_encrypted,
                    max_messages_encrypted=max_messages_encrypted,
                ):
                    return entry, COMMIT_CLAIMED

                # Quota is insufficient on a live entry.  While old streams still hold
                # leases on it, the fresh materials serve only this claim; otherwise the
                # entry is replaced per the normal cache rules.
                if entry.active_stream_leases > 0:
                    _LOGGER.debug("Not replacing full cache entry with active stream leases")
                    return None, COMMIT_NOT_CACHED_ACTIVE_STREAMS
                entry.invalidate()
            elif entry_is_expired:
                # Expired entries are replaced even while old streams are still running:
                # those streams settle against their own entry object and cannot touch the
                # replacement that shares this cache key.
                entry.invalidate()

            new_entry = CryptoMaterialsCacheEntry(cache_key=cache_key, value=encryption_materials, hints=entry_hints)
            if not new_entry.reserve_stream_usage(
                declared_bytes=declared_bytes,
                max_bytes_encrypted=max_bytes_encrypted,
                max_messages_encrypted=max_messages_encrypted,
            ):
                # The declared cap cannot fit even a fresh entry's quota.
                return None, COMMIT_NOT_CACHED_QUOTA
            self._try_to_evict_some_entries()
            self._add_value_to_cache(new_entry)
            return new_entry, COMMIT_COMMITTED

    def commit_direct_claim(
        self,
        cache_key,
        encryption_materials,
        plaintext_length,
        max_bytes_encrypted,
        max_messages_encrypted,
        max_age,
        entry_hints,
        expected_generation,
    ):
        """Commits a direct ``get_encryption_materials`` use after a backing lookup.

        Mirrors :meth:`commit_stream_claim` but records the declared length and one
        message immediately instead of reserving a byte cap.

        :returns: ``(entry, status)``; ``entry`` is the cached entry that now accounts for
            the direct use (or ``None`` when the fresh materials must be used one-shot).
        :rtype: tuple(aws_encryption_sdk.caches.CryptoMaterialsCacheEntry or None, str)
        """
        with self._cache_lock:
            if self._generation != expected_generation:
                _LOGGER.debug("Not caching direct materials: cache was cleared during backing lookup")
                return None, COMMIT_NOT_CACHED_CLEARED

            entry = self._current_entry_locked(cache_key)
            entry_is_expired = entry is not None and entry.age > max_age

            if entry is not None and not entry_is_expired:
                if entry.record_direct_usage(
                    plaintext_length=plaintext_length,
                    max_bytes_encrypted=max_bytes_encrypted,
                    max_messages_encrypted=max_messages_encrypted,
                ):
                    return entry, COMMIT_CLAIMED

                if entry.active_stream_leases > 0:
                    _LOGGER.debug("Not replacing full cache entry with active stream leases")
                    return None, COMMIT_NOT_CACHED_ACTIVE_STREAMS
                entry.invalidate()
            elif entry_is_expired:
                entry.invalidate()

            new_entry = CryptoMaterialsCacheEntry(cache_key=cache_key, value=encryption_materials, hints=entry_hints)
            if not new_entry.record_direct_usage(
                plaintext_length=plaintext_length,
                max_bytes_encrypted=max_bytes_encrypted,
                max_messages_encrypted=max_messages_encrypted,
            ):
                return None, COMMIT_NOT_CACHED_QUOTA
            self._try_to_evict_some_entries()
            self._add_value_to_cache(new_entry)
            return new_entry, COMMIT_COMMITTED
