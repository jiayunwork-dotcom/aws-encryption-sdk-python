# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Unit and local end-to-end tests for CachingCryptoMaterialsManager's
``stream_byte_accounting`` reserve-and-settle behavior."""

import io
import threading
import time

import pytest
from mock import MagicMock

import aws_encryption_sdk
import aws_encryption_sdk.streaming_client as streaming_client
from aws_encryption_sdk.caches import CryptoMaterialsCacheEntry
from aws_encryption_sdk.caches.base import CryptoMaterialsCache
from aws_encryption_sdk.caches.local import COMMIT_NOT_CACHED_CLEARED, LocalCryptoMaterialsCache
from aws_encryption_sdk.caches.null import NullCryptoMaterialsCache
from aws_encryption_sdk.exceptions import CustomMaximumValueExceeded
from aws_encryption_sdk.identifiers import CommitmentPolicy, EncryptionKeyType, WrappingAlgorithm
from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
from aws_encryption_sdk.key_providers.raw import RawMasterKeyProvider
from aws_encryption_sdk.materials_managers import EncryptionMaterials, EncryptionMaterialsRequest, StreamByteAccounting
from aws_encryption_sdk.materials_managers.base import CryptoMaterialsManager
from aws_encryption_sdk.materials_managers.caching import CachingCryptoMaterialsManager
from aws_encryption_sdk.materials_managers.default import DefaultCryptoMaterialsManager

pytestmark = [pytest.mark.unit, pytest.mark.local]

FRAME = 128  # must be a multiple of the AES block size used by the SDK validation


class StaticRawKeyProvider(RawMasterKeyProvider):
    """Offline raw key provider with one static AES-256 key."""

    provider_id = "stream-byte-accounting-test"

    def __init__(self, **kwargs):  # pylint: disable=unused-argument
        self._static_keys = {b"test-key": bytes(range(32))}

    def _get_raw_key(self, key_id):
        return WrappingKey(
            wrapping_algorithm=WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING,
            wrapping_key=self._static_keys[key_id],
            wrapping_key_type=EncryptionKeyType.SYMMETRIC,
        )


class CountingBackingCMM(CryptoMaterialsManager):
    """Wraps a real DefaultCryptoMaterialsManager and counts encryption calls."""

    def __init__(self, provider=None, block_event=None):
        provider = provider or StaticRawKeyProvider()
        provider.add_master_key(b"test-key")
        self._delegate = DefaultCryptoMaterialsManager(provider)
        self.encrypt_calls = 0
        self._lock = threading.Lock()
        self.block_event = block_event

    def get_encryption_materials(self, request):
        with self._lock:
            self.encrypt_calls += 1
        if self.block_event is not None:
            self.block_event.wait(timeout=10)
        return self._delegate.get_encryption_materials(request)

    def decrypt_materials(self, request):
        return self._delegate.decrypt_materials(request)


@pytest.fixture
def client():
    return aws_encryption_sdk.EncryptionSDKClient()


def build_cmm(cache=None, backing=None, provider=None, **kwargs):
    """Builds an accounting-enabled CMM with a real local cache and raw provider."""
    cache = cache or LocalCryptoMaterialsCache(capacity=10)
    if backing is None:
        provider = provider or StaticRawKeyProvider()
        provider.add_master_key(b"test-key")
        backing = DefaultCryptoMaterialsManager(provider)
    kwargs.setdefault("max_age", 3600.0)
    kwargs.setdefault("stream_byte_accounting", True)
    cmm = CachingCryptoMaterialsManager(backing_materials_manager=backing, cache=cache, **kwargs)
    return cmm, cache, backing


def encrypt_stream(
    client, cmm, plaintext, source_length=None, frame_length=FRAME, encryption_context=None, read_all=True
):
    """Runs a complete encryption stream and returns the ciphertext bytes."""
    ciphertext = bytearray()
    kwargs = dict(
        mode="e",
        source=io.BytesIO(plaintext),
        materials_manager=cmm,
        frame_length=frame_length,
        encryption_context=encryption_context or {},
    )
    if source_length is not None:
        kwargs["source_length"] = source_length
    with client.stream(**kwargs) as encryptor:
        if read_all:
            for chunk in encryptor:
                ciphertext.extend(chunk)
        else:
            return encryptor
    return bytes(ciphertext)


def decrypt_stream(client, cmm, ciphertext):
    plaintext = bytearray()
    with client.stream(mode="d", source=io.BytesIO(ciphertext), materials_manager=cmm) as decryptor:
        for chunk in decryptor:
            plaintext.extend(chunk)
    return bytes(plaintext)


def prepped_encryptor(client, cmm, declared_length, frame_length=FRAME, encryption_context=None):
    """Creates and preps an encryptor (claims materials) without processing frames."""
    encryptor = client.stream(
        mode="e",
        source=io.BytesIO(b""),
        materials_manager=cmm,
        source_length=declared_length,
        frame_length=frame_length,
        encryption_context=encryption_context or {},
    )
    encryptor._prep_message()  # pylint: disable=protected-access
    return encryptor


def encryption_entries(cache):
    """Returns the encryption-cache entries (those holding EncryptionMaterials values)."""
    from aws_encryption_sdk.materials_managers import EncryptionMaterials

    return [entry for entry in cache._cache.values() if isinstance(entry.value, EncryptionMaterials)]


# ---------------------------------------------------------------------------
# Construction / gating
# ---------------------------------------------------------------------------


def test_stream_byte_accounting_defaults_to_disabled():
    cmm = CachingCryptoMaterialsManager(
        master_key_provider=StaticRawKeyProvider(), cache=LocalCryptoMaterialsCache(capacity=1), max_age=1.0
    )
    assert cmm.stream_byte_accounting is False


@pytest.mark.parametrize(
    "cache",
    (
        NullCryptoMaterialsCache(),
        MagicMock(__class__=CryptoMaterialsCache),
    ),
)
def test_enabled_requires_local_cache(cache):
    with pytest.raises(TypeError, match="stream_byte_accounting=True requires a LocalCryptoMaterialsCache"):
        CachingCryptoMaterialsManager(
            cache=cache,
            max_age=1.0,
            backing_materials_manager=MagicMock(__class__=CryptoMaterialsManager),
            stream_byte_accounting=True,
        )


def test_enabled_accepts_local_cache():
    cmm, cache, _ = build_cmm()
    assert cmm.stream_byte_accounting is True
    assert isinstance(cmm.cache, LocalCryptoMaterialsCache)
    assert cache is cmm.cache


def test_disabled_accepts_arbitrary_cache():
    cmm = CachingCryptoMaterialsManager(
        cache=MagicMock(__class__=CryptoMaterialsCache),
        max_age=1.0,
        backing_materials_manager=MagicMock(__class__=CryptoMaterialsManager),
    )
    assert cmm.stream_byte_accounting is False


def test_flag_validator_requires_bool():
    with pytest.raises(TypeError):
        CachingCryptoMaterialsManager(
            cache=LocalCryptoMaterialsCache(capacity=1),
            max_age=1.0,
            master_key_provider=StaticRawKeyProvider(),
            stream_byte_accounting=1,
        )


# ---------------------------------------------------------------------------
# Entry / cache accounting primitives
# ---------------------------------------------------------------------------


def test_entry_reserve_settle_returns_only_unused_bytes():
    entry = CryptoMaterialsCacheEntry(cache_key=b"key", value=MagicMock(__class__=EncryptionMaterials))

    assert entry.reserve_stream_usage(100, max_bytes_encrypted=1000, max_messages_encrypted=10) is True
    assert entry.messages_encrypted == 1
    assert entry.reserved_bytes == 100
    assert entry.active_stream_leases == 1

    entry.settle_stream_reservation(declared_bytes=100, actual_bytes=30)

    assert entry.messages_encrypted == 1  # message slot is not returned
    assert entry.bytes_encrypted == 30
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0


def test_entry_quota_can_be_filled_exactly_and_rejects_overflow():
    entry = CryptoMaterialsCacheEntry(cache_key=b"key", value=MagicMock(__class__=EncryptionMaterials))

    assert entry.reserve_stream_usage(300, max_bytes_encrypted=300, max_messages_encrypted=2) is True
    # Byte quota is exactly full.
    assert entry.reserve_stream_usage(1, max_bytes_encrypted=300, max_messages_encrypted=2) is False
    # Message quota allows one more; a zero-byte direct use shares the same quota.
    assert entry.record_direct_usage(0, max_bytes_encrypted=300, max_messages_encrypted=2) is True
    assert entry.messages_encrypted == 2
    # Message quota is now full.
    assert entry.record_direct_usage(0, max_bytes_encrypted=300, max_messages_encrypted=2) is False
    # Settling the stream releases its reservation and records real bytes.
    entry.settle_stream_reservation(300, 120)
    assert entry.bytes_encrypted == 120
    assert entry.reserved_bytes == 0


def test_clear_bumps_generation():
    cache = LocalCryptoMaterialsCache(capacity=1)
    assert cache.generation == 0
    cache.clear()
    assert cache.generation == 1
    cache.clear()
    assert cache.generation == 2


def test_stale_generation_commit_is_not_cached():
    cache = LocalCryptoMaterialsCache(capacity=10)
    cache.clear()  # generation is now 1; a backing lookup that started at generation 0 is stale
    materials = MagicMock(__class__=EncryptionMaterials)
    entry, status = cache.commit_stream_claim(
        cache_key=b"key",
        encryption_materials=materials,
        declared_bytes=10,
        max_bytes_encrypted=1000,
        max_messages_encrypted=10,
        max_age=3600.0,
        entry_hints=None,
        expected_generation=0,
    )
    assert entry is None
    assert status == COMMIT_NOT_CACHED_CLEARED
    assert len(cache._cache) == 0


def test_stale_generation_direct_commit_is_not_cached():
    cache = LocalCryptoMaterialsCache(capacity=10)
    cache.clear()  # generation is now 1
    materials = MagicMock(__class__=EncryptionMaterials)
    entry, status = cache.commit_direct_claim(
        cache_key=b"key",
        encryption_materials=materials,
        plaintext_length=42,
        max_bytes_encrypted=1000,
        max_messages_encrypted=10,
        max_age=3600.0,
        entry_hints=None,
        expected_generation=0,
    )
    assert entry is None
    assert status == COMMIT_NOT_CACHED_CLEARED
    assert len(cache._cache) == 0


# ---------------------------------------------------------------------------
# End-to-end stream accounting with real cryptography (offline raw key)
# ---------------------------------------------------------------------------


def test_over_declared_length_returns_unused_quota(client):
    cmm, cache, _ = build_cmm()
    plaintext = b"a" * 500
    ciphertext = encrypt_stream(client, cmm, plaintext, source_length=800, frame_length=FRAME)

    entries = encryption_entries(cache)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.messages_encrypted == 1
    assert entry.bytes_encrypted == 500  # only bytes actually framed are used
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0

    assert decrypt_stream(client, cmm, ciphertext) == plaintext


def test_reuse_accumulates_actual_bytes_across_streams(client):
    backing = CountingBackingCMM()
    cmm, cache, _ = build_cmm(backing=backing)
    ct1 = encrypt_stream(client, cmm, b"a" * 500, source_length=800)
    ct2 = encrypt_stream(client, cmm, b"b" * 300, source_length=400)

    entries = encryption_entries(cache)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.messages_encrypted == 2
    assert entry.bytes_encrypted == 800
    assert entry.reserved_bytes == 0
    assert backing.encrypt_calls == 1  # second stream hit the cached entry

    assert decrypt_stream(client, cmm, ct1) == b"a" * 500
    assert decrypt_stream(client, cmm, ct2) == b"b" * 300


def test_non_declared_stream_uses_fresh_materials_and_skips_cache(client):
    cmm, cache, backing = build_cmm(backing=CountingBackingCMM())
    ciphertext = encrypt_stream(client, cmm, b"z" * 200, source_length=None)

    assert encryption_entries(cache) == []
    assert backing.encrypt_calls == 1
    assert decrypt_stream(client, cmm, ciphertext) == b"z" * 200


def test_zero_frame_length_stream_skips_accounting_cache(client):
    cmm, cache, backing = build_cmm(backing=CountingBackingCMM())
    ciphertext = encrypt_stream(client, cmm, b"q" * 100, source_length=100, frame_length=0)

    assert encryption_entries(cache) == []
    assert backing.encrypt_calls == 1
    assert decrypt_stream(client, cmm, ciphertext) == b"q" * 100


def test_explicit_encrypt_api_participates(client):
    cmm, cache, _ = build_cmm()
    ciphertext, _header = client.encrypt(
        source=b"c" * 600, materials_manager=cmm, source_length=900, frame_length=FRAME
    )
    entry = encryption_entries(cache)[0]
    assert entry.messages_encrypted == 1
    assert entry.bytes_encrypted == 600
    assert entry.reserved_bytes == 0
    assert client.decrypt(source=io.BytesIO(ciphertext), materials_manager=cmm)[0] == b"c" * 600


def test_empty_plaintext_with_zero_cap_succeeds(client):
    cmm, cache, _ = build_cmm()
    ciphertext = encrypt_stream(client, cmm, b"", source_length=0, frame_length=FRAME)
    entry = encryption_entries(cache)[0]
    assert entry.messages_encrypted == 1
    assert entry.bytes_encrypted == 0
    assert entry.reserved_bytes == 0
    assert decrypt_stream(client, cmm, ciphertext) == b""


def test_cap_exceeded_does_not_encrypt_offending_frame_and_locks_reads(client):
    cmm, cache, _ = build_cmm()
    real_serialize_frame = streaming_client.serialize_frame
    frame_sizes = []

    def recording_serialize_frame(*args, **kwargs):
        frame_sizes.append(len(kwargs["plaintext"][: kwargs["frame_length"]]))
        return real_serialize_frame(*args, **kwargs)

    encryptor = client.stream(
        mode="e",
        source=io.BytesIO(b"A" * 1000),
        materials_manager=cmm,
        source_length=300,
        frame_length=FRAME,
    )
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(streaming_client, "serialize_frame", recording_serialize_frame)
        with pytest.raises(CustomMaximumValueExceeded, match="stated source length estimate"):
            encryptor.read()

        # The offending third frame (projected 384 > 300) was never handed to the framer.
        assert frame_sizes == [128, 128]

        # After the cap failure, further reads report a closed file.
        with pytest.raises(ValueError, match="I/O operation on closed file"):
            encryptor.read()

    encryptor.close()

    entry = encryption_entries(cache)[0]
    assert entry.bytes_encrypted == 256  # the two encrypted frames
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0
    assert entry.messages_encrypted == 1


def test_zero_cap_rejects_non_empty_source(client):
    cmm, cache, _ = build_cmm()
    encryptor = client.stream(
        mode="e", source=io.BytesIO(b"X" * 100), materials_manager=cmm, source_length=0, frame_length=FRAME
    )
    with pytest.raises(CustomMaximumValueExceeded):
        encryptor.read()
    with pytest.raises(ValueError):
        encryptor.read()
    encryptor.close()

    entry = encryption_entries(cache)[0]
    assert entry.bytes_encrypted == 0
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0


def test_failure_inside_frame_counts_handed_bytes_and_settles(client):
    cmm, cache, _ = build_cmm()
    real_serialize_frame = streaming_client.serialize_frame
    calls = {"count": 0}

    def flaky_serialize_frame(*args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 2:
            raise RuntimeError("frame encryptor boom")
        return real_serialize_frame(*args, **kwargs)

    encryptor = client.stream(
        mode="e", source=io.BytesIO(b"A" * 1000), materials_manager=cmm, source_length=100000, frame_length=FRAME
    )
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(streaming_client, "serialize_frame", flaky_serialize_frame)
        with pytest.raises(RuntimeError, match="frame encryptor boom"):
            encryptor.read()

    encryptor.close()
    entry = encryption_entries(cache)[0]
    # First frame (128) plus the second frame whose plaintext was handed over (128) count.
    assert entry.bytes_encrypted == 256
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0


def test_early_close_after_partial_frames_returns_unused(client):
    cmm, cache, _ = build_cmm()
    encryptor = client.stream(
        mode="e", source=io.BytesIO(b"B" * 1000), materials_manager=cmm, source_length=1000, frame_length=FRAME
    )
    encryptor._prep_message()  # pylint: disable=protected-access
    encryptor._read_bytes_to_framed_body(2 * FRAME)  # pylint: disable=protected-access
    assert encryptor._bytes_encrypted == 2 * FRAME  # pylint: disable=protected-access
    assert encryptor._StreamEncryptor__message_complete is False  # pylint: disable=protected-access

    encryptor.close()

    entry = encryption_entries(cache)[0]
    assert entry.bytes_encrypted == 2 * FRAME
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0


# ---------------------------------------------------------------------------
# Quota sharing between streams and direct CMM calls
# ---------------------------------------------------------------------------


def test_message_quota_full_with_active_stream_gives_one_shot_materials(client):
    backing = CountingBackingCMM()
    cmm, cache, _ = build_cmm(backing=backing, max_messages_encrypted=2)

    first = prepped_encryptor(client, cmm, 100)
    second = prepped_encryptor(client, cmm, 100)
    entry = encryption_entries(cache)[0]
    assert entry.messages_encrypted == 2
    assert entry.reserved_bytes == 200
    assert entry.active_stream_leases == 2
    assert backing.encrypt_calls == 1  # only the first claim missed the cache

    third = prepped_encryptor(client, cmm, 100)  # message quota full; old entry active
    assert len(encryption_entries(cache)) == 1
    assert encryption_entries(cache)[0] is entry
    assert entry.messages_encrypted == 2  # detached stream is not counted on the entry
    assert backing.encrypt_calls == 2  # fresh materials fetched for the one-shot stream

    first.close()
    second.close()
    third.close()
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0

    # Messages are permanently consumed, so the next claim replaces the exhausted entry.
    fourth = prepped_encryptor(client, cmm, 100)
    new_entry = encryption_entries(cache)[0]
    assert new_entry is not entry
    assert new_entry.messages_encrypted == 1
    fourth.close()


def test_byte_quota_fills_exactly_then_rejects(client):
    cmm, cache, _ = build_cmm(max_bytes_encrypted=300, max_messages_encrypted=100)
    first = prepped_encryptor(client, cmm, 128)
    second = prepped_encryptor(client, cmm, 172)  # 128 + 172 == 300
    entry = encryption_entries(cache)[0]
    assert entry.reserved_bytes == 300

    third = prepped_encryptor(client, cmm, 1)  # would be 301 -> detached
    assert entry.reserved_bytes == 300
    assert len(encryption_entries(cache)) == 1

    first.close()
    second.close()
    third.close()
    assert entry.reserved_bytes == 0
    assert entry.bytes_encrypted == 0

    fourth = prepped_encryptor(client, cmm, 300)  # fits exactly against settled entry
    assert encryption_entries(cache)[0] is entry
    fourth.close()


def test_direct_get_materials_shares_quota_with_streams(client):
    backing = CountingBackingCMM()
    cmm, cache, _ = build_cmm(backing=backing, max_messages_encrypted=1)

    stream = prepped_encryptor(client, cmm, 100)
    entry = encryption_entries(cache)[0]
    assert entry.messages_encrypted == 1

    request = EncryptionMaterialsRequest(
        encryption_context={},
        frame_length=FRAME,
        plaintext_length=50,
        commitment_policy=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
    )
    cmm.get_encryption_materials(request)  # quota full + active stream -> one-shot
    assert backing.encrypt_calls == 2
    assert encryption_entries(cache)[0] is entry
    assert entry.messages_encrypted == 1

    stream.close()  # lease released; message slot remains consumed

    cmm.get_encryption_materials(request)  # message quota still full -> replace entry
    new_entry = encryption_entries(cache)[0]
    assert new_entry is not entry
    assert new_entry.messages_encrypted == 1
    assert new_entry.bytes_encrypted == 50

    # A second direct call fills the new single-message entry and replaces it again.
    cmm.get_encryption_materials(request)
    newer_entry = encryption_entries(cache)[0]
    assert newer_entry is not new_entry
    assert newer_entry.messages_encrypted == 1
    assert newer_entry.bytes_encrypted == 50


# ---------------------------------------------------------------------------
# Lifecycle: clear / eviction / expiry identity safety
# ---------------------------------------------------------------------------


def test_clear_during_backing_lookup_result_is_not_cached(client):
    block = threading.Event()
    backing = CountingBackingCMM(block_event=block)
    cache = LocalCryptoMaterialsCache(capacity=10)
    cmm = CachingCryptoMaterialsManager(
        backing_materials_manager=backing,
        cache=cache,
        max_age=3600.0,
        stream_byte_accounting=True,
    )

    accounting = StreamByteAccounting(declared_length=10, frame_length=FRAME)
    request = EncryptionMaterialsRequest(
        encryption_context={},
        frame_length=FRAME,
        commitment_policy=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        byte_accounting=accounting,
    )
    result = {}

    def claim():
        result["materials"] = cmm.get_encryption_materials(request)

    thread = threading.Thread(target=claim)
    thread.start()
    # Wait until the backing lookup is in flight.
    deadline = time.time() + 5
    while backing.encrypt_calls == 0 and time.time() < deadline:
        time.sleep(0.01)
    assert backing.encrypt_calls == 1
    time.sleep(0.05)

    cache.clear()  # generation bumps while the backing call is waiting
    block.set()
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert "materials" in result
    assert len(cache._cache) == 0
    assert accounting.active is True

    # The detached settlement is a no-op and must not raise.
    accounting.settle(0)

    # A later normal claim populates the cache.
    encrypt_stream(client, cmm, b"after-clear", source_length=11)
    assert len(encryption_entries(cache)) == 1


def test_eviction_then_same_key_new_entry_old_settlement_isolation(client):
    cmm, cache, _ = build_cmm(cache=LocalCryptoMaterialsCache(capacity=1))

    old_stream = prepped_encryptor(client, cmm, 50, encryption_context={"role": "old"})
    old_entry = encryption_entries(cache)[0]
    old_key = old_entry.cache_key

    # A different cache key evicts the oldest entry (capacity=1).
    other_stream = prepped_encryptor(client, cmm, 10, encryption_context={"role": "other"})
    assert old_entry.valid is False
    assert old_key not in cache._cache or cache._cache.get(old_key) is not old_entry

    # A new stream with the original context claims the same key and creates a new entry.
    new_stream = prepped_encryptor(client, cmm, 70, encryption_context={"role": "old"})
    new_entry = cache._cache[old_key]
    assert new_entry is not old_entry
    assert new_entry.reserved_bytes == 70
    assert new_entry.active_stream_leases == 1

    # Settle the old stream with real bytes; it must touch only the old entry object.
    old_stream._bytes_encrypted = 40  # pylint: disable=protected-access
    old_stream.close()
    assert old_entry.bytes_encrypted == 40
    assert old_entry.reserved_bytes == 0
    assert old_entry.active_stream_leases == 0

    assert new_entry.bytes_encrypted == 0
    assert new_entry.reserved_bytes == 70
    assert new_entry.active_stream_leases == 1

    new_stream.close()
    assert new_entry.reserved_bytes == 0
    assert new_entry.active_stream_leases == 0
    other_stream.close()


def test_expired_entry_streams_continue_and_settle_own_entry(client):
    cmm, cache, _ = build_cmm(max_age=0.001)
    stream = prepped_encryptor(client, cmm, 100)
    entry = encryption_entries(cache)[0]

    time.sleep(0.01)  # let the entry exceed its max_age

    # A new claim sees the expired entry and fetches/commits a replacement.
    replacement = prepped_encryptor(client, cmm, 200)
    new_entry = encryption_entries(cache)[0]
    assert new_entry is not entry
    assert new_entry.reserved_bytes == 200

    # The old stream is still usable (it already holds its materials) and settles on E.
    stream._bytes_encrypted = 60  # pylint: disable=protected-access
    stream.close()
    assert entry.bytes_encrypted == 60
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0
    assert new_entry.bytes_encrypted == 0
    assert new_entry.reserved_bytes == 200
    replacement.close()


# ---------------------------------------------------------------------------
# Concurrency
# ---------------------------------------------------------------------------


def test_concurrent_streams_share_cache_within_limits(client):
    cmm, cache, _ = build_cmm(
        cache=LocalCryptoMaterialsCache(capacity=32),
        max_messages_encrypted=100,
        max_bytes_encrypted=10**7,
    )
    errors = []
    barrier = threading.Barrier(12)

    def worker(index):
        try:
            barrier.wait(timeout=10)
            declared = (1, 10, 100, 500, 1000)[index % 5]
            actual = max(0, declared - (index % 7) * 37)
            plaintext = bytes((index * 31 + j) % 256 for j in range(actual))
            ciphertext = encrypt_stream(client, cmm, plaintext, source_length=declared)
            assert decrypt_stream(client, cmm, ciphertext) == plaintext
        except Exception as exc:  # noqa: BLE001 - collected for assertion
            errors.append((index, repr(exc)))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []

    with cache._cache_lock:  # pylint: disable=protected-access
        for entry in cache._cache.values():
            assert entry.messages_encrypted <= cmm.max_messages_encrypted
            assert entry.bytes_encrypted + entry.reserved_bytes <= cmm.max_bytes_encrypted
            assert entry.reserved_bytes == 0
            assert entry.active_stream_leases == 0


# ---------------------------------------------------------------------------
# Backwards compatibility when the flag is off
# ---------------------------------------------------------------------------


def test_flag_off_preserves_immediate_declared_length_accounting(client):
    provider = StaticRawKeyProvider()
    provider.add_master_key(b"test-key")
    cache = LocalCryptoMaterialsCache(capacity=10)
    cmm = CachingCryptoMaterialsManager(
        master_key_provider=provider, cache=cache, max_age=3600.0
    )  # stream_byte_accounting defaults to False

    ciphertext = encrypt_stream(client, cmm, b"d" * 500, source_length=800, frame_length=FRAME)
    entry = encryption_entries(cache)[0]
    # Historical behavior: the full declared length is counted immediately at claim.
    assert entry.messages_encrypted == 1
    assert entry.bytes_encrypted == 800
    assert decrypt_stream(client, cmm, ciphertext) == b"d" * 500


def test_ciphertext_from_accounted_cmm_decrypts_with_plain_default_cmm(client):
    provider = StaticRawKeyProvider()
    provider.add_master_key(b"test-key")
    cache = LocalCryptoMaterialsCache(capacity=10)
    cmm = CachingCryptoMaterialsManager(
        master_key_provider=provider, cache=cache, max_age=3600.0, stream_byte_accounting=True
    )
    ciphertext = encrypt_stream(client, cmm, b"standard-format" * 20, source_length=400)

    # Decrypt with an unrelated, non-caching CMM over the same key provider: the message
    # format produced by the accounting path is the standard framed message.
    plain_cmm = DefaultCryptoMaterialsManager(provider)
    assert decrypt_stream(client, plain_cmm, ciphertext) == b"standard-format" * 20
