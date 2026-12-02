.. Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
.. SPDX-License-Identifier: Apache-2.0

Stream byte accounting for cached data keys
===========================================

When you stream an encryption and declare the source length with
``source_length``, the declared value is a **byte upper bound**: in many cases the
stream actually contains fewer plaintext bytes (for example because the size is
known from a quota, a header, or an estimate).

The default caching behavior counts the full declared length against a cached data
key's ``max_bytes_encrypted`` quota at material-claim time.  The
``stream_byte_accounting`` option of
:class:`aws_encryption_sdk.materials_managers.caching.CachingCryptoMaterialsManager`
instead **reserves** the declared cap for the lifetime of the stream and **settles**
with the number of bytes actually handed to the framing encryptor when the stream
reaches EOF, is closed, or fails.  The unused reservation is returned to the cache
entry for later requests.

.. note::

    ``stream_byte_accounting`` defaults to ``False``.  With the default (off), all
    caching and streaming behavior is exactly the historical behavior described in
    the API documentation; the ciphertext format and decryption path are unchanged.

Enabling the feature
--------------------

Construct the caching CMM with ``stream_byte_accounting=True`` and a
:class:`~aws_encryption_sdk.caches.local.LocalCryptoMaterialsCache`.  No other
cache implementation is accepted in this mode; passing a
:class:`~aws_encryption_sdk.caches.null.NullCryptoMaterialsCache`, a custom
``CryptoMaterialsCache``, or a mock raises :class:`TypeError` at construction.

Only encryption streams created through ``EncryptionSDKClient().stream(mode="e", ...)``
(or the one-shot ``client.encrypt(...)``, which uses the same streaming implementation)
that satisfy **both** of the following participate in reserve-and-settle reuse:

* ``source_length=N`` is passed **explicitly** (``N`` is a non-negative integer byte
  cap; a length derived by seeking the source is not an explicit declaration);
* ``frame_length=F > 0`` (framed messages).

Streams that do not satisfy both conditions always obtain fresh materials from the
backing material manager and are **not** inserted into the cache.  Decryption is
unaffected and keeps using the existing decryption-materials cache.

Basic example (offline raw key provider)
----------------------------------------

The following complete example runs without AWS credentials or network access.  The
same code works with a KMS master key provider (or an MPL keyring wrapped in the
native CMM) by replacing the raw key provider with your usual provider.

.. code-block:: python

    import io
    import os

    import aws_encryption_sdk
    from aws_encryption_sdk import CommitmentPolicy
    from aws_encryption_sdk.identifiers import EncryptionKeyType, WrappingAlgorithm
    from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
    from aws_encryption_sdk.key_providers.raw import RawMasterKeyProvider

    class StaticRawKeyProvider(RawMasterKeyProvider):
        provider_id = "example-raw-key"

        def __init__(self, **kwargs):
            self._static_keys = {b"key-id": os.urandom(32)}

        def _get_raw_key(self, key_id):
            return WrappingKey(
                wrapping_algorithm=WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING,
                wrapping_key=self._static_keys[key_id],
                wrapping_key_type=EncryptionKeyType.SYMMETRIC,
            )

    key_provider = StaticRawKeyProvider()
    key_provider.add_master_key(b"key-id")

    cache = aws_encryption_sdk.LocalCryptoMaterialsCache(capacity=100)
    caching_cmm = aws_encryption_sdk.CachingCryptoMaterialsManager(
        master_key_provider=key_provider,
        cache=cache,
        max_age=3600.0,
        max_messages_encrypted=1000,
        max_bytes_encrypted=1024 * 1024 * 1024,  # 1 GiB of used + reserved bytes
        stream_byte_accounting=True,
    )

    client = aws_encryption_sdk.EncryptionSDKClient(
        commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
    )

    actual_plaintext = b"payload-" * 100          # 800 bytes actually present
    declared_cap = 4096                           # caller declares an upper bound

    ciphertext = bytearray()
    with client.stream(
        mode="e",
        source=io.BytesIO(actual_plaintext),
        materials_manager=caching_cmm,
        source_length=declared_cap,
        frame_length=4096,
    ) as encryptor:
        for chunk in encryptor:
            ciphertext.extend(chunk)

    # After EOF the stream has settled: the entry records the 800 actual bytes,
    # not the 4096 declared cap, and no reservation remains.
    entry = next(iter(cache._cache.values()))
    assert entry.messages_encrypted == 1
    assert entry.bytes_encrypted == len(actual_plaintext)
    assert entry.reserved_bytes == 0
    assert entry.active_stream_leases == 0

    plaintext = client.decrypt(source=bytes(ciphertext), materials_manager=caching_cmm)[0]
    assert plaintext == actual_plaintext

With AWS KMS, build the CMM exactly as in the regular data-key-caching example and add
``stream_byte_accounting=True``:

.. code-block:: python

    cache = aws_encryption_sdk.LocalCryptoMaterialsCache(capacity=100)
    caching_cmm = aws_encryption_sdk.CachingCryptoMaterialsManager(
        master_key_provider=aws_encryption_sdk.StrictAwsKmsMasterKeyProvider(
            key_ids=["arn:aws:kms:us-east-1:123456789012:key/abcd-efgh"]
        ),
        cache=cache,
        max_age=600.0,
        max_messages_encrypted=100,
        max_bytes_encrypted=1024 * 1024 * 1024,
        stream_byte_accounting=True,
    )

How quota accounting works
--------------------------

Each cache entry (the object returned by the cache and stored under its cache key)
tracks, in addition to the historical counters:

``messages_encrypted``
    Number of messages started under this entry.  An accounting stream consumes one
    message slot when materials are claimed (the message is counted from the start of
    header encryption); the slot is **not** returned at settlement.

``bytes_encrypted``
    Bytes actually handed to the framing encryptor across settled streams and direct
    CMM calls.  A frame counts as used once its plaintext is handed to the framer, even
    if encrypting that frame subsequently fails.

``reserved_bytes``
    Sum of the declared caps (``N``) currently held by active, not-yet-settled streams
    bound to this entry.

``active_stream_leases``
    Number of active accounting streams bound to this exact entry object.

Admission for a stream claim is atomic and uses ``<=`` so the configured limits may be
filled exactly:

* ``messages_encrypted + 1 <= max_messages_encrypted``
* ``bytes_encrypted + reserved_bytes + N <= max_bytes_encrypted``

A direct call to ``caching_cmm.get_encryption_materials(request)`` (without a stream
accounting handle) shares the **same** quota: it atomically counts
``request.plaintext_length`` bytes and one message immediately, including the bytes
reserved by active streams.  If the current entry cannot admit the claim, fresh
materials are fetched from the backing CMM.  For a still-live entry whose quota is
full and which has active stream leases, the fresh materials are used for that one
call/stream only and are not cached; when the old entry has no active leases (or has
expired), the new materials may be inserted into the local cache under the normal
cache rules.

Settlement is idempotent and happens exactly once per stream at EOF (all frames
processed), from ``close()`` (including a ``with`` block exit or an early break), or
from the error path of ``read()``.  Settlement releases the stream's ``N``-byte
reservation and adds the actual encrypted byte count, so only the unused portion
(``N - actual``) is returned.

Declared-cap enforcement
-----------------------

For an eligible stream the declared ``N`` is also enforced at **frame granularity**
before a frame is encrypted.  If the next frame would make the total plaintext handed
to the framer exceed ``N``, that frame is not encrypted at all: the stream settles
with the bytes already consumed, closes itself, and raises
:class:`aws_encryption_sdk.exceptions.CustomMaximumValueExceeded`.  Any further
``read()`` call then raises :class:`ValueError` (``I/O operation on closed file``).

For example, with ``N=300`` and ``frame_length=128`` on a larger source, the first two
frames (256 bytes) are encrypted; the third frame would project to 384 bytes and is
rejected.  An empty message with ``N=0`` is allowed (it consists of the zero-length
final frame).

Concurrency and lifecycle
-------------------------

* All admission, reservation, and settlement updates on a cache entry are performed
  under the entry lock; cache map operations use the cache lock.  No lock is held
  while reading from the source or while calling the backing material manager (which
  may fetch data keys from KMS), so other threads can claim materials or clear the
  cache while a stream is waiting for input or for its backing lookup.
* A cache generation counter is incremented by ``LocalCryptoMaterialsCache.clear()``.
  A backing-materials lookup that started before a clear captures the generation and
  its result is never inserted after the clear.
* Each stream's settlement handle is bound to the **specific entry object** it claimed.
  After expiry, ``clear()``, or capacity eviction an old stream may continue using its
  materials; its settlement updates only that old entry.  A newer entry that reuses the
  same cache key is a different object and is never modified by the old stream.
* The local cache remains an LRU cache with the configured ``capacity``; eviction and
  opportunistic expiry behave as before.

Compatibility
-------------

* ``stream_byte_accounting=False`` (the default) preserves the previous acquisition,
  counting (the full ``plaintext_length`` is counted at claim), caching, and
  source-length enforcement behavior.
* The serialized message format (headers, framed/non-framed bodies, footers, commitment
  and signatures) is unchanged: messages produced by accounting-enabled streams decrypt
  with the same client, CMM, key provider, and decryption cache as before, including
  with a non-caching CMM over the same keys.
* The flag requires ``LocalCryptoMaterialsCache`` only when enabled; the decryption
  cache path and all non-encryption APIs are unchanged.
