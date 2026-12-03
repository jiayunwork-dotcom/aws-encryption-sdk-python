.. Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
.. SPDX-License-Identifier: Apache-2.0

Wrapping key quorum decryption
==============================

When an encrypted archive is wrapped to several designated custodian keys, a
single wrapping key being able to unwrap the data key only proves that **one**
custodian can recover it.  It does not prove that enough of the other
designated custodians independently hold the same data key.

The ``wrapping_key_quorum`` parameter adds an explicit custodian-quorum check to
both one-shot and streaming decryption:

* :meth:`aws_encryption_sdk.EncryptionSDKClient.decrypt`
* :meth:`aws_encryption_sdk.EncryptionSDKClient.stream` with ``mode="d"``

The check is performed while the message header is being prepared, before any
plaintext is returned.

Policy shape
------------

The policy is a ``(n, (key_a, key_b, ...))`` pair:

``n``
    The minimum number of independent custodian proofs required.  It must be a
    real integer with ``1 <= n <= len(key_list)``.  Booleans are rejected even
    though ``bool`` is a subclass of ``int``.

``key_list``
    A tuple or list of **existing**
    :class:`~aws_encryption_sdk.key_providers.base.MasterKey` objects (for
    example ``RawMasterKey`` or KMS master keys).  A key's identity is
    ``(provider_id, key_id)``; every identity in the list must be unique.

The policy list is the **sole** key source for the decryption.  Passing
``wrapping_key_quorum`` together with ``key_provider``, ``keyring``, or
``materials_manager`` raises :class:`ValueError`.  Malformed policies,
non-integer thresholds, thresholds outside the allowed range, non-``MasterKey``
entries, and duplicate identities also raise :class:`ValueError` when the
decryptor configuration is constructed (that is, from the ``client.decrypt``
or ``client.stream`` call itself).

Omitting ``wrapping_key_quorum`` (or passing ``None``) leaves the historical
decryption behavior unchanged: exactly one of ``key_provider``, ``keyring``, or
``materials_manager`` is used through the normal materials manager path.

How the tally works
-------------------

For each message the SDK runs a fresh, per-decryption tally; it never reuses
results from another message or another stream instance.

1. The message header (and header authentication bytes) is deserialized from the
   source stream exactly once.  The source is never rewound, so non-seekable
   inputs work.
2. Only listed keys that can claim a wrapped item (the SDK's existing
   ``MasterKey.owns_data_key`` test) are used.  Each
   ``(wrapped item, wrapping key)`` combination is attempted at most once.  A
   failed unwrap (wrong material, authentication tag, malformed wrapping, ...)
   is skipped.
3. Every successful unwrap is a *proof* carrying the raw data key value it
   produced.  Proofs are grouped by that value.
4. A value satisfies the quorum only when it can assemble ``n`` proofs in which
   **every wrapped item is used at most once and every wrapping key is used at
   most once** (a matching of size ``n`` in the item/key proof graph).  Proofs
   for the same value must therefore agree on the data key.
5. A quorum-complete value is accepted only if it also passes the existing
   header authentication check and, when the algorithm suite is committing, the
   existing key commitment check.  The header is authenticated with the data
   encryption key derived from the candidate value using the message ID, exactly
   as in the normal decryption path.
6. As soon as a value meets both the quorum and the header/commitment gates,
   unwrapping stops and that key is used for the body.  If a quorum-complete
   value fails the header or commitment check, it is discarded and the SDK
   keeps searching for other values that may reach the quorum and authenticate.
7. If no value satisfies all conditions,
   :class:`aws_encryption_sdk.exceptions.DecryptKeyError` is raised.

For a streaming decryptor, the ``.header`` property and ``read()`` share the
single decision: the header is only handed out after the quorum passes, and
plaintext is only produced afterwards.  After a quorum failure the stream is
sticky: every later access to ``.header`` or ``read()`` raises the same
``DecryptKeyError`` without reading the header again or attempting any further
unwraps.  Once the decision succeeds, the usual frame decryption and signature
verification rules apply unchanged.

Basic example with offline raw keys
-----------------------------------

The following complete example runs without AWS credentials.  It encrypts to
three raw custodian keys and then decrypts under a ``2-of-3`` quorum using both
entry points.  The same code works with KMS ``MasterKey`` objects (or any other
``MasterKey`` subclass) placed in the policy list.

.. code-block:: python

    import hashlib
    import io

    import aws_encryption_sdk
    from aws_encryption_sdk.identifiers import EncryptionKeyType, WrappingAlgorithm
    from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
    from aws_encryption_sdk.key_providers.raw import RawMasterKeyProvider

    PROVIDER_ID = "quorum-example"
    WRAP = WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING
    KEY_IDS = [b"custodian-alice", b"custodian-bob", b"custodian-carol"]

    class CustodianProvider(RawMasterKeyProvider):
        provider_id = PROVIDER_ID

        def _get_raw_key(self, key_id):
            secret = hashlib.sha256(b"quorum-secret-" + key_id).digest()
            return WrappingKey(
                wrapping_algorithm=WRAP,
                wrapping_key=secret,
                wrapping_key_type=EncryptionKeyType.SYMMETRIC,
            )

    provider = CustodianProvider()
    provider.add_master_keys_from_list(KEY_IDS)
    custodian_keys = tuple(provider._members)  # the existing MasterKey objects

    client = aws_encryption_sdk.EncryptionSDKClient()
    plaintext = b"archive payload" * 64

    ciphertext, header = client.encrypt(
        source=plaintext,
        key_provider=provider,
        frame_length=1024,
    )
    assert len(header.encrypted_data_keys) == 3

    policy = (2, custodian_keys)  # any two of the three custodians must agree

    # One-shot decryption.
    recovered, recovered_header = client.decrypt(
        source=ciphertext,
        wrapping_key_quorum=policy,
    )
    assert recovered == plaintext

    # Streaming decryption: .header and read() share one quorum decision.
    with client.stream(
        mode="d",
        source=io.BytesIO(ciphertext),
        wrapping_key_quorum=policy,
    ) as decryptor:
        message_header = decryptor.header
        streamed = b"".join(decryptor)
    assert streamed == plaintext

Thresholds and partial availability
------------------------------------

The threshold does not have to equal the number of listed keys.  A ``(2, keys)``
policy over three custodians accepts when two distinct proofs agree; a
``(3, keys)`` policy requires all three.  The list may also contain keys that
do not appear in a particular message (for example a rotating roster): keys
that cannot claim a wrapped item are simply never attempted, as long as enough
claiming proofs remain to satisfy ``n``.

A policy that cannot be satisfied raises ``DecryptKeyError``:

.. code-block:: python

    from aws_encryption_sdk.exceptions import DecryptKeyError

    # Only one unlisted key is supplied for a message wrapped to three custodians.
    stranger = RawMasterKey(
        key_id=b"not-a-custodian",
        provider_id=PROVIDER_ID,
        wrapping_key=WrappingKey(WRAP, b"0" * 32, EncryptionKeyType.SYMMETRIC),
    )
    try:
        client.decrypt(source=ciphertext, wrapping_key_quorum=(1, (stranger,)))
    except DecryptKeyError:
        # No listed key could produce an authenticated quorum value.
        raise

Validation errors
-----------------

All of the following raise :class:`ValueError` at the ``decrypt``/``stream``
call (or when constructing ``DecryptorConfig`` directly):

.. code-block:: python

    client.decrypt(source=ct, wrapping_key_quorum=(0, keys))          # n below 1
    client.decrypt(source=ct, wrapping_key_quorum=(4, keys))          # n > len(keys)
    client.decrypt(source=ct, wrapping_key_quorum=(True, keys))      # bool is not an int
    client.decrypt(source=ct, wrapping_key_quorum=(2, [k, k]))        # duplicate identity
    client.decrypt(
        source=ct, wrapping_key_quorum=(2, keys), key_provider=provider
    )                                                                # mixed key sources

Compatibility and security notes
---------------------------------

* The serialized message format, algorithms, framing, commitment, and signing
  behavior are unchanged.  Messages produced by ordinary encryption decrypt
  with the quorum path whenever the policy keys can supply enough agreeing
  proofs; messages decrypted without the policy follow the old path exactly.
* The quorum check is an additional authorization/assurance gate on the
  decrypting side.  It does not change how messages are encrypted; to produce
  messages addressed to a custodian roster, encrypt with a key provider that
  contains all of the custodian ``MasterKey`` objects (as in the example).
* The header and commitment gates remain mandatory for the winning value, so a
  tally of structurally valid-looking proofs for a key that does not
  authenticate the message never yields plaintext.
* Tally state is scoped to a single decrypt call / stream instance; there is no
  cross-message or cross-instance proof cache.
