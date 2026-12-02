# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Primitive structures for use when interacting with crypto material managers.

.. versionadded:: 1.3.0
"""
import threading

import attr
import six

from ..identifiers import Algorithm, CommitmentPolicy
from ..internal.utils.streams import ROStream
from ..structures import DataKey


class StreamByteAccounting(object):
    """Per-stream byte-cap accounting state carried on an
    :class:`EncryptionMaterialsRequest`.

    A ``StreamEncryptor`` creates one of these for every encryption stream and attaches
    it to the request handed to the materials manager.  A
    :class:`aws_encryption_sdk.materials_managers.caching.CachingCryptoMaterialsManager`
    constructed with ``stream_byte_accounting=True`` drives the reserve-and-settle
    protocol through this object:

    * ``declared_length`` is the explicitly supplied ``source_length`` (``None`` when the
      caller did not declare a byte upper bound);
    * ``frame_length`` is the configured frame length;
    * the CMM calls :meth:`activate` with a settlement callback bound to the specific
      cache entry that admitted the stream, or with ``None`` when the stream receives
      one-shot materials that are not accounted against a cache entry;
    * the stream calls :meth:`settle` exactly once at EOF, ``close()``, or failure with
      the number of plaintext bytes actually handed to the framing encryptor.

    Settlement is idempotent and thread safe.
    """

    def __init__(self, declared_length, frame_length):
        """Prepares the accounting state for one encryption stream.

        :param declared_length: Explicitly declared ``source_length`` (non-negative int)
            or ``None`` when the caller did not declare a byte upper bound.
        :param int frame_length: Configured frame length in bytes.
        """
        self.declared_length = declared_length
        self.frame_length = frame_length
        self.active = False
        self._settle_callback = None
        self._settled = False
        self._lock = threading.Lock()

    @property
    def eligible(self):
        """Whether this stream is eligible for byte accounting reuse.

        A stream participates only when it explicitly declared a non-negative byte
        upper bound (``source_length``) and uses framed encryption (``frame_length > 0``).

        :rtype: bool
        """
        return (
            isinstance(self.declared_length, six.integer_types)
            and self.declared_length >= 0
            and isinstance(self.frame_length, six.integer_types)
            and self.frame_length > 0
        )

    def activate(self, settle_callback):
        """Marks the accounting handle as driven by an accounting-enabled CMM.

        :param settle_callback: Callable invoked with the actual encrypted byte count at
            settlement, or ``None`` for a detached one-shot result with no quota to return.
        """
        self.active = True
        self._settle_callback = settle_callback

    def settle(self, actual_bytes):
        """Settles the stream's reservation, returning any unused declared bytes.

        The first call performs the settlement; later calls are no-ops.

        :param int actual_bytes: Bytes actually handed to the framing encryptor.
        """
        with self._lock:
            if self._settled:
                return
            self._settled = True
            settle_callback = self._settle_callback
        if settle_callback is not None:
            settle_callback(int(actual_bytes))


@attr.s(hash=False)
class EncryptionMaterialsRequest(object):
    """Request object to provide to a crypto material manager's `get_encryption_materials` method.

    .. versionadded:: 1.3.0

    .. warning::
        If plaintext_rostream seek position is modified, it must be returned before leaving method.

    :param dict encryption_context: Encryption context passed to underlying master key provider and master keys
    :param int frame_length: Frame length to be used while encrypting stream
    :param plaintext_rostream: Source plaintext read-only stream (optional)
    :type plaintext_rostream: aws_encryption_sdk.internal.utils.streams.ROStream
    :param algorithm: Algorithm passed to underlying master key provider and master keys (optional)
    :type algorithm: aws_encryption_sdk.identifiers.Algorithm
    :param int plaintext_length: Length of source plaintext (optional)
    :param StreamByteAccounting byte_accounting: Optional per-stream byte accounting handle
        attached by the streaming encryptor (internal use)
    """

    encryption_context = attr.ib(validator=attr.validators.instance_of(dict))
    frame_length = attr.ib(validator=attr.validators.instance_of(six.integer_types))
    commitment_policy = attr.ib(
        default=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        validator=attr.validators.optional(attr.validators.instance_of(CommitmentPolicy)),
    )
    plaintext_rostream = attr.ib(
        default=None, validator=attr.validators.optional(attr.validators.instance_of(ROStream))
    )
    algorithm = attr.ib(default=None, validator=attr.validators.optional(attr.validators.instance_of(Algorithm)))
    plaintext_length = attr.ib(
        default=None, validator=attr.validators.optional(attr.validators.instance_of(six.integer_types))
    )
    byte_accounting = attr.ib(
        default=None,
        validator=attr.validators.optional(attr.validators.instance_of(StreamByteAccounting)),
    )


@attr.s(hash=False)
class EncryptionMaterials(object):
    """Encryption materials returned by a crypto material manager's `get_encryption_materials` method.

    .. versionadded:: 1.3.0

    :param algorithm: Algorithm to use for encrypting message
    :type algorithm: aws_encryption_sdk.identifiers.Algorithm
    :param data_encryption_key: Plaintext data key to use for encrypting message
    :type data_encryption_key: aws_encryption_sdk.structures.DataKey
    :param encrypted_data_keys: List of encrypted data keys
    :type encrypted_data_keys: list of `aws_encryption_sdk.structures.EncryptedDataKey`
    :param dict encryption_context: Encryption context tied to `encrypted_data_keys`
    :param bytes signing_key: Encoded signing key
    """

    algorithm = attr.ib(validator=attr.validators.instance_of(Algorithm))
    data_encryption_key = attr.ib(validator=attr.validators.instance_of(DataKey))
    encrypted_data_keys = attr.ib(validator=attr.validators.instance_of(set))
    encryption_context = attr.ib(validator=attr.validators.instance_of(dict))
    signing_key = attr.ib(default=None, validator=attr.validators.optional(attr.validators.instance_of(bytes)))


@attr.s(hash=False)
class DecryptionMaterialsRequest(object):
    """Request object to provide to a crypto material manager's `decrypt_materials` method.

    .. versionadded:: 1.3.0

    :param algorithm: Algorithm to provide to master keys for underlying decrypt requests
    :type algorithm: aws_encryption_sdk.identifiers.Algorithm
    :param encrypted_data_keys: Set of encrypted data keys
    :type encrypted_data_keys: set of `aws_encryption_sdk.structures.EncryptedDataKey`
    :param dict encryption_context: Encryption context to provide to master keys for underlying decrypt requests
    :param dict reproduced_encryption_context: Encryption context to provide on decrypt.
        This is ONLY processed if using a CMM from the aws-cryptographic-material-providers library.
    """

    algorithm = attr.ib(validator=attr.validators.instance_of(Algorithm))
    encrypted_data_keys = attr.ib(validator=attr.validators.instance_of(set))
    encryption_context = attr.ib(validator=attr.validators.instance_of(dict))
    reproduced_encryption_context = attr.ib(
        default=None,
        validator=attr.validators.optional(attr.validators.instance_of(dict))
    )
    commitment_policy = attr.ib(
        default=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        validator=attr.validators.optional(attr.validators.instance_of(CommitmentPolicy)),
    )


@attr.s(hash=False)
class DecryptionMaterials(object):
    """Decryption materials returned by a crypto material manager's `decrypt_materials` method.

    .. versionadded:: 1.3.0

    :param data_key: Plaintext data key to use with message decryption
    :type data_key: aws_encryption_sdk.structures.DataKey
    :param bytes verification_key: Raw signature verification key
    """

    data_key = attr.ib(validator=attr.validators.instance_of(DataKey))
    verification_key = attr.ib(default=None, validator=attr.validators.optional(attr.validators.instance_of(bytes)))
