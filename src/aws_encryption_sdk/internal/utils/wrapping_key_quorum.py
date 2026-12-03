# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Wrapping-key quorum validation and per-message proof tallying.

A ``wrapping_key_quorum`` policy is ``(n, (master_key, ...))`` where ``n`` is the
number of distinct designated custodian MasterKeys that must independently produce
the same message data key before a message header is accepted.

The tally is intentionally performed independently for every decryption: no state is
shared between messages or between :class:`~aws_encryption_sdk.streaming_client.StreamDecryptor`
instances.  Each ``(encrypted data key, MasterKey)`` combination that the key can
claim is attempted at most once; a failed unwrap is simply skipped.  A candidate data
key only wins when at least ``n`` proofs for that exact value form a matching that
uses every wrapped item and every wrapping key at most once, and the value then
authenticates the message header (and satisfies the key commitment check when the
algorithm suite commits).
"""
import hmac
import logging

from cryptography.exceptions import InvalidTag

from aws_encryption_sdk.exceptions import DecryptKeyError, SerializationError
from aws_encryption_sdk.internal.crypto.data_keys import calculate_commitment_key, derive_data_encryption_key
from aws_encryption_sdk.internal.formatting.deserialize import validate_header
from aws_encryption_sdk.internal.str_ops import to_bytes, to_str
from aws_encryption_sdk.key_providers.base import MasterKey

_LOGGER = logging.getLogger(__name__)


class QuorumResolution(object):
    """The data key accepted by a successful quorum tally.

    :param bytes source_data_key: Raw (un-derived) data key produced by the proofs
    :param bytes derived_data_key: Data encryption key derived from ``source_data_key``
    :param tuple proofs: The proof pairs that formed the accepted quorum group
    """

    __slots__ = ("source_data_key", "derived_data_key", "proofs")

    def __init__(self, source_data_key, derived_data_key, proofs):
        self.source_data_key = source_data_key
        self.derived_data_key = derived_data_key
        self.proofs = tuple(proofs)


class QuorumProof(object):
    """One successful unwrap of a wrapped item by one policy MasterKey."""

    __slots__ = ("encrypted_data_key", "master_key", "value")

    def __init__(self, encrypted_data_key, master_key, value):
        self.encrypted_data_key = encrypted_data_key
        self.master_key = master_key
        self.value = value


def _identity(master_key):
    """Returns the stable ``(provider_id, key_id)`` identity of a MasterKey."""
    return to_str(master_key.provider_id), to_bytes(master_key.key_id)


def normalize_wrapping_key_quorum(policy):
    """Validates and normalizes a ``wrapping_key_quorum`` policy.

    :param policy: ``(n, (MasterKey, ...))`` policy exactly as supplied by the caller
    :returns: Normalized ``(threshold, tuple(MasterKey, ...))``
    :rtype: tuple(int, tuple)
    :raises ValueError: if the policy shape, threshold, key list, or identities are invalid
    """
    if isinstance(policy, (str, bytes, bytearray)) or not isinstance(policy, (tuple, list)) or len(policy) != 2:
        raise ValueError(
            "wrapping_key_quorum must be a (threshold, (master_key, ...)) tuple, "
            "got: {policy!r}".format(policy=policy)
        )

    threshold, master_keys = policy

    # ``bool`` is a subclass of ``int``; booleans are explicitly not accepted as n.
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError(
            "wrapping_key_quorum threshold n must be an integer, got: {threshold!r}".format(threshold=threshold)
        )

    if isinstance(master_keys, (str, bytes, bytearray)) or not isinstance(master_keys, (tuple, list)):
        raise ValueError(
            "wrapping_key_quorum key list must be a tuple or list of existing MasterKey objects, "
            "got: {keys!r}".format(keys=master_keys)
        )

    master_keys = tuple(master_keys)
    if not master_keys:
        raise ValueError("wrapping_key_quorum key list must contain at least one MasterKey")

    if not 1 <= threshold <= len(master_keys):
        raise ValueError(
            "wrapping_key_quorum threshold n={n} must be between 1 and the number of "
            "listed keys ({count})".format(n=threshold, count=len(master_keys))
        )

    seen_identities = set()
    for index, master_key in enumerate(master_keys):
        if not isinstance(master_key, MasterKey):
            raise ValueError(
                "wrapping_key_quorum key at position {index} is not a MasterKey instance: {key!r}".format(
                    index=index, key=master_key
                )
            )
        identity = _identity(master_key)
        if identity in seen_identities:
            raise ValueError(
                "Duplicate MasterKey identity in wrapping_key_quorum: {identity!r}".format(identity=identity)
            )
        seen_identities.add(identity)

    return threshold, master_keys


def _sorted_encrypted_data_keys(encrypted_data_keys):
    """Returns the header's wrapped items in a stable, deterministic order."""
    return sorted(
        encrypted_data_keys,
        key=lambda edk: (
            to_str(edk.key_provider.provider_id),
            to_bytes(edk.key_provider.key_info),
            to_bytes(edk.encrypted_data_key),
        ),
    )


def _key_can_claim(master_key, encrypted_data_key):
    """Whether ``master_key`` is one of the designated custodians for this wrapped item.

    The SDK's existing :meth:`MasterKey.owns_data_key` claim test is used so that the
    symmetric raw-key ``key_info`` prefix/IV encoding is handled exactly as in the
    normal decryption path.
    """
    try:
        return bool(master_key.owns_data_key(encrypted_data_key))
    except Exception:  # pylint: disable=broad-except
        # A claim test that fails for an unexpected reason simply means this key
        # cannot be used for this wrapped item; the unwrap attempt would fail too.
        _LOGGER.debug(
            "MasterKey %s raised while checking ownership of wrapped item %s",
            _identity(master_key),
            encrypted_data_key.key_provider,
            exc_info=True,
        )
        return False


def _unwrap_once(master_key, encrypted_data_key, algorithm, encryption_context):
    """Attempts the single allowed unwrap of one ``(wrapped item, key)`` combination.

    :returns: The raw plaintext data key bytes, or ``None`` if the attempt failed
    :rtype: bytes or None
    """
    try:
        data_key = master_key.decrypt_data_key(
            encrypted_data_key=encrypted_data_key,
            algorithm=algorithm,
            encryption_context=encryption_context,
        )
    except Exception as error:  # pylint: disable=broad-except
        # Every proof attempt is independent: a failed unwrap (wrong key material,
        # authentication tag, malformed wrapping, ...) is skipped and must not abort
        # the tally.  The header/commitment gate below is the final authenticity check.
        _LOGGER.debug(
            "Quorum unwrap failed for wrapped item %s with MasterKey %s: %r",
            encrypted_data_key.key_provider,
            _identity(master_key),
            error,
        )
        return None
    value = getattr(data_key, "data_key", None)
    if not isinstance(value, bytes):
        _LOGGER.debug("Quorum unwrap with MasterKey %s returned no raw data key: %r", _identity(master_key), data_key)
        return None
    return value


def _has_distinct_quorum(proofs, threshold):
    """Whether ``proofs`` contain a group of ``threshold`` pairs with distinct items and keys.

    The proofs for one candidate value form a bipartite graph between wrapped items
    and policy MasterKeys (each proof is one edge).  A valid quorum group is a
    matching of size at least ``threshold``, so every wrapped item and every wrapping
    key is used at most once in the group.
    """
    item_nodes = {}
    key_nodes = {}
    adjacency = {}
    for proof in proofs:
        item_node = item_nodes.setdefault(id(proof.encrypted_data_key), len(item_nodes))
        key_node = key_nodes.setdefault(id(proof.master_key), len(key_nodes))
        adjacency.setdefault(item_node, set()).add(key_node)

    matched_key_to_item = {}

    def augment(item_node, seen_keys):
        for key_node in adjacency.get(item_node, ()):  # pragma: no branch - small graphs
            if key_node in seen_keys:
                continue
            seen_keys.add(key_node)
            occupied_item = matched_key_to_item.get(key_node)
            if occupied_item is None or augment(occupied_item, seen_keys):
                matched_key_to_item[key_node] = item_node
                return True
        return False

    matching_size = 0
    for item_node in adjacency:
        if augment(item_node, set()):
            matching_size += 1
            if matching_size >= threshold:
                return True
    return False


def authenticate_candidate_value(value, header, header_auth, raw_header):
    """Runs the existing header authentication and key commitment checks for a value.

    :param bytes value: Candidate raw (un-derived) data key
    :returns: The derived data encryption key if the candidate authenticates, else ``None``
    :rtype: bytes or None
    """
    derived_data_key = derive_data_encryption_key(
        source_key=value, algorithm=header.algorithm, message_id=header.message_id
    )

    if header.algorithm.is_committing():
        expected_commitment_key = calculate_commitment_key(
            source_key=value, algorithm=header.algorithm, message_id=header.message_id
        )
        if header.commitment_key is None or not hmac.compare_digest(expected_commitment_key, header.commitment_key):
            _LOGGER.debug("Quorum candidate value failed key commitment validation")
            return None

    try:
        validate_header(
            header=header,
            header_auth=header_auth,
            raw_header=raw_header,
            data_key=derived_data_key,
        )
    except SerializationError:
        _LOGGER.debug("Quorum candidate value failed message header authentication")
        return None
    except InvalidTag:  # pragma: no cover - validate_header converts InvalidTag to SerializationError
        _LOGGER.debug("Quorum candidate value failed message header authentication tag")
        return None

    return derived_data_key


class WrappingKeyQuorumTally(object):  # pylint: disable=too-many-instance-attributes
    """Stateful per-message quorum tally.

    A fresh instance is created for every decryption, so proof counts and
    gated values never leak between messages or stream instances.
    """

    def __init__(self, policy, header, header_auth, raw_header):
        self.threshold, self.master_keys = policy
        self.header = header
        self.header_auth = header_auth
        self.raw_header = raw_header
        self._proofs_by_value = {}
        self._gated_failed_values = set()
        self._attempted_combinations = set()

    def run(self):
        """Traverses the claimable proof matrix and returns the accepted resolution.

        The matrix of ``(encrypted data key, policy MasterKey)`` combinations is
        traversed in a deterministic order, attempting each combination at most
        once.  Successful proofs are grouped by the raw data key value they
        produced.  As soon as a value can assemble ``n`` distinct-item/distinct-key
        proofs and that value passes the header and commitment checks, traversal
        stops and the resolution is returned.  A quorum-complete value that fails
        the gate is discarded and other values are still explored.

        :rtype: QuorumResolution
        :raises DecryptKeyError: if no value reaches the quorum and authenticates
        """
        for encrypted_data_key in _sorted_encrypted_data_keys(self.header.encrypted_data_keys):
            for master_key in self.master_keys:
                self._attempt_pair(encrypted_data_key, master_key)
                resolution = self._accept_ready_candidate()
                if resolution is not None:
                    return resolution

        raise DecryptKeyError(
            "Unable to satisfy wrapping key quorum of {threshold} custodian(s): no data key value "
            "was supported by {threshold} distinct claimed proof(s) and authenticated the message "
            "header".format(threshold=self.threshold)
        )

    def _attempt_pair(self, encrypted_data_key, master_key):
        """Attempts the single allowed unwrap for one wrapped-item/key combination."""
        if not _key_can_claim(master_key, encrypted_data_key):
            return

        combination = (id(encrypted_data_key), id(master_key))
        if combination in self._attempted_combinations:
            return
        self._attempted_combinations.add(combination)

        value = _unwrap_once(
            master_key,
            encrypted_data_key,
            self.header.algorithm,
            self.header.encryption_context,
        )
        if value is None:
            return

        self._proofs_by_value.setdefault(value, []).append(
            QuorumProof(encrypted_data_key=encrypted_data_key, master_key=master_key, value=value)
        )

    def _accept_ready_candidate(self):
        """Gates every value that currently has a distinct quorum group.

        Failed values are remembered because the gate depends only on the value
        itself; a passing value produces the accepted :class:`QuorumResolution`.
        """
        for candidate_value, candidate_proofs in self._proofs_by_value.items():
            if candidate_value in self._gated_failed_values:
                continue
            if not _has_distinct_quorum(candidate_proofs, self.threshold):
                continue

            derived_data_key = authenticate_candidate_value(
                value=candidate_value,
                header=self.header,
                header_auth=self.header_auth,
                raw_header=self.raw_header,
            )
            if derived_data_key is not None:
                return QuorumResolution(
                    source_data_key=candidate_value,
                    derived_data_key=derived_data_key,
                    proofs=candidate_proofs,
                )
            self._gated_failed_values.add(candidate_value)
        return None


def resolve_wrapping_key_quorum(policy, header, header_auth, raw_header):
    """Runs a fresh per-message quorum tally and returns the accepted data key.

    See :class:`WrappingKeyQuorumTally` for the tally semantics.

    :param policy: Normalized ``(threshold, tuple(MasterKey, ...))`` policy
    :param header: Deserialized message header
    :param header_auth: Deserialized message header authentication data
    :param bytes raw_header: Exact serialized header bytes (header authentication AAD)
    :returns: The accepted quorum resolution
    :rtype: QuorumResolution
    :raises DecryptKeyError: if no value reaches the quorum and authenticates the header
    """
    return WrappingKeyQuorumTally(
        policy=policy,
        header=header,
        header_auth=header_auth,
        raw_header=raw_header,
    ).run()
