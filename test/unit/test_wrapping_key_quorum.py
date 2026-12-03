# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the ``wrapping_key_quorum`` decryption policy.

These tests use the repository's existing offline raw-key fixtures (the static
AES-256 wrapping key from ``test/functional/test_f_aws_encryption_sdk_client.py``
and the same ``RawMasterKey``/``WrappingKey`` construction used by the functional
raw-key cycles).  No network or AWS credentials are required.
"""
import hashlib
import io

import pytest
from mock import MagicMock, patch

import aws_encryption_sdk
from aws_encryption_sdk.exceptions import DecryptKeyError
from aws_encryption_sdk.identifiers import Algorithm, CommitmentPolicy, EncryptionKeyType, WrappingAlgorithm
from aws_encryption_sdk.internal.crypto.wrapping_keys import WrappingKey
from aws_encryption_sdk.internal.formatting.deserialize import deserialize_header, deserialize_header_auth
from aws_encryption_sdk.internal.utils import wrapping_key_quorum as quorum_module
from aws_encryption_sdk.key_providers.base import MasterKey
from aws_encryption_sdk.key_providers.raw import RawMasterKey, RawMasterKeyProvider
from aws_encryption_sdk.materials_managers.base import CryptoMaterialsManager
from aws_encryption_sdk.materials_managers.default import DefaultCryptoMaterialsManager
from aws_encryption_sdk.streaming_client import DecryptorConfig
from aws_encryption_sdk.structures import EncryptedDataKey, MasterKeyInfo

try:  # The MPL keyring conflict test only runs when the MPL is installed.
    from aws_cryptographic_material_providers.mpl.references import IKeyring

    HAS_MPL = True
except ImportError:  # pragma: no cover - exercised in MPL CI environments
    HAS_MPL = False

try:  # Reuse the repository's existing raw-key fixture material when available.
    from ..functional.test_f_aws_encryption_sdk_client import VALUES as _FUNCTIONAL_VALUES

    REPO_RAW_SYMMETRIC_KEY = _FUNCTIONAL_VALUES["raw"][b"sym1"][EncryptionKeyType.SYMMETRIC]
except ImportError:  # pragma: no cover - only when the test package layout is unavailable
    REPO_RAW_SYMMETRIC_KEY = b"12345678901234567890123456789012"

pytestmark = [pytest.mark.unit, pytest.mark.local]

WRAPPING_ALGORITHM = WrappingAlgorithm.AES_256_GCM_IV12_TAG16_NO_PADDING
PLAINTEXT = b"wrapping-key-quorum custodian proof payload " * 16


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def build_raw_master_key(key_id, secret=None, provider_id="quorum-test-raw"):
    """Builds a real offline :class:`RawMasterKey` with a deterministic secret."""
    if secret is None:
        secret = hashlib.sha256(b"quorum-custodian-secret-" + key_id).digest()
    wrapping_key = WrappingKey(
        wrapping_algorithm=WRAPPING_ALGORITHM,
        wrapping_key=secret,
        wrapping_key_type=EncryptionKeyType.SYMMETRIC,
    )
    return RawMasterKey(key_id=key_id, provider_id=provider_id, wrapping_key=wrapping_key)


class CustodianRawKeyProvider(RawMasterKeyProvider):
    """Raw provider holding one static AES wrapping key per custodian key id."""

    provider_id = "quorum-test-raw"

    def _get_raw_key(self, key_id):
        return WrappingKey(
            wrapping_algorithm=WRAPPING_ALGORITHM,
            wrapping_key=self._secrets[key_id],
            wrapping_key_type=EncryptionKeyType.SYMMETRIC,
        )


class FakeCryptoMaterialsManager(CryptoMaterialsManager):
    """Minimal CMM used only for configuration conflict tests."""

    def get_encryption_materials(self, request):
        return None

    def decrypt_materials(self, request):
        return None


def build_custodian_message(
    count=3,
    frame_length=128,
    algorithm=None,
    commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
    plaintext=PLAINTEXT,
    repo_fixture_secret=False,
):
    """Encrypts ``plaintext`` to ``count`` distinct raw custodian MasterKeys.

    Returns ``(client, ciphertext, header, provider, master_keys)`` where
    ``master_keys`` are the actual provider member MasterKey objects (the objects
    meant to be placed in a ``wrapping_key_quorum`` policy list).
    """
    key_ids = [b"custodian-%d" % index for index in range(count)]
    if repo_fixture_secret:
        secrets = {key_id: REPO_RAW_SYMMETRIC_KEY for key_id in key_ids}
    else:
        secrets = {key_id: hashlib.sha256(b"quorum-custodian-secret-" + key_id).digest() for key_id in key_ids}

    provider = CustodianRawKeyProvider()
    provider._secrets = secrets
    provider.add_master_keys_from_list(key_ids)
    master_keys = tuple(provider._members)

    client = aws_encryption_sdk.EncryptionSDKClient(commitment_policy=commitment_policy)
    encrypt_kwargs = dict(source=plaintext, key_provider=provider, frame_length=frame_length)
    if algorithm is not None:
        encrypt_kwargs["algorithm"] = algorithm
    ciphertext, header = client.encrypt(**encrypt_kwargs)
    return client, ciphertext, header, provider, master_keys


class NoSeekBytesIO(io.BytesIO):
    """``io.BytesIO`` that refuses seek/tell, like the functional no-seek fixture."""

    def seekable(self):
        return False

    def seek(self, offset, whence=0):
        raise NotImplementedError("seek is blocked")

    def tell(self):
        raise NotImplementedError("tell is blocked")


def spy_decrypt_calls(master_keys):
    """Patches ``decrypt_data_key`` on each key, wrapping the real method.

    Returns a list of the mock patches (call ``stop`` on each) and a list of
    mocks in key order.
    """
    mocks = []
    patches = []
    for master_key in master_keys:
        patch_obj = patch.object(master_key, "decrypt_data_key", wraps=master_key.decrypt_data_key)
        mocks.append(patch_obj.start())
        patches.append(patch_obj)
    return mocks, patches


def stop_spies(patches):
    for patch_obj in patches:
        patch_obj.stop()


def flip_v1_header_auth_tag(ciphertext):
    """Flips one byte of the V1 header authentication tag and returns the message.

    V1 header auth is ``iv_len`` bytes of IV followed by ``tag_len`` bytes of tag,
    immediately after the serialized header.
    """
    probe = io.BytesIO(ciphertext)
    parsed_header, raw_header = deserialize_header(probe)
    tag_offset = len(raw_header) + parsed_header.algorithm.iv_len  # skip the IV
    tampered = bytearray(ciphertext)
    tampered[tag_offset] ^= 0x01
    return bytes(tampered)


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------


def test_valid_policy_normalized_to_threshold_and_key_tuple():
    keys = [build_raw_master_key(b"k1"), build_raw_master_key(b"k2"), build_raw_master_key(b"k3")]
    config = DecryptorConfig(
        source=b"",
        commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
        wrapping_key_quorum=(2, keys),
    )
    assert config.wrapping_key_quorum == (2, tuple(keys))


def test_valid_policy_accepts_lists():
    keys = [build_raw_master_key(b"k1"), build_raw_master_key(b"k2")]
    config = DecryptorConfig(
        source=b"",
        commitment_policy=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        wrapping_key_quorum=[1, keys],
    )
    assert config.wrapping_key_quorum == (1, tuple(keys))


@pytest.mark.parametrize(
    "policy",
    [
        (1,),
        (1, ()),
        (1, []),
        (0, (build_raw_master_key(b"k1"),)),
        (-1, (build_raw_master_key(b"k1"),)),
        (2, (build_raw_master_key(b"k1"),)),
        (True, (build_raw_master_key(b"k1"), build_raw_master_key(b"k2"))),
        (False, (build_raw_master_key(b"k1"),)),
        (1.0, (build_raw_master_key(b"k1"),)),
        ("1", (build_raw_master_key(b"k1"),)),
        (1, "not-a-key-list"),
        (1, (object(),)),
        ("bad", (build_raw_master_key(b"k1"),)),
    ],
)
def test_invalid_policy_raises_value_error(policy):
    with pytest.raises(ValueError):
        DecryptorConfig(
            source=b"",
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
            wrapping_key_quorum=policy,
        )


def test_explicit_none_quorum_falls_back_to_normal_key_source():
    provider = CustodianRawKeyProvider()
    provider._secrets = {b"k1": hashlib.sha256(b"k1").digest()}
    provider.add_master_key(b"k1")
    config = DecryptorConfig(
        source=b"",
        commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
        key_provider=provider,
        wrapping_key_quorum=None,
    )
    assert config.wrapping_key_quorum is None
    assert isinstance(config.materials_manager, DefaultCryptoMaterialsManager)


def test_duplicate_identical_object_identity_rejected():
    key = build_raw_master_key(b"same-id")
    with pytest.raises(ValueError, match="Duplicate MasterKey identity"):
        DecryptorConfig(
            source=b"",
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
            wrapping_key_quorum=(2, (key, key)),
        )


def test_duplicate_identity_distinct_objects_rejected():
    first = build_raw_master_key(b"same-id", secret=b"a" * 32)
    second = build_raw_master_key(b"same-id", secret=b"b" * 32)
    assert first is not second
    assert (first.provider_id, first.key_id) == (second.provider_id, second.key_id)
    with pytest.raises(ValueError, match="Duplicate MasterKey identity"):
        DecryptorConfig(
            source=b"",
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
            wrapping_key_quorum=(2, (first, second)),
        )


@pytest.mark.parametrize(
    "conflicting_kwargs",
    [
        {"key_provider": CustodianRawKeyProvider()},
        {"materials_manager": FakeCryptoMaterialsManager()},
    ],
)
def test_quorum_conflicts_with_other_key_sources(conflicting_kwargs):
    key = build_raw_master_key(b"k1")
    with pytest.raises(ValueError, match="sole key source"):
        DecryptorConfig(
            source=b"",
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
            wrapping_key_quorum=(1, (key,)),
            **conflicting_kwargs,
        )


def test_quorum_conflict_with_keyring_when_mpl_present():
    if not HAS_MPL:
        pytest.skip("MPL not installed")

    class FakeKeyring(IKeyring):
        def on_encrypt(self, param):
            return None

        def on_decrypt(self, param):
            return None

    key = build_raw_master_key(b"k1")
    with pytest.raises(ValueError, match="sole key source"):
        DecryptorConfig(
            source=b"",
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
            wrapping_key_quorum=(1, (key,)),
            keyring=FakeKeyring(),
        )


def test_client_decrypt_and_stream_validate_policy_at_call_time():
    client = aws_encryption_sdk.EncryptionSDKClient()
    bad_policy = (9, (build_raw_master_key(b"k1"),))
    with pytest.raises(ValueError):
        client.decrypt(source=b"ciphertext", wrapping_key_quorum=bad_policy)
    with pytest.raises(ValueError):
        client.stream(mode="d", source=b"ciphertext", wrapping_key_quorum=bad_policy)


def test_omitting_quorum_keeps_standard_decryption():
    _client, ciphertext, _header, provider, _keys = build_custodian_message(count=2, frame_length=128)
    client = aws_encryption_sdk.EncryptionSDKClient()
    plaintext, _header = client.decrypt(source=ciphertext, key_provider=provider)
    assert plaintext == PLAINTEXT


# ---------------------------------------------------------------------------
# End-to-end quorum decryption with real raw keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("threshold", [1, 2, 3])
def test_oneshot_decrypt_requires_only_threshold_proofs(threshold):
    client, ciphertext, _header, _provider, keys = build_custodian_message(count=3, frame_length=128)
    plaintext, decrypt_header = client.decrypt(source=ciphertext, wrapping_key_quorum=(threshold, keys))
    assert plaintext == PLAINTEXT
    assert decrypt_header.encrypted_data_keys  # header handed back by client.decrypt


@pytest.mark.parametrize("frame_length", [0, 128])
@pytest.mark.parametrize(
    "algorithm,commitment_policy",
    [
        (None, CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT),  # default committing + signed suite
        (Algorithm.AES_256_GCM_IV12_TAG16_HKDF_SHA256, CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT),
    ],
)
def test_stream_decrypt_header_and_read_share_one_decision(frame_length, algorithm, commitment_policy):
    client, ciphertext, _header, _provider, keys = build_custodian_message(
        count=3, frame_length=frame_length, algorithm=algorithm, commitment_policy=commitment_policy
    )

    mocks, patches = spy_decrypt_calls(keys)
    try:
        with client.stream(mode="d", source=io.BytesIO(ciphertext), wrapping_key_quorum=(2, keys)) as decryptor:
            # Accessing the header performs the single shared quorum decision.
            header = decryptor.header
            assert header is decryptor.header
            total_calls_after_header = sum(mock.call_count for mock in mocks)
            assert total_calls_after_header == 2  # exactly the two winning proof combos
            # Reading the body must not re-run the tally.
            plaintext = decryptor.read()
            assert plaintext == PLAINTEXT
            assert sum(mock.call_count for mock in mocks) == total_calls_after_header
    finally:
        stop_spies(patches)


def test_stream_read_without_header_works():
    client, ciphertext, _header, _provider, keys = build_custodian_message(count=3, frame_length=256)
    with client.stream(mode="d", source=io.BytesIO(ciphertext), wrapping_key_quorum=(2, keys)) as decryptor:
        plaintext = decryptor.read()
    assert plaintext == PLAINTEXT


def test_quorum_policy_list_may_contain_keys_absent_from_message():
    _client, ciphertext, _header, _provider, keys = build_custodian_message(count=3)
    stranger = build_raw_master_key(b"stranger-custodian", secret=b"s" * 32)
    policy_keys = (stranger,) + keys
    client = aws_encryption_sdk.EncryptionSDKClient()
    plaintext, _header = client.decrypt(source=ciphertext, wrapping_key_quorum=(2, policy_keys))
    assert plaintext == PLAINTEXT


def test_quorum_with_repo_existing_raw_fixture_material():
    # Uses the exact static symmetric key shipped in the repository's functional
    # raw-key fixture (VALUES["raw"][b"sym1"]).
    client, ciphertext, _header, _provider, keys = build_custodian_message(
        count=3, repo_fixture_secret=True, frame_length=0
    )
    assert REPO_RAW_SYMMETRIC_KEY == b"12345678901234567890123456789012"
    plaintext, _header = client.decrypt(source=ciphertext, wrapping_key_quorum=(2, keys))
    assert plaintext == PLAINTEXT


def test_non_rewindable_input_stream_supports_quorum():
    _client, ciphertext, _header, _provider, keys = build_custodian_message(count=3, frame_length=128)
    client = aws_encryption_sdk.EncryptionSDKClient()

    # Header-first on a stream that cannot seek/tell.
    with client.stream(mode="d", source=NoSeekBytesIO(ciphertext), wrapping_key_quorum=(2, keys)) as decryptor:
        assert decryptor.header is not None
        plaintext = decryptor.read()
    assert plaintext == PLAINTEXT

    # Full read on another non-rewindable stream.
    with client.stream(mode="d", source=NoSeekBytesIO(ciphertext), wrapping_key_quorum=(3, keys)) as decryptor:
        plaintext = decryptor.read()
    assert plaintext == PLAINTEXT


def test_each_decryption_tallies_independently():
    _client, ciphertext, _header, _provider, keys = build_custodian_message(count=3)
    client = aws_encryption_sdk.EncryptionSDKClient()

    # A failed stream with an unrelated key must not poison later decryptions.
    stranger = build_raw_master_key(b"stranger", secret=b"x" * 32)
    failed = client.stream(mode="d", source=io.BytesIO(ciphertext), wrapping_key_quorum=(1, (stranger,)))
    with pytest.raises(DecryptKeyError):
        _ = failed.header

    # Two independent one-shot decryptions with the real policy both succeed.
    for _ in range(2):
        plaintext, _header = client.decrypt(source=ciphertext, wrapping_key_quorum=(2, keys))
        assert plaintext == PLAINTEXT


def test_tampered_header_auth_fails_quorum_with_decrypt_key_error():
    commitment_policy = CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT
    client, ciphertext, _header, _provider, keys = build_custodian_message(
        count=2,
        frame_length=128,
        algorithm=Algorithm.AES_256_GCM_IV12_TAG16_HKDF_SHA256,
        commitment_policy=commitment_policy,
    )
    tampered = flip_v1_header_auth_tag(ciphertext)

    with pytest.raises(DecryptKeyError):
        client.decrypt(source=tampered, wrapping_key_quorum=(2, keys))

    # The same failure is sticky on a stream and stops all further unwrapping.
    mocks, patches = spy_decrypt_calls(keys)
    try:
        decryptor = client.stream(mode="d", source=io.BytesIO(tampered), wrapping_key_quorum=(2, keys))
        with pytest.raises(DecryptKeyError):
            _ = decryptor.header
        calls_after_failure = sum(mock.call_count for mock in mocks)
        assert calls_after_failure == 2  # one proof per custodian combo

        with pytest.raises(DecryptKeyError):
            _ = decryptor.header
        with pytest.raises(DecryptKeyError):
            decryptor.read()
        assert sum(mock.call_count for mock in mocks) == calls_after_failure
    finally:
        stop_spies(patches)


# ---------------------------------------------------------------------------
# Gate checks (commitment + header authentication) with real cryptography
# ---------------------------------------------------------------------------


def test_authenticate_candidate_value_accepts_true_key_and_rejects_wrong_values():
    _client, ciphertext, header, _provider, keys = build_custodian_message(count=2)
    stream = io.BytesIO(ciphertext)
    parsed_header, raw_header = deserialize_header(stream)
    header_auth = deserialize_header_auth(
        version=parsed_header.version, stream=stream, algorithm=parsed_header.algorithm
    )

    owned_edk = next(edk for edk in header.encrypted_data_keys if keys[0].owns_data_key(edk))
    true_value = (
        keys[0]
        .decrypt_data_key(
            encrypted_data_key=owned_edk,
            algorithm=parsed_header.algorithm,
            encryption_context=parsed_header.encryption_context,
        )
        .data_key
    )

    derived = quorum_module.authenticate_candidate_value(
        value=true_value, header=parsed_header, header_auth=header_auth, raw_header=raw_header
    )
    assert isinstance(derived, bytes) and len(derived) == parsed_header.algorithm.data_key_len

    # The default suite is committing: an unrelated value fails the commitment check.
    assert (
        quorum_module.authenticate_candidate_value(
            value=b"\x01" * len(true_value),
            header=parsed_header,
            header_auth=header_auth,
            raw_header=raw_header,
        )
        is None
    )

    # Corrupting the header auth tag fails header authentication for the true value.
    corrupted_auth = MagicMock(iv=header_auth.iv, tag=header_auth.tag[:-1] + bytes([header_auth.tag[-1] ^ 0x01]))
    assert (
        quorum_module.authenticate_candidate_value(
            value=true_value, header=parsed_header, header_auth=corrupted_auth, raw_header=raw_header
        )
        is None
    )


# ---------------------------------------------------------------------------
# Tally combinatorics with controlled MasterKey doubles
# ---------------------------------------------------------------------------


def fake_quorum_key(identity, claims, value=None, raises=None):
    """Creates a spec-MasterKey mock with configured identity and proof behavior."""
    key = MagicMock(spec=MasterKey)
    key.provider_id = "fake-provider"
    key.key_id = identity
    key.owns_data_key.side_effect = lambda edk: edk.key_provider.key_info in claims
    if raises is not None:
        key.decrypt_data_key.side_effect = raises
    else:
        data_key = MagicMock()
        data_key.data_key = value
        key.decrypt_data_key.return_value = data_key
    return key


def fake_edk(key_info):
    return EncryptedDataKey(
        key_provider=MasterKeyInfo(provider_id="fake-provider", key_info=key_info),
        encrypted_data_key=b"wrapped-" + key_info,
    )


def run_engine(threshold, keys, edks, gate_side_effect):
    header = MagicMock()
    header.encrypted_data_keys = set(edks)
    header.encryption_context = {}
    header.algorithm = MagicMock()
    with patch.object(quorum_module, "authenticate_candidate_value", side_effect=gate_side_effect):
        return quorum_module.resolve_wrapping_key_quorum((threshold, tuple(keys)), header, object(), b"raw-header")


def test_quorum_requires_distinct_wrapped_items_in_group():
    edk = fake_edk(b"e1")
    key_a = fake_quorum_key(b"k1", claims={b"e1"}, value=b"same")
    key_b = fake_quorum_key(b"k2", claims={b"e1"}, value=b"same")
    gate = MagicMock(return_value=b"derived")

    with pytest.raises(DecryptKeyError):
        run_engine(2, [key_a, key_b], [edk], gate)
    gate.assert_not_called()  # never enough distinct proofs to reach the gate
    assert key_a.decrypt_data_key.call_count == 1
    assert key_b.decrypt_data_key.call_count == 1


def test_quorum_requires_distinct_wrapping_keys_in_group():
    edk_one = fake_edk(b"e1")
    edk_two = fake_edk(b"e2")
    key_a = fake_quorum_key(b"k1", claims={b"e1", b"e2"}, value=b"same")
    gate = MagicMock(return_value=b"derived")

    with pytest.raises(DecryptKeyError):
        run_engine(2, [key_a], [edk_one, edk_two], gate)
    gate.assert_not_called()
    assert key_a.decrypt_data_key.call_count == 2  # each combo tried once


def test_quorum_skips_failed_unwrap_and_accepts_later_proof():
    edk = fake_edk(b"e1")
    failing_key = fake_quorum_key(b"k1", claims={b"e1"}, raises=DecryptKeyError("nope"))
    working_key = fake_quorum_key(b"k2", claims={b"e1"}, value=b"good-value")

    resolution = run_engine(
        1, [failing_key, working_key], [edk], gate_side_effect=lambda value, **_kwargs: b"derived-good"
    )
    assert resolution.source_data_key == b"good-value"
    assert failing_key.decrypt_data_key.call_count == 1
    assert working_key.decrypt_data_key.call_count == 1


def test_quorum_searches_other_values_when_complete_value_fails_header():
    edks = [fake_edk(b"e1"), fake_edk(b"e2"), fake_edk(b"e3"), fake_edk(b"e4")]
    keys = [
        fake_quorum_key(b"k1", claims={b"e1"}, value=b"BAD"),
        fake_quorum_key(b"k2", claims={b"e2"}, value=b"BAD"),
        fake_quorum_key(b"k3", claims={b"e3"}, value=b"GOOD"),
        fake_quorum_key(b"k4", claims={b"e4"}, value=b"GOOD"),
    ]
    gated_values = []

    def gate(value, header, header_auth, raw_header):
        gated_values.append(value)
        return None if value == b"BAD" else b"derived-good"

    resolution = run_engine(2, keys, edks, gate)
    assert resolution.source_data_key == b"GOOD"
    assert gated_values == [b"BAD", b"GOOD"]
    # Every claimable combination was attempted exactly once before acceptance.
    for key in keys:
        assert key.decrypt_data_key.call_count == 1


def test_quorum_stops_unwrapping_once_qualified_value_found():
    edks = [fake_edk(b"e1"), fake_edk(b"e2"), fake_edk(b"e3")]
    keys = [
        fake_quorum_key(b"k1", claims={b"e1"}, value=b"good"),
        fake_quorum_key(b"k2", claims={b"e2"}, value=b"good"),
        fake_quorum_key(b"k3", claims={b"e3"}, value=b"good"),
    ]
    resolution = run_engine(2, keys, edks, gate_side_effect=lambda value, **_kwargs: b"derived")
    assert resolution.source_data_key == b"good"
    # The first two ordered combos complete the quorum; the third is never attempted.
    assert keys[0].decrypt_data_key.call_count == 1
    assert keys[1].decrypt_data_key.call_count == 1
    assert keys[2].decrypt_data_key.call_count == 0


def test_quorum_raises_decrypt_key_error_when_no_value_passes_gate():
    edks = [fake_edk(b"e1"), fake_edk(b"e2")]
    keys = [
        fake_quorum_key(b"k1", claims={b"e1"}, value=b"bad"),
        fake_quorum_key(b"k2", claims={b"e2"}, value=b"bad"),
    ]
    with pytest.raises(DecryptKeyError, match="wrapping key quorum"):
        run_engine(2, keys, edks, gate_side_effect=lambda value, **_kwargs: None)


def test_normalizer_rejects_non_masterkey_and_reports_identity():
    with pytest.raises(ValueError):
        quorum_module.normalize_wrapping_key_quorum((1, [MagicMock()]))
    key = build_raw_master_key(b"only")
    threshold, normalized = quorum_module.normalize_wrapping_key_quorum((1, [key]))
    assert threshold == 1 and normalized == (key,)


# ---------------------------------------------------------------------------
# Configuration object wiring
# ---------------------------------------------------------------------------


def test_decryptor_config_carries_normalized_quorum():
    key = build_raw_master_key(b"k1")
    config = DecryptorConfig(
        source=io.BytesIO(b"ciphertext"),
        commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
        wrapping_key_quorum=(1, [key]),
    )
    decryptor = aws_encryption_sdk.StreamDecryptor(config=config)
    assert decryptor.config.wrapping_key_quorum == (1, (key,))
    assert decryptor._quorum_failure is None
