import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.webauthn import AuthenticatorData


@pytest.mark.parametrize(
    ("overrides", "expected"),
    (
        pytest.param({}, True, id="valid"),
        pytest.param({"challenge": b"another payload"}, False, id="wrong-challenge"),
        pytest.param({"assertion_origin": "https://evil.example"}, False, id="wrong-origin"),
        pytest.param({"assertion_rp_id": "evil.example"}, False, id="wrong-rp-id"),
        pytest.param({"flags": AuthenticatorData.FLAG.UV}, False, id="user-not-present"),
    ),
)
def test_verify(
    build_assertion, credential_public_key, challenge, rp_id, origin, overrides, expected
):
    assertion = build_assertion(**{"challenge": challenge, **overrides})
    assert assertion.verify(credential_public_key, challenge, rp_id, origin) is expected


def test_verify_other_key(build_assertion, challenge, rp_id, origin):
    other_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    other_public_key = other_key.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    assert not build_assertion(challenge).verify(other_public_key, challenge, rp_id, origin)
