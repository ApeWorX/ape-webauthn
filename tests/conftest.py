from hashlib import sha256

import ape
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.cose import ES256
from fido2.webauthn import (
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorAssertionResponse,
    AuthenticatorData,
    CollectedClientData,
)

from ape_webauthn.assertion import WebAuthnAssertion


@pytest.fixture(scope="session", autouse=True)
def data_folder(tmp_path_factory):
    original_data_folder = ape.config.DATA_FOLDER
    ape.config.DATA_FOLDER = tmp_path_factory.mktemp("ape-data")
    yield ape.config.DATA_FOLDER
    ape.config.DATA_FOLDER = original_data_folder


@pytest.fixture(scope="session")
def rp_id():
    return "app.example.com"


@pytest.fixture(scope="session")
def origin(rp_id):
    return f"https://{rp_id}"


@pytest.fixture(scope="session")
def challenge():
    return b"tplus order payload"


@pytest.fixture(scope="session")
def credential_key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="session")
def credential_public_key(credential_key):
    return credential_key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


@pytest.fixture(scope="session")
def credential_id():
    return bytes(range(32))


@pytest.fixture(scope="session")
def build_assertion(credential_key, rp_id, origin):
    def build(
        challenge: bytes,
        assertion_rp_id: str = rp_id,
        assertion_origin: str = origin,
        flags: AuthenticatorData.FLAG = AuthenticatorData.FLAG.UP,
    ) -> WebAuthnAssertion:
        client_data = CollectedClientData.create(
            type=CollectedClientData.TYPE.GET, challenge=challenge, origin=assertion_origin
        )
        authenticator_data = AuthenticatorData.create(
            sha256(assertion_rp_id.encode()).digest(), flags, 1
        )
        signature = credential_key.sign(
            authenticator_data + sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return WebAuthnAssertion(
            authenticator_data=authenticator_data,
            client_data_json=client_data,
            signature=signature,
        )

    return build


@pytest.fixture
def mock_fido2_client(mocker, credential_key, credential_id, rp_id, build_assertion):
    client = mocker.Mock()
    credential_data = AttestedCredentialData.create(
        bytes(16), credential_id, ES256.from_cryptography_key(credential_key.public_key())
    )
    registration_data = AuthenticatorData.create(
        sha256(rp_id.encode()).digest(),
        AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT,
        0,
        credential_data,
    )
    client.make_credential.return_value.response.attestation_object = AttestationObject.create(
        "none", registration_data, {}
    )

    def get_assertion(options):
        assertion = build_assertion(options.challenge)
        selection = mocker.Mock()
        selection.get_response.return_value.response = AuthenticatorAssertionResponse(
            client_data=CollectedClientData(bytes(assertion.client_data_json)),
            authenticator_data=AuthenticatorData(bytes(assertion.authenticator_data)),
            signature=bytes(assertion.signature),
        )
        return selection

    client.get_assertion.side_effect = get_assertion
    mocker.patch("ape_webauthn.client.create_fido2_client", return_value=client)
    return client
