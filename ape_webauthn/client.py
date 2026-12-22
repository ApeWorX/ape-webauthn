import os

import click
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.cose import ES256, CoseKey
from fido2.hid import CtapHidDevice
from fido2.webauthn import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialType,
    PublicKeyCredentialUserEntity,
    UserVerificationRequirement,
)

from ape_webauthn.assertion import WebAuthnAssertion
from ape_webauthn.exceptions import WebAuthnDeviceError

COSE_CURVE_P256 = 1
USER_ID_LENGTH = 16
REGISTRATION_CHALLENGE_LENGTH = 32


class PromptUserInteraction(UserInteraction):
    def prompt_up(self) -> None:
        click.echo("Touch your security key.")

    def request_pin(self, permissions, rp_id) -> str | None:
        return click.prompt("Security key PIN", hide_input=True)


def create_fido2_client(origin: str) -> Fido2Client:
    device = next(CtapHidDevice.list_devices(), None)
    if device is None:
        raise WebAuthnDeviceError("No FIDO2 security key found.")

    return Fido2Client(
        device,
        DefaultClientDataCollector(origin),
        user_interaction=PromptUserInteraction(),
    )


def compress_public_key(cose_key: CoseKey) -> bytes:
    if cose_key.get(3) != ES256.ALGORITHM or cose_key.get(-1) != COSE_CURVE_P256:
        raise WebAuthnDeviceError("Security key returned a non P-256 credential.")

    public_numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(cose_key[-2], "big"),
        int.from_bytes(cose_key[-3], "big"),
        ec.SECP256R1(),
    )
    return public_numbers.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


def register_credential(origin: str, rp_id: str, user_name: str) -> tuple[bytes, bytes]:
    """Create a P-256 credential on the security key, returning its ID and SEC1 public key."""
    options = PublicKeyCredentialCreationOptions(
        rp=PublicKeyCredentialRpEntity(id=rp_id, name=rp_id),
        user=PublicKeyCredentialUserEntity(id=os.urandom(USER_ID_LENGTH), name=user_name),
        challenge=os.urandom(REGISTRATION_CHALLENGE_LENGTH),
        pub_key_cred_params=(
            PublicKeyCredentialParameters(
                type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256.ALGORITHM
            ),
        ),
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.PREFERRED
        ),
    )
    try:
        registration = create_fido2_client(origin).make_credential(options)
    except ClientError as err:
        raise WebAuthnDeviceError(f"Credential registration failed: {err}") from err

    credential_data = registration.response.attestation_object.auth_data.credential_data
    if credential_data is None:
        raise WebAuthnDeviceError("Security key returned no credential data.")

    return credential_data.credential_id, compress_public_key(credential_data.public_key)


def request_assertion(
    origin: str, rp_id: str, credential_id: bytes, challenge: bytes
) -> WebAuthnAssertion:
    options = PublicKeyCredentialRequestOptions(
        challenge=challenge,
        rp_id=rp_id,
        allow_credentials=(
            PublicKeyCredentialDescriptor(
                type=PublicKeyCredentialType.PUBLIC_KEY, id=credential_id
            ),
        ),
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    try:
        selection = create_fido2_client(origin).get_assertion(options)
    except ClientError as err:
        raise WebAuthnDeviceError(f"Assertion failed: {err}") from err

    response = selection.get_response(0).response
    return WebAuthnAssertion(
        authenticator_data=bytes(response.authenticator_data),
        client_data_json=bytes(response.client_data),
        signature=response.signature,
    )
