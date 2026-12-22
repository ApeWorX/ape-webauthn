import json
from base64 import urlsafe_b64decode
from hashlib import sha256

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from eth_pydantic_types import HexBytes
from pydantic import BaseModel

AUTHENTICATOR_DATA_MIN_LENGTH = 37
RP_ID_HASH_LENGTH = 32
USER_PRESENT_FLAG = 0x01
ASSERTION_TYPE = "webauthn.get"


def decode_base64url(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return urlsafe_b64decode(f"{value}{padding}")


class WebAuthnAssertion(BaseModel):
    """An authenticator's P-256 signature over a challenge, in WebAuthn's wire shape."""

    authenticator_data: HexBytes
    client_data_json: HexBytes
    signature: HexBytes
    """DER-encoded P-256 ECDSA signature."""

    def verify(self, public_key: bytes, challenge: bytes, rp_id: str, origin: str) -> bool:
        """Whether a credential with this SEC1 public key signed ``challenge`` for the RP."""
        authenticator_data = bytes(self.authenticator_data)
        if len(authenticator_data) < AUTHENTICATOR_DATA_MIN_LENGTH:
            return False

        rp_id_hash = authenticator_data[:RP_ID_HASH_LENGTH]
        user_present = bool(authenticator_data[RP_ID_HASH_LENGTH] & USER_PRESENT_FLAG)
        if rp_id_hash != sha256(rp_id.encode()).digest() or not user_present:
            return False

        try:
            client_data = json.loads(bytes(self.client_data_json))
            signed_challenge = decode_base64url(client_data["challenge"])
        except (ValueError, KeyError, TypeError):
            return False

        client_data_matches = (
            client_data.get("type") == ASSERTION_TYPE
            and client_data.get("origin") == origin
            and signed_challenge == challenge
        )
        if not client_data_matches:
            return False

        signed_data = authenticator_data + sha256(bytes(self.client_data_json)).digest()
        try:
            verifying_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
            verifying_key.verify(bytes(self.signature), signed_data, ec.ECDSA(hashes.SHA256()))
        except (ValueError, InvalidSignature):
            return False

        return True
