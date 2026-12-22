import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ape.api import AccountAPI, AccountContainerAPI, TransactionAPI
from ape.exceptions import APINotImplementedError
from ape.types import AddressType, MessageSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_pydantic_types import HexBytes
from eth_utils import keccak, to_checksum_address

from ape_webauthn.assertion import WebAuthnAssertion
from ape_webauthn.client import request_assertion


class WebAuthnAccountContainer(AccountContainerAPI):
    name: str = "webauthn"

    @property
    def _account_files(self) -> Iterator[Path]:
        return self.data_folder.glob("*.json")

    @property
    def aliases(self) -> Iterator[str]:
        for account_file in self._account_files:
            yield account_file.stem

    @property
    def accounts(self) -> Iterator[AccountAPI]:
        for account_file in self._account_files:
            yield WebAuthnAccount(container=self, account_file_path=account_file)

    def __len__(self) -> int:
        return len([*self._account_files])

    def __setitem__(self, address: AddressType, account: AccountAPI):
        raise NotImplementedError()

    def __delitem__(self, address: AddressType):
        raise NotImplementedError()

    def save_account(
        self, alias: str, credential_id: bytes, public_key: bytes, rp_id: str, origin: str
    ):
        account_data = {
            "credential_id": HexBytes(credential_id).to_0x_hex(),
            "public_key": HexBytes(public_key).to_0x_hex(),
            "rp_id": rp_id,
            "origin": origin,
        }
        self.data_folder.mkdir(parents=True, exist_ok=True)
        self.data_folder.joinpath(f"{alias}.json").write_text(json.dumps(account_data))

    def delete_account(self, alias: str):
        self.data_folder.joinpath(f"{alias}.json").unlink(missing_ok=True)


class WebAuthnAccount(AccountAPI):
    """A WebAuthn credential on a FIDO2 security key, signing challenges for one relying party."""

    account_file_path: Path

    @property
    def alias(self) -> str:
        return self.account_file_path.stem

    @property
    def account_file(self) -> dict:
        return json.loads(self.account_file_path.read_text())

    @property
    def credential_id(self) -> HexBytes:
        return HexBytes(self.account_file["credential_id"])

    @property
    def public_key(self) -> HexBytes:
        """The credential's compressed SEC1 P-256 public key."""
        return HexBytes(self.account_file["public_key"])

    @property
    def rp_id(self) -> str:
        return self.account_file["rp_id"]

    @property
    def origin(self) -> str:
        return self.account_file["origin"]

    @property
    def address(self) -> AddressType:
        """An identifier derived from the public key. No EVM key controls this address."""
        verifying_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes(self.public_key)
        )
        uncompressed_key = verifying_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return to_checksum_address(keccak(uncompressed_key[1:])[-20:])

    def sign_assertion(self, challenge: bytes) -> WebAuthnAssertion:
        return request_assertion(self.origin, self.rp_id, bytes(self.credential_id), challenge)

    def sign_message(self, msg: Any, **signer_options) -> MessageSignature | None:
        raise APINotImplementedError(
            f"WebAuthn account '{self.alias}' cannot sign EVM messages. Use `sign_assertion`."
        )

    def sign_transaction(self, txn: TransactionAPI, **signer_options) -> TransactionAPI | None:
        raise APINotImplementedError(
            f"WebAuthn account '{self.alias}' cannot sign EVM transactions."
        )
