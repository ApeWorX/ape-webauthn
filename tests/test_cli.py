import ape
import pytest
from click.testing import CliRunner

from ape_webauthn._cli import cli
from ape_webauthn.assertion import WebAuthnAssertion


@pytest.fixture
def alias():
    return "yubikey"


@pytest.fixture
def account(mock_fido2_client, alias, rp_id):
    result = CliRunner().invoke(cli, ("add", alias, "--rp-id", rp_id))
    assert result.exit_code == 0, result.output
    yield ape.accounts.load(alias)
    ape.accounts.containers["webauthn"].delete_account(alias)


def test_sign(account, mock_fido2_client, alias, challenge, credential_id, rp_id, origin):
    result = CliRunner().invoke(cli, ("sign", alias, f"0x{challenge.hex()}"))
    assert result.exit_code == 0, result.output

    assertion = WebAuthnAssertion.model_validate_json(result.output)
    assert assertion.verify(account.public_key, challenge, rp_id, origin)

    options = mock_fido2_client.get_assertion.call_args.args[0]
    assert options.allow_credentials[0].id == credential_id
    assert options.rp_id == rp_id
