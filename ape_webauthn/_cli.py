from typing import TYPE_CHECKING

import click
from ape.cli.arguments import existing_alias_argument, non_existing_alias_argument
from ape.cli.options import ape_cli_context

if TYPE_CHECKING:
    from ape.api import AccountAPI


def _is_webauthn_account(account: "AccountAPI") -> bool:
    from ape_webauthn.accounts import WebAuthnAccount

    return isinstance(account, WebAuthnAccount)


@click.group(short_help="Manage WebAuthn accounts")
def cli():
    """
    Manage WebAuthn credentials on FIDO2 security keys.
    """


@cli.command()
@ape_cli_context()
@non_existing_alias_argument()
@click.option("--rp-id", required=True, help="Relying party ID the credential is bound to.")
@click.option("--origin", help="Origin the assertions claim. Defaults to https://<rp-id>.")
def add(cli_ctx, alias, rp_id, origin):
    """Create a credential on your security key"""
    from ape_webauthn.client import register_credential

    origin = origin or f"https://{rp_id}"
    credential_id, public_key = register_credential(origin, rp_id, alias)
    container = cli_ctx.account_manager.containers["webauthn"]
    container.save_account(alias, credential_id, public_key, rp_id, origin)
    cli_ctx.logger.success(f"WebAuthn credential '{alias}' added (public key: {public_key.hex()}).")


@cli.command("list")
@ape_cli_context()
def _list(cli_ctx):
    """List your WebAuthn accounts"""
    webauthn_accounts = [
        account for account in cli_ctx.account_manager if _is_webauthn_account(account)
    ]
    if not webauthn_accounts:
        cli_ctx.logger.warning("No accounts found.")
        return

    for account in webauthn_accounts:
        click.echo(f"  {account.alias} (rp-id: '{account.rp_id}', origin: '{account.origin}')")


@cli.command()
@ape_cli_context()
@existing_alias_argument(account_type=_is_webauthn_account)
def delete(cli_ctx, alias):
    """Forget a WebAuthn account (the credential stays on the key)"""
    cli_ctx.account_manager.containers["webauthn"].delete_account(alias)
    cli_ctx.logger.success(f"Account '{alias}' has been removed.")


@cli.command(short_help="Sign a challenge with your security key")
@ape_cli_context()
@existing_alias_argument(account_type=_is_webauthn_account)
@click.argument("challenge")
def sign(cli_ctx, alias, challenge):
    """Sign a hex-encoded challenge and print the assertion as JSON"""
    from eth_pydantic_types import HexBytes

    account = cli_ctx.account_manager.load(alias)
    challenge_bytes = bytes(HexBytes(challenge))
    assertion = account.sign_assertion(challenge_bytes)
    if not assertion.verify(account.public_key, challenge_bytes, account.rp_id, account.origin):
        cli_ctx.abort("Security key returned an assertion that does not verify.")

    click.echo(assertion.model_dump_json())
