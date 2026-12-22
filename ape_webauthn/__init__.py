from importlib import import_module
from typing import Any

from ape import plugins


@plugins.register(plugins.AccountPlugin)
def account_types():
    from ape_webauthn.accounts import WebAuthnAccount, WebAuthnAccountContainer

    return WebAuthnAccountContainer, WebAuthnAccount


def __getattr__(name: str) -> Any:
    if name in ("WebAuthnAccount", "WebAuthnAccountContainer"):
        return getattr(import_module("ape_webauthn.accounts"), name)

    elif name == "WebAuthnAssertion":
        return getattr(import_module("ape_webauthn.assertion"), name)

    else:
        raise AttributeError(name)


__all__ = [
    "WebAuthnAccount",
    "WebAuthnAccountContainer",
    "WebAuthnAssertion",
]
