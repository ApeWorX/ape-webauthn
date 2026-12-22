# Quick Start

Ape plugin for WebAuthn credentials on FIDO2 security keys (YubiKey, SoloKey, etc).

A WebAuthn account signs challenges for one relying party and returns a WebAuthn assertion (P-256, `webauthn.get`).
It cannot sign EVM transactions or messages.
Its `address` is an identifier derived from the credential's public key, and no EVM key controls it.

## Dependencies

- [python3](https://www.python.org/downloads) version 3.10 up to 3.14.

## Installation

```bash
pip install ape-webauthn
```

## Quick Usage

Create a credential on your security key, bound to a relying party:

```bash
ape webauthn add my-key --rp-id app.example.com
```

The origin defaults to `https://<rp-id>`. Pass `--origin` to override it.

Sign a hex challenge and print the assertion as JSON:

```bash
ape webauthn sign my-key 0x1234
```

From Python:

```python
from ape import accounts

account = accounts.load("my-key")
assertion = account.sign_assertion(b"payload")
assert assertion.verify(account.public_key, b"payload", account.rp_id, account.origin)
```

Synced platform passkeys (iCloud Keychain, Google Password Manager) are not supported.
