from ape.exceptions import AccountsError


class WebAuthnError(AccountsError):
    pass


class WebAuthnDeviceError(WebAuthnError):
    pass
