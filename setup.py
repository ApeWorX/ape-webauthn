#!/usr/bin/env python
from setuptools import find_packages, setup

extras_require = {
    "test": [
        "pytest>=6.0",
        "pytest-xdist",
        "pytest-cov",
        "pytest-mock",
    ],
    "lint": [
        "ruff>=0.12.0",
        "mypy>=1.13.0,<2",
        "types-setuptools",
        "mdformat>=0.7.19",
        "mdformat-gfm>=0.3.5",
        "mdformat-frontmatter>=0.4.1",
        "mdformat-pyproject>=0.0.2",
    ],
    "release": [
        "setuptools>=75.6.0",
        "wheel",
        "twine",
    ],
    "dev": [
        "commitizen",
        "pre-commit",
        "IPython",
        "ipdb",
    ],
}

extras_require["dev"] = (
    extras_require["test"]
    + extras_require["lint"]
    + extras_require["release"]
    + extras_require["dev"]
)

with open("./README.md") as readme:
    long_description = readme.read()


setup(
    name="ape-webauthn",
    use_scm_version=True,
    setup_requires=["setuptools_scm"],
    description="""ape-webauthn: Plugin for WebAuthn (FIDO2 security key) signers""",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="ApeWorX Ltd.",
    author_email="admin@apeworx.io",
    url="https://github.com/ApeWorX/ape-webauthn",
    include_package_data=True,
    install_requires=[
        "eth-ape>=0.8.53,<0.9",
        "fido2>=2.0,<3",
        "cryptography>=43",
        "click",
        "eth-pydantic-types",
        "eth-utils",
        "pydantic>=2",
    ],
    entry_points={
        "ape_cli_subcommands": [
            "ape_webauthn=ape_webauthn._cli:cli",
        ],
    },
    python_requires=">=3.10,<4",
    extras_require=extras_require,
    py_modules=["ape_webauthn"],
    license="Apache-2.0",
    zip_safe=False,
    keywords="ethereum",
    packages=find_packages(exclude=["tests", "tests.*"]),
    package_data={"ape_webauthn": ["py.typed"]},
    classifiers=[
        "Development Status :: 2 - Pre-Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: Apache Software License",
        "Natural Language :: English",
        "Operating System :: MacOS",
        "Operating System :: POSIX",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
    ],
)
