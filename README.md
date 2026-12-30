# sdv-sec-util

Shared Python utilities for services and command-line clients in SDV projects.
The package covers three tasks:

- **Replay protection.** Reserve a request nonce in SQLite and recognize it again after a service restart.
- **File access on Linux.** Check ownership and permissions on the file descriptor you read from, or publish a complete file atomically in a checked directory.
- **OpenSSH signatures.** Sign bytes and verify a detached signature against an expected identity, namespace and allowed-signers file.

## Installation

Requires Python 3.12 or later. To use the signature functions, you also need OpenSSH's `ssh-keygen` executable.

```sh
python -m pip install sdv-sec-util
```

## Read a service configuration

```python
import tomllib

from sdv.sec.util.files import open_checked

with open_checked("/etc/sdv/service.toml") as stream:
    config = tomllib.load(stream)
```

With the default policy, the file and every directory from `/` to its parent must have UID and GID zero. The lookup rejects symbolic links and group or other write access. The TOML parser reads directly from the checked stream.

[Introduction](https://github.com/uwe-at-sdv/sdv_sec_util/blob/main/doc/source/introduction.rst) · [Runnable examples](https://github.com/uwe-at-sdv/sdv_sec_util/tree/main/doc/source/examples) · [PyPI](https://pypi.org/project/sdv-sec-util/)
