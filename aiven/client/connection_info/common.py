# Copyright (c) 2021 Aiven, Helsinki, Finland. https://aiven.io/
from __future__ import annotations

from aiven.client.argx import UserError
from collections.abc import Callable
from enum import Enum

import os


class ConnectionInfoError(UserError):
    def __init__(self, message: str) -> None:
        super().__init__()
        self.message = message

    def __str__(self) -> str:
        return self.message


class Store(Enum):
    overwrite = "overwrite"
    write = "write"
    skip = "skip"

    def handle(self, getter: Callable[[], str], path: str) -> None:
        if self is Store.overwrite:
            write = True
        elif self is Store.write:
            write = not os.path.exists(path)
        elif self is Store.skip:
            write = False
        else:
            raise NotImplementedError

        if write:
            value = getter()
            with open(path, "w", encoding="utf-8") as fob:
                # These files include the service user's private key, so restrict the mode before
                # any of the value is written. Same pattern as argx.Config.save().
                os.chmod(fob.name, 0o600)
                fob.write(value)
