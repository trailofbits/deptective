import platform
import re
import sys
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from inspect import isabstract
from pathlib import Path

if sys.version_info < (3, 11):
    from typing_extensions import Self
else:
    from typing import Self

from .containers import DockerContainer

_OS_RELEASE_LINE = re.compile(
    r"\s*(?P<var>\S+)\s*=\s*"
    r'("(?P<quoted>[^"]*)"|\'(?P<singlequoted>[^\']*)\'|(?P<unquoted>\S*))\s*'
)


def parse_os_release_line(line: str) -> "tuple[str, str] | None":
    """Parse a single os-release line into a (lowercased var, value) pair.

    Handles double-quoted, single-quoted, and unquoted values. Returns None
    for lines that do not match a ``VAR=value`` assignment.
    """
    m = _OS_RELEASE_LINE.match(line.strip())
    if m is None:
        return None
    if m["quoted"] is not None:
        value = m["quoted"]
    elif m["singlequoted"] is not None:
        value = m["singlequoted"]
    else:
        value = m["unquoted"]
    return m["var"].lower(), value


@dataclass(eq=True, frozen=True, unsafe_hash=True)
class PackagingConfig:
    os: str
    os_version: str
    arch: str

    @classmethod
    def get_local(cls) -> Self | None:
        """Returns a config equal to the local operating system, or None if it cannot be determined"""
        local_os = sys.platform.lower()
        local_release = platform.release()
        arch = platform.machine().lower()
        os_release_path = Path("/etc/os-release")
        if os_release_path.exists():
            version_id: str | None = None
            version_codename: str | None = None
            with open(os_release_path, "r") as f:
                for line in f:
                    parsed = parse_os_release_line(line)
                    if parsed is None:
                        continue
                    var, value = parsed
                    if var == "id":
                        local_os = value
                    elif var == "version_id":
                        version_id = value
                    elif var == "version_codename":
                        version_codename = value
            if version_codename:
                local_release = version_codename
            elif version_id:
                local_release = version_id
        return cls(os=local_os, os_version=local_release, arch=arch)  # type: ignore


class PackageManager(ABC):
    MANAGERS_BY_NAME: dict[str, type["PackageManager"]]
    NAME: str

    def __init__(self, config: PackagingConfig):
        self.config: PackagingConfig = config

    def __eq__(self, other):
        return (
            isinstance(other, PackageManager)
            and self.NAME == other.NAME
            and self.config == other.config
        )

    def __hash__(self):
        return hash((self.NAME, self.config))

    def __init_subclass__(cls, **kwargs):
        if not isabstract(cls):
            if (
                not hasattr(PackageManager, "MANAGERS_BY_NAME")
                or PackageManager.MANAGERS_BY_NAME is None
            ):
                PackageManager.MANAGERS_BY_NAME = {}
            if not hasattr(cls, "NAME") or not cls.NAME:
                raise TypeError(f"{cls.__name__} must define a NAME attribute")
            elif cls.NAME in PackageManager.MANAGERS_BY_NAME:
                raise TypeError(
                    f"Package Manager {cls.__name__} cannot be named {cls.NAME} because that name is "
                    f"already assigned to {PackageManager.MANAGERS_BY_NAME[cls.NAME]}"
                )
            PackageManager.MANAGERS_BY_NAME[cls.NAME] = cls

    @abstractmethod
    def update(self, container: DockerContainer) -> tuple[int, bytes]:
        raise NotImplementedError()

    @abstractmethod
    def install(self, container: DockerContainer, *packages: str) -> tuple[int, bytes]:
        raise NotImplementedError()

    @abstractmethod
    def iter_packages(self) -> Iterator[tuple[str, frozenset[str]]]:
        raise NotImplementedError()

    @classmethod
    def versions(cls) -> Iterator[Self]:
        raise NotImplementedError()

    @abstractmethod
    def dockerfile(self) -> str:
        raise NotImplementedError()
