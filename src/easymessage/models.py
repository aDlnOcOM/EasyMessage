"""Validated domain records shared by UI, storage and transport."""

import base64
import hashlib
import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Self

MAX_FILE_SIZE = 8 * 1024 * 1024
MAX_TEXT_SIZE = 32_000
ONION_RE = re.compile(r"^[a-z2-7]{56}\.onion$")


def canonical(value: Any) -> bytes:
    """Serialize a protocol object deterministically."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(public_key: str) -> str:
    """Return a readable SHA-256 fingerprint of an Ed25519 public key."""
    digest = hashlib.sha256(bytes.fromhex(public_key)).hexdigest().upper()
    return " ".join(digest[i : i + 4] for i in range(0, len(digest), 4))


@dataclass
class Endpoint:
    """A directly reachable TCP endpoint or a Tor v3 onion endpoint."""

    host: str
    port: int

    def __post_init__(self) -> None:
        if not self.host or len(self.host) > 253 or any(c.isspace() for c in self.host):
            raise ValueError("Некорректный адрес узла")
        if (
            not isinstance(self.port, int)
            or isinstance(self.port, bool)
            or not 1 <= self.port <= 65535
        ):
            raise ValueError("Порт должен быть от 1 до 65535")

    @property
    def onion(self) -> bool:
        """Whether this endpoint belongs to a Tor onion service."""
        return bool(ONION_RE.fullmatch(self.host))


@dataclass
class Contact:
    """Pinned peer identity and user-approved connection addresses."""

    public_key: str
    name: str
    direct: Endpoint | None = None
    tor: Endpoint | None = None
    verified: bool = False

    def __post_init__(self) -> None:
        if len(self.public_key) != 64:
            raise ValueError("Некорректный публичный ключ")
        bytes.fromhex(self.public_key)
        self.public_key = self.public_key.lower()
        if not self.name.strip() or len(self.name) > 80:
            raise ValueError("Имя должно содержать от 1 до 80 символов")
        if self.direct and self.direct.host.endswith(".onion"):
            raise ValueError("Onion-адрес должен быть указан в поле Tor")
        if self.tor and not self.tor.onion:
            raise ValueError("Нужен корректный адрес Tor v3 (.onion)")

    @property
    def id(self) -> str:
        """Stable contact identifier independent of display name."""
        return self.public_key

    def card(self) -> str:
        """Export a public invitation without private keys or verification state."""
        data = asdict(self)
        data.pop("verified")
        data["version"] = 1
        return "easymessage:" + base64.urlsafe_b64encode(canonical(data)).decode().rstrip("=")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Self:
        """Load a contact, applying domain validation."""
        return cls(
            public_key=data["public_key"],
            name=data["name"],
            direct=Endpoint(**data["direct"]) if data.get("direct") else None,
            tor=Endpoint(**data["tor"]) if data.get("tor") else None,
            verified=bool(data.get("verified", False)),
        )

    @classmethod
    def parse_card(cls, text: str) -> Self:
        """Parse an untrusted public invitation and reset manual verification."""
        if not text.strip().startswith("easymessage:") or len(text) > 4096:
            raise ValueError("Вставьте карточку, начинающуюся с easymessage:")
        raw = text.strip().split(":", 1)[1]
        try:
            data = json.loads(
                base64.b64decode(raw + "=" * (-len(raw) % 4), altchars=b"-_", validate=True)
            )
            if not isinstance(data, dict):
                raise ValueError("Карточка должна содержать объект")
            if data.get("version") != 1:
                raise ValueError("Неподдерживаемая версия карточки")
            data["verified"] = False
            return cls.from_dict(data)
        except (TypeError, KeyError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("Карточка повреждена") from exc


@dataclass
class Message:
    """An encrypted-at-rest outbox/inbox record."""

    peer_id: str
    text: str = ""
    kind: str = "text"
    filename: str = ""
    size: int = 0
    blob_id: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created: float = field(default_factory=time.time)
    outgoing: bool = True
    status: str = "queued"


@dataclass
class NetworkSettings:
    """Local listener, advertised routes and Tor proxy configuration."""

    name: str = "Я"
    bind_host: str = "0.0.0.0"
    port: int = 45820
    advertised_host: str = ""
    onion_host: str = ""
    onion_port: int = 45820
    socks_host: str = "127.0.0.1"
    socks_port: int = 9050
    tor_enabled: bool = True
    tor_only: bool = False

    def validate(self) -> None:
        """Reject unusable settings before a listener is restarted."""
        if not self.name.strip() or len(self.name) > 80:
            raise ValueError("Укажите имя длиной до 80 символов")
        Endpoint(self.bind_host, self.port)
        Endpoint(self.socks_host, self.socks_port)
        if self.advertised_host:
            direct = Endpoint(self.advertised_host, self.port)
            if direct.host.endswith(".onion"):
                raise ValueError("Укажите Onion-адрес отдельно")
        if self.onion_host and not Endpoint(self.onion_host, self.onion_port).onion:
            raise ValueError("Нужен адрес Tor v3: 56 символов и .onion")
        if self.tor_only and not self.tor_enabled:
            raise ValueError("В режиме «Только Tor» транспорт Tor должен быть включён")
        if self.tor_only and self.bind_host not in {"127.0.0.1", "::1"}:
            raise ValueError("В режиме «Только Tor» слушайте 127.0.0.1 или ::1")
