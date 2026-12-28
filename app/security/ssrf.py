"""URL validation, SSRF IP filtering, and DNS-rebinding pinning for DB URLs."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import parse_qsl, unquote, urlsplit

ALLOWED_SCHEMES = frozenset({"postgresql", "postgres", "postgresql+psycopg"})
ALLOWED_SSLMODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})
ALLOWED_QUERY_PARAMS = frozenset(
    {
        "sslmode",
        "connect_timeout",
        "application_name",
        "target_session_attrs",
        "keepalives",
        "keepalives_idle",
        "keepalives_interval",
        "keepalives_count",
        "channel_binding",
    }
)
# Explicitly dangerous libpq options (file reads, arbitrary server GUCs, service files).
BLOCKED_QUERY_PARAMS = frozenset(
    {
        "options",
        "passfile",
        "service",
        "servicefile",
        "sslcert",
        "sslkey",
        "sslrootcert",
        "sslcrl",
        "sslcrldir",
        "krbsrvname",
        "gsslib",
        "hostaddr",
        "host",
    }
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NETWORK = ipaddress.ip_network("169.254.0.0/16")

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[[str, int], list[tuple[int, int, int, str, tuple]]]


class SSRFValidationError(ValueError):
    """Raised when a user-provided database URL fails safety validation."""


@dataclass(frozen=True)
class ResolvedDSN:
    """Validated and DNS-resolved PostgreSQL DSN."""

    scheme: str
    host: str
    port: int
    dbname: str
    user: str
    password: str
    resolved_ip: str
    sslmode: str
    connect_timeout: int = 8
    extra_params: dict[str, str] = field(default_factory=dict)


def _default_resolver(host: str, port: int) -> list[tuple[int, int, int, str, tuple]]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


class SSRFGuard:
    """Validates DB URLs and pins DNS resolution to defend against SSRF/rebinding."""

    def __init__(self, resolver: ResolverFn | None = None) -> None:
        self._resolver = resolver or _default_resolver

    def validate_and_resolve(
        self,
        dsn: str,
        *,
        allow_private: bool = False,
        default_sslmode: str = "require",
        override_sslmode: str | None = None,
    ) -> ResolvedDSN:
        """Validate scheme, parameters, DNS records, and IP safety."""
        raw = (dsn or "").strip()
        if not raw:
            raise SSRFValidationError("Database URL cannot be empty.")
        if any(ch in raw for ch in ("\r", "\n", "\x00")):
            raise SSRFValidationError("Database URL contains forbidden control characters.")

        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            allowed = ", ".join(sorted(ALLOWED_SCHEMES))
            raise SSRFValidationError(
                f"Unsupported database scheme '{scheme}'. Allowed schemes: {allowed}. "
                "Example: postgresql://user:password@host:5432/dbname"
            )

        host = parsed.hostname
        if not host:
            raise SSRFValidationError("Database URL must include a hostname.")
        if host.startswith("/") or "\\" in host:
            raise SSRFValidationError("Unix socket paths are not permitted in database URLs.")

        port = parsed.port or 5432
        if not (1 <= port <= 65535):
            raise SSRFValidationError(f"Invalid port number: {port}.")

        dbname = unquote(parsed.path.lstrip("/"))
        if not dbname:
            raise SSRFValidationError("Database URL must specify a database name.")
        if any(ch in dbname for ch in ("\x00", "\r", "\n")):
            raise SSRFValidationError("Database name contains invalid characters.")

        user = unquote(parsed.username or "")
        password = unquote(parsed.password or "")

        extra_params: dict[str, str] = {}
        url_sslmode: str | None = None
        connect_timeout = 8

        for key, value in parse_qsl(parsed.query, keep_blank_values=False):
            key_l = key.lower()
            if key_l in BLOCKED_QUERY_PARAMS:
                raise SSRFValidationError(
                    f"Connection parameter '{key}' is not permitted for security reasons."
                )
            if key_l not in ALLOWED_QUERY_PARAMS:
                raise SSRFValidationError(
                    f"Unsupported connection parameter '{key}'."
                )
            if key_l == "sslmode":
                val_l = value.lower()
                if val_l not in ALLOWED_SSLMODES:
                    raise SSRFValidationError(f"Invalid sslmode '{value}'.")
                url_sslmode = val_l
            elif key_l == "connect_timeout":
                try:
                    parsed_timeout = int(value)
                except ValueError as exc:
                    raise SSRFValidationError("connect_timeout must be an integer.") from exc
                connect_timeout = max(1, min(parsed_timeout, 15))
            else:
                extra_params[key_l] = value

        sslmode = (override_sslmode or url_sslmode or default_sslmode).lower()
        if sslmode not in ALLOWED_SSLMODES:
            raise SSRFValidationError(f"Invalid sslmode '{sslmode}'.")

        resolved_ip = self._resolve_and_verify_ip(host, port, allow_private=allow_private)

        return ResolvedDSN(
            scheme="postgresql",
            host=host,
            port=port,
            dbname=dbname,
            user=user,
            password=password,
            resolved_ip=resolved_ip,
            sslmode=sslmode,
            connect_timeout=connect_timeout,
            extra_params=extra_params,
        )

    def _resolve_and_verify_ip(self, host: str, port: int, *, allow_private: bool) -> str:
        # Handle IP literals directly without unnecessary DNS lookup.
        try:
            literal_ip = ipaddress.ip_address(host)
            self._assert_ip_allowed(literal_ip, allow_private=allow_private)
            return str(self._unwrap_mapped_ipv4(literal_ip))
        except ValueError:
            pass

        try:
            records = self._resolver(host, port)
        except OSError as exc:
            raise SSRFValidationError(f"Could not resolve database host '{host}'.") from exc

        if not records:
            raise SSRFValidationError(f"DNS lookup returned no addresses for '{host}'.")

        verified_ips: list[str] = []
        for entry in records:
            sockaddr = entry[4]
            raw_ip = sockaddr[0]
            ip = ipaddress.ip_address(raw_ip)
            self._assert_ip_allowed(ip, allow_private=allow_private)
            normalized = str(self._unwrap_mapped_ipv4(ip))
            if normalized not in verified_ips:
                verified_ips.append(normalized)

        # Prefer IPv4 when both are available for predictable libpq hostaddr behavior.
        for candidate in verified_ips:
            if ":" not in candidate:
                return candidate
        return verified_ips[0]

    @staticmethod
    def _unwrap_mapped_ipv4(ip: IPAddr) -> IPAddr:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip

    def _assert_ip_allowed(self, raw_ip: IPAddr, *, allow_private: bool) -> None:
        ip = self._unwrap_mapped_ipv4(raw_ip)

        # Cloud metadata / link-local ranges stay blocked even when allow_private=True.
        if ip.is_link_local or (isinstance(ip, ipaddress.IPv4Address) and ip in _METADATA_NETWORK):
            raise SSRFValidationError(
                f"Blocked link-local / metadata IP address '{ip}'."
            )
        if ip.is_multicast or ip.is_unspecified:
            raise SSRFValidationError(f"Blocked non-routable IP address '{ip}'.")

        if allow_private:
            return

        if ip.is_loopback:
            raise SSRFValidationError(
                f"Blocked loopback IP address '{ip}' (set ALLOW_PRIVATE_DB_HOSTS=true only for local dev)."
            )
        if ip.is_private or ip.is_reserved:
            raise SSRFValidationError(
                f"Blocked private/reserved IP address '{ip}' (set ALLOW_PRIVATE_DB_HOSTS=true only for local dev)."
            )
        if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
            raise SSRFValidationError(f"Blocked CGNAT IP address '{ip}'.")

    @staticmethod
    def pin_connection_params(resolved: ResolvedDSN) -> dict[str, object]:
        """Build psycopg connect kwargs pinning hostaddr to defeat DNS rebinding.

        Keeping `host` preserves TLS hostname verification and SNI while `hostaddr`
        forces libpq to connect directly to the SSRF-checked IP address.
        """
        params: dict[str, object] = {
            "host": resolved.host,
            "hostaddr": resolved.resolved_ip,
            "port": resolved.port,
            "dbname": resolved.dbname,
            "sslmode": resolved.sslmode,
            "connect_timeout": resolved.connect_timeout,
            "application_name": resolved.extra_params.get("application_name", "nl2sql_harness"),
        }
        if resolved.user:
            params["user"] = resolved.user
        if resolved.password:
            params["password"] = resolved.password
        for key, value in resolved.extra_params.items():
            if key != "application_name":
                params[key] = value
        return params
