# -*- coding: utf-8 -*-
"""W02 · 双轨域名白名单硬门禁与超域阻断告警（Non-Bypassable Domain Allowlist Guard）。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re
import threading
from typing import Any, Literal, Sequence
from urllib.parse import urlsplit

import yaml

TrackKind = Literal["automated_range", "live_demo", "customer_prod"]
CheckContext = Literal["navigation", "auth_redirect", "api_call"]
MatchedScope = Literal["primary", "auth_redirect", "none"]

FREE_BROWSE_PROFILE_ID = "__free_browse__"
_FREE_BROWSE_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.aws.internal",
        "metadata.azure.com",
        "metadata.tencentyun.com",
        "metadata.aliyun.com",
        "metadata.alibaba.internal",
        "metadata.oraclecloud.com",
        "metadata.huaweicloud.com",
        "metadata.myhuaweicloud.com",
        "metadata.volces.com",
        "metadata.packet.net",
        "metadata.platformequinix.com",
        "metadata.nic.internal",
    }
)
_FREE_BROWSE_METADATA_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("192.0.0.192/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_FREE_BROWSE_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_FREE_BROWSE_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_NON_CANONICAL_IPV4_LAST_LABEL_RE = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_ALLOWLIST_YAML = _PROJECT_ROOT / "config" / "domain_allowlist.yaml"
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class HostRule:
    pattern: str
    ports: tuple[int, ...] = ()
    allow_any_port: bool = False
    schemes: tuple[str, ...] = ("http", "https")


@dataclass(frozen=True)
class AllowlistProfile:
    profile_id: str
    name: str
    track: TrackKind
    enabled: bool
    authorization_id: str
    valid_until: datetime
    allowed_hosts: tuple[HostRule, ...]
    auth_redirect_hosts: tuple[HostRule, ...] = ()
    path_prefixes: tuple[str, ...] = ("/",)
    default_start_url: str = ""


@dataclass(frozen=True)
class AllowlistDecision:
    allowed: bool
    url: str
    normalized_host: str
    port: int | None
    profile_id: str
    track: str
    authorization_id: str
    matched_scope: MatchedScope
    reason: str


@dataclass(frozen=True)
class DomainViolationAlert:
    timestamp_iso: str
    profile_id: str
    authorization_id: str
    url: str
    context: CheckContext
    reason: str


class DomainNotAllowedError(PermissionError):
    """目标 URL 违反域名白名单、协议、端口或授权有效期门禁时抛出的物理阻断异常。"""

    def __init__(self, decision: AllowlistDecision, alert: DomainViolationAlert) -> None:
        self.decision = decision
        self.alert = alert
        super().__init__(
            f"Domain allowlist blocked [{decision.profile_id}] url={decision.url!r}: {decision.reason}"
        )


def _ensure_aware_dt(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _parse_host_rules(raw_items: Sequence[dict[str, Any]] | None) -> tuple[HostRule, ...]:
    rules: list[HostRule] = []
    for item in raw_items or ():
        pattern = str(item["pattern"]).strip().lower().rstrip(".")
        ports = tuple(int(p) for p in (item.get("ports") or ()))
        allow_any_port = bool(item.get("allow_any_port", False))
        schemes = tuple(str(s).strip().lower() for s in (item.get("schemes") or ("http", "https")))
        rules.append(
            HostRule(
                pattern=pattern,
                ports=ports,
                allow_any_port=allow_any_port,
                schemes=schemes,
            )
        )
    return tuple(rules)


def _match_host_pattern(pattern: str, host: str) -> bool:
    clean_pattern = pattern.strip().lower().rstrip(".")
    clean_host = host.strip().lower().rstrip(".")
    if not clean_pattern or not clean_host:
        return False
    if clean_pattern.startswith("*."):
        suffix = clean_pattern[2:]
        return bool(suffix) and clean_host.endswith("." + suffix) and len(clean_host) > len(suffix) + 1
    return clean_host == clean_pattern


def _match_rules(
    rules: Sequence[HostRule],
    *,
    scheme: str,
    host: str,
    port: int,
) -> bool:
    for rule in rules:
        if scheme not in rule.schemes:
            continue
        if not _match_host_pattern(rule.pattern, host):
            continue
        if rule.allow_any_port:
            return True
        allowed_ports = rule.ports or (_DEFAULT_PORTS[scheme],)
        if port in allowed_ports:
            return True
    return False


def _match_path_prefixes(path: str, prefixes: Sequence[str]) -> bool:
    if not prefixes:
        return True
    norm_path = path or "/"
    for prefix in prefixes:
        clean_prefix = str(prefix or "/")
        if clean_prefix == "/":
            return True
        if norm_path == clean_prefix or norm_path.startswith(clean_prefix.rstrip("/") + "/"):
            return True
    return False


class DomainAllowlistGuard:
    """不可绕过的双轨域名白名单硬门禁，负责 URL 解析防欺骗校验与告警留痕。"""

    def __init__(
        self,
        config_path: Path | str | None = None,
        profiles: Sequence[AllowlistProfile] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._alerts: list[DomainViolationAlert] = []
        if profiles is not None:
            self._profiles = {p.profile_id: p for p in profiles}
            self.config_path: Path | None = None
        else:
            self.config_path = Path(config_path) if config_path else _DEFAULT_ALLOWLIST_YAML
            self._profiles = self._load_from_yaml(self.config_path)

    @staticmethod
    def _load_from_yaml(path: Path) -> dict[str, AllowlistProfile]:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        profiles_map = raw.get("profiles") or {}
        if not isinstance(profiles_map, dict) or not profiles_map:
            raise ValueError(f"Invalid domain_allowlist.yaml structure in {path}")
        loaded: dict[str, AllowlistProfile] = {}
        for pid, pdata in profiles_map.items():
            valid_until_raw = str(pdata["valid_until"])
            valid_until = _ensure_aware_dt(datetime.fromisoformat(valid_until_raw))
            loaded[str(pid)] = AllowlistProfile(
                profile_id=str(pid),
                name=str(pdata.get("name") or pid),
                track=pdata["track"],
                enabled=bool(pdata.get("enabled", False)),
                authorization_id=str(pdata["authorization_id"]),
                valid_until=valid_until,
                allowed_hosts=_parse_host_rules(pdata.get("allowed_hosts")),
                auth_redirect_hosts=_parse_host_rules(pdata.get("auth_redirect_hosts")),
                path_prefixes=tuple(str(x) for x in (pdata.get("path_prefixes") or ("/",))),
                default_start_url=str(pdata.get("default_start_url") or "").strip(),
            )
        return loaded

    def list_profiles(self, track: TrackKind | None = None) -> list[AllowlistProfile]:
        items = list(self._profiles.values())
        if track is not None:
            items = [p for p in items if p.track == track]
        return items

    def get_profile(self, profile_id: str) -> AllowlistProfile:
        if profile_id not in self._profiles:
            raise KeyError(f"Unknown domain allowlist profile: {profile_id!r}")
        return self._profiles[profile_id]

    def _record_violation(
        self,
        *,
        profile_id: str,
        authorization_id: str,
        track: str,
        url: str,
        host: str,
        port: int | None,
        context: CheckContext,
        reason: str,
        now_dt: datetime,
    ) -> DomainNotAllowedError:
        decision = AllowlistDecision(
            allowed=False,
            url=url,
            normalized_host=host,
            port=port,
            profile_id=profile_id,
            track=track,
            authorization_id=authorization_id,
            matched_scope="none",
            reason=reason,
        )
        alert = DomainViolationAlert(
            timestamp_iso=now_dt.isoformat(),
            profile_id=profile_id,
            authorization_id=authorization_id,
            url=url,
            context=context,
            reason=reason,
        )
        with self._lock:
            self._alerts.append(alert)
        return DomainNotAllowedError(decision, alert)

    def assert_allowed(
        self,
        url: str,
        *,
        profile_id: str,
        context: CheckContext = "navigation",
        allow_auth_redirect: bool = True,
        now: datetime | None = None,
    ) -> AllowlistDecision:
        """校验目标 URL 是否满足授权档的域名、协议、端口、路径及有效期约束。"""
        now_dt = _ensure_aware_dt(now) if now is not None else datetime.now(timezone.utc)
        profile = self.get_profile(profile_id)
        raw_url = str(url or "")

        if not raw_url or any(ch.isspace() or ord(ch) < 32 for ch in raw_url) or "\\" in raw_url:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Malformed URL containing whitespace, control chars, or backslash",
                now_dt=now_dt,
            )

        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Malformed URL (invalid IPv6 or authority syntax)",
                now_dt=now_dt,
            ) from None
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason=f"Forbidden URL scheme {scheme!r}; only http/https allowed",
                now_dt=now_dt,
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Userinfo (@) in URL authority is forbidden",
                now_dt=now_dt,
            )

        try:
            explicit_port = parsed.port
        except ValueError:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Invalid port in URL",
                now_dt=now_dt,
            ) from None

        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = explicit_port if explicit_port is not None else _DEFAULT_PORTS[scheme]
        if not host:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=port,
                context=context,
                reason="Missing target host in URL",
                now_dt=now_dt,
            )

        if not profile.enabled:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host=host,
                port=port,
                context=context,
                reason="Allowlist profile is disabled",
                now_dt=now_dt,
            )

        if now_dt > _ensure_aware_dt(profile.valid_until):
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host=host,
                port=port,
                context=context,
                reason=f"Authorization {profile.authorization_id} expired at {profile.valid_until.isoformat()}",
                now_dt=now_dt,
            )

        if _match_rules(profile.allowed_hosts, scheme=scheme, host=host, port=port):
            if _match_path_prefixes(parsed.path, profile.path_prefixes):
                return AllowlistDecision(
                    allowed=True,
                    url=raw_url,
                    normalized_host=host,
                    port=port,
                    profile_id=profile.profile_id,
                    track=profile.track,
                    authorization_id=profile.authorization_id,
                    matched_scope="primary",
                    reason="Matched primary domain allowlist",
                )
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host=host,
                port=port,
                context=context,
                reason=f"Path {parsed.path!r} outside allowed prefixes",
                now_dt=now_dt,
            )

        if allow_auth_redirect and context != "api_call" and _match_rules(
            profile.auth_redirect_hosts, scheme=scheme, host=host, port=port
        ):
            return AllowlistDecision(
                allowed=True,
                url=raw_url,
                normalized_host=host,
                port=port,
                profile_id=profile.profile_id,
                track=profile.track,
                authorization_id=profile.authorization_id,
                matched_scope="auth_redirect",
                reason="Matched authorized SSO auth_redirect domain",
            )

        raise self._record_violation(
            profile_id=profile.profile_id,
            authorization_id=profile.authorization_id,
            track=profile.track,
            url=raw_url,
            host=host,
            port=port,
            context=context,
            reason=f"Host {host}:{port} ({scheme}) is outside domain allowlist",
            now_dt=now_dt,
        )

    def check_redirect_chain(
        self,
        urls: Sequence[str],
        *,
        profile_id: str,
        now: datetime | None = None,
    ) -> list[AllowlistDecision]:
        """校验重定向链路中的每一跳是否均落在主域或允许的 SSO 认证跳转域内。"""
        decisions: list[AllowlistDecision] = []
        for idx, step_url in enumerate(urls):
            ctx: CheckContext = "navigation" if idx == 0 else "auth_redirect"
            decisions.append(
                self.assert_allowed(
                    step_url,
                    profile_id=profile_id,
                    context=ctx,
                    allow_auth_redirect=True,
                    now=now,
                )
            )
        return decisions

    def get_alerts(self) -> list[DomainViolationAlert]:
        with self._lock:
            return list(self._alerts)

    def clear_alerts(self) -> None:
        with self._lock:
            self._alerts.clear()


class FreeBrowseGuard(DomainAllowlistGuard):
    """W24 · 自由访问快照门禁（保留协议/畸形 URL、非规范 IPv4 绕过与云元数据/链路本地 SSRF 兜底）。

    已知限制：assert_allowed 为同步接口，本门禁仅校验 URL 字面量与主机字面量，
    无法在请求前对外部域名执行 DNS 解析重绑定复检；需拦截私网/回环时可显式设置
    FREE_BROWSE_ALLOW_PRIVATE_IP=0。
    """

    def __init__(self, *, allow_private_ip: bool = True) -> None:
        free_profile = AllowlistProfile(
            profile_id=FREE_BROWSE_PROFILE_ID,
            name="自由访问任意网址（免配规则）",
            track="customer_prod",
            enabled=True,
            authorization_id="FREE_BROWSE",
            valid_until=datetime.max.replace(tzinfo=timezone.utc),
            allowed_hosts=(),
            path_prefixes=("/",),
        )
        super().__init__(profiles=(free_profile,))
        self.allow_private_ip = bool(allow_private_ip)

    def assert_allowed(
        self,
        url: str,
        *,
        profile_id: str,
        context: CheckContext = "navigation",
        allow_auth_redirect: bool = True,
        now: datetime | None = None,
    ) -> AllowlistDecision:
        _ = allow_auth_redirect
        now_dt = _ensure_aware_dt(now) if now is not None else datetime.now(timezone.utc)
        profile = self.get_profile(profile_id)
        raw_url = str(url or "")

        if not raw_url or any(ch.isspace() or ord(ch) < 32 for ch in raw_url) or "\\" in raw_url:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Malformed URL containing whitespace, control chars, or backslash",
                now_dt=now_dt,
            )

        try:
            parsed = urlsplit(raw_url)
        except ValueError:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Malformed URL (invalid IPv6 or authority syntax)",
                now_dt=now_dt,
            ) from None
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason=f"Forbidden URL scheme {scheme!r}; only http/https allowed",
                now_dt=now_dt,
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Userinfo (@) in URL authority is forbidden",
                now_dt=now_dt,
            )

        try:
            explicit_port = parsed.port
        except ValueError:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Invalid port in URL",
                now_dt=now_dt,
            ) from None

        try:
            parsed_hostname = parsed.hostname
        except ValueError:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=None,
                context=context,
                reason="Malformed URL (invalid IPv6 or authority syntax)",
                now_dt=now_dt,
            ) from None

        raw_host = (parsed_hostname or "").strip().lower()
        port = explicit_port if explicit_port is not None else _DEFAULT_PORTS[scheme]
        if not raw_host or raw_host.startswith(".") or ".." in raw_host:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=port,
                context=context,
                reason="Malformed or missing target host in URL",
                now_dt=now_dt,
            )

        host = raw_host[:-1] if raw_host.endswith(".") else raw_host
        host_no_zone = host.split("%", 1)[0]
        if not host_no_zone:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host="",
                port=port,
                context=context,
                reason="Missing target host in URL",
                now_dt=now_dt,
            )
        if not host_no_zone.isascii():
            try:
                host_no_zone = host_no_zone.encode("idna").decode("ascii").lower().rstrip(".")
            except UnicodeError:
                raise self._record_violation(
                    profile_id=profile.profile_id,
                    authorization_id=profile.authorization_id,
                    track=profile.track,
                    url=raw_url,
                    host=host,
                    port=port,
                    context=context,
                    reason="Malformed IDNA target host in URL",
                    now_dt=now_dt,
                ) from None
            if not host_no_zone or host_no_zone.startswith(".") or ".." in host_no_zone:
                raise self._record_violation(
                    profile_id=profile.profile_id,
                    authorization_id=profile.authorization_id,
                    track=profile.track,
                    url=raw_url,
                    host=host,
                    port=port,
                    context=context,
                    reason="Malformed target host in URL",
                    now_dt=now_dt,
                )

        if host_no_zone in _FREE_BROWSE_METADATA_HOSTS:
            raise self._record_violation(
                profile_id=profile.profile_id,
                authorization_id=profile.authorization_id,
                track=profile.track,
                url=raw_url,
                host=host,
                port=port,
                context=context,
                reason=f"Blocked cloud metadata host {host_no_zone!r} in free-browse mode",
                now_dt=now_dt,
            )

        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            ip_obj = ipaddress.ip_address(host_no_zone)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj) != host_no_zone:
                raise self._record_violation(
                    profile_id=profile.profile_id,
                    authorization_id=profile.authorization_id,
                    track=profile.track,
                    url=raw_url,
                    host=host,
                    port=port,
                    context=context,
                    reason=f"Blocked non-canonical IPv4 host {host!r} in free-browse mode",
                    now_dt=now_dt,
                )
            candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
            if isinstance(ip_obj, ipaddress.IPv6Address):
                if ip_obj.ipv4_mapped is not None:
                    candidates.append(ip_obj.ipv4_mapped)
                if ip_obj.sixtofour is not None:
                    candidates.append(ip_obj.sixtofour)
                if ip_obj.teredo is not None:
                    candidates.append(ip_obj.teredo[1])
                if ip_obj in _FREE_BROWSE_NAT64_WELL_KNOWN:
                    candidates.append(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
            for cand in candidates:
                in_meta_net = any(
                    cand in net
                    for net in _FREE_BROWSE_METADATA_NETS
                    if cand.version == net.version
                )
                if cand.is_link_local or cand.is_unspecified or cand.is_multicast or in_meta_net:
                    raise self._record_violation(
                        profile_id=profile.profile_id,
                        authorization_id=profile.authorization_id,
                        track=profile.track,
                        url=raw_url,
                        host=host,
                        port=port,
                        context=context,
                        reason=f"Blocked link-local or metadata address {host!r} in free-browse mode",
                        now_dt=now_dt,
                    )
                if not self.allow_private_ip:
                    in_priv_net = any(
                        cand in net
                        for net in _FREE_BROWSE_PRIVATE_NETS
                        if cand.version == net.version
                    )
                    if cand.is_loopback or cand.is_private or in_priv_net:
                        raise self._record_violation(
                            profile_id=profile.profile_id,
                            authorization_id=profile.authorization_id,
                            track=profile.track,
                            url=raw_url,
                            host=host,
                            port=port,
                            context=context,
                            reason=f"Private or loopback IP {host!r} blocked when FREE_BROWSE_ALLOW_PRIVATE_IP=False",
                            now_dt=now_dt,
                        )
        else:
            parts = host_no_zone.split(".")
            if any(p == "" for p in parts) or _NON_CANONICAL_IPV4_LAST_LABEL_RE.fullmatch(parts[-1]):
                raise self._record_violation(
                    profile_id=profile.profile_id,
                    authorization_id=profile.authorization_id,
                    track=profile.track,
                    url=raw_url,
                    host=host,
                    port=port,
                    context=context,
                    reason=f"Blocked non-canonical IPv4/numeric host {host!r} in free-browse mode",
                    now_dt=now_dt,
                )
            if not self.allow_private_ip:
                if host_no_zone == "localhost" or host_no_zone.endswith(".localhost"):
                    raise self._record_violation(
                        profile_id=profile.profile_id,
                        authorization_id=profile.authorization_id,
                        track=profile.track,
                        url=raw_url,
                        host=host,
                        port=port,
                        context=context,
                        reason=f"Loopback host {host!r} blocked when FREE_BROWSE_ALLOW_PRIVATE_IP=False",
                        now_dt=now_dt,
                    )

        return AllowlistDecision(
            allowed=True,
            url=raw_url,
            normalized_host=host,
            port=port,
            profile_id=profile.profile_id,
            track=profile.track,
            authorization_id=profile.authorization_id,
            matched_scope="primary",
            reason="Allowed by free-browse mode",
        )
