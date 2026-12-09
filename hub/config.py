"""Hub settings: per-customer profiles, OS paths, keychain secrets, .env fallback.

Where a value comes from, highest first:
  1. environment variables (ES_URL, OCTI_URL, ...; the names the old bridge used still work)
  2. a .env file (PARRY_ENV_FILE, or ./.env), for headless and container runs
  3. the profile in config.json (parry init writes it)
  4. defaults
Secrets (Elastic API key / password, model API key) are read from the OS keychain through
`keyring` when they are not in the environment. They are never written to config.json.

Paths come from platformdirs so Windows, macOS and Linux behave the same way:
  config   <user_config_dir>/parry/config.json
  data     <user_data_dir>/parry/profiles/<profile>/hub.db
  TLS      <user_data_dir>/parry/tls/            (one local CA per laptop)
PARRY_CONFIG_DIR and PARRY_DATA_DIR override both (tests, containers).
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

APP = "parry"
KEYRING_SERVICE = "parry"
SECRET_FIELDS = ("es_api_key", "es_password", "model_api_key")
PROFILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
DEFAULT_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]


class ConfigError(Exception):
    pass


def _list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v).split(",") if x.strip()]


def _bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() not in ("0", "false", "no", "off", "")


@dataclass
class Settings:
    profile: str = "default"
    # ---- Elasticsearch (customer telemetry, read-only key)
    es_url: str = ""
    es_api_key: str = ""
    es_username: str = ""
    es_password: str = ""
    es_ca_cert: str = ""
    es_verify_tls: bool = True
    host_indices: str = "logs-*,winlogbeat-*,filebeat-*,auditbeat-*,packetbeat-*"
    net_indices: str = "logs-*,filebeat-*,packetbeat-*"
    private_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_CIDRS))
    forward_fields: list[str] = field(default_factory=lambda: ["winlog.computer_name", "log.syslog.hostname"])
    ip_fields: list[str] = field(default_factory=lambda: ["source.ip", "destination.ip"])
    page_size: int = 1000
    max_ips: int = 50000
    max_hosts: int = 50000
    es_timeout: float = 120.0
    default_lookback: str = "now-7d"
    extra_source_rules: str = ""
    # ---- OpenCTI (system of record; every call uses the logged-in analyst's token)
    octi_url: str = ""
    octi_ca_cert: str = ""
    octi_verify_tls: bool = True
    octi_timeout: float = 30.0
    # ---- hub server
    host: str = "127.0.0.1"
    port: int = 8443
    tls_cert: str = ""
    tls_key: str = ""
    share_allow_cidrs: list[str] = field(default_factory=list)
    session_idle_minutes: int = 480
    max_assetmap_mb: int = 64
    static_dir: str = ""
    # ---- local model (OpenAI-compatible server on this laptop)
    model_url: str = "http://127.0.0.1:11434/v1"
    model_name: str = ""
    model_api_key: str = ""
    allow_remote_model: bool = False
    model_timeout: float = 180.0
    model_tier: str = ""          # written by `parry doctor`: none | small | standard
    model_test_seconds: float = 0.0
    # ---- paths (filled in by load_settings)
    config_dir: str = ""
    data_dir: str = ""

    # -- derived paths
    @property
    def profile_dir(self) -> Path:
        return Path(self.data_dir) / "profiles" / self.profile

    @property
    def db_path(self) -> Path:
        return self.profile_dir / "hub.db"

    @property
    def tls_dir(self) -> Path:
        return Path(self.data_dir) / "tls"

    @property
    def cert_path(self) -> Path:
        return Path(self.tls_cert) if self.tls_cert else self.tls_dir / "server.crt"

    @property
    def key_path(self) -> Path:
        return Path(self.tls_key) if self.tls_key else self.tls_dir / "server.key"

    @property
    def ca_path(self) -> Path:
        return self.tls_dir / "ca.crt"

    def public(self) -> dict:
        """Settings safe to print: secrets masked."""
        d = asdict(self)
        for k in SECRET_FIELDS:
            if d.get(k):
                d[k] = "********"
        return d


# environment variable -> field. Old bridge names kept.
ENV_MAP: dict[str, str] = {
    "ES_URL": "es_url", "ES_API_KEY": "es_api_key", "ES_USERNAME": "es_username", "ES_PASSWORD": "es_password",
    "ES_CA_CERT": "es_ca_cert", "ES_VERIFY_TLS": "es_verify_tls", "HOST_INDICES": "host_indices",
    "NET_INDICES": "net_indices", "PRIVATE_CIDRS": "private_cidrs", "FORWARD_FIELDS": "forward_fields",
    "IP_FIELDS": "ip_fields", "PAGE_SIZE": "page_size", "MAX_IPS": "max_ips", "MAX_HOSTS": "max_hosts",
    "ES_TIMEOUT": "es_timeout", "DEFAULT_LOOKBACK": "default_lookback", "EXTRA_SOURCE_RULES": "extra_source_rules",
    "OCTI_URL": "octi_url", "OCTI_CA_CERT": "octi_ca_cert", "OCTI_VERIFY_TLS": "octi_verify_tls",
    "OCTI_TIMEOUT": "octi_timeout",
    "PARRY_HOST": "host", "PARRY_PORT": "port", "PARRY_TLS_CERT": "tls_cert", "PARRY_TLS_KEY": "tls_key",
    "SHARE_ALLOW_CIDRS": "share_allow_cidrs", "SESSION_IDLE_MINUTES": "session_idle_minutes",
    "MAX_ASSETMAP_MB": "max_assetmap_mb", "STATIC_DIR": "static_dir",
    "MODEL_URL": "model_url", "MODEL_NAME": "model_name", "MODEL_API_KEY": "model_api_key",
    "ALLOW_REMOTE_MODEL": "allow_remote_model", "MODEL_TIMEOUT": "model_timeout",
}
FIELD_TYPES = {f.name: f.type for f in fields(Settings)}


def _coerce(name: str, value: Any) -> Any:
    t = FIELD_TYPES[name]
    if t in ("bool", bool):
        return _bool(value)
    if t in ("int", int):
        return int(value)
    if t in ("float", float):
        return float(value)
    if t in ("list[str]",):
        return _list(value)
    return "" if value is None else str(value)


def _platform_dirs() -> tuple[Path, Path]:
    import platformdirs
    return (Path(platformdirs.user_config_dir(APP, appauthor=False)),
            Path(platformdirs.user_data_dir(APP, appauthor=False)))


def default_dirs(env: dict | None = None) -> tuple[Path, Path]:
    env = os.environ if env is None else env
    cfg, data = _platform_dirs()
    return Path(env.get("PARRY_CONFIG_DIR") or cfg), Path(env.get("PARRY_DATA_DIR") or data)


def secure_mkdir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(p, stat.S_IRWXU)
        except OSError:
            pass
    return p


def write_private(path: Path, data: bytes | str) -> None:
    """Write a file readable by the current user only."""
    secure_mkdir(path.parent)
    mode = "wb" if isinstance(data, bytes) else "w"
    if os.name == "posix":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, mode) as fh:
            fh.write(data)
        os.chmod(path, 0o600)
    else:
        with open(path, mode) as fh:
            fh.write(data)


# ---------------------------------------------------------------- config file
def config_file(config_dir: Path) -> Path:
    return config_dir / "config.json"


def read_config(config_dir: Path) -> dict:
    f = config_file(config_dir)
    if not f.exists():
        return {"default_profile": "default", "profiles": {}}
    try:
        j = json.loads(f.read_text(encoding="utf-8"))
    except ValueError as e:
        raise ConfigError(f"{f} is not valid JSON: {e}") from e
    j.setdefault("default_profile", "default")
    j.setdefault("profiles", {})
    return j


def write_config(config_dir: Path, cfg: dict) -> None:
    for prof in cfg.get("profiles", {}).values():
        for k in SECRET_FIELDS:
            prof.pop(k, None)  # secrets never land in the file
    write_private(config_file(config_dir), json.dumps(cfg, indent=2, sort_keys=True) + "\n")


def save_profile(config_dir: Path, profile: str, values: dict, make_default: bool = False) -> None:
    check_profile_name(profile)
    cfg = read_config(config_dir)
    prof = cfg["profiles"].setdefault(profile, {})
    for k, v in values.items():
        if k in FIELD_TYPES and k not in SECRET_FIELDS and k not in ("profile", "config_dir", "data_dir"):
            prof[k] = v
    if make_default or len(cfg["profiles"]) == 1:
        cfg["default_profile"] = profile
    write_config(config_dir, cfg)


def check_profile_name(name: str) -> str:
    if not PROFILE_RE.match(name or ""):
        raise ConfigError(f"Bad profile name {name!r}: use lower-case letters, digits, - and _ (max 40).")
    return name


# ---------------------------------------------------------------- keychain
def keyring_get(profile: str, name: str) -> str:
    try:
        import keyring
        v = keyring.get_password(KEYRING_SERVICE, f"{profile}:{name}")
        return v or ""
    except Exception:  # no backend (headless Linux), locked keychain...
        return ""


def keyring_set(profile: str, name: str, value: str) -> bool:
    try:
        import keyring
        if value:
            keyring.set_password(KEYRING_SERVICE, f"{profile}:{name}", value)
        else:
            try:
                keyring.delete_password(KEYRING_SERVICE, f"{profile}:{name}")
            except Exception:
                pass
        return True
    except Exception:
        return False


def keyring_usable() -> tuple[bool, str]:
    try:
        import keyring
        kr = keyring.get_keyring()
        name = type(kr).__module__ + "." + type(kr).__name__
        if "fail" in name.lower() or "null" in name.lower():
            return False, name
        return True, name
    except Exception as e:  # pragma: no cover - import problems
        return False, f"{type(e).__name__}: {e}"


# ---------------------------------------------------------------- loading
def load_dotenv_file(env: dict, path: str | os.PathLike | None = None) -> dict:
    """Values from a .env file, overridden by the real environment."""
    from dotenv import dotenv_values
    p = Path(path or env.get("PARRY_ENV_FILE") or ".env")
    if not p.is_file():
        return dict(env)
    vals = {k: v for k, v in dotenv_values(p).items() if v is not None}
    return {**vals, **env}


def load_settings(profile: str | None = None, env: dict | None = None, *, use_keyring: bool = True,
                  dotenv: bool = True, overrides: dict | None = None) -> Settings:
    env = dict(os.environ if env is None else env)
    if dotenv:
        env = load_dotenv_file(env)
    cfg_dir, data_dir = default_dirs(env)
    cfg = read_config(cfg_dir)
    prof = profile or env.get("PARRY_PROFILE") or cfg.get("default_profile") or "default"
    check_profile_name(prof)
    s = Settings(profile=prof, config_dir=str(cfg_dir), data_dir=str(data_dir))
    for k, v in (cfg["profiles"].get(prof) or {}).items():
        if k in FIELD_TYPES and k not in SECRET_FIELDS and k not in ("profile", "config_dir", "data_dir"):
            setattr(s, k, _coerce(k, v))
    for ev, k in ENV_MAP.items():
        if ev in env and str(env[ev]).strip() != "":
            setattr(s, k, _coerce(k, env[ev]))
    if use_keyring:
        for k in SECRET_FIELDS:
            if not getattr(s, k):
                setattr(s, k, keyring_get(prof, k))
    for k, v in (overrides or {}).items():
        if v is not None:
            setattr(s, k, _coerce(k, v))
    if s.extra_source_rules and not os.environ.get("EXTRA_SOURCE_RULES"):
        os.environ["EXTRA_SOURCE_RULES"] = s.extra_source_rules  # read by source_map at import
    return s


def es_settings(s: Settings):
    """The discovery module's own settings object."""
    from .discovery import Settings as ESSettings
    verify: bool | str = s.es_verify_tls
    if s.es_ca_cert:
        verify = s.es_ca_cert
    return ESSettings(es_url=s.es_url, api_key=s.es_api_key, username=s.es_username, password=s.es_password,
                      verify=verify, host_indices=s.host_indices, net_indices=s.net_indices,
                      forward_fields=s.forward_fields, ip_fields=s.ip_fields, page_size=s.page_size,
                      max_ips=s.max_ips, max_hosts=s.max_hosts, timeout=s.es_timeout)


def octi_verify(s: Settings) -> bool | str:
    return s.octi_ca_cert if s.octi_ca_cert else s.octi_verify_tls


def is_windows() -> bool:
    return sys.platform.startswith("win")
