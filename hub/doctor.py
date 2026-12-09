"""`parry doctor`: is this laptop ready for an engagement?

Checks reachability and TLS to Elastic and OpenCTI (VPN up?), full-disk encryption (BitLocker, FileVault,
LUKS), the OS keychain, the hub certificate, and the local model server, then times one model summary and
records the laptop's model tier in the profile (none / small / standard).
With an OpenCTI token (OCTI_TOKEN or --octi-token) it also records what Milestone 0 needs: the OpenCTI
version and whether this account can edit cases, delete relationships and create labels.
"""
from __future__ import annotations

import asyncio
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .config import Settings, keyring_usable, octi_verify, save_profile
from .llm import ModelClient, pick_tier, tier_test

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"


@dataclass
class Check:
    name: str
    status: str
    detail: str


def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


# ------------------------------------------------------------------------------------- disk encryption
def disk_encryption(path: Path) -> Check:
    name = "Disk encryption"
    sysname = platform.system()
    if sysname == "Darwin":
        rc, out = _run(["fdesetup", "status"])
        if "FileVault is On" in out:
            return Check(name, OK, "FileVault is on.")
        if "FileVault is Off" in out:
            return Check(name, FAIL, "FileVault is off. Turn it on before customer data lands on this laptop.")
        return Check(name, WARN, f"Could not read FileVault status ({out.strip()[:120] or rc}).")
    if sysname == "Windows":
        drive = (os.path.splitdrive(str(path.resolve()))[0] or "C:") + "\\"
        ps = ("$v=(New-Object -ComObject Shell.Application).NameSpace('%s').Self.ExtendedProperty('System.Volume.BitLockerProtection');"
              "Write-Output $v") % drive
        rc, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps])
        v = out.strip()
        if v in ("1", "3", "5"):
            return Check(name, OK, f"BitLocker protects {drive}.")
        if v == "2":
            return Check(name, FAIL, f"BitLocker is off on {drive}. Turn it on before customer data lands on this laptop.")
        rc, out = _run(["manage-bde", "-status", drive.rstrip("\\")])
        if re.search(r"Protection Status:\s+Protection On", out):
            return Check(name, OK, f"BitLocker protects {drive}.")
        return Check(name, WARN, f"Could not read BitLocker status for {drive} (try an elevated prompt).")
    if sysname == "Linux":
        rc, src = _run(["findmnt", "-no", "SOURCE", "--target", str(path)])
        src = src.strip().splitlines()[0] if src.strip() else ""
        if not src:
            return Check(name, WARN, "Could not find the device under the data folder (findmnt missing?).")
        rc, out = _run(["lsblk", "-s", "-J", "-o", "NAME,TYPE", src])
        try:
            tree = json.loads(out)
        except ValueError:
            tree = {}

        def has_crypt(nodes):
            for n in nodes or []:
                if n.get("type") == "crypt" or has_crypt(n.get("children")):
                    return True
            return False
        if has_crypt(tree.get("blockdevices")):
            return Check(name, OK, f"{src} sits on a LUKS (dm-crypt) device.")
        if src.startswith(("overlay", "tmpfs")) or "docker" in src:
            return Check(name, WARN, f"Data folder is on {src} (container or tmpfs): check the host's disk encryption.")
        return Check(name, FAIL, f"{src} is not on an encrypted device. Use LUKS before customer data lands on this laptop.")
    return Check(name, WARN, f"Don't know how to check disk encryption on {sysname}.")


# ------------------------------------------------------------------------------------- hardware
def ram_gb() -> float:
    try:
        if sys.platform.startswith("linux"):
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / 1024 / 1024
        if sys.platform == "darwin":
            rc, out = _run(["sysctl", "-n", "hw.memsize"])
            return int(out.strip()) / 1024 ** 3
        if sys.platform.startswith("win"):
            import ctypes

            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong), ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong), ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong), ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong), ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MS()
            m.dwLength = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))  # type: ignore[attr-defined]
            return m.ullTotalPhys / 1024 ** 3
    except Exception:
        pass
    return 0.0


def vram_gb(ram: float) -> tuple[float, str]:
    if shutil.which("nvidia-smi"):
        rc, out = _run(["nvidia-smi", "--query-gpu=memory.total,name", "--format=csv,noheader,nounits"])
        best = 0.0
        name = ""
        for line in out.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            try:
                mb = float(parts[0])
            except (ValueError, IndexError):
                continue
            if mb / 1024 > best:
                best, name = mb / 1024, parts[1] if len(parts) > 1 else "NVIDIA GPU"
        if best:
            return best, name
    if sys.platform == "darwin" and platform.machine() == "arm64":
        return ram * 0.66, "Apple silicon (unified memory)"
    return 0.0, ""


# ------------------------------------------------------------------------------------- remote services
async def check_elastic(s: Settings) -> list[Check]:
    if not s.es_url:
        return [Check("Elastic", WARN, "ES_URL not set (asset discovery off).")]
    verify: bool | str = s.es_ca_cert or s.es_verify_tls
    out = []
    if s.es_url.startswith("https") and verify is False:
        out.append(Check("Elastic TLS", FAIL, "ES_VERIFY_TLS is off: anyone in the path can read the traffic. Use the CA."))
    headers = {}
    auth = None
    if s.es_api_key:
        headers["Authorization"] = f"ApiKey {s.es_api_key}"
    elif s.es_username:
        auth = (s.es_username, s.es_password)
    try:
        async with httpx.AsyncClient(verify=verify, timeout=10, headers=headers, auth=auth) as c:
            r = await c.get(s.es_url.rstrip("/") + "/_security/_authenticate")
        if r.status_code == 200:
            who = r.json().get("username") or r.json().get("api_key", {}).get("name") or "?"
            out.append(Check("Elastic", OK, f"Reached {s.es_url} with TLS verified; authenticated as {who}."))
        elif r.status_code in (401, 403):
            out.append(Check("Elastic", FAIL, f"Reached {s.es_url} but the key was refused (HTTP {r.status_code})."))
        else:
            out.append(Check("Elastic", WARN, f"Reached {s.es_url}: HTTP {r.status_code}. Is this the Elasticsearch port (9200)?"))
    except (httpx.ConnectError, httpx.ConnectTimeout) as e:
        out.append(Check("Elastic", FAIL, f"Cannot reach {s.es_url} ({type(e).__name__}). VPN up?"))
    except (ssl.SSLError, httpx.HTTPError) as e:
        out.append(Check("Elastic", FAIL, f"TLS or HTTP problem with {s.es_url}: {e}"[:300]))
    return out


async def check_octi(s: Settings, token: str | None, transport=None) -> list[Check]:
    if not s.octi_url:
        return [Check("OpenCTI", FAIL, "OCTI_URL not set: login and every OpenCTI feature need it. Run parry init.")]
    out = []
    verify = octi_verify(s)
    if s.octi_url.startswith("https") and verify is False:
        out.append(Check("OpenCTI TLS", FAIL, "OCTI_VERIFY_TLS is off. Use the CA instead (OCTI_CA_CERT)."))
    if s.octi_url.startswith("http://") and urlsplit(s.octi_url).hostname not in ("127.0.0.1", "localhost", "::1"):
        out.append(Check("OpenCTI TLS", FAIL, "OpenCTI URL is plain http: analyst tokens would cross the network unencrypted."))
    try:
        async with httpx.AsyncClient(verify=verify, timeout=10, transport=transport) as c:
            r = await c.post(s.octi_url.rstrip("/") + "/graphql", json={"query": "{ __typename }"})
        out.append(Check("OpenCTI", OK if r.status_code < 500 else WARN, f"Reached {s.octi_url} (HTTP {r.status_code})."))
    except (httpx.ConnectError, httpx.ConnectTimeout) as e:
        out.append(Check("OpenCTI", FAIL, f"Cannot reach {s.octi_url} ({type(e).__name__}). VPN up?"))
        return out
    except (ssl.SSLError, httpx.HTTPError) as e:
        out.append(Check("OpenCTI", FAIL, f"TLS or HTTP problem with {s.octi_url}: {e}"[:300]))
        return out
    if token:
        from .octi import OctiClient, OctiError
        oc = OctiClient(s.octi_url, verify, transport=transport)
        try:
            me = await oc.me(token)
            caps = {c["name"] for c in me.get("capabilities") or []}

            def has(c):
                return "BYPASS" in caps or c in caps or any(x.startswith(c + "_") for x in caps)
            try:
                ver = (await oc.about(token)).get("version", "?")
            except OctiError:
                ver = "? (about query refused)"
            out.append(Check("OpenCTI version", INFO, f"{ver} (the hub's queries are tested against 6.9.29 and 7.261127.0)."))
            out.append(Check("OpenCTI account", OK if has("KNOWLEDGE_KNUPDATE") else WARN,
                             f"{me.get('name')}: " + ", ".join(f"{k} {'yes' if has(v) else 'NO'}" for k, v in
                                                               [("edit cases", "KNOWLEDGE_KNUPDATE"),
                                                                ("delete chain steps", "KNOWLEDGE_KNUPDATE_KNDELETE"),
                                                                ("create labels", "SETTINGS_SETLABELS")])
                             + ("" if has("SETTINGS_SETLABELS") else ". Without 'create labels' every label must exist first: run `parry labels`.")))
        except OctiError as e:
            out.append(Check("OpenCTI account", FAIL, e.message))
        finally:
            await oc.close()
    return out


async def check_model(s: Settings, run_test: bool, save: bool, transport=None) -> list[Check]:
    mc = ModelClient(s.model_url, s.model_name, s.model_api_key, s.allow_remote_model, s.model_timeout, "", transport=transport)
    out: list[Check] = []
    ram = ram_gb()
    vram, gpu = vram_gb(ram)
    out.append(Check("Hardware", INFO, f"{ram:.0f} GB RAM" + (f"; {gpu} with {vram:.0f} GB" if gpu else "; no usable GPU found")))
    try:
        p = mc.problem()
        if p:
            out.append(Check("Model server", FAIL if "not this laptop" in p else WARN, p))
            tier = "none"
        else:
            st = await mc.status(max_age=0)
            if not st["available"]:
                out.append(Check("Model server", WARN, st["reason"] + " Model features stay hidden; everything else works. "
                                 "Install Ollama (ollama.com) and `ollama pull llama3.1:8b` to enable them."))
                tier = "none"
            else:
                out.append(Check("Model server", OK, f"{st['model']} at {s.model_url} (loopback)."))
                if run_test:
                    try:
                        t = await tier_test(mc)
                        tier = pick_tier(ram, vram, t["seconds"])
                        out.append(Check("Model test", OK if tier != "none" else WARN,
                                         f"One summary took {t['seconds']} s ({t['cited']}/{t['sentences']} sentences cited)."))
                    except Exception as e:
                        tier = "none"
                        out.append(Check("Model test", WARN, f"Test prompt failed or timed out: {type(e).__name__}."))
                else:
                    tier = pick_tier(ram, vram, 60.0)
        out.append(Check("Model tier", INFO, {"none": "None: model features hidden.",
                                              "small": "Small: 7–8B model, 4-bit; summaries take tens of seconds.",
                                              "standard": "Standard: 14B-class model; faster, better summaries."}[tier]))
        if save:
            save_profile(Path(s.config_dir), s.profile, {"model_tier": tier})
    finally:
        await mc.close()
    return out


def check_local(s: Settings) -> list[Check]:
    out = []
    ok, backend = keyring_usable()
    out.append(Check("OS keychain", OK if ok else WARN, backend if ok else f"No usable keychain ({backend}): secrets must come from .env."))
    cert = s.cert_path
    if cert.exists():
        from .tls import cert_expires, fingerprint
        exp = cert_expires(cert)
        out.append(Check("Hub certificate", OK, f"{cert} (expires {exp:%Y-%m-%d}); SHA-256 {fingerprint(cert)[:23]}…"))
    else:
        out.append(Check("Hub certificate", FAIL, "No server certificate yet: run `parry init`."))
    data = Path(s.data_dir)
    if os.name == "posix" and data.exists() and (data.stat().st_mode & 0o077):
        out.append(Check("Data folder", WARN, f"{data} is readable by other users (chmod 700)."))
    else:
        out.append(Check("Data folder", OK, str(data)))
    return out


async def run(s: Settings, octi_token: str | None = None, model_test: bool = True, save: bool = True) -> list[Check]:
    checks = check_local(s)
    data = Path(s.data_dir)
    checks.append(disk_encryption(data if data.exists() else Path.home()))
    el, oc, mo = await asyncio.gather(check_elastic(s), check_octi(s, octi_token), check_model(s, model_test, save))
    return checks + el + oc + mo


def render(checks: list[Check]) -> str:
    mark = {OK: "[ ok ]", WARN: "[warn]", FAIL: "[FAIL]", INFO: "[info]"}
    w = max(len(c.name) for c in checks)
    return "\n".join(f"{mark[c.status]} {c.name.ljust(w)}  {c.detail}" for c in checks)
