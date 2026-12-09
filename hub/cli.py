"""`parry`: install-once, run-anywhere entry point for the hub.

    parry init                  config + data folders, local CA and server certificate, Elastic / OpenCTI URLs,
                                secrets into the OS keychain
    parry serve                 https://127.0.0.1:8443, visible to this laptop only
    parry serve --share         binds the LAN address, prints URL + certificate fingerprint for teammates;
                                turns sharing off by itself when the network changes
    parry doctor                Elastic / OpenCTI reachability and TLS, disk encryption, model server and tier
    parry purge-case <id>       delete a case's snapshots, manual nodes, layouts, aliases and cache
    parry labels                pre-create the convention labels in OpenCTI (needs a token that may create labels)
    parry audit [--case <id>]   print the hub's audit log

Every command takes --profile <customer> (default: the profile parry init created first).
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import ipaddress
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import (ConfigError, Settings, check_profile_name, keyring_set, keyring_usable, load_settings, read_config,
                     save_profile, secure_mkdir)


def _p(*a, **k):
    print(*a, **k, flush=True)


def _ask(prompt: str, default: str = "", secret: bool = False) -> str:
    shown = " [stored]" if (secret and default) else (f" [{default}]" if default else "")
    try:
        v = getpass.getpass(f"{prompt}{shown}: ") if secret else input(f"{prompt}{shown}: ")
    except EOFError:
        v = ""
    return v.strip() or default


# ------------------------------------------------------------------------------------------- init
def cmd_init(a) -> int:
    from .tls import ensure_ca, ensure_server_cert, fingerprint
    s = load_settings(a.profile)
    cfg_dir, data_dir = Path(s.config_dir), Path(s.data_dir)
    secure_mkdir(cfg_dir)
    secure_mkdir(data_dir)
    secure_mkdir(data_dir / "profiles")
    secure_mkdir(s.profile_dir)
    if a.force_tls:
        from .tls import issue_server_cert
        ensure_ca(s.tls_dir, force=True)
        issue_server_cert(s.tls_dir, s.cert_path, s.key_path)
        issued = True
    else:
        ensure_ca(s.tls_dir)
        issued = ensure_server_cert(s.tls_dir, s.cert_path, s.key_path)
    _p(f"Profile:      {s.profile}")
    _p(f"Config:       {cfg_dir / 'config.json'}")
    _p(f"Data:         {s.profile_dir}")
    _p(f"Local CA:     {s.ca_path}")
    _p(f"Server cert:  {s.cert_path} ({'issued' if issued else 'kept'}), SHA-256 {fingerprint(s.cert_path)}")
    vals: dict = {}
    secrets_: dict = {}
    interactive = not a.non_interactive and sys.stdin.isatty()
    fields = [("es_url", "Elasticsearch URL (https://host:9200)", a.es_url), ("es_ca_cert", "Elasticsearch CA file (blank = system CAs)", a.es_ca_cert),
              ("host_indices", "Host index patterns", a.host_indices), ("net_indices", "Network index patterns", a.net_indices),
              ("octi_url", "OpenCTI URL (https://opencti.example)", a.octi_url), ("octi_ca_cert", "OpenCTI CA file (blank = system CAs)", a.octi_ca_cert),
              ("model_url", "Local model server (OpenAI-compatible, loopback)", a.model_url)]
    for key, prompt, flag in fields:
        cur = getattr(s, key)
        v = flag if flag is not None else (_ask(prompt, cur) if interactive else cur)
        if v != cur or key in ("es_url", "octi_url"):
            vals[key] = v
    if a.es_api_key is not None:
        secrets_["es_api_key"] = a.es_api_key
    elif interactive:
        k = _ask("Elasticsearch read-only API key (encoded)", s.es_api_key, secret=True)
        if k != s.es_api_key:
            secrets_["es_api_key"] = k
    save_profile(cfg_dir, s.profile, vals, make_default=a.make_default)
    kr_ok, backend = keyring_usable()
    for k, v in secrets_.items():
        if kr_ok and keyring_set(s.profile, k, v):
            _p(f"Stored {k} in the OS keychain ({backend}).")
        else:
            _p(f"No usable OS keychain ({backend}): put {k.upper()} in a .env file next to where you run parry, or in the environment.")
    _p("\nNext: `parry doctor` to check Elastic, OpenCTI, disk encryption and the model; then `parry serve`.")
    return 0


# ------------------------------------------------------------------------------------------- serve
def _bind_problem(s: Settings, a) -> str | None:
    if a.insecure_http and not (a.container or a.share):
        return None
    if not (s.cert_path.exists() and s.key_path.exists()):
        return "No TLS certificate: run `parry init` first (the hub refuses to serve without TLS)."
    return None


async def _serve(s: Settings, a) -> int:
    import uvicorn

    from . import netwatch
    from .main import create_app
    from .security import parse_cidrs
    from .tls import ensure_server_cert, fingerprint

    if a.share and a.insecure_http:
        _p("Refusing to share without TLS.")
        return 2
    if a.share and not s.octi_url:
        _p("Refusing to share without login: set the OpenCTI URL (`parry init`); analysts log in with their OpenCTI token.")
        return 2
    prob = _bind_problem(s, a)
    if prob:
        _p(prob)
        return 2
    if not s.octi_url:
        _p("Warning: no OpenCTI URL configured, so nobody can log in. Run `parry init`.")
    app = create_app(s)
    hub = app.state.hub
    app.state.external_lifecycle = True
    port = a.port or s.port
    share_ip = None
    if a.share:
        share_ip = netwatch.lan_ip(None)
        if not share_ip:
            _p("No LAN address found: connect to the team network first.")
            return 2
        ensure_server_cert(s.tls_dir, s.cert_path, s.key_path, need_ips=[share_ip])
        allow = a.allow or s.share_allow_cidrs or [netwatch.default_team_subnet(share_ip)]
        try:
            hub.allowed_nets = parse_cidrs(allow)
        except ValueError as e:
            _p(f"Bad --allow value: {e}")
            return 2
        host = share_ip
    elif a.container:
        host = "0.0.0.0"  # inside a container; exposure is decided by the port mapping
    else:
        host = "127.0.0.1"
    scheme = "http" if (a.insecure_http and not a.share) else "https"

    def config(h: str) -> uvicorn.Config:
        kw = dict(host=h, port=port, log_level=a.log_level, server_header=False, date_header=False,
                  timeout_graceful_shutdown=3, proxy_headers=False, lifespan="on")
        if scheme == "https":
            kw.update(ssl_certfile=str(s.cert_path), ssl_keyfile=str(s.key_path))
        return uvicorn.Config(app, **kw)

    _p(f"PARRY hub {__version__} · profile {s.profile}")
    if a.share:
        _p(f"Sharing on   https://{share_ip}:{port}/      (map: https://{share_ip}:{port}/map)")
        _p(f"Allowed from {', '.join(str(n) for n in hub.allowed_nets)} and this laptop")
        _p(f"Certificate  SHA-256 {fingerprint(s.cert_path)}")
        _p("Teammates: check that fingerprint in the browser's certificate viewer (or import "
           f"{s.ca_path} once), then log in with their own OpenCTI token.")
    else:
        _p(f"Serving on   {scheme}://{host}:{port}/   (map: {scheme}://{host}:{port}/map)")
    server = uvicorn.Server(config(host))
    changed = {"v": False}
    watcher = None
    if share_ip:
        async def on_change(old, new):
            changed["v"] = True
            _p(f"\nNetwork changed ({old} -> {new or 'none'}): sharing is now OFF. Serving on https://127.0.0.1:{port}/ only.")
            server.should_exit = True
        watcher = asyncio.create_task(netwatch.watch(share_ip, on_change, interval=a.watch_interval))
    try:
        await server.serve()
        if changed["v"]:
            hub.allowed_nets = []
            server = uvicorn.Server(config("127.0.0.1"))
            await server.serve()
    finally:
        if watcher:
            watcher.cancel()
        await hub.close()
    return 0


def cmd_serve(a) -> int:
    s = load_settings(a.profile)
    try:
        return asyncio.run(_serve(s, a))
    except KeyboardInterrupt:
        return 0


# ------------------------------------------------------------------------------------------- doctor
def cmd_doctor(a) -> int:
    from .doctor import FAIL, render, run
    s = load_settings(a.profile)
    token = a.octi_token or os.environ.get("OCTI_TOKEN") or None
    checks = asyncio.run(run(s, token, model_test=not a.no_model_test, save=not a.no_save))
    _p(f"parry doctor · profile {s.profile}\n")
    _p(render(checks))
    return 1 if any(c.status == FAIL for c in checks) else 0


# ------------------------------------------------------------------------------------------- purge / audit / labels
def cmd_purge(a) -> int:
    from .store import Store
    s = load_settings(a.profile)
    st = Store(s.db_path)
    n = st.purge_case(a.case_id)
    st.audit(f"cli:{getpass.getuser()}", "case.purge", a.case_id, n)
    st.close()
    _p(f"Purged {a.case_id}: " + ", ".join(f"{v} {k}" for k, v in n.items()) + ". Binding and audit log kept.")
    return 0


def cmd_audit(a) -> int:
    from .store import Store
    s = load_settings(a.profile)
    st = Store(s.db_path)
    rows = st.audit_rows(a.case, a.limit)
    st.close()
    if a.json:
        _p(json.dumps(rows, indent=1))
        return 0
    for r in reversed(rows):
        _p(f"{r['ts']}  {r['user']:<40.40}  {r['action']:<18} {r['target'] or '-':<40.40} {json.dumps(r['detail'])[:160]}")
    return 0


def attack_ids(static_matrix: Path) -> list[str]:
    html = static_matrix.read_text(encoding="utf-8")
    i = html.index('<script id="data" type="application/json">')
    j = html.index("</script>", i)
    data = json.loads(html[html.index(">", i) + 1:j])
    return sorted(data["techs"])


def cmd_labels(a) -> int:
    from .main import find_static
    from .octi import IR_STATUSES, MissingLabels, OctiClient, OctiError
    s = load_settings(a.profile)
    token = a.octi_token or os.environ.get("OCTI_TOKEN")
    if not s.octi_url or not token:
        _p("Needs the OpenCTI URL (parry init) and a token allowed to create labels (--octi-token or OCTI_TOKEN).")
        return 2
    want = ["attack-chain", "model-assisted"] + [f"ir:{x}" for x in IR_STATUSES] + [f"seq:{i:02d}" for i in range(2, a.seq + 1)]
    want += [f"cust:{c.strip().lower()}" for c in a.customer or [] if c.strip()]
    want += [f"chain:{c.strip().lower().replace(' ', '-')}" for c in a.chain or [] if c.strip()]
    if a.ttp == "all":
        m = find_static(s).get("matrix")
        if not m:
            _p("PARRYMATRIX.html not found, cannot list ATT&CK techniques.")
            return 2
        want += [f"ttp:{t.lower()}" for t in attack_ids(m)]
    elif a.ttp:
        want += [f"ttp:{t.strip().lower()}" for t in a.ttp.split(",") if t.strip()]

    async def go():
        from .config import octi_verify
        oc = OctiClient(s.octi_url, octi_verify(s))
        try:
            have = await oc.labels_by_value(token, want)
            missing = [w for w in want if w not in have]
            _p(f"{len(have)} of {len(want)} labels exist; creating {len(missing)}.")
            for i in range(0, len(missing), 50):
                await oc.ensure_labels(token, missing[i:i + 50])
            _p("Done.")
            return 0
        except MissingLabels as e:
            _p(e.message)
            return 1
        except OctiError as e:
            _p(f"OpenCTI: {e.message}")
            return 1
        finally:
            await oc.close()
    return asyncio.run(go())


def cmd_profiles(a) -> int:
    s = load_settings(a.profile)
    cfg = read_config(Path(s.config_dir))
    for name, p in sorted(cfg["profiles"].items()):
        mark = "*" if name == cfg.get("default_profile") else " "
        _p(f"{mark} {name:<20} es={p.get('es_url', '-')}  octi={p.get('octi_url', '-')}")
    if not cfg["profiles"]:
        _p("No profiles yet: run `parry init --profile <customer>`.")
    return 0


# ------------------------------------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="parry", description="PARRY hub: PARRYMATRIX + map + OpenCTI on one laptop.")
    ap.add_argument("--profile", help="customer profile (keeps each engagement's Elastic settings apart)")
    ap.add_argument("--version", action="version", version=f"parry {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="create config, data folders, local CA + certificate; store secrets")
    p.add_argument("--non-interactive", action="store_true", help="take values from flags / environment only")
    p.add_argument("--es-url"), p.add_argument("--es-api-key"), p.add_argument("--es-ca-cert")
    p.add_argument("--host-indices"), p.add_argument("--net-indices")
    p.add_argument("--octi-url"), p.add_argument("--octi-ca-cert"), p.add_argument("--model-url")
    p.add_argument("--force-tls", action="store_true", help="re-create the local CA and server certificate")
    p.add_argument("--make-default", action="store_true", help="make this the default profile")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("serve", help="run the hub (localhost; --share for the team)")
    p.add_argument("--share", action="store_true", help="bind the LAN address for teammates (TLS + login, team subnet only)")
    p.add_argument("--allow", action="append", help="CIDR allowed to connect in share mode (default: your /24); repeatable")
    p.add_argument("--port", type=int)
    p.add_argument("--container", action="store_true", help="bind 0.0.0.0 inside a container (exposure set by the port mapping)")
    p.add_argument("--insecure-http", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--watch-interval", type=float, default=10.0, help=argparse.SUPPRESS)
    p.add_argument("--log-level", default="info", choices=["critical", "error", "warning", "info", "debug"])
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("doctor", help="check Elastic, OpenCTI, TLS, disk encryption, model server and tier")
    p.add_argument("--octi-token", help="also check this OpenCTI account's version and rights (or OCTI_TOKEN)")
    p.add_argument("--no-model-test", action="store_true", help="skip timing a model summary")
    p.add_argument("--no-save", action="store_true", help="don't record the model tier in the profile")
    p.set_defaults(fn=cmd_doctor)

    p = sub.add_parser("purge-case", help="delete a case's snapshots, manual nodes, layouts, aliases and cache")
    p.add_argument("case_id")
    p.set_defaults(fn=cmd_purge)

    p = sub.add_parser("labels", help="pre-create the OpenCTI labels the conventions use")
    p.add_argument("--octi-token")
    p.add_argument("--customer", action="append", help="also create cust:<slug>; repeatable")
    p.add_argument("--chain", action="append", help="also create chain:<name>; repeatable")
    p.add_argument("--ttp", help="'all' for every ATT&CK technique, or T1021.002,T1059.001")
    p.add_argument("--seq", type=int, default=20, help="create seq:02..seq:NN (default 20)")
    p.set_defaults(fn=cmd_labels)

    p = sub.add_parser("audit", help="print the audit log")
    p.add_argument("--case")
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_audit)

    p = sub.add_parser("profiles", help="list profiles")
    p.set_defaults(fn=cmd_profiles)
    return ap


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):    # a Windows console or redirect in a legacy code page: degrade, don't crash
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    try:
        if a.profile:
            check_profile_name(a.profile)
        return a.fn(a) or 0
    except ConfigError as e:
        _p(f"Config problem: {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
