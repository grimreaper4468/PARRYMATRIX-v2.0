"""The OpenCTI test seed: two customers built to collide.

One description, two backends:
  * tests/mock_octi.py loads it into the in-memory mock (the everyday test suite, no OpenCTI needed);
  * tests/seed_octi.py writes the same objects to a real OpenCTI *test* instance with pycti.

Host names follow the Elastic lab in tests/seed.py, so one asset map resolves against both.

Collisions on purpose:
  * both customers have a System anchored on the node id host:dc01 ("dc01 (acme)" / "dc01 (globex)");
  * both relate to the *same* Hostname dc01.corp.local and IPv4 10.10.2.10 and 10.0.0.5 observables
    (OpenCTI gives observables deterministic ids, so these are single shared objects);
  * Globex's case wrongly contains Acme's dc01 System (an analyst mistake the hub must not leak through);
  * a Globex note mentions "dc01" in text only, inside the Globex case.
Also: an XSS payload in a note, a TLP:RED note only alice may see, a note that breaks the
mention-a-host-attach-its-System rule (unlinked mentions), an unlabelled grouping, a shared-IP sighting.
"""
from __future__ import annotations

ACME_CASE = "ACME IR-2026-114 ransomware precursor"
GLOBEX_CASE = "GLOBEX IR-2026-087 business email compromise"

# token, display name, capabilities, markings. Mock only: on a real instance create these accounts by hand.
USERS = {
    "alice": ("a11ce000-0000-4000-8000-000000000001", "Alice Analyst",
              ["KNOWLEDGE", "KNOWLEDGE_KNUPDATE", "KNOWLEDGE_KNUPDATE_KNDELETE", "SETTINGS_SETLABELS"],
              ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED"]),
    "bob": ("b0b00000-0000-4000-8000-000000000002", "Bob Responder",
            ["KNOWLEDGE", "KNOWLEDGE_KNUPDATE"], ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"]),
    "carol": ("ca401000-0000-4000-8000-000000000003", "Carol (Globex team)",
              ["KNOWLEDGE", "KNOWLEDGE_KNUPDATE"], ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"]),
    "reader": ("4ead0000-0000-4000-8000-000000000004", "Read-only Reviewer",
               ["KNOWLEDGE"], ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"]),
}
TOKENS = {k: v[0] for k, v in USERS.items()}

# Labels that exist before the test. Others (ir:suspicious, chain:ransomware-deploy, ttp:t1059.001, seq:02,
# model-assisted ...) do not, so the create-or-refuse path is exercised (alice may create labels, bob may not).
LABELS = ["cust:acme", "cust:globex", "attack-chain", "chain:initial-access", "chain:bec",
          "ttp:t1021.002", "ttp:t1566.001", "ir:compromised"]

XSS_NOTE = ("Hostname field contained <img src=x onerror=\"alert('xss-note')\"> and "
            "<script>alert('xss-script')</script> — see [click](javascript:alert('xss-link')) on dc01.")


def seed(b) -> dict:
    """Build the seed with builder `b`. Returns the refs tests need, by name."""
    r: dict = {}
    for v in LABELS:
        b.label(v)
    r["acme"] = acme = b.case(ACME_CASE, labels=["cust:acme"], by="alice")
    r["globex"] = globex = b.case(GLOBEX_CASE, labels=["cust:globex"], by="carol")

    # ---- shared observables (one object each, whoever creates them)
    h_dc01 = b.observable("Hostname", "dc01", by="carol")
    h_dc01_fqdn = b.observable("Hostname", "dc01.corp.local", by="alice")
    ip_dc01 = b.observable("IPv4-Addr", "10.10.2.10", by="alice")
    ip_shared = b.observable("IPv4-Addr", "10.0.0.5", by="alice")
    r.update(h_dc01=h_dc01, h_dc01_fqdn=h_dc01_fqdn, ip_dc01=ip_dc01, ip_shared=ip_shared)

    # ---- ACME anchors
    r["dc01_acme"] = dc01 = b.system("dc01 (acme)", "host:dc01 · primary domain controller", by="alice")
    ws000 = r["ws000"] = b.system("ws-000 (acme)", "host:ws-000", by="alice")
    h_ws000 = b.observable("Hostname", "ws-000.corp.local", by="alice")
    ip_ws000 = b.observable("IPv4-Addr", "10.10.1.10", by="alice")
    r["fs01"] = fs01 = b.system("fs01 (acme)", "Finance file server", by="bob")          # strong by name only
    r["ws005"] = ws005 = b.system("Workstation 5", "Imported from the CMDB", by="bob")    # weak: shares an IP
    ip_ws005 = b.observable("IPv4-Addr", "10.10.1.15", by="bob")
    r["web01_obs"] = web01 = b.observable("Hostname", "web01", by="bob")                 # observable only
    acme_rels = [
        b.rel(dc01, h_dc01_fqdn, by="alice"), b.rel(dc01, ip_dc01, by="alice"), b.rel(dc01, ip_shared, by="alice"),
        b.rel(ws000, h_ws000, by="alice"), b.rel(ws000, ip_ws000, by="alice"), b.rel(ws005, ip_ws005, by="bob"),
    ]
    # ---- ACME chain (initial access) and the techniques
    r["t1566"] = t1566 = b.attack_pattern("T1566.001", "Spearphishing Attachment")
    r["t1021"] = t1021 = b.attack_pattern("T1021.002", "SMB/Windows Admin Shares")
    b.attack_pattern("T1059.001", "PowerShell")
    r["ext_ip"] = ext = b.observable("IPv4-Addr", "185.220.101.4", by="alice")
    r["step1"] = s1 = b.rel(ext, ws000, labels=["attack-chain", "chain:initial-access", "ttp:t1566.001"],
                            description="Phishing mail with invoice.xlsm delivered from 185.220.101.4 (mail gateway log).",
                            start="2026-11-26T02:11:00Z", by="alice")
    r["step2"] = s2 = b.rel(ws000, dc01, labels=["attack-chain", "chain:initial-access", "ttp:t1021.002"],
                            description="beacon.exe copied to \\\\DC01\\ADMIN$ over SMB (Zeek smb_files).",
                            start="2026-11-26T03:14:00Z", by="alice")
    b.contain(acme, [dc01, ws000, fs01, ws005, h_dc01_fqdn, ip_dc01, ip_shared, h_ws000, ip_ws000, ip_ws005, web01,
                     ext, t1566, t1021, s1, s2, *acme_rels])

    # ---- ACME notes
    r["n_phish"] = b.note("Phishing landed on WS-000",
                          "User opened **invoice.xlsm** on WS-000 at 02:11 UTC. The macro spawned powershell -enc …",
                          [acme, ws000], labels=["cust:acme"], by="alice")
    r["n_lsass"] = b.note("Credential dumping on DC01",
                          "LSASS dumped with comsvcs.dll MiniDump on DC01 (10.10.2.10) at 03:40 UTC.",
                          [acme, dc01], labels=["cust:acme"], by="bob")
    r["n_unlinked"] = b.note("Lateral movement",
                             "Saw SMB from ws-000 to dc01.corp.local, then RDP to FS01. Nobody attached the hosts.",
                             [acme], labels=["cust:acme"], by="alice")
    r["n_ipmention"] = b.note("Beacon traffic", "Periodic beacon from WEB01 to 10.10.2.10 every 60 s.",
                              [acme], labels=["cust:acme"], by="bob")
    r["n_xss"] = b.note("Odd hostname value", XSS_NOTE, [acme, dc01], labels=["cust:acme"], by="bob")
    r["n_red"] = b.note("Restricted: insider lead", "HR lead on an insider using dc01. Need-to-know.",
                        [acme, dc01], labels=["cust:acme"], by="alice", markings=["TLP:RED"])
    r["n_rulebreak"] = b.note("2025 audit", "Old audit note about this DC, no case, no label.", [dc01], by="bob")
    r["report"] = b.report("Weekly threat brief — Acme", [dc01], labels=["cust:acme"], by="bob")
    r["grouping"] = b.grouping("Untriaged hosts", [dc01], labels=[], by="bob")

    # ---- GLOBEX: same node id, same observables
    r["dc01_globex"] = dc01g = b.system("dc01 (globex)", "host:dc01 · Globex DC", by="carol")
    g_rels = [b.rel(dc01g, h_dc01, by="carol"), b.rel(dc01g, h_dc01_fqdn, by="carol"),
              b.rel(dc01g, ip_dc01, by="carol"), b.rel(dc01g, ip_shared, by="carol")]
    ext_g = b.observable("IPv4-Addr", "203.0.113.9", by="carol")
    r["step_globex"] = sg = b.rel(dc01g, ext_g, labels=["attack-chain", "chain:bec"],
                                  description="GLOBEX exfil over HTTPS", start="2026-10-02T11:00:00Z", by="carol")
    # the mistake: Acme's System added to the Globex case
    b.contain(globex, [dc01g, h_dc01, h_dc01_fqdn, ip_dc01, ip_shared, ext_g, sg, dc01, *g_rels])
    r["g_note"] = b.note("GLOBEX SECRET", "GLOBEX SECRET: dc01 domain admin password reset by carol.",
                         [globex, dc01g], labels=["cust:globex"], by="carol")
    r["g_mention"] = b.note("Globex mention", "GLOBEX: dc01 and 10.10.2.10 seen in mail headers.",
                            [globex], labels=["cust:globex"], by="carol")
    # shared-observable intel
    r["sighting"] = b.sighting(ip_dc01, "Globex Corp", "2026-10-01T00:00:00Z", "2026-10-03T00:00:00Z", 4, by="carol")
    r["indicator"] = b.indicator("Beacon C2 address", "[ipv4-addr:value = '10.10.2.10']", "IPv4-Addr", ip_dc01, by="carol")
    return r
