"""Map what Elastic says about a document (dataset, module, Windows channel, agent type)
to the data-source categories the matrix uses in its "SIEM data sources" sidebar.

Each rule is (kind, regex, category). kind is one of:
  ds  -> event.dataset / data_stream.dataset   e.g. "windows.sysmon_operational"
  mod -> event.module                          e.g. "sysmon"
  ch  -> winlog.channel                        e.g. "Microsoft-Windows-Sysmon/Operational"
  agent -> agent.type                          e.g. "endpoint"

Rules are checked in order and *all* matching rules apply (a dataset can feed two
categories, e.g. Defender for Endpoint -> edr + windef). Add your own integrations at
the bottom of RULES or via the EXTRA_SOURCE_RULES env var (see README).
"""
from __future__ import annotations

import json
import os
import re

# Category keys must match DATA.cats[].k in PARRYMATRIX.html
ENDPOINT_CATS = {
    "sysmon", "winsec", "pwsh", "windef", "winsys", "etw", "winmisc", "edr", "osquery",
    "auditd", "linsys", "linadv", "macul", "macesf", "macfs",
}
NETWORK_CATS = {"flow", "vpcflow", "nsmcontent", "fw", "dns", "web", "netdev"}

RULES: list[tuple[str, str, str]] = [
    # ---- Windows -------------------------------------------------------------
    ("ch", r"linux-sysmon", "linadv"),
    ("ds", r"^windows\.sysmon", "sysmon"),
    ("mod", r"^sysmon$", "sysmon"),
    ("ch", r"^microsoft-windows-sysmon/operational$", "sysmon"),
    ("ds", r"^(system|windows)\.security$", "winsec"),
    ("mod", r"^security$", "winsec"),
    ("ch", r"^security$", "winsec"),
    ("ch", r"^directory service$|kerberos|^microsoft-windows-directoryservices", "winsec"),
    ("ds", r"^windows\.powershell", "pwsh"),
    ("mod", r"^powershell$", "pwsh"),
    ("ch", r"powershell", "pwsh"),
    ("ch", r"windows defender|applocker|codeintegrity|security-mitigations", "windef"),
    ("ds", r"^windows\.applocker", "windef"),
    ("ds", r"^(m365_defender|microsoft_defender_endpoint)\.", "windef"),
    ("ds", r"^(system|windows)\.(system|application)$", "winsys"),
    ("ch", r"^(system|application)$", "winsys"),
    ("ch", r"^microsoft-windows-(taskscheduler|bits-client|terminalservices|smb|wmi-activity|windows firewall|dns-client|tcpip|shell-core|kernel-boot|backup)", "winsys"),
    ("ds", r"^microsoft_dhcp\.", "winsys"),
    ("ds", r"^windows\.forwarded$", "winsys"),
    ("ds", r"^etw\.|^windows_etw", "etw"),
    ("mod", r"^etw$", "etw"),
    # ---- EDR -----------------------------------------------------------------
    ("agent", r"^endpoint$", "edr"),
    ("ds", r"^endpoint\.(events|alerts)", "edr"),
    ("ds", r"^(crowdstrike|sentinel_one|m365_defender|microsoft_defender_endpoint|carbonblack_edr|carbon_black_cloud|cylance|trellix_edr|sophos_central|cortex_xdr|tanium)\.", "edr"),
    # ---- Cross-platform / Linux / macOS -------------------------------------
    ("ds", r"^osquery", "osquery"),
    ("ds", r"^auditd", "auditd"),
    ("mod", r"^auditd$", "auditd"),
    ("ds", r"^system\.(auth|syslog)$", "linsys"),
    ("ds", r"^(journald|system_audit)", "linsys"),
    ("ds", r"^(linux|syslog)\.", "linsys"),
    ("ds", r"^(file_integrity|fim)\.?", "linadv"),
    ("mod", r"^file_integrity$", "linadv"),
    ("ds", r"^(tetragon|falco|cloud_defend)", "linadv"),
    ("ds", r"^(unifiedlogs|macos)", "macul"),
    ("ds", r"^jamf_protect", "macesf"),
    # ---- Network -------------------------------------------------------------
    ("ds", r"^zeek\.(conn|dce_rpc|smb_mapping|smb_files|tunnel)", "flow"),
    ("ds", r"^zeek\.dns", "dns"),
    ("ds", r"^zeek\.(http|ssl|x509|files|kerberos|ntlm|rdp|ssh|smtp|ftp|notice|weird|intel|dhcp|snmp|sip|software|pe|known_)", "nsmcontent"),
    ("mod", r"^zeek$", "flow"),
    ("ds", r"^(netflow|ipfix|sflow|cisco_netflow)", "flow"),
    ("ds", r"^network_traffic\.flow|^packetbeat\.flow", "flow"),
    ("ds", r"^network_traffic\.dns", "dns"),
    ("ds", r"^network_traffic\.(http|tls|icmp|amqp|cassandra|dhcpv4|memcached|mongodb|mysql|nfs|pgsql|redis|sip|thrift)", "nsmcontent"),
    ("agent", r"^packetbeat$", "flow"),
    ("ds", r"^(suricata|snort|corelight|security_onion)", "nsmcontent"),
    ("mod", r"^(suricata|snort)$", "nsmcontent"),
    ("ds", r"^(aws\.vpcflow|gcp\.vpcflow|azure\.(network_watcher|nsg))", "vpcflow"),
    ("ds", r"^(panw|fortinet|fortigate|cisco_asa|cisco_ftd|checkpoint|pfsense|opnsense|sonicwall|juniper_srx|sophos|iptables|barracuda|watchguard|cisco_meraki|forcepoint|palo_alto|netscreen|stormshield)", "fw"),
    ("mod", r"^(panw|fortinet|cisco|checkpoint|pfsense|iptables|sophos|juniper)$", "fw"),
    ("ch", r"windows firewall", "fw"),
    ("ds", r"^(infoblox|bluecat|cisco_umbrella|microsoft_dnsserver|windows_dns|bind|coredns|dns)\b", "dns"),
    ("ds", r"^(nginx|apache|iis|haproxy|traefik|squid|bluecoat|zscaler|aws\.elb|f5|envoyproxy|netskope|cloudflare|akamai|imperva|modsecurity|tomcat)", "web"),
    ("ds", r"^(cisco_ios|cisco_nexus|cisco_ise|cisco_aironet|juniper\.(junos|netscreen)|arista|aruba|unifi|ubiquiti|mikrotik|snmp|extreme|hpe|brocade|f5_bigip)", "netdev"),
    # ---- Identity & cloud ----------------------------------------------------
    ("ds", r"^azure\.(signinlogs|auditlogs|identity_protection|provisioning|graphactivitylogs)|^entra", "entra"),
    ("ds", r"^azure\.", "azure"),
    ("ds", r"^(o365|microsoft_exchange_online|m365)", "m365"),
    ("ds", r"^aws\.cloudtrail", "cloudtrail"),
    ("ds", r"^aws\.", "aws"),
    ("ds", r"^google_workspace", "gws"),
    ("ds", r"^gcp\.", "gcp"),
    ("ds", r"^(okta|duo|onelogin|ping_one|pingfederate|auth0|jumpcloud|cyberark|beyondtrust|keycloak|authentik)", "idp"),
    ("ds", r"^(github|gitlab|slack|salesforce|zoom|box|atlassian|jira|confluence|1password|bitwarden|lastpass|dropbox)", "saas"),
    # ---- Infra / apps --------------------------------------------------------
    ("ds", r"^kubernetes\.(audit|event)", "k8s"),
    ("ds", r"^(docker|containerd)", "container"),
    ("ds", r"^(vsphere|vmware|esxi|vcenter)", "esxi"),
    ("ds", r"^(proofpoint|mimecast|cisco_secure_email|microsoft_exchange_server|postfix|barracuda_email|abnormal)", "mail"),
    ("ds", r"^(mysql|postgresql|mssql|microsoft_sqlserver|oracle|mongodb|redis|elasticsearch\.audit)", "app"),
    ("ds", r"^ti_", "cti"),
]


# Datasets that describe the logging platform itself (Elastic stack, Security Onion's own services),
# not the monitored environment. They get no category and are not reported as unmapped.
# Extend with the IGNORE_DATASETS env var (a regex).
IGNORE = re.compile(
    r"^(elastic_agent|elasticsearch\.|kibana\.|logstash\.|fleet_server|apm|"
    r"kratos\.|hydra\.|soc\.|so\.|securityonion|sensoroni|strelka\.|salt)"
    + (("|" + os.environ["IGNORE_DATASETS"]) if os.environ.get("IGNORE_DATASETS", "").strip() else ""),
    re.I)


def _load_extra() -> list[tuple[str, str, str]]:
    raw = os.environ.get("EXTRA_SOURCE_RULES", "").strip()
    if not raw:
        return []
    try:
        extra = json.loads(raw)
        return [(str(k), str(rx), str(cat)) for k, rx, cat in extra]
    except Exception:  # bad JSON should not take the service down
        return []


_COMPILED = [(k, re.compile(rx, re.I), cat) for k, rx, cat in _load_extra() + RULES]


def categorise(datasets=(), modules=(), channels=(), agents=()) -> tuple[set[str], set[str]]:
    """Return (categories, unmapped_dataset_names)."""
    cats: set[str] = set()
    unmapped: set[str] = set()
    inputs = {"ds": datasets, "mod": modules, "ch": channels, "agent": agents}
    for kind, values in inputs.items():
        for v in values:
            if not v:
                continue
            if kind == "ds" and IGNORE.search(v):
                continue
            hit = False
            for k, rx, cat in _COMPILED:
                if k == kind and rx.search(v):
                    cats.add(cat)
                    hit = True
            if not hit and kind == "ds" and v.lower().startswith(("zeek.", "corelight.")):
                # any other Zeek log (quic, stun, wireguard, ja4*, ipsec, analyzer...) is protocol metadata
                cats.add("nsmcontent")
                hit = True
            if not hit and kind == "ds" and v not in ("generic", "log.log"):
                unmapped.add(v)
    return cats, unmapped
