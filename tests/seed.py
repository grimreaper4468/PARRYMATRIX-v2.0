"""Seed a lab: 30% agent coverage, a WEC collector, one Zeek sensor that only sees two VLANs,
a firewall (observer) that sees a third, docker-bridge IP clash, DC logon logs naming unagented hosts."""
import json, random
random.seed(7)
docs = []
T = lambda h: f"2026-11-{25 + h % 5:02d}T{h % 24:02d}:{h % 60:02d}:00.000Z"
n = 0


def add(index, **f):
    global n
    n += 1
    d = {"_index": index, "@timestamp": T(n)}
    d.update(f)
    docs.append(d)


# 10.10.1.0/24 workstations: 40 hosts; 12 with Elastic Defend + Sysmon, 10 WEF-forwarded only, 18 dark
ws = [(f"WS-{i:03d}", f"10.10.1.{10 + i}") for i in range(40)]
agent_ws, wef_ws, dark_ws = ws[:12], ws[12:22], ws[22:]
for name, ip in agent_ws:
    for ds in ("endpoint.events.process", "endpoint.events.network", "windows.sysmon_operational"):
        add("logs-" + ds, **{"host.name": name.lower(), "host.ip": [ip, "fe80::1"], "host.os.name": "Windows 11",
             "host.os.family": "windows", "agent.type": "endpoint" if ds.startswith("endpoint") else "filebeat",
             "event.dataset": ds, "event.module": "endpoint" if ds.startswith("endpoint") else "windows",
             "source.ip": ip, "destination.ip": "10.10.2.10"})
# DC01 runs an agent, ships Security + is the WEC collector for wef_ws
add("logs-system.security", **{"host.name": "dc01.corp.local", "host.ip": "10.10.2.10", "host.os.name": "Windows Server 2022",
     "host.os.family": "windows", "agent.type": "filebeat", "event.dataset": "system.security", "winlog.channel": "Security",
     "winlog.computer_name": "DC01.corp.local"})
for name, ip in wef_ws:
    for ch, ds in (("Security", "windows.forwarded"), ("Microsoft-Windows-Sysmon/Operational", "windows.forwarded")):
        add("logs-windows.forwarded", **{"host.name": "dc01.corp.local", "host.ip": "10.10.2.10", "agent.type": "filebeat",
             "event.dataset": ds, "winlog.channel": ch, "winlog.computer_name": f"{name}.corp.local", "tags": ["forwarded"]})
# DC logon events naming unagented workstations by source IP
for name, ip in dark_ws[:12] + wef_ws[:4]:
    add("logs-system.security", **{"host.name": "dc01.corp.local", "host.ip": "10.10.2.10", "agent.type": "filebeat",
         "event.dataset": "system.security", "winlog.channel": "Security", "source.ip": ip, "destination.ip": "10.10.2.10"})
# FS01 agent
add("logs-system.security", **{"host.name": "FS01", "host.ip": "10.10.2.20", "host.os.family": "windows", "host.os.name": "Windows Server 2019",
     "agent.type": "filebeat", "event.dataset": "system.security", "winlog.channel": "Security"})
# Zeek sensor on core: sees 10.10.1.0/24 and 10.10.2.0/24
add("logs-zeek.conn", **{"host.name": "zeek01", "host.ip": "10.10.9.5", "host.os.family": "linux", "host.os.name": "Ubuntu",
     "agent.type": "filebeat", "event.dataset": "system.syslog"})
for name, ip in ws[:30]:
    add("logs-zeek.conn", **{"host.name": "zeek01", "host.ip": "10.10.9.5", "agent.type": "filebeat", "event.dataset": "zeek.conn",
         "source.ip": ip, "destination.ip": random.choice(["10.10.2.10", "10.10.2.20", "8.8.8.8"])})
    if random.random() < .5:
        add("logs-zeek.dns", **{"host.name": "zeek01", "agent.type": "filebeat", "event.dataset": "zeek.dns",
             "source.ip": ip, "destination.ip": "10.10.2.10"})
# name resolution: zeek DNS answers for a few WEF hosts + one dark host, 4624 WorkstationName for others
for name, ip in wef_ws[:3] + dark_ws[:1]:
    add("logs-zeek.dns", **{"host.name": "zeek01", "agent.type": "filebeat", "event.dataset": "zeek.dns", "source.ip": "10.10.1.10",
         "destination.ip": "10.10.2.10", "dns.question.name": f"{name.lower()}.corp.local", "dns.resolved_ip": [ip]})
for name, ip in wef_ws[3:6] + dark_ws[1:3]:
    add("logs-system.security", **{"host.name": "dc01.corp.local", "agent.type": "filebeat", "event.dataset": "system.security",
         "winlog.channel": "Security", "source.ip": ip, "winlog.event_data.WorkstationName": name})
add("logs-zeek.dns", **{"host.name": "zeek01", "event.dataset": "zeek.dns", "dns.question.name": "www.google.com", "dns.resolved_ip": ["142.250.1.1"]})
# OT VLAN 10.10.3.0/24 only visible to the firewall (observer)
for i in range(15):
    add("logs-panw.panos", **{"host.name": "syslog01", "host.ip": "10.10.9.6", "agent.type": "filebeat", "event.dataset": "panw.panos",
         "observer.name": "PA-FW01", "observer.ip": "10.10.3.1", "observer.vendor": "Palo Alto Networks", "observer.product": "PAN-OS",
         "observer.type": "firewall", "source.ip": f"10.10.3.{20 + i}", "destination.ip": "10.10.2.10"})
# Linux servers with auditd, docker bridge clash
for i, nm in enumerate(["web01", "web02", "db01"]):
    add("logs-auditd.log", **{"host.name": nm, "host.ip": [f"10.20.0.{11 + i}", "172.17.0.1"] if nm != "db01" else [f"10.20.0.{11 + i}"],
         "host.os.family": "debian", "host.os.name": "Debian 12", "agent.type": "filebeat", "event.dataset": "auditd.log",
         "event.module": "auditd"})
    add("logs-system.auth", **{"host.name": nm, "host.ip": f"10.20.0.{11 + i}", "agent.type": "filebeat", "event.dataset": "system.auth",
         "source.ip": "10.20.0.250"})
# syslog-forwarded appliance and an unknown dataset
add("logs-syslog", **{"host.name": "syslog01", "agent.type": "filebeat", "event.dataset": "custom.app_logs",
     "log.syslog.hostname": "esx-03"})
# old doc outside time window
docs.append({"_index": "logs-zeek.conn", "@timestamp": "2026-09-01T00:00:00.000Z", "host.name": "zeek01", "event.dataset": "zeek.conn",
             "source.ip": "10.99.99.99"})
json.dump(docs, open("docs.json", "w"))
print(len(docs), "docs")
