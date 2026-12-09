# Asset map JSON (`parrymatrix.assetmap/1`)

This is the format written by **Assets & telemetry → Export map JSON** (`assetmap-<case>-<date>.json`) and sent by
**Publish to map** to the PARRY hub. The map viewer (`map/`) reads it, from a file or from the hub. The data is a
node/edge graph plus some case context.

`assetmap-1.schema.json` is the JSON Schema (draft 2020-12) for it. The hub validates every publish against it and
refuses one that does not match, so check exports from other tools with any JSON Schema validator first.
New optional fields can appear within version 1; readers ignore fields they do not know.

## Top level

| Key | Type | What |
|---|---|---|
| `schema` | string | Always `"parrymatrix.assetmap/1"`. Check this before parsing. |
| `exported` | ISO time | When the file was written. |
| `case` | object | `{id, name, customer, analyst, octiCaseId, customerSlug}`. The last two are optional and set once the case is bound to OpenCTI: `octiCaseId` is the OpenCTI Incident Response case (a UUID), `customerSlug` the customer's slug as used in the `cust:<slug>` label and System names. The hub refuses a publish whose `octiCaseId` differs from the case's binding. (`customer` stays the display name, so the slug has its own field.) |
| `source` | object | Where the data came from: `{cluster, fetched, from, to, hostIndices, netIndices, cidrs, subnetV4, subnetV6}`. The index patterns are comma-separated strings (very early exports had arrays). |
| `settings` | object | Matrix options in effect when the `visibility` figures were computed: `{dataSourceEquivalents, networkPassthrough, edrCoversNative, subtechniquesInherit, environmentPlatforms}`. The map scores its chain-step badges with these same options. |
| `summary` | object | Totals: `agent_hosts`, `forwarded_hosts`, `est_endpoints`, `ips`, `managed_ips`, `forwarded_ips`, `unmanaged_ips`, `conflict_ips`, `wire_ips`, `subnets`, `observers`, `cats_present`, `per_cat` |
| `categories` | array | Lookup for every telemetry key used in the file: `{key, name, group, layer}`. `layer` is `endpoint`, `network` or `cloud`. |
| `nodes` | array | Every node. The `type` field decides which other fields it has (see below). |
| `edges` | array | `{source, target, type}`. Both ends are node ids, and every edge's ends are guaranteed to exist in `nodes`. |
| `keyTerrain` | array | The analyst's high-value assets: `{key, label, found, nodeId}`. `nodeId` is `null` when Elastic has never seen the asset. |
| `highValueTtps` | array | `{id, name, inCase, status}`. `status` is Visible / Partial / Blind / No analytic, computed against the case's SIEM data sources. |
| `warnings` | array | Strings from the Elastic sync, such as partial results or caps hit. |

## Node ids

Ids are stable across exports of the same data:

- `subnet:<cidr>`, e.g. `subnet:10.10.1.0/24`
- `host:<key>`, where the key is the lower-cased short host name, e.g. `host:dc01`
- `ip:<address>`. Only dark and conflict IPs get their own node. An IP owned by a host is listed in that host's `ips` instead.
- `sensor:<name>`, for network devices and observers such as firewalls and IDS. A host that acts as a sensor (for example a Zeek box) stays a `host:` node and has `sensor/collector` in its `roles`.
- `ext:<ip or domain>`, for an external address an analyst added on the map (see *Manual nodes*). PARRYMATRIX never writes these.

## Node types

**`subnet`**

| Field | What |
|---|---|
| `cidr` | The subnet, e.g. `10.10.1.0/24` |
| `counts` | `{ips, agent, forwarded, dark, conflict, onWire}` |
| `onWirePct` | 0–100: the share of the subnet's IPs that appear in network telemetry |
| `telemetry` | Network category keys seen in this subnet |
| `sensorIds` | Ids of the hosts or sensors whose data covers the subnet |

Optional on a subnet: `site` and `vlan` (strings). PARRYMATRIX does not write them yet; when most subnets of an
export carry one, the map groups its overview by it instead of by IP prefix.

**`host`**

| Field | What |
|---|---|
| `label`, `names[]` | Display name, plus every name variant seen |
| `ips[]`, `ipSource` | Its IPs. `ipSource` is `host.ip` when the host reported them itself, or `resolved` when they came from DNS answers or logon events. |
| `os`, `platform` | OS string, and the platform used for scoring: Windows / Linux / macOS / `""` |
| `coverage` | `agent` (ships its own logs) or `forwarded` (only seen through WEF/syslog) |
| `telemetry[]` | Category keys from the host's own logs |
| `onWire[]` | Network category keys that see the host's IPs |
| `roles[]` | Any of `log collector`, `sensor/collector`, `no endpoint telemetry` |
| `agents[]`, `datasets[]` | Agent types and Elastic datasets seen from the host |
| `keyTerrain` | `{label}` if it's key terrain, otherwise `null` |
| `visibility` | Only set on key-terrain nodes, otherwise `null`. Shape: `{platforms, attackVisiblePct, caseTtps:{visible,partial,total}, highValueTtps:{visible,partial,total}}`. Scored using only the asset's own telemetry plus the network sources that see it. |
| `firstSeen`, `lastSeen`, `docs` | Activity in the queried time window |

**`ip`** (an address that nothing with telemetry owns)

| Field | What |
|---|---|
| `ip`, `label`, `names[]` | The address. `names` holds likely hostnames from DNS or logon events, and `label` is the first name or the IP itself. |
| `coverage` | `dark` (no telemetry from it) or `conflict` (more than one host claims it) |
| `telemetry[]`, `onWire[]` | Category keys of the data it appears in (other hosts' logs), and the network-only subset. Only `onWire` counts when the IP is scored: it has no telemetry of its own. |
| `seenBy[]`, `reportedBy[]` | Sensor or host ids that observed it, and the host names that logged it |
| `networkDevice` | Observer name if the IP belongs to a firewall or other network device, otherwise `null` |
| `keyTerrain`, `visibility`, `firstSeen`, `lastSeen`, `docs` | Same as for hosts |

**`sensor`**

| Field | What |
|---|---|
| `label`, `sensorType`, `vendor` | e.g. `PA-FW01`, `firewall`, `Palo Alto Networks PAN-OS` |
| `ips[]`, `telemetry[]`, `datasets[]` | Its addresses, category keys and Elastic datasets |
| `firstSeen`, `lastSeen`, `docs` | Activity in the queried time window |

## Manual nodes (`"manual": true`)

Nodes an analyst added on the map because the logs do not show them. PARRYMATRIX never writes them. On a hub they
are stored per case and layered over the published map each time it is read (`GET /api/cases/{id}/assetmap` returns
the layered map); the map viewer writes them into **Export map JSON**, and reads them back from such a file.

Every manual node has `manual: true`, plus `note` (why it was added, up to 2,000 characters), `addedBy`, `addedAt`,
and `updatedBy` / `updatedAt` once edited.

| Kind | Shape |
|---|---|
| Internal host | `{id: "host:<short name>", type: "host", label, names[], ips[], ipSource: "manual", os, platform, coverage: "manual", telemetry: [], onWire[], roles: ["no endpoint telemetry"], subnet: "<cidr>"}`. `onWire` is filled in when the node is layered: the network category keys of its subnet. It has no telemetry of its own, so that is all it is scored on. |
| Internal address with no name | the same as an `ip` node: `{id: "ip:<address>", type: "ip", ip, coverage: "manual", onWire[], subnet}` |
| External address | `{id: "ext:<value>", type: "external", label, value, kind}` where `kind` is `IPv4-Addr`, `IPv6-Addr` or `Domain-Name` (the OpenCTI observable type). No subnet, no edges. Private addresses are refused. |
| Subnet created for a manual host | an ordinary `subnet` node with `manual: true` and zero counts, when no published subnet holds the host's IP |

A subnet that has manual hosts gets `counts.manual` (how many). Each internal manual node gets an `in_subnet` edge.
If a published node has the same id as a manual node (the host started shipping logs), the published one is kept and
the manual one is listed under the top-level key `manualSuperseded: [{id, note, addedBy}]` instead of being drawn.

## Edge types

| `type` | From → to | Meaning |
|---|---|---|
| `in_subnet` | host, ip or sensor → subnet | Membership. A multi-homed host has one edge per subnet. |
| `observes` | host or sensor → subnet | That sensor's data covers IPs in the subnet. |
| `forwards_logs_via` | host → host | A log-forwarded host's events arrive through this collector (WEF/syslog). |
| `claimed_by` | ip → host | A conflict IP, linked to each host that reports it. |

## How the map scores a node

A chain step's badge (Visible / Partial / Blind / No analytic) scores the step's technique on the target host, or on
the source host when the target is external, with `scoring/scoring.js`, the module PARRYMATRIX uses:

- categories: a host's `telemetry[]` plus `onWire[]`; an IP's `onWire[]` only; a manual host's `telemetry[]` is empty,
  so it is scored on its subnet's network sources (`onWire[]`) alone;
- platform: `platform`, or `settings.environmentPlatforms` when it is empty, or all three when both are;
- options: `settings`.

These are the inputs PARRYMATRIX uses for the same asset's key-terrain visibility, so the two pages agree
(`tests/e2e/test_badges.py` checks every node and technique of the test lab).
