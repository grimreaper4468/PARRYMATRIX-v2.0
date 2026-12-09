# OpenCTI conventions for the PARRY hub and map

The hub and the map depend on these conventions more than on anything else. **OpenCTI is the system of record,
PARRYMATRIX owns estate and visibility, the map is a lens over both.** The map stores nothing of its own except
layouts and the hosts analysts add by hand (on the hub, per case, with an audit entry for each change). Agree these as a team before the first engagement (sign-off at the bottom).

## Why each customer needs its own anchor

OpenCTI gives observables deterministic ids from their value. `IPv4-Addr 10.0.0.5` and `Hostname dc01` are therefore
**one object** shared by every customer that has them. Labels, notes and chain relationships hung on those objects
would bleed between engagements. So each host is anchored on a **System** entity created per customer, and IP and
Hostname observables are lookup keys only.

## The model

| Thing | How it is modelled in OpenCTI | Notes |
|---|---|---|
| Engagement | One **Incident Response** case per engagement, label `cust:<slug>` | The PARRYMATRIX case stores this case's id (the *binding*). Every object the map writes is added to this case. Exactly one `cust:` label per case. |
| Host | **System** named `<host> (<cust-slug>)`, e.g. `fs02 (acme)` | `related-to` its Hostname and IP observables. Contained in the case. Description starts with the map node id (`host:fs02`). |
| Host names and IPs | `Hostname`, `IPv4-Addr`, `IPv6-Addr` observables | Shared across customers by design. Used only to find the System; never labelled or chained directly. |
| Dark / unowned IP | System named `<ip> (<cust-slug>)`, description `ip:<ip>` | Created only when an analyst links or chains it. |
| External attacker infra | `IPv4-Addr` / `IPv6-Addr` / `Domain-Name` observable (public values do not collide) | Allowed as the first or last node of a chain. The hub refuses private addresses as External. An address kept on the map with **Add host** is the same observable: *Create observable in case* adds it to the case, and it carries no System, IR status or opnotes of its own. |
| Host added by hand | System named `<host> (<cust-slug>)`, exactly like a host from the logs | Created when an analyst clicks *Create System in case* or uses the host in a chain step. The map node itself lives on the hub, not in OpenCTI; removing it from the map deletes nothing in OpenCTI. |
| Opnote | **Note** whose refs include the case **and** each System it talks about | The rule: mention a host, attach its System. The map lists notes that break it as *unlinked mentions* with a one-click Attach. Notes written through the hub also get `cust:<slug>`. |
| IR status | Label on the System: `ir:patient-zero`, `ir:compromised`, `ir:suspicious`, `ir:contained`, `ir:cleared` | One `ir:` label per System at a time. Replaces the viewer's browser annotations (one-time import button). |
| Attack chain step | `related-to` relationship, source System → target System | `start_time` = first evidence, `stop_time` optional. Labels `attack-chain`, `chain:<name>`, `ttp:<technique id>`. Description = evidence text. Added to the case. |
| Step order | `start_time` (to the minute), then a `seq:NN` label to break ties | The hub adds `seq:NN` only when two steps of one chain share a minute. |
| Technique | The ATT&CK **Attack Pattern** is added to the case | `ttp:` is the map's fast path; the attack pattern keeps OpenCTI's own matrix and graph views right. Needs the MITRE ATT&CK dataset imported. |
| Model-assisted note | Note labelled `model-assisted` | Only ever written when an analyst clicks **Save as opnote** on a summary they verified. |

A chain drawn directly in OpenCTI's case graph with the same labels shows up on the map after Refresh, and a chain
drawn on the map shows up in the case's Knowledge graph. That two-way agreement is the point of the convention.

## What Milestone 0 found (checked against the real OpenCTI 6.9.29 and 7.261127.0 schemas)

These are encoded in the hub; they matter if you script OpenCTI by hand too.

1. **Labels are stored lower-case.** OpenCTI saves `ttp:T1021.002` as `ttp:t1021.002` (`normalizeName(value).toLowerCase()`).
   The hub writes and reads labels lower-case and turns `ttp:t1021.002` back into `T1021.002`.
2. **A label must exist before it can be applied.** Label values passed in `objectLabel` are resolved to existing
   labels only; unknown values are *silently dropped*. Creating a label (`labelAdd`) needs the **Manage labels**
   capability (`SETTINGS_SETLABELS`). The hub checks first and refuses with the list of missing labels rather than
   saving a step without its `attack-chain` label. Either give analysts that capability, or have an admin run
   `parry labels --customer acme --ttp all` (creates `ir:*`, `attack-chain`, `model-assisted`, `seq:02..20`,
   `cust:<slug>`, `ttp:` for every ATT&CK technique; `--chain "initial access"` for chain names).
3. **System ids come from the lower-cased name.** `DC01 (acme)` and `dc01 (acme)` are the same System, so two
   analysts creating the same anchor at once converge on one object.
4. **`stixCoreRelationships(fromOrToId:)` takes a list** (`[String]`); the plan's sketch passed `String!`, which
   OpenCTI rejects. `stixSightingRelationships(fromOrToId:)` takes a single `String`.
5. **Filters** are `{mode, filters: [{key: [..], values: [..], operator, mode}], filterGroups: []}`. The hub uses the
   keys `objects`, `name`, `value`, `x_mitre_id`.
6. **Core relationships upsert** on (type, from, to, start, stop): the same hop at the same instant in two chains
   would be one relationship with both chain labels. Give the second one a different start time.
7. Deleting a chain step needs `KNOWLEDGE_KNUPDATE_KNDELETE`. The hub never deletes Systems, notes or cases.

Run `tools/octi_probe.py` against your instance (and after every OpenCTI upgrade) to confirm the queries and,
with `--write-test` on a **test** instance, the shapes above. `tools/fetch_octi_schema.py <version>` vendors your
exact schema so the test suite checks every query against it.

## How the hub finds a host's System (resolution)

1. A confirmed alias for the map node → done.
2. Otherwise compare the bound case's contained Systems (and the observables they are `related-to`) with the node's
   label, names and IPs, case-insensitive, short name and FQDN both tried:

| Match | Strength | Why |
|---|---|---|
| System description holds the node id (`host:fs02`) | Strong | Written by the hub itself |
| System name equals `<host> (<cust>)` | Strong | The convention |
| System `related-to` a Hostname equal to an FQDN of the node | Strong | FQDNs rarely collide |
| System `related-to` a short-name Hostname | Medium | dc01 exists at every customer, but it is inside this case |
| System `related-to` one of the node's IPs | Weak | DHCP churn, VPN pools, Docker bridges |

3. Exactly one strong System → used, and the alias is written (`method = auto`).
4. Medium or weak only → shown as *Possible matches* with a Link button. Nothing is assumed.
5. No match → *Create System in case* (also links the node's Hostname / IP observables, creating them if needed).

Never auto-matched: anything **outside the bound case**. A System whose name carries **another customer's suffix**
(`dc01 (globex)`) is never a candidate even if someone added it to this case by mistake, and linking one is refused.
A conventionally named System of the same customer that is not in the case yet is offered (Medium) and joins the
case when linked.

## What the Intel tab shows, and from where

| Section | Source | Scope |
|---|---|---|
| Cases and reports | containers whose objects include the System | shown if it is the bound case or carries this customer's `cust:`; others hidden and counted |
| Opnotes | notes whose objects include the System, newest first | same, plus notes that reference the bound case |
| Unlinked mentions | full-text search of the bound case's notes for each name and IP, word-boundary checked | bound case only |
| Chain steps | `attack-chain` relationships from or to the System | bound case |
| Other relationships | the System's and its observables' remaining relationships | bound case |
| Sightings | sightings of the System's observables | shown with their source, marked *shared observable* |
| Indicators | indicators `based-on` the System's observables | shown |

Every OpenCTI call uses the logged-in analyst's own token, so markings and permissions are OpenCTI's. The hub's
60-second case cache is per analyst, so one analyst's view is never served to another. Live events between open
maps carry ids only; each map re-fetches with its own token.

## Sign-off

| Name | Role | Agreed (date) |
|---|---|---|
| | | |
| | | |
