# PARRYMATRIX and the PARRY hub

PARRYMATRIX scores what the customer's SIEM can actually see of ATT&CK, maps a case's techniques to D3FEND and
Engage countermeasures (+ ATLAS for AI systems), and builds the asset list from Elastic. The **map** draws that
estate: subnets, hosts, dark IPs, sensors, log flow and key terrain, from a dozen hosts to several thousand. The
**PARRY hub** is a small local server, one per analyst laptop, that ties both pages to **OpenCTI**, the team's system
of record. Click a host on the map and you see everything OpenCTI holds on it. Draw the attack chain on the map and it
lands in the OpenCTI case, attributed to you, with a visibility badge on every hop.

This is **v2**. Against v1 it drops three PARRYMATRIX views, adds a one-click **Open map**, scales the map to
thousands of hosts (search first, drill down), lets analysts **add hosts the logs do not show**, and gives both pages
a dark mode and a calmer layout. [What changed in v2](#what-changed-in-v2) lists it.

Both pages are single HTML files with their data embedded. They still open straight from disk on an air-gapped
network, where they work without the hub's features.

## What's in the repo

| Path | What |
|---|---|
| `PARRYMATRIX.html` | The matrix: ATT&CK v20 / D3FEND / Engage / ATLAS data embedded. Four views: **SIEM visibility** (the default), **Countermeasures**, **Assets & telemetry** (from Elastic, with key terrain and **Publish to map**) and **AI / ATLAS**. High-value TTPs, OpenCTI case binding, and **Open map** in the header. |
| `map/` | The map viewer. `app.src.html` (the viewer) and `hub.js` (its hub mode) are the sources; `vendor/` holds Cytoscape.js + fcose, DOMPurify and marked (versions and hashes in `vendor/VERSIONS.md`); `dist/map.html` is the built single file. |
| `scoring/scoring.js` | The visibility scoring, shared by both pages so the map's badges and the matrix never disagree. |
| `build.py` | Inlines `scoring.js` into both pages and builds `map/dist/map.html`. Run it after editing any of those sources; `--check` fails if an output is stale. |
| `hub/` | The hub (FastAPI): Elastic discovery, OpenCTI client and conventions, host resolution, intel, attack chains, manual hosts, live updates, local model, CLI. |
| `CONVENTIONS.md` | How hosts, opnotes, IR status and attack chains are modelled in OpenCTI. Read it before the first engagement. |
| `ASSETMAP_SCHEMA.md`, `assetmap-1.schema.json` | The asset-map format PARRYMATRIX exports and publishes, and its JSON Schema (the hub validates every publish against it). |
| `tools/` | `octi_probe.py` checks a real OpenCTI against every query the hub uses; `fetch_octi_schema.py` refreshes the vendored schemas; `capture_golden.mjs` re-captures the scoring golden results. |
| `tests/` | A schema-faithful mock OpenCTI, the fake Elasticsearch lab, the big-map generator (`gen_big_map.py`: 475 and 5,000 hosts), unit/integration/isolation/security tests, browser end-to-end tests with timing budgets and axe-core accessibility checks. See `tests/README.md`. |
| `Dockerfile`, `docker-compose.yml`, `.env.example` | Container option for a headless or team host. |

## Install and run (one laptop)

Needs Python 3.10+ and [uv](https://docs.astral.sh/uv/). Nothing else: no Docker, no homelab.

```bash
uv tool install .            # from a clone; installs the `parry` command
parry init                   # local CA + TLS certificate, Elastic and OpenCTI settings; secrets go in the OS keychain
parry doctor                 # Elastic, OpenCTI (with --octi-token), TLS, disk encryption, model server and laptop tier
parry serve                  # https://localhost:8443  ->  PARRYMATRIX at /, the map at /map
```

`parry init` prints where the local CA is: trust it once (or accept the browser warning). Settings live per
**profile**, so each customer's Elastic stays apart: `parry --profile acme init`, `parry --profile acme serve`.
Secrets come from the environment or a `.env` file when set there, otherwise from the keychain, never from the
profile file. `parry profiles` lists the profiles.

| Command | Does |
|---|---|
| `parry serve --share` | Lets teammates on the same network use your hub: binds your LAN address (TLS and login required), allows your /24 unless you pass `--allow <cidr>`, and drops back to localhost if the network changes. |
| `parry labels --octi-token <admin>` | Pre-creates the labels the conventions use (`ir:*`, `attack-chain`, `model-assisted`, `seq:02..`, plus `--customer`, `--chain`, `--ttp all`). Analysts without OpenCTI's *Manage labels* right can then use them. |
| `parry purge-case <id>` | Deletes a case's snapshots, manual hosts, layouts, aliases and cache from the hub (the binding and the audit log stay). |
| `parry audit [--case <id>]` | Prints the append-only log of everything the hub wrote, and who asked. |

## Working a case

1. Open **https://localhost:8443/** (PARRYMATRIX) and sign in to the hub with your **OpenCTI API token**. The hub
   checks it with OpenCTI and keeps it in memory for the session only. Every change it makes in OpenCTI is made as you.
2. **Case details → OpenCTI case**: paste the case URL or id and the customer slug, then save. The hub binds the case
   and checks its `cust:` label (and offers to add it).
3. **Assets & telemetry → Build asset list from Elastic** (the hub runs the queries; credentials never reach the browser).
4. **Open map** in the header. A case with no published map yet is published first, after a one-line confirmation;
   after that the button is a plain link to `/map?case=<id>`, one click from the case to its map. **Publish to map**
   under Assets & telemetry sends a fresh asset list whenever you re-sync; teammates with the map open are told.

Opened from disk, Open map says what the map needs: the hub, or `map.html` with the case's **Export map JSON** file
dropped on it.

### Finding your way on a big map

The map never draws more than a few hundred things at once. It summarises, and you drill down.

- **Overview** is one tile per subnet, sized by its IP count, with a pie of its coverage mix (agent, forwarded, dark,
  conflict) and the counts under it. Above about 60 subnets the tiles are grouped into **clusters**: by `site` or
  `vlan` when the subnets carry one, otherwise by the IPv4 prefix that splits them most evenly (usually /16). Key
  terrain, sensors, collectors and external addresses stay visible as their own nodes.
- **Click** a cluster to open it, a subnet to see its hosts. Breadcrumbs lead back: *Overview › 10.10.0.0/16 ›
  10.10.2.0/24*. A subnet with more than 150 hosts shows them a page at a time, with its own *Find in this subnet* box.
- **Search first.** The box above the map finds any host, IP or subnet on the estate; pick a result (Enter, or
  click) and the map jumps to it and opens its details. Press `/` to get there. The filter tokens work in the same
  box and search the whole estate, not only what is drawn: `cov:dark`, `kt:yes`, `ir:compromised`,
  `chain:initial-access`, `tag:suspicious`, `subnet:10.30`, `os:windows`, `role:collector`, `tel:dns`, `blind:yes`,
  `manual:yes`. Matches stay lit, everything else dims, and the tiles that hold a match stay lit too.
- **All hosts** (every host at once, grouped by subnet) is offered for estates of up to 300 nodes and is where a small
  case opens. **Log flow** and **Key terrain** are unchanged, except that a log flow with more than 300 forwarders
  draws a tile per subnet instead of every host.
- Layouts are precomputed grids, never a physics simulation above a dozen tiles; a force layout, where one is used, is
  computed once per view and reused. Dragging still pins a layout for everyone, now per level. Labels drop out when
  you zoom far out; hover or zoom in to read them.

Measured in the browser tests against generated maps (`tests/gen_big_map.py`): at 140 subnets and 475 hosts every
view change is under 1 s and search-to-focused-host under 500 ms, with no dropped frames while panning; at 5,000
hosts the same actions stay under 2 s.

### Hosts the logs do not show

**Add host** in the toolbar adds what you know exists but Elastic has never seen:

- an **internal host**: name, IPs, subnet (picked, or worked out from the first IP; a subnet that is not on the map
  yet is created), OS, and a note on why you added it;
- an **external IP or domain** seen in evidence (private addresses are refused: those are internal hosts).

On a hub they are stored per case and layered over whichever map is published, so **publishing again does not erase
them**, every analyst on the case sees them within seconds, and each add, edit and removal is in the audit log. On the
map they have a dashed outline and say *added by <analyst>* on hover and in the details panel. They are scored as
having no telemetry of their own: an internal host gets only the network sources of its subnet.

In the Intel tab they behave like any host: **Create System in case** anchors an internal host by the conventions;
an external address becomes an IPv4-Addr / IPv6-Addr / Domain-Name observable in the case. Both can be the end of a
chain step, so an attacker IP is a node you pick again and again instead of retyping it. The quick **External** node
is still there while drawing, and can keep what you type as a node. **Edit** and **Remove** are in the details
panel; removing asks first and never deletes anything in OpenCTI. If a host you added later shows up in the logs, the
logs' version is drawn and the map tells you the manual entry can go.

Opened from disk, manual hosts are kept in the browser (per case id) and written into **More → Export map JSON**
with `"manual": true`, so they travel with the file.

### The map in hub mode (`/map?case=<id>`)

- **Intel tab**: click a host or IP. A chip says *Linked*, *Possible matches* (nothing is assumed: link the right one)
  or *Not in OpenCTI* (*Create System in case*). It opens as a summary: the chip, the IR status and one line of counts.
  The sections expand on demand and the page remembers which kinds you opened; empty ones are left out. Scoped to this
  customer: cases and reports, opnotes (Markdown, sanitized), unlinked mentions (notes that name the host without
  referencing it, with **Attach host**), chain steps, relationships, sightings and indicators, each opening in OpenCTI.
  Set the IR status (the node ring) and write a **New opnote** from the same tab.
- **Attack chains**: **Draw chain**, pick or name the chain, click the source host then the target host (the
  *External* node stands for attacker infrastructure). The step form takes the ATT&CK technique (searchable), first
  evidence time (UTC), optional end, evidence and an existing opnote. The **Chains** tab lists the steps in order with
  edit and delete, replays them on a timeline, selects one chain or shows *Chain only*, copies a chain as a Markdown
  table for the report. Steps draw on whichever level is showing: host to host where both hosts are on screen,
  collapsed onto subnet or cluster tiles where they are not, and a hop that leaves the subnet you are in ends on a tile
  for the subnet it goes to. **Selecting a chain** (or a step) opens the hosts it touches, wherever they are.
- **Visibility badges**: each step is *Visible*, *Partial* or *Blind* for its technique on the target host (the source
  host when the target is external), from that host's own telemetry plus the network sources that see it. The tooltip
  names the sources, or what is missing. Same scoring as PARRYMATRIX.
- **Live**: a teammate's step, link, status or note shows up within seconds; OpenCTI is re-read every 60 s and on
  **Refresh**; the header shows who else has the case open. Dragging nodes pins the layout for everyone.
- **More** holds the rest: Cases, Refresh from OpenCTI, Export map JSON, **Export image** (which adds the selected
  chain's steps under the picture, in the theme you are looking at), Sign out.
- Without a hub (the file opened from disk, or an export dropped on it) the map works without the OpenCTI features:
  browser annotations instead of IR status, no Intel or Chains tab.

### Themes, keyboard, accessibility

Both pages have a **Theme** setting in the header: *system* (follows the OS, the default), *light* or *dark*. The
choice is kept in the browser and shared by the two pages. One palette of CSS variables drives the page, the Cytoscape
canvas and the PNG export. Coverage and visibility never rely on colour alone: on the map each coverage has its own
shape (circle agent, square forwarded, diamond dark, triangle conflict, hexagon sensor, dashed outline added by hand),
IR statuses differ in ring style, and step badges carry a mark (✓ visible, ~ partial, ✕ blind); in PARRYMATRIX the
coverage cells carry ● ◐ ○ – as well as their colour.

Everything is reachable from the keyboard: Tab and Enter, Esc to close a dialog, menu or drawer, `/` to search, with a
visible focus ring. The map's options column (view, colour, legend) collapses with **Options** and starts closed on
screens narrower than 1400 px. The browser tests run axe-core (WCAG 2.1 A and AA) on both pages in both themes.

### Local model (optional, suggest only)

If a model server answers on this laptop (Ollama, llama.cpp `llama-server`, LM Studio: any OpenAI-compatible
`/v1`), the Intel tab offers **Summarize host**: a cited summary of that host's bound-case notes and chain steps,
marked *Model summary — verify*. Nothing is written unless you click **Save as opnote** (labelled `model-assisted`).
The hub only talks to a model on loopback (`ALLOW_REMOTE_MODEL=true` overrides, deliberately), the model gets no
tools, and note text goes in as delimited data. With no model server every model feature is hidden.
`parry doctor` times one summary and records the laptop's tier.

## Security model

- OpenCTI tokens are never written to disk; sessions live in memory (8 h idle), so a restart signs everyone out.
- TLS always (local CA from `parry init`, or bring your own certificate); cookies are `HttpOnly; Secure; SameSite=Strict`.
- State-changing requests need `X-Requested-With` and a same-origin `Origin`/`Sec-Fetch-Site` (CSRF).
- Both pages are served with a strict Content-Security-Policy: inline scripts allowed by hash only, no `eval`, no
  remote scripts. OpenCTI content is escaped; note Markdown goes through DOMPurify with raw HTML escaped.
- Every write is in the hub's append-only audit log and in OpenCTI's history under the analyst who clicked.
- The hub never deletes Systems, observables, notes or cases. Deleting a chain step asks first.
- Never point tests or the probe's `--write-test` at the production OpenCTI.

## Docker (headless or team host)

```bash
cp .env.example .env        # ES_* and OCTI_URL; analysts still sign in with their own OpenCTI tokens
docker compose up -d --build
# https://localhost:8443
```

The container runs `parry init --non-interactive` then `parry serve --container`; certificates and the database live
in the `/data` volume.

## What changed in v2

| | v1 | v2 |
|---|---|---|
| PARRYMATRIX views | Briefing matrix, Countermeasures, Response & collection, SIEM visibility, Assets & telemetry, AI / ATLAS, Executive summary | SIEM visibility (default), Countermeasures, Assets & telemetry, AI / ATLAS. The other three are removed with their exports. |
| Old saved cases | | Still load. A case last open on a removed view opens on SIEM visibility. Artifacts logged and executive-summary text written in v1 stay in the case and its exports; no v2 view shows them. |
| Getting to the map | Assets & telemetry → Publish to map → Open the map | **Open map** in the header: one click, publishing first when the case has no map yet |
| Map size | every host drawn as a node | tiles and clusters, drill-down, paging, search; tested at 475 and 5,000 hosts |
| Hosts not in the logs | the one-off External prompt for attacker addresses | **Add host**: internal hosts and external addresses, kept on the hub across publishes |
| Look | light only on the map, a dark toggle in PARRYMATRIX | system / light / dark on both, one type and spacing scale, one primary action per area with the rest under **More** |
| Hub | | new table `manual_node` (the database migrates itself on first start), routes under `/api/cases/{id}/manual-nodes`, `GET /api/cases/{id}/map-status`, pinned layouts per drill level |
| Asset map format | `parrymatrix.assetmap/1` | the same, plus optional `manual`, `note`, `addedBy`, `addedAt` on nodes and the node type `external` |

A v1 hub database, v1 exports and v1 browser storage all carry over as they are.

## Building the front ends

```bash
uv run python build.py           # after editing scoring/scoring.js, map/app.src.html or map/hub.js
uv run python build.py --check   # what the tests and CI run
```

## How the asset list is built

All queries are paged composite aggregations over the selected time range. No documents are pulled.

| Pass | Groups by | Gives you |
|---|---|---|
| Agent hosts | `host.name` (forwarded events excluded) | `host.ip`, OS, `agent.type`, datasets, Windows channels |
| Forwarded hosts | `winlog.computer_name`, `log.syslog.hostname` | Hosts you only see through WEF/syslog, and which collector shipped them |
| Name resolution | `dns.question.name → dns.resolved_ip`, `WorkstationName → source.ip` | IPs for forwarded hosts, and likely names for dark IPs |
| Private IPs | `source.ip`, `destination.ip` filtered to `PRIVATE_CIDRS` | Every internal address any log mentions, plus which datasets and sensors saw it |
| Observers | `observer.name` | Firewalls, IDS and network devices that report |

Each IP then gets one of four statuses:

- **Agent:** an agent host lists it in `host.ip`.
- **Log-forwarded:** it resolves to a host you only see through forwarded logs.
- **Dark:** it appears in logs, but nothing with telemetry owns it. These are the blind spots.
- **Conflict:** more than one host claims it (Docker bridges, DHCP churn, VPN pools).

**Estimated endpoints** = hosts with telemetry + dark IPs.

**On the wire** means the IP appears in flow, NSM, firewall, DNS or proxy data. Subnets where that is
`none` have no sensor in the path you collect from.

Datasets are mapped to the matrix's SIEM data-source categories in `hub/source_map.py`. If you see
unmapped datasets (listed in the UI), add rules there or in `EXTRA_SOURCE_RULES`.

### Read-only Elastic API key

```json
POST /_security/api_key
{
  "name": "parrymatrix-hub",
  "role_descriptors": {
    "parry_ro": {
      "cluster": ["monitor"],
      "indices": [{
        "names": ["logs-*", "winlogbeat-*", "filebeat-*", "auditbeat-*", "packetbeat-*"],
        "privileges": ["read", "view_index_metadata"]
      }]
    }
  }
}
```

Give the `encoded` value to `parry init` (or `ES_API_KEY` in `.env`). `parry doctor` checks it with
`/_security/_authenticate`. For cross-cluster search (`customer:logs-*`), the key also needs remote index privileges
on the remote cluster.

## Caveats worth saying out loud in a briefing

- Coverage is measured over the time range only. A host that was quiet during it is missing from the list.
- DHCP churn can make one host look like several dark IPs. Shorter windows and DNS/DHCP data both help.
- An IP that only appears as a destination (scanned, never answered) still counts as dark. Filter by
  dataset before you quote numbers.
- The asset list is saved per case in this browser, under its own key. *Export case* includes it.
- A visibility badge says the SIEM *could* see a technique on that host with the data it collects. It does not say
  that anyone looked, or that an analytic exists in the SIEM.
- A host added by hand is scored on its subnet's network sources. That is what the SIEM could see of it from the
  wire, not a claim that the host has no agent: if it has one that simply is not shipping, say so in the note.
- A subnet tile's pie and counts come from the Elastic sync; hosts added by hand are counted separately ("1 added").
