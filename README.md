# PARRYMATRIX and the PARRY hub

PARRYMATRIX maps a case's adversary techniques to ATT&CK → D3FEND → Engage (+ ATLAS) and scores what the
customer's SIEM can actually see. The **map** draws the customer's estate from Elastic: subnets, hosts, dark IPs,
sensors, log flow and key terrain. The **PARRY hub** is a small local server, one per analyst laptop, that ties
both pages to **OpenCTI**, the team's system of record. Click a host on the map and you see everything OpenCTI holds
on it. Draw the attack chain on the map and it lands in the OpenCTI case, attributed to you, with a visibility badge on
every hop.

Both pages are single HTML files with their data embedded. They still open straight from disk on an air-gapped
network, where they work without the hub's features.

## What's in the repo

| Path | What |
|---|---|
| `PARRYMATRIX.html` | The matrix: ATT&CK v20 / D3FEND / Engage / ATLAS data embedded, SIEM visibility, assets & telemetry from Elastic, key terrain, high-value TTPs, OpenCTI case binding, **Publish to map**. |
| `map/` | The map viewer. `app.src.html` (the viewer) and `hub.js` (its hub mode) are the sources; `vendor/` holds Cytoscape.js + fcose, DOMPurify and marked (versions and hashes in `vendor/VERSIONS.md`); `dist/map.html` is the built single file. |
| `scoring/scoring.js` | The visibility scoring, shared by both pages so the map's badges and the matrix never disagree. |
| `build.py` | Inlines `scoring.js` into both pages and builds `map/dist/map.html`. Run it after editing any of those sources; `--check` fails if an output is stale. |
| `hub/` | The hub (FastAPI): Elastic discovery, OpenCTI client and conventions, host resolution, intel, attack chains, live updates, local model, CLI. |
| `CONVENTIONS.md` | How hosts, opnotes, IR status and attack chains are modelled in OpenCTI. Read it before the first engagement. |
| `ASSETMAP_SCHEMA.md`, `assetmap-1.schema.json` | The asset-map format PARRYMATRIX exports and publishes, and its JSON Schema (the hub validates every publish against it). |
| `tools/` | `octi_probe.py` checks a real OpenCTI against every query the hub uses; `fetch_octi_schema.py` refreshes the vendored schemas; `capture_golden.mjs` re-captures the scoring golden results. |
| `tests/` | A schema-faithful mock OpenCTI, the fake Elasticsearch lab, unit/integration/isolation/security tests, browser end-to-end tests. See `tests/README.md`. |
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
| `parry purge-case <id>` | Deletes a case's snapshots, layouts, aliases and cache from the hub (the binding and the audit log stay). |
| `parry audit [--case <id>]` | Prints the append-only log of everything the hub wrote, and who asked. |

## Working a case

1. Open **https://localhost:8443/** (PARRYMATRIX) and sign in to the hub with your **OpenCTI API token**. The hub
   checks it with OpenCTI and keeps it in memory for the session only. Every change it makes in OpenCTI is made as you.
2. **Case details → OpenCTI case**: paste the case URL or id and the customer slug, then save. The hub binds the case
   and checks its `cust:` label (and offers to add it).
3. **Assets & telemetry → Build asset list from Elastic** (the hub runs the queries; credentials never reach the browser).
4. **Publish to map**. Teammates with the map open are told a new map is there.

### The map in hub mode (`/map?case=<id>`)

- **Intel tab**: click a host or IP. A chip says *Linked*, *Possible matches* (nothing is assumed: link the right one)
  or *Not in OpenCTI* (*Create System in case*). Then, scoped to this customer: cases and reports, opnotes (Markdown,
  sanitized), unlinked mentions (notes that name the host without referencing it, with **Attach host**), chain steps,
  relationships, sightings and indicators, each opening in OpenCTI. Set the IR status (the node ring) and write a
  **New opnote** from the same tab.
- **Attack chains**: **Draw chain**, pick or name the chain, click the source host then the target host (the
  *External* node stands for attacker infrastructure). The step form takes the ATT&CK technique (searchable), first
  evidence time (UTC), optional end, evidence and an existing opnote. The **Chains** tab lists the steps in order with
  edit and delete, replays them on a timeline, selects one chain or shows *Chain only*, copies a chain as a Markdown
  table for the report. In Overview, steps between hosts collapse onto their subnet tiles.
- **Visibility badges**: each step is *Visible*, *Partial* or *Blind* for its technique on the target host (the source
  host when the target is external), from that host's own telemetry plus the network sources that see it. The tooltip
  names the sources, or what is missing. Same scoring as PARRYMATRIX.
- **Live**: a teammate's step, link, status or note shows up within seconds; OpenCTI is re-read every 60 s and on
  **Refresh**; the header shows who else has the case open. Dragging nodes pins the layout for everyone.
- Filters: `ir:compromised`, `chain:initial-access` alongside the existing ones. **Export image** adds the selected
  chain's steps under the picture.
- Without a hub (the file opened from disk, or an export dropped on it) the map works exactly as before.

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
