# Tests

Everything here runs on a bare laptop: no OpenCTI, no Elasticsearch, no model server, no homelab.

```bash
uv sync                                   # Python 3.10+, dev dependencies included
uv run pytest -m "not e2e"                # unit, integration, isolation, security, scale (~2 min)
node --test tests/scoring/golden.test.mjs # scoring golden results (Node 18+)
uv run playwright install chromium        # once, for the browser tests (or set PARRY_E2E_CHROME=/path/to/chrome)
uv run pytest -m e2e                      # the hub over TLS + headless Chromium
```

## The fakes

| File | What it stands in for |
|---|---|
| `mock_octi.py` | OpenCTI's GraphQL API, executed with graphql-core against the **real** schema (`octi_schema/`, OpenCTI 6.9.29 and 7.261127.0). Per-user tokens, capabilities and markings, deterministic ids, label permission checks, history. `uv run python tests/mock_octi.py --port 4000` serves it for hands-on work. |
| `octi_seed.py` | The seed, built to break customer isolation: Acme and Globex both have `dc01` and share an IP, Acme's System was wrongly added to the Globex case, a TLP:RED note only alice may see, notes that mention hosts without referencing them, an XSS payload in a note, attack-chain relationships. Users: alice (can create labels and delete), bob and carol (cannot), reader (read-only). |
| `seed_octi.py` | The same seed written to a **test** OpenCTI with pycti, to check the hub against a real instance. Never point it at production. |
| `seed.py` + `mock_es.py` | The Elastic lab: ~30% agent coverage, a WEF collector, a Zeek sensor on two VLANs, a firewall that is the only thing seeing a third, a Docker-bridge IP clash. `seed.py` writes `docs.json`; `mock_es.py docs.json` serves it on port 9200 (only the queries the hub sends). |
| `mock_llm.py` | An OpenAI-compatible model server that records every prompt and answers with cited sentences (or an injection attempt). |
| `live.py` | Real sockets for the tests that need them: uvicorn in a thread, with TLS when given a certificate. |

## The layers

| Tests | What they prove |
|---|---|
| `scoring/golden.test.mjs` | `scoring/scoring.js` gives the results captured from the matrix's original inline code (`tools/capture_golden.mjs`), and the copy inlined in `PARRYMATRIX.html` is current. |
| `test_octi_schema.py` | Every query and mutation in `hub/octi.py` validates against both vendored OpenCTI schemas. |
| `test_chains_unit.py`, `test_store_config.py` | Step ↔ relationship mapping and ordering; storage, migrations, config precedence, secrets never in the profile file. |
| `test_api.py` | Every route against the seeded mock, as different analysts: binding, publish, resolution, intel, link, anchor, IR status, opnotes, attach, chains, layouts, statuses, audit. |
| `test_isolation.py` | Acme's `dc01` never shows Globex's notes, containers or steps, through any route. |
| `test_security.py` | 401 without a session, CSRF refused, cookie flags, login rate limit, idle timeout, tokens never on disk, XSS values returned as data, security headers and CSP, share-mode allowlist. |
| `test_events.py` | Server-sent events over a real socket: a teammate's write reaches every open map of the case; presence. |
| `test_llm.py` | No model: features hidden. Loopback only. Prompts hold bound-case notes only; injected text stays data. |
| `test_discovery_cli.py` | Elastic discovery through the hub; `parry init`, `purge-case`, `audit`, certificates, network-change watch. |
| `test_pages.py` | Every inline script in both pages parses, nothing inline that the CSP would block, the build is fresh. |
| `test_scale.py` (`-m scale`) | A 5,000-host map and a case with 2,000 notes: the host panel answers in under 2 s with a warm cache. |
| `e2e/` (`-m e2e`) | A real hub over TLS, headless Chromium: sign in, open the map, click a host, attach an unlinked note, draw a 3-step chain while a second analyst sees each step within 5 s; link, IR status, opnote, Create System; XSS in a hostname and a note render as text; Summarize (and hidden without a model); OpenCTI offline; a chain drawn in OpenCTI appears after Refresh; browser annotations imported once; pinned layouts; offline file mode unchanged; and the map's badges agree with PARRYMATRIX for every host and technique of the Elastic lab. |

The pages' CSP forbids `eval`, so the browser tests poll with `page.evaluate` instead of Playwright's
`wait_for_function`. Both pages expose a small read-only hook for them: `window.parryMap` (node positions on screen,
drawn steps, rings, badge status) and `window.parryMatrix` (the matrix's own status per exported node).

## Against a real OpenCTI (test instance only)

```bash
uv run python tools/octi_probe.py --url https://opencti-test.example --token <token> --case <case id> --host dc01
uv run python tools/octi_probe.py ... --write-test --save probe-out/   # also checks the write conventions on probe objects
uv run --with pycti python tests/seed_octi.py --url https://opencti-test.example --admin-token <admin> \
    --as alice=<token> --as bob=<token>                                    # the isolation seed, via pycti
```

## Hands-on

```bash
cd tests && uv run python seed.py && uv run python mock_es.py docs.json &      # Elastic lab on :9200
uv run python tests/mock_octi.py --port 4000 &                                # OpenCTI on :4000 (prints the seeded ids)
uv run parry --profile lab init --non-interactive --es-url http://127.0.0.1:9200 --octi-url http://127.0.0.1:4000
uv run parry --profile lab serve                                              # https://localhost:8443
```

Sign in with a seeded token (`octi_seed.TOKENS`), bind a PARRYMATRIX case to the printed `acme_case` id with customer
`acme`, build the asset list, publish, open the map.
