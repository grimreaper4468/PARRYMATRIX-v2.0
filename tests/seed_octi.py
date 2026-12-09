"""Write the colliding two-customer seed (tests/octi_seed.py) to a real OpenCTI TEST instance with pycti.

Never point this at production OpenCTI. Run it against a throwaway instance from OpenCTI's official Docker Compose
stack, same major version as production:

    uv run --with pycti python tests/seed_octi.py --url https://octi-test.lab --admin-token $ADMIN \
        --as alice=$ALICE_TOKEN --as bob=$BOB_TOKEN --as carol=$CAROL_TOKEN

Create the analyst accounts first (alice: edit + delete + manage labels; bob and carol: edit only; reader: read
only). Objects are created with each analyst's own token so authorship matches the mock; any user without
a token falls back to the admin token (a warning says so). Prints the case ids for tools/octi_probe.py and for
running the hub against the instance.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import octi_seed  # noqa: E402

TLP_RED = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"
OBS_TYPE = {"Hostname": "hostname", "IPv4-Addr": "ipv4-addr", "IPv6-Addr": "ipv6-addr", "Domain-Name": "domain-name"}


class PyctiBuilder:
    def __init__(self, url: str, admin_token: str, tokens: dict[str, str], verify: bool = True):
        from pycti import OpenCTIApiClient
        self.admin = OpenCTIApiClient(url, admin_token, ssl_verify=verify, log_level="error")
        self.clients = {k: OpenCTIApiClient(url, t, ssl_verify=verify, log_level="error") for k, t in tokens.items()}
        self.labels: dict[str, str] = {}
        self.warned: set[str] = set()

    def api(self, by: str | None):
        if by and by in self.clients:
            return self.clients[by]
        if by and by not in self.warned:
            print(f"warning: no token for {by}; creating their objects as the admin", file=sys.stderr)
            self.warned.add(by)
        return self.admin

    def _labels(self, values) -> list[str]:
        return [self.labels.get(v) or self.label(v)["id"] for v in values or []]

    def label(self, value):
        lab = self.admin.label.read_or_create_unchecked(value=value)
        self.labels[value] = lab["id"]
        return lab

    def case(self, name, labels=(), by=None):
        return self.api(by).case_incident.create(name=name, description="PARRY hub test seed", objectLabel=self._labels(labels))

    def system(self, name, description="", by=None, labels=()):
        return self.api(by).identity.create(type="System", name=name, description=description, objectLabel=self._labels(labels))

    def observable(self, kind, value, by=None):
        return self.api(by).stix_cyber_observable.create(observableData={"type": OBS_TYPE[kind], "value": value})

    def rel(self, src, dst, rtype="related-to", labels=(), description=None, start=None, stop=None, by=None):
        return self.api(by).stix_core_relationship.create(fromId=src["id"], toId=dst["id"], relationship_type=rtype,
                                                          description=description, start_time=start, stop_time=stop,
                                                          objectLabel=self._labels(labels))

    def note(self, abstract, content, objects, labels=(), by=None, markings=()):
        marks = [TLP_RED] if "TLP:RED" in markings else []
        return self.api(by).note.create(abstract=abstract, content=content, objects=[o["id"] for o in objects],
                                        objectLabel=self._labels(labels), objectMarking=marks, note_types=["analysis"])

    def report(self, name, objects, labels=(), by=None):
        return self.api(by).report.create(name=name, published="2026-11-28T00:00:00Z", report_types=["threat-report"],
                                          objects=[o["id"] for o in objects], objectLabel=self._labels(labels))

    def grouping(self, name, objects, labels=(), by=None):
        return self.api(by).grouping.create(name=name, context="suspicious-activity", objects=[o["id"] for o in objects],
                                            objectLabel=self._labels(labels))

    def attack_pattern(self, mitre_id, name):
        found = self.admin.attack_pattern.read(filters={"mode": "and", "filterGroups": [], "filters": [
            {"key": ["x_mitre_id"], "values": [mitre_id], "operator": "eq", "mode": "or"}]})
        return found or self.admin.attack_pattern.create(name=name, x_mitre_id=mitre_id)

    def indicator(self, name, pattern, main_type, based_on, by=None):
        api = self.api(by)
        ind = api.indicator.create(name=name, pattern=pattern, pattern_type="stix", x_opencti_main_observable_type=main_type,
                                   x_opencti_score=70)
        api.stix_core_relationship.create(fromId=ind["id"], toId=based_on["id"], relationship_type="based-on")
        return ind

    def sighting(self, of, where_name, first_seen, last_seen, count, by=None):
        org = self.admin.identity.create(type="Organization", name=where_name)
        return self.api(by).stix_sighting_relationship.create(fromId=of["id"], toId=org["id"], first_seen=first_seen,
                                                              last_seen=last_seen, count=count, createdBy=org["id"],
                                                              description=f"Sighted at {where_name}")

    def contain(self, container, refs):
        api = self.admin
        for r in refs:
            api.case_incident.add_stix_object_or_stix_relationship(id=container["id"], stixObjectOrStixRelationshipId=r["id"])


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--admin-token", required=True)
    ap.add_argument("--as", dest="users", action="append", default=[], help="user=token, e.g. alice=1234-...")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    a = ap.parse_args()
    if "prod" in a.url.lower():
        sys.exit("Refusing: this looks like a production URL. Seed a test instance only.")
    tokens = dict(u.split("=", 1) for u in a.users)
    b = PyctiBuilder(a.url, a.admin_token, tokens, verify=not a.insecure)
    refs = octi_seed.seed(b)
    print(json.dumps({"acme_case": refs["acme"]["id"], "globex_case": refs["globex"]["id"],
                      "dc01_acme": refs["dc01_acme"]["id"], "dc01_globex": refs["dc01_globex"]["id"]}, indent=1))


if __name__ == "__main__":
    main()
