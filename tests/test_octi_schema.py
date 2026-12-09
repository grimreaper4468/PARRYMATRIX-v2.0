"""Every query and mutation the hub sends is valid against the real OpenCTI schema (6.9.29 and 7.x).

The schemas are the platform's own .graphql files merged the way OpenCTI merges them at runtime
(tools/fetch_octi_schema.py). Add your on-prem version with that tool and this test covers it too.
"""
import gzip
from pathlib import Path

import pytest
from graphql import build_schema, parse, validate

from hub.octi import QUERIES

SCHEMAS = sorted((Path(__file__).parent / "octi_schema").glob("opencti-*.graphql.gz"))


@pytest.fixture(scope="module", params=SCHEMAS, ids=lambda p: p.name.removeprefix("opencti-").removesuffix(".graphql.gz"))
def schema(request):
    return build_schema(gzip.open(request.param, "rt", encoding="utf-8").read())


def test_schemas_are_vendored():
    names = {p.name for p in SCHEMAS}
    assert "opencti-6.9.29.graphql.gz" in names and "opencti-7.261127.0.graphql.gz" in names


@pytest.mark.parametrize("name", sorted(QUERIES))
def test_query_is_valid(schema, name):
    errors = validate(schema, parse(QUERIES[name]))
    assert not errors, [e.message for e in errors]


def test_plan_sketch_fromOrToId_needs_a_list(schema):
    """Milestone 0 finding: the plan's HostRels sketch passes String! where OpenCTI expects [String]."""
    sketch = """query HostRels($id: String!) { stixCoreRelationships(fromOrToId: $id, first: 200) { edges { node { id } } } }"""
    errors = validate(schema, parse(sketch))
    assert errors and "[String]" in errors[0].message
    fixed = sketch.replace("$id: String!", "$id: [String]")
    assert not validate(schema, parse(fixed))


def test_filter_keys_are_lists(schema):
    f = schema.type_map["Filter"]
    assert str(f.fields["key"].type) == "[String!]!"
