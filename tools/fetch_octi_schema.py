"""Vendor OpenCTI's GraphQL schema for a release, so tests check the hub's queries against YOUR version.

    uv run python tools/fetch_octi_schema.py 6.9.29        # writes tests/octi_schema/opencti-6.9.29.graphql.gz

OpenCTI splits its schema across config/schema/opencti.graphql and one .graphql per module, each declaring its own
`type Query`/`type Mutation`, and merges them at runtime (graphql-tools mergeTypeDefs). This fetches those files
for the tag (sparse git checkout, no blobs beyond them), merges same-named types field by field, drops
directives (@auth etc. don't matter for validating queries) and writes one gzipped SDL file.
"""
from __future__ import annotations

import gzip
import subprocess
import sys
import tempfile
from pathlib import Path

from graphql import build_schema, parse, print_ast
from graphql.language import REMOVE, Visitor, visit
from graphql.language import ast as A

REPO = "https://github.com/OpenCTI-Platform/opencti"
OUT = Path(__file__).resolve().parent.parent / "tests" / "octi_schema"
KINDS = (A.ObjectTypeDefinitionNode, A.ObjectTypeExtensionNode, A.InterfaceTypeDefinitionNode, A.InterfaceTypeExtensionNode,
         A.InputObjectTypeDefinitionNode, A.InputObjectTypeExtensionNode, A.EnumTypeDefinitionNode, A.EnumTypeExtensionNode,
         A.UnionTypeDefinitionNode, A.UnionTypeExtensionNode, A.ScalarTypeDefinitionNode, A.ScalarTypeExtensionNode)
BASE = {A.ObjectTypeExtensionNode: A.ObjectTypeDefinitionNode, A.InterfaceTypeExtensionNode: A.InterfaceTypeDefinitionNode,
        A.InputObjectTypeExtensionNode: A.InputObjectTypeDefinitionNode, A.EnumTypeExtensionNode: A.EnumTypeDefinitionNode,
        A.UnionTypeExtensionNode: A.UnionTypeDefinitionNode, A.ScalarTypeExtensionNode: A.ScalarTypeDefinitionNode}


class _StripDirectives(Visitor):
    def enter_directive(self, node, *args):
        return REMOVE


def merge(files: list[Path]) -> str:
    order, types = [], {}
    for f in files:
        doc = visit(parse(f.read_text(encoding="utf-8"), no_location=True), _StripDirectives())
        for d in doc.definitions:
            if isinstance(d, (A.DirectiveDefinitionNode, A.SchemaDefinitionNode, A.SchemaExtensionNode)):
                continue
            if not isinstance(d, KINDS):
                raise SystemExit(f"unexpected {type(d).__name__} in {f}")
            kind, name = BASE.get(type(d), type(d)), d.name.value
            t = types.get(name)
            if t is None:
                t = types[name] = {"kind": kind, "desc": getattr(d, "description", None), "interfaces": [], "fields": {},
                                   "values": {}, "types": {}}
                order.append(name)
            for i in getattr(d, "interfaces", None) or ():
                if i.name.value not in [x.name.value for x in t["interfaces"]]:
                    t["interfaces"].append(i)
            for fld in getattr(d, "fields", None) or ():
                t["fields"].setdefault(fld.name.value, fld)
            if kind is A.EnumTypeDefinitionNode:
                for v in getattr(d, "values", None) or ():
                    t["values"].setdefault(v.name.value, v)
            for u in getattr(d, "types", None) or ():
                t["types"].setdefault(u.name.value, u)
    defs = []
    for name in order:
        t, nm = types[name], A.NameNode(value=name)
        k = t["kind"]
        if k in (A.ObjectTypeDefinitionNode, A.InterfaceTypeDefinitionNode):
            defs.append(k(name=nm, description=t["desc"], interfaces=tuple(t["interfaces"]), directives=(), fields=tuple(t["fields"].values())))
        elif k is A.InputObjectTypeDefinitionNode:
            defs.append(k(name=nm, description=t["desc"], directives=(), fields=tuple(t["fields"].values())))
        elif k is A.EnumTypeDefinitionNode:
            defs.append(k(name=nm, description=t["desc"], directives=(), values=tuple(t["values"].values())))
        elif k is A.UnionTypeDefinitionNode:
            defs.append(k(name=nm, description=t["desc"], directives=(), types=tuple(t["types"].values())))
        else:
            defs.append(k(name=nm, description=t["desc"], directives=()))
    return print_ast(A.DocumentNode(definitions=tuple(defs)))


def fetch(tag: str, workdir: Path) -> Path:
    src = workdir / "opencti"
    run = lambda *c: subprocess.run(c, cwd=src if src.exists() else workdir, check=True, capture_output=True)  # noqa: E731
    run("git", "clone", "-q", "--depth", "1", "--branch", tag, "--filter=blob:none", "--no-checkout", REPO, str(src))
    run("git", "sparse-checkout", "init", "--no-cone")
    run("git", "sparse-checkout", "set", "--no-cone", "opencti-platform/opencti-graphql/config/schema/*.graphql",
        "opencti-platform/opencti-graphql/src/**/*.graphql")
    run("git", "checkout", "-q", tag)
    return src / "opencti-platform" / "opencti-graphql"


def main(tag: str) -> None:
    with tempfile.TemporaryDirectory() as d:
        root = fetch(tag, Path(d))
        files = [root / "config" / "schema" / "opencti.graphql"] + sorted((root / "src").rglob("*.graphql"))
        sdl = merge(files)
    s = build_schema(sdl)
    OUT.mkdir(parents=True, exist_ok=True)
    out = OUT / f"opencti-{tag}.graphql.gz"
    with gzip.open(out, "wt", encoding="utf-8") as fh:
        fh.write(sdl)
    print(f"{out}: {len(s.type_map)} types, {len(s.query_type.fields)} queries, {len(s.mutation_type.fields)} mutations")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
