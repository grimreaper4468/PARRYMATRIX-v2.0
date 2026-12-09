"""Build step: one copy of the scoring logic, two front ends that still open straight from disk.

    python build.py            inline scoring/scoring.js into PARRYMATRIX.html and build map/dist/map.html
    python build.py --check    exit 1 if either output is stale (run by the tests and CI)

PARRYMATRIX.html is edited in place: only the block between /*<parry-scoring>*/ and /*</parry-scoring>*/ changes.
map/dist/map.html = map/app.src.html with these placeholders filled:
    <!--LIBS-->           map/vendor/*.js (Cytoscape + fcose, DOMPurify, marked), see map/vendor/VERSIONS.md
    /*<!--HUB-->*/        map/hub.js, the hub mode, inside the viewer's own script (it shares the viewer's scope)
    <!--SCORING-->        scoring/scoring.js
    <!--SCORING_DATA-->   the scoring subset of PARRYMATRIX's embedded ATT&CK data (same data as the matrix)
    <!--SAMPLE-->         map/sample-assetmap.json (synthetic demo; --no-sample leaves it out)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCORING = ROOT / "scoring" / "scoring.js"
MATRIX = ROOT / "PARRYMATRIX.html"
MAP_SRC = ROOT / "map" / "app.src.html"
MAP_HUB = ROOT / "map" / "hub.js"
MAP_OUT = ROOT / "map" / "dist" / "map.html"
SAMPLE = ROOT / "map" / "sample-assetmap.json"
VENDOR = ["cytoscape.min.js", "layout-base.js", "cose-base.js", "cytoscape-fcose.js", "purify.min.js", "marked.umd.js"]
START, END = "/*<parry-scoring>*/", "/*</parry-scoring>*/"


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")  # universal newlines: CRLF in a vendored file becomes LF


def script(js: str) -> str:
    return "<script>" + js.replace("</script", "<\\/script") + "</script>\n"


def matrix_data(html: str) -> dict:
    i = html.index('<script id="data" type="application/json">')
    return json.loads(html[html.index(">", i) + 1:html.index("</script>", i)])


def scoring_subset(d: dict) -> dict:
    """Only what scoring and the technique search need: names, tactics, platforms, analytics' sources."""
    techs = {k: {"n": t["n"], "t": t["t"], "p": t.get("p", []),
                 "an": [{"id": a["id"], "det": a.get("det"), "pl": a["pl"], "r": a["r"], "ld": a.get("ld", [])} for a in t["an"]]}
             for k, t in d["techs"].items()}
    return {"meta": d["meta"], "tactics": d["tactics"], "techs": techs, "cats": d["cats"], "raw": d["raw"],
            "rawcat": d["rawcat"], "dcs": d["dcs"]}


def build_matrix(scoring_js: str, html: str) -> str:
    a, b = html.index(START) + len(START), html.index(END)
    return html[:a] + "\n" + scoring_js.replace("</script", "<\\/script").strip() + "\n" + html[b:]


def build_map(scoring_js: str, data: dict, with_sample: bool = True) -> str:
    src = read(MAP_SRC)
    for ph in ("<!--LIBS-->", "<!--SCORING-->", "<!--SCORING_DATA-->", "<!--SAMPLE-->", "/*<!--HUB-->*/"):
        if src.count(ph) != 1:
            raise SystemExit(f"{MAP_SRC} must contain {ph} exactly once")
    libs = "".join(script(read(ROOT / "map" / "vendor" / n)) for n in VENDOR)
    sub = json.dumps(scoring_subset(data), separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    sample = read(SAMPLE).replace("</", "<\\/") if with_sample else ""
    hub = read(MAP_HUB).replace("</script", "<\\/script").strip()
    return (src.replace("/*<!--HUB-->*/", hub).replace("<!--LIBS-->", libs).replace("<!--SCORING-->", script(scoring_js))
            .replace("<!--SCORING_DATA-->", sub).replace("<!--SAMPLE-->", sample))


def main(argv: list[str]) -> int:
    check = "--check" in argv
    scoring_js = read(SCORING)
    html = read(MATRIX)
    new_html = build_matrix(scoring_js, html)
    new_map = build_map(scoring_js, matrix_data(new_html), "--no-sample" not in argv)
    stale = []
    if new_html != html:
        stale.append(MATRIX)
    if not MAP_OUT.exists() or read(MAP_OUT) != new_map:
        stale.append(MAP_OUT)
    if check:
        for p in stale:
            print(f"stale: {p.relative_to(ROOT)} (run python build.py)")
        return 1 if stale else 0
    if MATRIX in stale:
        MATRIX.write_text(new_html, encoding="utf-8", newline="\n")
    MAP_OUT.parent.mkdir(parents=True, exist_ok=True)
    MAP_OUT.write_text(new_map, encoding="utf-8", newline="\n")
    print(f"{MATRIX.name}: scoring inlined ({len(scoring_js):,} chars){'' if MATRIX in stale else ' (unchanged)'}")
    print(f"{MAP_OUT.relative_to(ROOT)}: {len(new_map.encode()):,} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
