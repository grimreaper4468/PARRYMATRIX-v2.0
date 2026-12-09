"""Both front ends: every inline script parses, the build is fresh, nothing inline that the CSP would block."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / "PARRYMATRIX.html", ROOT / "map" / "dist" / "map.html"]
SCRIPT = re.compile(r"<script(?P<a>[^>]*)>(?P<b>.*?)</script>", re.S | re.I)


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_inline_scripts_parse(page, tmp_path):
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    html = page.read_text(encoding="utf-8")
    blocks = [m.group("b") for m in SCRIPT.finditer(html) if "json" not in m.group("a").lower()]
    assert blocks
    for i, js in enumerate(blocks):
        f = tmp_path / f"b{i}.js"
        f.write_text(js, encoding="utf-8")
        r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, f"{page.name} script #{i}: {r.stderr[:600]}"


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_no_inline_handlers_or_javascript_urls(page):
    html = page.read_text(encoding="utf-8")
    # ignore the minified vendor libraries, look at markup and our own template strings
    own = re.sub(r"<script>(?:/\*\*|\(function webpackUniversalModuleDefinition|!function)[\s\S]*?</script>", "", html)
    assert not re.search(r"""<[a-z][^>]*\son[a-z]+\s*=\s*["']""", own), "inline event handler attribute (blocked by the CSP)"
    assert "javascript:" not in own.replace("javascript:alert", "")


def test_build_is_fresh():
    r = subprocess.run(["python", str(ROOT / "build.py"), "--check"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
