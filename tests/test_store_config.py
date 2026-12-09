"""SQLite store (migrations, retention, append-only audit, cache) and settings precedence."""
import json
import sqlite3

import pytest

from hub.config import ConfigError, load_settings, read_config, save_profile
from hub.store import SNAPSHOTS_KEPT, Store


@pytest.fixture
def st(tmp_path):
    s = Store(tmp_path / "hub.db")
    yield s
    s.close()


def test_migrations_idempotent(tmp_path):
    a = Store(tmp_path / "x.db")
    v = a.migrate()
    a.close()
    b = Store(tmp_path / "x.db")
    assert b.migrate() == v == 1
    b.close()


def test_snapshots_keep_last_five(st):
    for i in range(8):
        st.add_snapshot("c1", {"n": i}, "alice")
    assert st.snapshot_count("c1") == SNAPSHOTS_KEPT
    assert st.latest_snapshot("c1")["assetmap"] == {"n": 7}


def test_audit_is_append_only(st):
    st.audit("alice", "x", "c1", {"a": 1})
    with pytest.raises(sqlite3.DatabaseError):
        st.db.execute("UPDATE audit SET action='y'")
    with pytest.raises(sqlite3.DatabaseError):
        st.db.execute("DELETE FROM audit")
    assert st.audit_rows()[0]["detail"] == {"a": 1}


def test_cache_ttl_and_prefix(st):
    st.cache_set("c1|o|u1|case", {"v": 1}, ttl=60)
    st.cache_set("c1|o|u2|case", {"v": 2}, ttl=-1)
    st.cache_set("c10|o|u1|case", {"v": 3}, ttl=60)
    assert st.cache_get("c1|o|u1|case") == {"v": 1}
    assert st.cache_get("c1|o|u2|case") is None          # expired
    st.cache_drop_prefix("c1|")
    assert st.cache_get("c1|o|u1|case") is None
    assert st.cache_get("c10|o|u1|case") == {"v": 3}     # c10 is not c1


def test_purge_case(st):
    st.set_binding("c1", "octi", "Case", "acme", "alice")
    st.add_snapshot("c1", {}, "alice")
    st.set_alias("c1", "host:dc01", "s1", "auto", "alice")
    st.set_layout("c1", "subnets", {"host:dc01": {"x": 1, "y": 2}}, "alice")
    st.cache_set("c1|octi|u|case", {}, 60)
    n = st.purge_case("c1")
    assert n == {"snapshots": 1, "layouts": 1, "aliases": 1, "cache": 1}
    assert st.get_binding("c1")                           # binding and audit are the engagement record


def env(tmp_path, **kw):
    e = {"PARRY_CONFIG_DIR": str(tmp_path / "cfg"), "PARRY_DATA_DIR": str(tmp_path / "data")}
    e.update(kw)
    return e


def test_precedence_env_over_dotenv_over_profile(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    save_profile(tmp_path / "cfg", "acme", {"es_url": "https://from-profile:9200", "host_indices": "prof-*"})
    (tmp_path / ".env").write_text("ES_URL=https://from-dotenv:9200\nNET_INDICES=dot-*\n")
    s = load_settings("acme", env(tmp_path), use_keyring=False)
    assert s.es_url == "https://from-dotenv:9200" and s.host_indices == "prof-*" and s.net_indices == "dot-*"
    s = load_settings("acme", env(tmp_path, ES_URL="https://from-env:9200"), use_keyring=False)
    assert s.es_url == "https://from-env:9200"
    assert str(s.db_path).endswith("profiles/acme/hub.db".replace("/", __import__("os").sep))


def test_secrets_never_written(tmp_path):
    save_profile(tmp_path / "cfg", "acme", {"es_url": "x", "es_api_key": "SECRET", "model_api_key": "SECRET2"})
    raw = (tmp_path / "cfg" / "config.json").read_text()
    assert "SECRET" not in raw
    assert read_config(tmp_path / "cfg")["default_profile"] == "acme"


def test_profile_names_and_types(tmp_path):
    with pytest.raises(ConfigError):
        load_settings("../etc", env(tmp_path), use_keyring=False)
    s = load_settings("p1", env(tmp_path, ES_VERIFY_TLS="false", PAGE_SIZE="250", PRIVATE_CIDRS="10.0.0.0/8, 192.168.0.0/16"),
                      use_keyring=False)
    assert s.es_verify_tls is False and s.page_size == 250 and s.private_cidrs == ["10.0.0.0/8", "192.168.0.0/16"]
    assert json.loads(json.dumps(s.public()))["es_api_key"] == ""
