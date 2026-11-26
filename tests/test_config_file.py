"""
tests/test_config_file.py — TOML 配置加载器与 CLI 合成隧道测试。

约定：一个 test_<module>.py 对应一个模块，Test* 类分组。
"""

import json
import textwrap

import pytest

from tls_wrapper.config import (
    TunnelSpec,
    load_config_file,
    parse_client_args,
    parse_server_args,
)


def _write(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(textwrap.dedent(content), encoding="utf-8")
    return str(p)


VALID_SERVER = """
    [log]
    level = "DEBUG"

    [defaults]
    buffer_size = 32768

    [[tunnel]]
    name = "lobby"
    listen = "0.0.0.0:25565"
    target = "127.0.0.1:25565"
    cert = "certs/lobby.crt"
    key = "certs/lobby.key"
    proxy_protocol = true
    server_name = "Lobby"

    [[tunnel]]
    name = "minigame"
    listen = "0.0.0.0:25575"
    target = "127.0.0.1:25575"
    cert = "certs/mg.crt"
    key = "certs/mg.key"
    buffer_size = 65536
    allow_anonymous_ping = false
    """


class TestLoadServerConfig:
    def test_two_tunnels_parsed(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = load_config_file(path, "server")
        assert cfg.mode == "server"
        assert len(cfg.tunnels) == 2
        assert [t.name for t in cfg.tunnels] == ["lobby", "minigame"]

    def test_precedence_tunnel_over_defaults_over_builtin(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = load_config_file(path, "server")
        lobby, mg = cfg.tunnels
        # lobby 未设 buffer_size → 继承 defaults 32768
        assert lobby.buffer_size == 32768
        # minigame 显式覆盖 → 65536
        assert mg.buffer_size == 65536

    def test_server_fields(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = load_config_file(path, "server")
        lobby = cfg.tunnels[0]
        assert lobby.proxy_protocol is True
        assert lobby.server_name == "Lobby"
        assert lobby.cert_file == "certs/lobby.crt"
        assert cfg.tunnels[1].allow_anonymous_ping is False

    def test_log_level_from_file(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = load_config_file(path, "server")
        assert cfg.log.level == "DEBUG"

    def test_ipv6_listen(self, tmp_path):
        content = """
            [[tunnel]]
            listen = "[::1]:25565"
            target = "[::1]:25566"
            cert = "c"
            key = "k"
            """
        path = _write(tmp_path, "v6.toml", content)
        cfg = load_config_file(path, "server")
        assert cfg.tunnels[0].listen_host == "::1"
        assert cfg.tunnels[0].listen_port == 25565

    def test_server_missing_cert_errors(self, tmp_path):
        content = """
            [[tunnel]]
            name = "nocert"
            listen = "0.0.0.0:25565"
            target = "127.0.0.1:25565"
            """
        path = _write(tmp_path, "bad.toml", content)
        with pytest.raises(ValueError, match="nocert"):
            load_config_file(path, "server")

    def test_empty_tunnels_errors(self, tmp_path):
        path = _write(tmp_path, "empty.toml", "[log]\nlevel=\"INFO\"\n")
        with pytest.raises(ValueError, match="tunnel"):
            load_config_file(path, "server")

    def test_duplicate_listen_errors(self, tmp_path):
        content = """
            [[tunnel]]
            name = "a"
            listen = "0.0.0.0:25565"
            target = "127.0.0.1:1"
            cert = "c"
            key = "k"

            [[tunnel]]
            name = "b"
            listen = "0.0.0.0:25565"
            target = "127.0.0.1:2"
            cert = "c"
            key = "k"
            """
        path = _write(tmp_path, "dup.toml", content)
        with pytest.raises(ValueError, match="重复"):
            load_config_file(path, "server")

    def test_unknown_key_names_tunnel(self, tmp_path):
        content = """
            [[tunnel]]
            name = "oops"
            listen = "0.0.0.0:25565"
            target = "127.0.0.1:1"
            cert = "c"
            key = "k"
            frobnicate = true
            """
        path = _write(tmp_path, "unknown.toml", content)
        with pytest.raises(ValueError, match="oops"):
            load_config_file(path, "server")


class TestLoadClientConfig:
    def test_two_tunnels(self, tmp_path):
        content = """
            [[tunnel]]
            name = "lobby"
            listen = "127.0.0.1:25565"
            target = "tls.example.com:25565"
            ca_cert = "certs/ca.crt"

            [[tunnel]]
            name = "mg"
            listen = "127.0.0.1:25575"
            target = "tls.example.com:25575"
            client_cert = "certs/mine.crt"
            client_key = "certs/mine.key"
            ignore_server_cert_check = true
            sni = "tls.example.com"
            """
        path = _write(tmp_path, "cli.toml", content)
        cfg = load_config_file(path, "client")
        assert cfg.mode == "client"
        assert len(cfg.tunnels) == 2
        assert cfg.tunnels[0].ca_file == "certs/ca.crt"
        assert cfg.tunnels[1].sni == "tls.example.com"
        assert cfg.tunnels[1].ignore_server_cert_check is True

    def test_client_needs_ca_or_ignore(self, tmp_path):
        content = """
            [[tunnel]]
            name = "ninsecure"
            listen = "127.0.0.1:25565"
            target = "example.com:25565"
            """
        path = _write(tmp_path, "cli.toml", content)
        with pytest.raises(ValueError, match="ninsecure"):
            load_config_file(path, "client")

    def test_defaults_buffer_applies(self, tmp_path):
        content = """
            [defaults]
            buffer_size = 16384

            [[tunnel]]
            listen = "127.0.0.1:25565"
            target = "example.com:25565"
            ignore_server_cert_check = true
            """
        path = _write(tmp_path, "cli.toml", content)
        cfg = load_config_file(path, "client")
        assert cfg.tunnels[0].buffer_size == 16384


class TestIdentityMap:
    def test_server_tunnel_loads_identity_store(self, tmp_path):
        imap = tmp_path / "identity_map.json"
        imap.write_text(
            json.dumps({"version": 1, "auth_mode": "username", "identities": {}}),
            encoding="utf-8",
        )
        content = f"""
            [[tunnel]]
            name = "auth"
            listen = "0.0.0.0:25565"
            target = "127.0.0.1:25565"
            cert = "c"
            key = "k"
            identity_map = "{imap.as_posix()}"
            """
        path = _write(tmp_path, "srv.toml", content)
        cfg = load_config_file(path, "server")
        assert cfg.tunnels[0].identity_store is not None


class TestCLISynthesis:
    def test_server_cli_single_tunnel_equivalence(self):
        cfg = parse_server_args([
            "--listen", "0.0.0.0:25566", "--target", "127.0.0.1:25566",
            "--cert", "c", "--key", "k", "--proxy-protocol",
        ])
        assert len(cfg.tunnels) == 1
        t = cfg.tunnels[0]
        assert isinstance(t, TunnelSpec)
        assert t.listen_port == 25566 and t.target_port == 25566
        assert t.proxy_protocol is True
        assert t.buffer_size == 65536

    def test_server_cert_required_without_config(self):
        with pytest.raises(SystemExit):
            parse_server_args(["--listen", "0.0.0.0:25565"])

    def test_client_server_required_without_config(self):
        with pytest.raises(SystemExit):
            parse_client_args([])

    def test_client_cli_single_tunnel(self):
        cfg = parse_client_args(["-s", "example.com:25565", "--ca-cert", "ca.crt"])
        assert len(cfg.tunnels) == 1
        assert cfg.tunnels[0].target_host == "example.com"
        assert cfg.tunnels[0].ca_file == "ca.crt"

    def test_cli_config_overrides_log(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = parse_server_args(["--config", path, "--log-level", "ERROR"])
        # 文件里是 DEBUG，但 CLI 显式 ERROR 应覆盖
        assert cfg.log.level == "ERROR"

    def test_cli_config_mode_ignores_connection_flags(self, tmp_path):
        path = _write(tmp_path, "srv.toml", VALID_SERVER)
        cfg = parse_server_args(["--config", path, "--cert", "IGNORED"])
        assert cfg.tunnels[0].cert_file == "certs/lobby.crt"
