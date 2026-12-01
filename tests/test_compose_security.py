from pathlib import Path


def test_default_compose_api_port_is_loopback_only() -> None:
    compose = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    content = compose.read_text(encoding="utf-8")

    assert '"127.0.0.1:8000:8000"' in content
    assert '"8000:8000"' not in content
