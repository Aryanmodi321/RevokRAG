from pathlib import Path


def test_pytest_does_not_load_test_database_urls_from_backend_env_file():
    conftest = (Path(__file__).parent / "conftest.py").read_text(encoding="utf-8")

    assert "load_dotenv" not in conftest
    assert "dotenv" not in conftest
