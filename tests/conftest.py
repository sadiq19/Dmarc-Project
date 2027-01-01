import pytest


@pytest.fixture(autouse=True)
def temporary_folder(tmp_path, monkeypatch):
    """Keep tests away from the real reports folder."""
    monkeypatch.chdir(tmp_path)
