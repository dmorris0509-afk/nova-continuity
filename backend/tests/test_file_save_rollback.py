from pathlib import Path

import pytest
from sqlalchemy import select

import backend.main as main
from backend.models import Event, FileEvent


def test_file_save_restores_previous_bytes_when_database_commit_fails(client, db_session, monkeypatch):
    target = Path(main.BASE_WORKSPACE) / "rollback.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"original-content")
    before_events = db_session.execute(select(Event)).scalars().all()
    before_file_events = db_session.execute(select(FileEvent)).scalars().all()

    def fail_commit():
        raise RuntimeError("injected database commit failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)
    response = client.post("/file/save", json={"path": "rollback.txt", "content": "replacement"})
    assert response.status_code == 503

    assert target.read_bytes() == b"original-content"
    assert not list(target.parent.glob(".nova-*"))
    assert len(db_session.execute(select(Event)).scalars().all()) == len(before_events)
    assert len(db_session.execute(select(FileEvent)).scalars().all()) == len(before_file_events)


def test_file_save_removes_new_file_when_database_commit_fails(client, db_session, monkeypatch):
    target = Path(main.BASE_WORKSPACE) / "new-on-failure.txt"
    assert not target.exists()

    def fail_commit():
        raise RuntimeError("injected database commit failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)
    response = client.post("/file/save", json={"path": "new-on-failure.txt", "content": "must-not-remain"})
    assert response.status_code == 503

    assert not target.exists()
    assert not list(target.parent.glob(".nova-*"))


def test_file_save_rejects_symlinked_parent_directory(client, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    protected = outside / "protected.txt"
    protected.write_text("unchanged", encoding="utf-8")
    workspace = Path(main.BASE_WORKSPACE)
    link = workspace / "linked-dir"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks unavailable on this filesystem")

    response = client.post("/file/save", json={"path": "linked-dir/protected.txt", "content": "overwrite"})
    assert response.status_code == 400
    assert protected.read_text(encoding="utf-8") == "unchanged"


def test_file_save_reports_manual_reconciliation_when_compensation_fails(client, db_session, monkeypatch):
    target = Path(main.BASE_WORKSPACE) / "compensation-failed.txt"
    assert not target.exists()

    def fail_commit():
        raise RuntimeError("injected database commit failure")

    def fail_remove(_parent_fd, _name):
        raise OSError("injected filesystem compensation failure")

    monkeypatch.setattr(db_session, "commit", fail_commit)
    monkeypatch.setattr(main, "remove_file", fail_remove)
    response = client.post("/file/save", json={"path": "compensation-failed.txt", "content": "remains-on-disk"})

    assert response.status_code == 503
    assert "manual reconciliation required" in response.json()["detail"]
    assert "compensation-failed.txt" in response.json()["detail"]
    # This is an intentionally injected irrecoverable boundary: the response
    # must not claim the file was rolled back when the compensation failed.
    assert target.read_text(encoding="utf-8") == "remains-on-disk"
