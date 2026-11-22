"""Security and durability tests for streamed artifact storage."""

from __future__ import annotations

import hashlib
import io
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from sandboxlab.core.artifacts import (
    ArtifactIntegrityError,
    ArtifactNotFoundError,
    ArtifactQuotaExceededError,
    ArtifactStore,
    ArtifactTooLargeError,
    InvalidArtifactNameError,
    sanitize_filename,
)


def test_upload_is_streamed_and_metadata_survives_reopen(tmp_path):
    class OneByteStream(io.BytesIO):
        def read(self, size=-1):
            return super().read(1 if size else size)

    payload = b"artifact\x00bytes\n" * 100
    store = ArtifactStore(tmp_path / "artifacts", chunk_size=7)
    artifact = store.upload(
        "job-1", "result.txt", OneByteStream(payload), mime="text/plain"
    )

    assert artifact.id != artifact.name
    assert len(artifact.id) == 32
    assert artifact.size == len(payload)
    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.to_dict() == {
        "id": artifact.id,
        "job_id": "job-1",
        "name": "result.txt",
        "size": len(payload),
        "sha256": artifact.sha256,
        "mime": "text/plain",
        "created_at": artifact.created_at,
    }
    assert "path" not in artifact.to_dict()

    reopened = ArtifactStore(tmp_path / "artifacts", chunk_size=7)
    with reopened.open(artifact.id) as stream:
        assert stream.read(5) == payload[:5]
        assert stream.read() == payload[5:]
    assert list(reopened.iter_chunks(artifact.id, chunk_size=3)) == [
        payload[index : index + 3] for index in range(0, len(payload), 3)
    ]


@pytest.mark.parametrize(
    ("supplied", "expected"),
    [
        ("../../outside.txt", "outside.txt"),
        ("..\\..\\windows.txt", "windows.txt"),
        ("folder/<script>alert.txt", "_script_alert.txt"),
        ("résumé 📊.txt", "r_sum___.txt"),
        (".hidden", "hidden"),
        ("CON.txt", "_CON.txt"),
    ],
)
def test_names_are_sanitized_to_one_basename(tmp_path, supplied, expected):
    outside = tmp_path / "outside.txt"
    store = ArtifactStore(tmp_path / "store")
    artifact = store.upload("job", supplied, io.BytesIO(b"safe"))
    assert artifact.name == expected == sanitize_filename(supplied)
    assert "/" not in artifact.name and "\\" not in artifact.name
    assert not outside.exists()
    assert {path.name for path in (tmp_path / "store" / "blobs").iterdir()} == {
        f"{artifact.id}.bin"
    }


@pytest.mark.parametrize("name", ["", ".", "..", "../..", "...", "\x00"])
def test_names_without_visible_basename_are_rejected(tmp_path, name):
    store = ArtifactStore(tmp_path / "store")
    with pytest.raises(InvalidArtifactNameError):
        store.upload("job", name, b"content")


@pytest.mark.parametrize(
    "artifact_id",
    ["../artifacts", "..\\..\\secret", "/etc/passwd", "a" * 31, "g" * 32, "a" * 33, ""],
)
def test_download_and_delete_reject_path_traversal_ids(tmp_path, artifact_id):
    store = ArtifactStore(tmp_path / "store")
    secret = tmp_path / "secret"
    secret.write_bytes(b"untouched")
    for operation in (store.get, store.open, store.delete):
        with pytest.raises(ArtifactNotFoundError):
            operation(artifact_id)
    assert secret.read_bytes() == b"untouched"
    assert list(store.list()) == []


def test_download_missing_is_not_an_empty_stream(tmp_path):
    store = ArtifactStore(tmp_path / "store")
    with pytest.raises(ArtifactNotFoundError):
        store.open("a" * 32)


def test_per_file_limit_checks_declared_and_actual_stream(tmp_path):
    store = ArtifactStore(tmp_path / "store", max_size=5)
    assert store.upload("job", "exact.bin", b"12345").size == 5
    with pytest.raises(ArtifactTooLargeError):
        store.upload("job", "declared.bin", b"", declared_size=6)
    with pytest.raises(ArtifactTooLargeError):
        store.upload("job", "actual.bin", iter([b"123", b"456"]))
    assert len(store.list()) == 1
    assert not list((tmp_path / "store" / "blobs").glob(".upload-*"))
    failures = [event for event in store.audit() if event.action == "upload_failed"]
    assert len(failures) == 1
    assert store.verify_audit()


def test_total_and_per_job_quotas_are_enforced(tmp_path):
    limited = ArtifactStore(
        tmp_path / "total", max_size=20, max_total_size=5, max_per_job=None
    )
    limited.upload("one", "one.bin", b"123")
    with pytest.raises(ArtifactQuotaExceededError, match="total"):
        limited.upload("two", "two.bin", b"456")

    per_job = ArtifactStore(tmp_path / "job", max_per_job=1, max_total_size=None)
    per_job.upload("one", "one.bin", b"1")
    per_job.upload("two", "two.bin", b"2")
    with pytest.raises(ArtifactQuotaExceededError, match="count"):
        per_job.upload("one", "three.bin", b"3")
    assert len(per_job.list(job_id="one")) == 1


def test_concurrent_uploads_cannot_exceed_total_quota(tmp_path):
    store = ArtifactStore(
        tmp_path / "store", max_size=10, max_total_size=10, max_per_job=None
    )

    def upload(index):
        try:
            store.upload("job", f"{index}.bin", b"x" * 8)
            return None
        except ArtifactQuotaExceededError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(upload, range(2)))
    assert sum(result is None for result in results) == 1
    assert (
        sum(isinstance(result, ArtifactQuotaExceededError) for result in results) == 1
    )
    assert sum(item.size for item in store.list()) == 8


def test_failed_source_leaves_no_metadata_or_partial_blob(tmp_path):
    class BrokenStream:
        def __init__(self):
            self.calls = 0

        def read(self, _size):
            self.calls += 1
            if self.calls == 1:
                return b"partial"
            raise OSError("source failed")

    store = ArtifactStore(tmp_path / "store")
    with pytest.raises(OSError, match="source failed"):
        store.upload("job", "broken.bin", BrokenStream())
    assert store.list() == []
    assert list((tmp_path / "store" / "blobs").iterdir()) == []
    assert [event.action for event in store.audit()] == ["upload_failed"]
    assert store.verify_audit()


def test_download_detects_tampering_and_missing_blob(tmp_path):
    store = ArtifactStore(tmp_path / "store")
    artifact = store.upload("job", "payload.bin", b"original")
    blob = tmp_path / "store" / "blobs" / f"{artifact.id}.bin"
    blob.write_bytes(b"tampered")
    with pytest.raises(ArtifactIntegrityError, match="SHA256"):
        store.open(artifact.id)
    blob.unlink()
    with pytest.raises(ArtifactIntegrityError, match="unavailable"):
        store.open(artifact.id)
    assert [event.action for event in store.audit()] == ["uploaded"]


def test_download_is_audited_and_hash_chain_detects_edits(tmp_path):
    store = ArtifactStore(tmp_path / "store")
    artifact = store.upload("job", "payload.bin", b"content")
    assert store.verify(artifact.id)
    with store.download(artifact.id) as stream:
        assert stream.read() == b"content"
    events = store.audit(artifact_id=artifact.id)
    assert [event.action for event in events] == ["uploaded", "downloaded"]
    assert all(event.job_id == "job" for event in events)
    assert store.verify_audit()

    with sqlite3.connect(store.db_path) as connection:
        connection.execute(
            "UPDATE artifact_audit SET action = 'altered' WHERE id = ?", (events[0].id,)
        )
    assert not store.verify_audit()


def test_listing_filter_limit_and_delete(tmp_path):
    store = ArtifactStore(tmp_path / "store")
    first = store.upload("one", "one.txt", b"1")
    second = store.upload("one", "two.txt", b"2")
    store.upload("two", "three.txt", b"3")
    assert store.list(job_id="one", limit=1)[0].id == second.id
    assert store.delete(first.id).name == "one.txt"
    with pytest.raises(ArtifactNotFoundError):
        store.get(first.id)
    assert [event.action for event in store.audit(artifact_id=first.id)] == [
        "uploaded",
        "deleted",
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_size": 0},
        {"max_size": True},
        {"max_total_size": -1},
        {"max_per_job": 0},
        {"chunk_size": 0},
        {"busy_timeout_ms": -1},
    ],
)
def test_invalid_limits_fail_closed(tmp_path, kwargs):
    with pytest.raises(ValueError):
        ArtifactStore(tmp_path / "store", **kwargs)


def test_invalid_mime_and_non_byte_streams_are_rejected(tmp_path):
    store = ArtifactStore(tmp_path / "store")
    with pytest.raises(ValueError, match="MIME"):
        store.upload("job", "bad.bin", b"x", mime="text/plain\r\nX-Evil: yes")
    with pytest.raises(TypeError, match="bytes"):
        store.upload("job", "bad.bin", io.StringIO("not bytes"))
    assert store.list() == []
