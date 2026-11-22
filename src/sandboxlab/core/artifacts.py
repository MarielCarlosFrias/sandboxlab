"""Durable, streamed artifact storage with opaque on-disk identifiers.

The database contains metadata and an append-only hash-chained audit log;
artifact bytes live under blobs/<random-id>.bin. User supplied names are
metadata only and are never used to compose a filesystem path.
"""

from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import os
import re
import sqlite3
import stat
import tempfile
import unicodedata
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

DEFAULT_MAX_ARTIFACT_SIZE = 64 * 1024 * 1024
DEFAULT_MAX_TOTAL_SIZE = 512 * 1024 * 1024
DEFAULT_MAX_PER_JOB = 100
DEFAULT_CHUNK_SIZE = 64 * 1024
_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_MIME_RE = re.compile(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+")
_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}


class ArtifactError(Exception):
    """Base error for artifact operations."""


class InvalidArtifactNameError(ArtifactError, ValueError):
    """A filename has no safe, visible basename after sanitization."""


class ArtifactNotFoundError(ArtifactError, KeyError):
    """The requested artifact does not exist (or its id is invalid)."""


class ArtifactTooLargeError(ArtifactError):
    """An artifact would exceed the per-file byte limit."""


class ArtifactQuotaExceededError(ArtifactError):
    """A total-byte or per-job artifact quota would be exceeded."""


class ArtifactIntegrityError(ArtifactError):
    """Stored bytes are absent, unsafe, or differ from their metadata."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _json_text(value: Mapping[str, Any]) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def sanitize_filename(name: str) -> str:
    """Return one safe ASCII basename; never return a path."""
    if not isinstance(name, str):
        raise InvalidArtifactNameError("artifact name must be a string")
    basename = unicodedata.normalize(
        "NFKC", name.replace("\\", "/").rsplit("/", 1)[-1]
    ).strip()
    safe = "".join(
        character
        if character.isascii() and (character.isalnum() or character in "._-")
        else "_"
        for character in basename
    ).strip(" .")
    if not safe or not any(character.isalnum() for character in safe):
        raise InvalidArtifactNameError("artifact name has no safe basename")
    if safe.split(".", 1)[0].upper() in _WINDOWS_RESERVED:
        safe = f"_{safe}"
    return safe[:255]


def _validate_job_id(job_id: str) -> str:
    if not isinstance(job_id, str):
        raise TypeError("job_id must be a string")
    value = job_id.strip()
    if not value or len(value) > 128 or any(ord(char) < 32 for char in value):
        raise ValueError("job_id must contain 1-128 visible characters")
    return value


def _normalize_mime(name: str, mime: str | None) -> str:
    value = mime or mimetypes.guess_type(name)[0] or "application/octet-stream"
    if (
        not isinstance(value, str)
        or len(value) > 255
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        or _MIME_RE.fullmatch(value.split(";", 1)[0].strip()) is None
    ):
        raise ValueError("invalid artifact MIME type")
    return value.strip()


@dataclass(frozen=True, slots=True)
class Artifact:
    id: str
    job_id: str
    name: str
    size: int
    sha256: str
    mime: str
    created_at: str

    @property
    def artifact_id(self) -> str:
        return self.id

    @property
    def filename(self) -> str:
        return self.name

    @property
    def size_bytes(self) -> int:
        return self.size

    @property
    def content_type(self) -> str:
        return self.mime

    def to_dict(self) -> dict[str, Any]:
        """Public metadata: deliberately no database or blob host path."""
        return {
            "id": self.id,
            "job_id": self.job_id,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "mime": self.mime,
            "created_at": self.created_at,
        }


@dataclass(frozen=True, slots=True)
class ArtifactAuditEvent:
    id: int
    artifact_id: str | None
    job_id: str
    action: str
    details: dict[str, Any]
    created_at: str
    previous_hash: str
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "artifact_id": self.artifact_id,
            "job_id": self.job_id,
            "action": self.action,
            "details": self.details,
            "created_at": self.created_at,
            "previous_hash": self.previous_hash,
            "hash": self.hash,
        }


class ArtifactStore:
    """SQLite metadata plus streamed, atomically published artifact blobs."""

    def __init__(
        self,
        root: str | Path,
        *,
        max_size: int = DEFAULT_MAX_ARTIFACT_SIZE,
        max_total_size: int | None = DEFAULT_MAX_TOTAL_SIZE,
        max_per_job: int | None = DEFAULT_MAX_PER_JOB,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        self.max_size = self._positive_int("max_size", max_size, allow_none=False)
        self.max_total_size = self._positive_int("max_total_size", max_total_size)
        self.max_per_job = self._positive_int("max_per_job", max_per_job)
        self.chunk_size = self._positive_int("chunk_size", chunk_size, allow_none=False)
        if (
            isinstance(busy_timeout_ms, bool)
            or not isinstance(busy_timeout_ms, int)
            or busy_timeout_ms < 0
        ):
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.busy_timeout_ms = busy_timeout_ms
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self._blobs = self.root / "blobs"
        self._blobs.mkdir(mode=0o700, exist_ok=True)
        self._blobs_resolved = self._blobs.resolve(strict=True)
        if self._blobs_resolved.parent != self.root:
            raise ValueError("artifact blob directory must be inside the store root")
        self.db_path = self.root / "artifacts.db"
        try:
            self.root.chmod(0o700)
            self._blobs.chmod(0o700)
        except OSError:
            pass
        self._initialize()

    @staticmethod
    def _positive_int(
        name: str, value: int | None, *, allow_none: bool = True
    ) -> int | None:
        if value is None and allow_none:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            suffix = " or None" if allow_none else ""
            raise ValueError(f"{name} must be a positive integer{suffix}")
        return value

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1_000,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {int(self.busy_timeout_ms)}")
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                connection.rollback()
                raise
            try:
                connection.commit()
            except BaseException:
                if connection.in_transaction:
                    connection.rollback()
                raise
        finally:
            connection.close()

    @contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        # SQLite refuses to change journal mode inside a transaction on reopen.
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        finally:
            connection.close()
        with self._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    size INTEGER NOT NULL CHECK(size >= 0),
                    sha256 TEXT NOT NULL,
                    mime TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS artifacts_job_created "
                "ON artifacts(job_id, created_at, id)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS artifact_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    artifact_id TEXT,
                    job_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    hash TEXT NOT NULL UNIQUE
                )
                """
            )
        try:
            self.db_path.chmod(0o600)
        except OSError:
            pass

    @staticmethod
    def _from_row(row: sqlite3.Row) -> Artifact:
        return Artifact(
            id=row["id"],
            job_id=row["job_id"],
            name=row["name"],
            size=row["size"],
            sha256=row["sha256"],
            mime=row["mime"],
            created_at=row["created_at"],
        )

    @staticmethod
    def _from_audit_row(row: sqlite3.Row) -> ArtifactAuditEvent:
        return ArtifactAuditEvent(
            id=row["id"],
            artifact_id=row["artifact_id"],
            job_id=row["job_id"],
            action=row["action"],
            details=json.loads(row["details_json"]),
            created_at=row["created_at"],
            previous_hash=row["previous_hash"],
            hash=row["hash"],
        )

    @staticmethod
    def _audit_hash(
        artifact_id: str | None,
        job_id: str,
        action: str,
        details: dict[str, Any],
        created_at: str,
        previous_hash: str,
    ) -> str:
        payload = _json_text(
            {
                "artifact_id": artifact_id,
                "job_id": job_id,
                "action": action,
                "details": details,
                "created_at": created_at,
                "previous_hash": previous_hash,
            }
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _append_audit(
        connection: sqlite3.Connection,
        artifact_id: str | None,
        job_id: str,
        action: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        row = connection.execute(
            "SELECT hash FROM artifact_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        previous = row["hash"] if row else "0" * 64
        created_at = _utc_now()
        details = dict(details or {})
        digest = ArtifactStore._audit_hash(
            artifact_id, job_id, action, details, created_at, previous
        )
        connection.execute(
            """
            INSERT INTO artifact_audit (
                artifact_id, job_id, action, details_json, created_at,
                previous_hash, hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                artifact_id,
                job_id,
                action,
                _json_text(details),
                created_at,
                previous,
                digest,
            ),
        )

    def _record_failure(self, artifact_id: str, job_id: str, reason: str) -> None:
        try:
            with self._transaction() as connection:
                self._append_audit(
                    connection,
                    artifact_id,
                    job_id,
                    "upload_failed",
                    {"reason": reason},
                )
        except Exception:
            logger.exception("Could not audit failed artifact upload")

    def _source_chunks(self, source: Any) -> Iterator[bytes]:
        if isinstance(source, (bytes, bytearray, memoryview)):
            yield bytes(source)
            return
        read = getattr(source, "read", None)
        if callable(read):
            while True:
                chunk = read(self.chunk_size)
                if chunk in (b"", None):
                    return
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise TypeError("artifact stream must return bytes")
                yield bytes(chunk)
            return
        if isinstance(source, Iterable) and not isinstance(source, str):
            for chunk in source:
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise TypeError("artifact stream must yield bytes")
                if chunk:
                    yield bytes(chunk)
            return
        raise TypeError("source must be bytes, a binary file, or a byte iterable")

    def _blob_path(self, artifact_id: str) -> Path:
        if not isinstance(artifact_id, str) or _ID_RE.fullmatch(artifact_id) is None:
            raise ArtifactNotFoundError(artifact_id)
        return self._blobs / f"{artifact_id}.bin"

    def upload(
        self,
        job_id: str,
        name: str,
        source: BinaryIO | Iterable[bytes] | bytes,
        *,
        mime: str | None = None,
        declared_size: int | None = None,
    ) -> Artifact:
        """Consume source incrementally and atomically publish one blob."""
        job_id = _validate_job_id(job_id)
        name = sanitize_filename(name)
        mime = _normalize_mime(name, mime)
        if declared_size is not None:
            if (
                isinstance(declared_size, bool)
                or not isinstance(declared_size, int)
                or declared_size < 0
            ):
                raise ValueError("declared_size must be a non-negative integer")
            if declared_size > self.max_size:
                raise ArtifactTooLargeError(
                    f"artifact exceeds the {self.max_size}-byte limit"
                )
        artifact_id = uuid.uuid4().hex
        final_path = self._blob_path(artifact_id)
        descriptor, temporary_name = tempfile.mkstemp(
            dir=self._blobs, prefix=".upload-", suffix=".tmp"
        )
        temporary_path = Path(temporary_name)
        published = False
        size = 0
        digest = hashlib.sha256()
        try:
            with os.fdopen(descriptor, "wb") as output:
                try:
                    temporary_path.chmod(0o600)
                except OSError:
                    pass
                for chunk in self._source_chunks(source):
                    size += len(chunk)
                    if size > self.max_size:
                        raise ArtifactTooLargeError(
                            f"artifact exceeds the {self.max_size}-byte limit"
                        )
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            artifact = Artifact(
                id=artifact_id,
                job_id=job_id,
                name=name,
                size=size,
                sha256=digest.hexdigest(),
                mime=mime,
                created_at=_utc_now(),
            )
            with self._transaction() as connection:
                if self.max_per_job is not None:
                    count = connection.execute(
                        "SELECT COUNT(*) FROM artifacts WHERE job_id = ?", (job_id,)
                    ).fetchone()[0]
                    if count >= self.max_per_job:
                        raise ArtifactQuotaExceededError(
                            f"job artifact count limit reached: {self.max_per_job}"
                        )
                if self.max_total_size is not None:
                    used = connection.execute(
                        "SELECT COALESCE(SUM(size), 0) FROM artifacts"
                    ).fetchone()[0]
                    if used + size > self.max_total_size:
                        raise ArtifactQuotaExceededError(
                            f"total artifact byte limit reached: {self.max_total_size}"
                        )
                connection.execute(
                    """
                    INSERT INTO artifacts (
                        id, job_id, name, size, sha256, mime, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        artifact.id,
                        artifact.job_id,
                        artifact.name,
                        artifact.size,
                        artifact.sha256,
                        artifact.mime,
                        artifact.created_at,
                    ),
                )
                self._append_audit(
                    connection,
                    artifact_id,
                    job_id,
                    "uploaded",
                    {
                        "name": name,
                        "size": size,
                        "sha256": artifact.sha256,
                        "mime": mime,
                    },
                )
                os.replace(temporary_path, final_path)
                published = True
            return artifact
        except BaseException as exc:
            try:
                temporary_path.unlink(missing_ok=True)
                if published:
                    final_path.unlink(missing_ok=True)
            except OSError:
                logger.exception("Could not clean incomplete artifact upload")
            self._record_failure(artifact_id, job_id, type(exc).__name__)
            raise

    save = upload

    def get(self, artifact_id: str) -> Artifact:
        self._blob_path(artifact_id)
        with self._reading() as connection:
            row = connection.execute(
                "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
            ).fetchone()
        if row is None:
            raise ArtifactNotFoundError(artifact_id)
        return self._from_row(row)

    def list(
        self, *, job_id: str | None = None, limit: int | None = None
    ) -> list[Artifact]:
        parameters: list[Any] = []
        where = ""
        limit_sql = ""
        if job_id is not None:
            where = " WHERE job_id = ?"
            parameters.append(_validate_job_id(job_id))
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise ValueError("limit must be a positive integer")
            limit_sql = " LIMIT ?"
            parameters.append(limit)
        with self._reading() as connection:
            rows = connection.execute(
                f"SELECT * FROM artifacts{where} "
                f"ORDER BY created_at DESC, rowid DESC{limit_sql}",
                parameters,
            ).fetchall()
        return [self._from_row(row) for row in rows]

    list_artifacts = list

    def _open_verified(self, artifact_id: str, *, audit: bool) -> BinaryIO:
        artifact = self.get(artifact_id)
        path = self._blob_path(artifact_id)
        try:
            resolved = path.resolve(strict=True)
            if resolved.parent != self._blobs_resolved or path.is_symlink():
                raise ArtifactIntegrityError("artifact blob escapes its store")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags)
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise ArtifactIntegrityError("artifact blob is not a regular file")
                stream = os.fdopen(descriptor, "rb")
            except BaseException:
                os.close(descriptor)
                raise
        except ArtifactIntegrityError:
            raise
        except (OSError, ValueError) as exc:
            raise ArtifactIntegrityError("artifact blob is unavailable") from exc
        with stream:
            digest = hashlib.sha256()
            size = 0
            while chunk := stream.read(self.chunk_size):
                size += len(chunk)
                digest.update(chunk)
            if size != artifact.size or digest.hexdigest() != artifact.sha256:
                raise ArtifactIntegrityError(
                    "artifact content failed SHA256 verification"
                )
            stream.seek(0)
        stream = path.open("rb")
        if audit:
            try:
                with self._transaction() as connection:
                    self._append_audit(
                        connection,
                        artifact_id,
                        artifact.job_id,
                        "downloaded",
                        {"size": artifact.size, "sha256": artifact.sha256},
                    )
            except BaseException:
                stream.close()
                raise
        return stream

    def open(self, artifact_id: str) -> BinaryIO:
        """Return a binary stream after checking size and SHA256."""
        return self._open_verified(artifact_id, audit=True)

    download = open

    def iter_chunks(
        self, artifact_id: str, *, chunk_size: int | None = None
    ) -> Iterator[bytes]:
        size = (
            self.chunk_size
            if chunk_size is None
            else self._positive_int("chunk_size", chunk_size, allow_none=False)
        )
        with self.open(artifact_id) as stream:
            while chunk := stream.read(size):
                yield chunk

    def verify(self, artifact_id: str) -> bool:
        with self._open_verified(artifact_id, audit=False):
            pass
        return True

    def delete(self, artifact_id: str) -> Artifact:
        artifact = self.get(artifact_id)
        path = self._blob_path(artifact_id)
        with self._transaction() as connection:
            deleted = connection.execute(
                "DELETE FROM artifacts WHERE id = ?", (artifact_id,)
            ).rowcount
            if deleted != 1:
                raise ArtifactNotFoundError(artifact_id)
            self._append_audit(
                connection,
                artifact_id,
                artifact.job_id,
                "deleted",
                {"name": artifact.name, "sha256": artifact.sha256},
            )
        try:
            resolved = path.resolve(strict=True)
            if resolved.parent != self._blobs_resolved or path.is_symlink():
                raise ArtifactIntegrityError("artifact blob escapes its store")
            path.unlink()
        except FileNotFoundError:
            pass
        return artifact

    def audit(
        self, *, artifact_id: str | None = None, job_id: str | None = None
    ) -> list[ArtifactAuditEvent]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if artifact_id is not None:
            self._blob_path(artifact_id)
            clauses.append("artifact_id = ?")
            parameters.append(artifact_id)
        if job_id is not None:
            clauses.append("job_id = ?")
            parameters.append(_validate_job_id(job_id))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._reading() as connection:
            rows = connection.execute(
                f"SELECT * FROM artifact_audit{where} ORDER BY id", parameters
            ).fetchall()
        return [self._from_audit_row(row) for row in rows]

    def verify_audit(self) -> bool:
        previous = "0" * 64
        for event in self.audit():
            expected = self._audit_hash(
                event.artifact_id,
                event.job_id,
                event.action,
                event.details,
                event.created_at,
                event.previous_hash,
            )
            if event.previous_hash != previous or event.hash != expected:
                return False
            previous = event.hash
        return True
