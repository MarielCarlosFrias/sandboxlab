"""Local REST API (spec §14): FastAPI on 127.0.0.1 only, token auth.

Security model:
- the server binds 127.0.0.1, never a public interface
- a token is generated on first start and saved with 0600 permissions
  (<data_dir>/sandboxlab/api_token); every endpoint requires it
  (X-API-Token header, Authorization: Bearer, or ?token= for WebSockets)
- the same core pydantic models are used — the API is a thin client (§4)
"""

from __future__ import annotations

import time

import json
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket


def token_path() -> Path:
    from ..core.config import data_dir

    return data_dir() / "api_token"


def get_or_create_token() -> str:
    path = token_path()
    if path.is_file():
        token = path.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token, encoding="utf-8")
    path.chmod(0o600)
    return token


def _check_token(supplied: str | None, token: str) -> None:
    if not supplied or not secrets.compare_digest(supplied, token):
        raise HTTPException(status_code=401, detail="Token inválido.")


def _header_token(
    x_api_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> str:
    if authorization and authorization.startswith("Bearer "):
        return authorization.removeprefix("Bearer ")
    return x_api_token or ""


def create_app() -> FastAPI:
    app = FastAPI(
        title="SandboxLab API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    token = get_or_create_token()

    def auth(supplied: str = Depends(_header_token)) -> None:
        _check_token(supplied, token)

    @app.post("/run", dependencies=[Depends(auth)])
    def post_run(body: dict) -> dict:
        from ..core import cancel as cancel_registry
        from ..core.engine import run as core_run
        from ..core.errors import SandboxLabError
        from ..core.models import NetworkMode, RunRequest

        kwargs = {
            "binary": str(body.get("binary", "")),
            "args": [str(a) for a in body.get("args", [])],
            "profile": str(body.get("profile", "strict")),
        }
        if body.get("timeout_s") is not None:
            kwargs["timeout_s"] = int(body["timeout_s"])
        if body.get("memory_mb") is not None:
            kwargs["memory_mb"] = int(body["memory_mb"])
        if body.get("entrypoint"):
            kwargs["entrypoint"] = str(body["entrypoint"])
        files = body.get("input_files") or []
        if files:
            kwargs["input_files"] = [Path(str(f)) for f in files]
        if body.get("network") is not None:
            try:
                kwargs["network"] = NetworkMode(body["network"])
            except ValueError:
                raise HTTPException(
                    400, "network tem de ser none|loopback|proxy-log|allow."
                )
        # The client may pick the run id: then it can cancel the run
        # while it is in flight (D41).
        run_id = str(body.get("run_id") or "").strip() or None
        if run_id:
            if not run_id.isalnum() or len(run_id) > 64:
                raise HTTPException(400, "run_id inválido.")
            cancel_registry.register(run_id)
        try:
            report = core_run(RunRequest(**kwargs), run_id=run_id)
        except SandboxLabError as exc:
            status = {
                2: 400, 3: 403, 4: 500, 5: 504,
            }.get(exc.exit_code, 500)
            raise HTTPException(status, exc.message)
        return report.model_dump(mode="json")

    @app.post("/runs/{run_id}/cancel", dependencies=[Depends(auth)])
    def post_cancel(run_id: str) -> dict:
        """Cancela uma execução em curso (D41)."""
        from ..core import cancel as cancel_registry

        if not cancel_registry.cancel(run_id):
            raise HTTPException(404, f"Não há execução em curso '{run_id}'.")
        return {"run_id": run_id, "cancelled": True}

    @app.get("/settings", dependencies=[Depends(auth)])
    def get_settings() -> dict:
        """As definições atuais (limites, perfil por omissão, cache)."""
        from ..core.settings import Settings

        current = Settings.load()
        return {
            "settings": current.as_dict(),
            "path": str(Settings.path()),
        }

    @app.post("/settings", dependencies=[Depends(auth)])
    def post_settings(body: dict) -> dict:
        """Altera as definições (o utilizador ou um agente de IA)."""
        from ..core.settings import Settings, SettingsError

        try:
            current = Settings.load()
            for key, value in (body or {}).items():
                current = current.with_overrides({key: value})
            current.save()
        except SettingsError as exc:
            raise HTTPException(400, str(exc))
        except OSError as exc:
            raise HTTPException(500, f"Não consegui gravar: {exc}")
        return {
            "settings": current.as_dict(),
            "path": str(Settings.path()),
        }

    @app.get("/runs", dependencies=[Depends(auth)])
    def get_runs(limit: int = 20) -> list[dict]:
        from ..report.store import list_runs

        return list_runs(max(1, min(limit, 100)))

    @app.get("/runs/{run_id}/report", dependencies=[Depends(auth)])
    def get_report(run_id: str) -> dict:
        from ..core.errors import SandboxLabError
        from ..report.store import load_report

        try:
            report = load_report(run_id)
        except SandboxLabError as exc:
            raise HTTPException(404, exc.message)
        return report.model_dump(mode="json")

    @app.websocket("/runs/{run_id}/logs")
    async def ws_logs(ws: WebSocket, run_id: str) -> None:
        await ws.accept()
        supplied = ws.query_params.get("token") or ws.headers.get(
            "x-api-token", ""
        )
        if not secrets.compare_digest(supplied or "", token):
            await ws.close(code=4401)
            return
        import asyncio

        from ..core.errors import SandboxLabError
        from ..core.runlog import stderr_path, stdout_path, tail
        from ..report.store import load_report

        # D40: a run in progress streams its output live; a finished run
        # is replayed (as before).
        try:
            report = load_report(run_id)
        except SandboxLabError:
            report = None

        if report is not None:
            await ws.send_text(
                json.dumps(
                    {
                        "run_id": report.run_id,
                        "stdout": report.output.stdout,
                        "stderr": report.output.stderr,
                        "untrusted": True,
                    }
                )
            )
            await ws.close()
            return

        offsets = {"stdout": 0, "stderr": 0}
        deadline = time.monotonic() + 3600
        while time.monotonic() < deadline:
            for stream, path in (
                ("stdout", stdout_path(run_id)),
                ("stderr", stderr_path(run_id)),
            ):
                text, offsets[stream] = tail(path, offsets[stream])
                if text:
                    await ws.send_text(
                        json.dumps(
                            {
                                "run_id": run_id,
                                "stream": stream,
                                "data": text,
                                "untrusted": True,
                            }
                        )
                    )
            try:
                report = load_report(run_id)
            except SandboxLabError:
                report = None
            if report is not None:
                await ws.send_text(
                    json.dumps(
                        {
                            "run_id": run_id,
                            "done": True,
                            "exit_code": report.result.exit_code,
                            "untrusted": True,
                        }
                    )
                )
                await ws.close()
                return
            await asyncio.sleep(0.3)
        await ws.close()

    return app
