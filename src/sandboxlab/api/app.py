"""Local REST API (spec §14): FastAPI on 127.0.0.1 only, token auth.

Security model:
- the server binds 127.0.0.1, never a public interface
- a token is generated on first start and saved with 0600 permissions
  (<data_dir>/sandboxlab/api_token); every endpoint requires it
  (X-API-Token header or Authorization: Bearer; never in the URL)
- the same core pydantic models are used — the API is a thin client (§4)
"""

from __future__ import annotations

import json
import secrets
import shutil
import time
from collections.abc import Mapping
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ..core.goals import GoalBlockedError, GoalError, GoalNotFoundError, GoalStore
from ..core.job_runner import JobRunner
from ..core.jobs import (
    InvalidTransitionError,
    JobNotFoundError,
    JobStatus,
    JobStore,
    QuotaExceededError,
)
from ..core.models import MAX_TIMEOUT_S, MIN_TIMEOUT_S, NetworkMode
from ..core.scheduler import ScheduleError, ScheduleNotFoundError, Scheduler
from ..core.scheduler_service import DeliveryHandler, SchedulerService
from ..core.subagents import SubagentError, SubagentNotFoundError, SubagentRegistry
from ..policy import Action, ApprovalManager, PersistentApprovalManager, Policy


class PolicyEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Action
    path: str | None = None
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    policy: dict | None = None


class ScheduleCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=120)
    prompt: str = Field(min_length=1)
    rrule: str
    target: str = "this_session"


class GoalCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    objective: str = Field(min_length=1)
    max_goal_rounds: int = Field(default=24, gt=0)


class GoalRoundRequest(BaseModel):
    condition: str | None = None


class GoalBlockRequest(BaseModel):
    reason: str = Field(min_length=1)


class AgentCreateRequest(BaseModel):
    name: str
    description: str
    parent: str = "lead"
    llm: bool = False
    system_prompt: str | None = None
    approval_id: str | None = None


class AgentMessageRequest(BaseModel):
    content: str = Field(min_length=1)
    approval_id: str | None = None


class ScheduleRunOnceRequest(BaseModel):
    agent: str | None = None
    llm: bool = False
    system_prompt: str | None = None
    approval_id: str | None = None


class SystemBenchmarkRequest(BaseModel):
    samples: int = Field(default=1, ge=1, le=5)
    warmup: int = Field(default=0, ge=0, le=3)
    include_vm: bool = False
    include_warm_pool: bool = False


class VerifyReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    require_exit: int | None = None
    max_risk: str | None = None
    forbid_network: bool = False
    forbid_file_changes: bool = False
    forbid_blocked_syscalls: bool = False
    max_duration_ms: int | None = Field(default=None, ge=0)
    max_memory_mb: float | None = Field(default=None, ge=0)


class SystemAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str


class ApprovalCreateRequest(PolicyEvaluationRequest):
    ttl_s: float | None = Field(default=None, gt=0, le=3600)


class RunAPIRequest(BaseModel):
    """Typed JSON body accepted by POST /run (no lossy str/int coercion)."""

    model_config = ConfigDict(extra="forbid")

    binary: Path
    args: list[str] = Field(default_factory=list)
    profile: str | None = None
    timeout_s: int | None = Field(default=None, ge=MIN_TIMEOUT_S, le=MAX_TIMEOUT_S)
    memory_mb: int | None = Field(default=None, ge=16)
    cpu_percent: int | None = Field(default=None, ge=1, le=100)
    max_processes: int | None = Field(default=None, ge=1, le=4096)
    network: NetworkMode | None = None
    detail: str | None = None
    fields: list[str] | None = None
    interpreter: str | None = None
    fs_writable_paths: list[Path] = Field(default_factory=list)
    light: bool = False
    input_files: list[Path] = Field(default_factory=list)
    entrypoint: str | None = None
    run_id: str | None = None
    warm_pool: bool = False
    keep: bool = False
    monitor_syscalls: bool = False
    share_display: bool = False
    share_audio: bool = False
    allow_weak_isolation: bool = False

    @field_validator("detail")
    @classmethod
    def _valid_detail(cls, value: str | None) -> str | None:
        if value is not None and value not in ("brief", "normal", "full"):
            raise ValueError("detail tem de ser brief, normal ou full")
        return value

    @field_validator("run_id")
    @classmethod
    def _valid_run_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from ..core.errors import SandboxLabError
        from ..core.runlog import validate_run_id

        try:
            return validate_run_id(value)
        except SandboxLabError as exc:
            raise ValueError(exc.message) from exc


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


def _token_matches(supplied: str | None, token: str) -> bool:
    """Compare URL-safe API tokens without leaking malformed header errors."""
    if not supplied or not supplied.isascii():
        return False
    return secrets.compare_digest(supplied, token)


def _check_token(supplied: str | None, token: str) -> None:
    if not _token_matches(supplied, token):
        raise HTTPException(status_code=401, detail="Token inválido.")


def _header_token(
    x_api_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> str:
    if authorization and authorization.startswith("Bearer "):
        return authorization.removeprefix("Bearer ")
    return x_api_token or ""


def create_app(
    *,
    job_runner: JobRunner | None = None,
    policy: Policy | None = None,
    approval_manager: ApprovalManager | None = None,
    scheduler: Scheduler | None = None,
    goal_store: GoalStore | None = None,
    agent_registry: SubagentRegistry | None = None,
    scheduler_service: SchedulerService | None = None,
    scheduler_handlers: Mapping[str, DeliveryHandler] | None = None,
) -> FastAPI:
    from ..core.config import data_dir

    token = get_or_create_token()
    approvals = approval_manager or PersistentApprovalManager(
        policy, persistence_path=data_dir() / "approvals.db"
    )
    schedule = scheduler or Scheduler(data_dir() / "schedule.db")
    goals = goal_store or GoalStore(data_dir() / "goals.db")
    agents = agent_registry or SubagentRegistry(
        data_dir() / "agents", state_path=data_dir() / "agents/registry.json"
    )
    delivery_service = scheduler_service or SchedulerService(
        schedule, handlers=scheduler_handlers
    )
    if job_runner is None:
        from ..core.config import data_dir

        job_runner = JobRunner(JobStore(data_dir() / "jobs.db"))
    runner = job_runner

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            yield
        finally:
            # Closing the scheduler does not claim that a blocking core_run
            # stopped. Its durable running row is recoverable on next startup.
            delivery_service.stop(timeout=5)
            runner.close()

    app = FastAPI(
        title="SandboxLab API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.job_runner = runner
    app.state.approval_manager = approvals

    def auth(supplied: str = Depends(_header_token)) -> None:
        _check_token(supplied, token)

    @app.post("/policy/evaluate", dependencies=[Depends(auth)])
    def evaluate_policy(body: PolicyEvaluationRequest) -> dict:
        policy = (
            Policy.from_dict(body.policy)
            if body.policy is not None
            else approvals.policy
        )
        decision = policy.evaluate(
            body.action, path=body.path, host=body.host, port=body.port
        )
        return {"decision": decision.value}

    @app.post("/policy/approvals", status_code=201, dependencies=[Depends(auth)])
    def request_approval(body: ApprovalCreateRequest) -> dict:
        from ..policy import ApprovalDeniedError

        if body.policy is not None:
            raise HTTPException(
                400,
                "A política do servidor é fixa; configura-a antes de criar pedidos.",
            )
        try:
            request = approvals.request(
                body.action,
                path=body.path,
                host=body.host,
                port=body.port,
                ttl_s=body.ttl_s,
            )
        except ApprovalDeniedError as exc:
            raise HTTPException(403, str(exc)) from exc
        return {
            "id": request.id,
            "action": request.action.value,
            "path": request.path,
            "host": request.host,
            "port": request.port,
            "created_at": request.created_at,
            "expires_at": request.expires_at,
            "status": request.status.value,
        }

    @app.get("/policy/approvals/{request_id}", dependencies=[Depends(auth)])
    def get_approval(request_id: str) -> dict:
        request = approvals.get(request_id)
        if request is None:
            raise HTTPException(404, "Pedido de aprovação não encontrado.")
        return {
            "id": request.id,
            "action": request.action.value,
            "path": request.path,
            "host": request.host,
            "port": request.port,
            "created_at": request.created_at,
            "expires_at": request.expires_at,
            "status": request.status.value,
        }

    @app.post("/policy/approvals/{request_id}/approve", dependencies=[Depends(auth)])
    def approve_approval(request_id: str) -> dict:
        if not approvals.approve(request_id):
            raise HTTPException(409, "Pedido inexistente, expirado ou já consumido.")
        return {"id": request_id, "approved": True}

    @app.post("/policy/approvals/{request_id}/consume", dependencies=[Depends(auth)])
    def consume_approval(
        request_id: str, body: PolicyEvaluationRequest | None = None
    ) -> dict:
        kwargs = body.model_dump() if body is not None else {}
        if not approvals.consume(request_id, **kwargs):
            raise HTTPException(409, "Pedido inexistente, inválido ou já consumido.")
        return {"id": request_id, "consumed": True}

    app.state.scheduler = schedule
    app.state.scheduler_service = delivery_service
    app.state.goal_store = goals
    app.state.agent_registry = agents

    def delivery_service_status() -> dict:
        return {
            "running": delivery_service.is_running,
            "targets": list(delivery_service.registered_targets),
            "last_error": (
                str(delivery_service.last_background_error)
                if delivery_service.last_background_error
                else None
            ),
        }

    def delivery_record(record) -> dict:
        return {
            "idempotency_key": record.idempotency_key,
            "task_id": record.task_id,
            "scheduled_at": record.scheduled_at,
            "target": record.target,
            "status": record.status.value,
            "attempts": record.attempts,
            "next_attempt_at": record.next_attempt_at,
            "last_error": record.last_error,
            "created_at": record.created_at,
            "updated_at": record.updated_at,
            "acknowledged_at": record.acknowledged_at,
        }

    @app.get("/schedule/service", dependencies=[Depends(auth)])
    def get_delivery_service() -> dict:
        return delivery_service_status()

    @app.post("/schedule/service/start", dependencies=[Depends(auth)])
    def start_delivery_service() -> dict:
        delivery_service.start()
        return delivery_service_status()

    @app.post("/schedule/service/stop", dependencies=[Depends(auth)])
    def stop_delivery_service() -> dict:
        try:
            delivery_service.stop(timeout=5)
        except TimeoutError as exc:
            raise HTTPException(409, str(exc)) from exc
        return delivery_service_status()

    @app.post("/schedule/service/run-once", dependencies=[Depends(auth)])
    def run_delivery_once(body: ScheduleRunOnceRequest | None = None) -> list[dict]:
        from ..core.llm_worker import LLMWorker
        from ..core.scheduler_service import SubagentRegistryAdapter

        if body is not None and body.agent:
            worker_factory = None
            if body.llm:
                worker_factory = lambda: LLMWorker().as_worker(
                    system_prompt=body.system_prompt,
                    approval_id=body.approval_id,
                )
            adapter = SubagentRegistryAdapter(
                agents, agent=body.agent, worker_factory=worker_factory
            )
            delivery_service.register_handler("this_session", adapter)
            if body.llm:
                delivery_service.register_handler("new_once", adapter)
                delivery_service.register_handler("new", adapter)
        return [delivery_record(record) for record in delivery_service.run_once()]

    @app.get("/schedule/deliveries", dependencies=[Depends(auth)])
    def list_deliveries(status: str | None = None) -> list[dict]:
        try:
            records = delivery_service.list_deliveries(status=status)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return [delivery_record(record) for record in records]

    @app.get("/schedule/deliveries/audit", dependencies=[Depends(auth)])
    def delivery_audit(key: str | None = None) -> list[dict]:
        return [
            {
                "id": event.id,
                "idempotency_key": event.idempotency_key,
                "task_id": event.task_id,
                "scheduled_at": event.scheduled_at,
                "action": event.action,
                "attempt": event.attempt,
                "details": event.details,
                "created_at": event.created_at,
            }
            for event in delivery_service.audit(key)
        ]

    @app.get("/policy/audit", dependencies=[Depends(auth)])
    def policy_audit() -> list[dict]:
        return [
            {
                "sequence": event.sequence,
                "timestamp": event.timestamp,
                "event": event.event,
                "request_id": event.request_id,
                "action": event.action,
                "path": event.path,
                "host": event.host,
                "port": event.port,
                "reason": event.reason,
                "previous_hash": event.previous_hash,
                "hash": event.hash,
            }
            for event in approvals.audit_log
        ]

    @app.get("/system/doctor", dependencies=[Depends(auth)])
    def system_doctor() -> dict:
        from ..backends.qemu_vm import image_dir
        from ..probe import get_capabilities
        from ..vm.signing import MinisignUnavailableError, minisign_executable

        caps = get_capabilities(refresh=True)
        image = image_dir(caps)
        try:
            minisign = minisign_executable()
        except MinisignUnavailableError:
            minisign = None
        cached = Path.home() / ".cache/sandboxlab/podman/root/usr/bin/podman"
        podman = shutil.which("podman") or (str(cached) if cached.is_file() else None)
        return {
            **caps.model_dump(mode="json"),
            "isolation_level": caps.isolation_level(),
            "vm_ready": image is not None and caps.vm_accel in ("kvm", "whpx"),
            "vm_image": str(image) if image else None,
            "minisign": minisign,
            "podman": podman,
            "data_dir": str(data_dir()),
        }

    @app.post("/system/selftest", dependencies=[Depends(auth)])
    def system_selftest() -> dict:
        from ..probe import get_capabilities
        from ..vm.selftest import run_selftest

        result = run_selftest(get_capabilities(refresh=True))
        # SelfTestResult.lines() é um método; stubs e caches podem expor
        # uma lista pronta. Aceitar ambos sem quebrar o contrato JSON.
        lines = result.lines() if callable(result.lines) else result.lines
        return {"ok": result.ok, "boot_ms": result.boot_ms, "lines": lines}

    @app.post("/system/benchmark", dependencies=[Depends(auth)])
    def system_benchmark(body: SystemBenchmarkRequest) -> dict:
        from ..core.benchmark import benchmark_vm_boot, benchmark_vm_warm_acquire
        from ..probe import get_capabilities

        if not body.include_vm and not body.include_warm_pool:
            raise HTTPException(400, "Escolha include_vm e/ou include_warm_pool")
        caps = get_capabilities(refresh=True)
        results = {}
        if body.include_vm:
            results["vm_boot"] = benchmark_vm_boot(
                samples=body.samples, warmup=body.warmup, capabilities=caps
            )
        if body.include_warm_pool:
            results["vm_warm_acquire"] = benchmark_vm_warm_acquire(
                samples=body.samples, warmup=body.warmup, capabilities=caps
            )
        return results

    @app.post("/system/analyze", dependencies=[Depends(auth)])
    def system_analyze(body: SystemAnalyzeRequest) -> dict:
        """Análise estática de um ficheiro do host — nunca o executa."""
        from ..core.static_analysis import analyze_file

        target = Path(body.path).expanduser()
        if not target.is_file():
            raise HTTPException(404, "Ficheiro não encontrado para análise estática.")
        try:
            return analyze_file(target)
        except OSError as exc:
            raise HTTPException(400, f"Não consegui ler o ficheiro: {exc}") from exc

    @app.post("/schedule", status_code=201, dependencies=[Depends(auth)])
    def create_schedule(body: ScheduleCreateRequest) -> dict:
        try:
            return schedule.create(**body.model_dump()).to_dict()
        except ScheduleError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/schedule", dependencies=[Depends(auth)])
    def list_schedule(active: bool = False) -> list[dict]:
        return [task.to_dict() for task in schedule.list(active_only=active)]

    @app.post("/schedule/poll", dependencies=[Depends(auth)])
    def poll_schedule() -> list[dict]:
        return [occurrence.to_dict() for occurrence in schedule.poll()]

    @app.get("/schedule/{task_id}", dependencies=[Depends(auth)])
    def get_schedule(task_id: str) -> dict:
        try:
            return schedule.get(task_id).to_dict()
        except ScheduleNotFoundError as exc:
            raise HTTPException(404, "Tarefa agendada não encontrada.") from exc

    @app.post("/schedule/{task_id}/pause", dependencies=[Depends(auth)])
    def pause_schedule(task_id: str) -> dict:
        try:
            return schedule.pause(task_id).to_dict()
        except ScheduleNotFoundError as exc:
            raise HTTPException(404, "Tarefa agendada não encontrada.") from exc
        except ScheduleError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/schedule/{task_id}/resume", dependencies=[Depends(auth)])
    def resume_schedule(task_id: str) -> dict:
        try:
            return schedule.resume(task_id).to_dict()
        except ScheduleNotFoundError as exc:
            raise HTTPException(404, "Tarefa agendada não encontrada.") from exc

    @app.post("/schedule/{task_id}/acknowledge", dependencies=[Depends(auth)])
    def acknowledge_schedule(task_id: str) -> dict:
        try:
            return schedule.acknowledge(task_id).to_dict()
        except ScheduleNotFoundError as exc:
            raise HTTPException(404, "Tarefa agendada não encontrada.") from exc
        except ScheduleError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.delete("/schedule/{task_id}", dependencies=[Depends(auth)])
    def delete_schedule(task_id: str) -> dict:
        try:
            schedule.delete(task_id)
        except ScheduleNotFoundError as exc:
            raise HTTPException(404, "Tarefa agendada não encontrada.") from exc
        return {"deleted": True}

    @app.post("/goals", status_code=201, dependencies=[Depends(auth)])
    def create_goal(body: GoalCreateRequest) -> dict:
        try:
            return goals.create(**body.model_dump()).to_dict()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/goals/{goal_id}", dependencies=[Depends(auth)])
    def get_goal(goal_id: str) -> dict:
        try:
            return goals.get(goal_id).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc

    @app.post("/goals/{goal_id}/pause", dependencies=[Depends(auth)])
    def pause_goal(goal_id: str) -> dict:
        try:
            return goals.pause(goal_id).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc
        except GoalError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/goals/{goal_id}/resume", dependencies=[Depends(auth)])
    def resume_goal(goal_id: str) -> dict:
        try:
            return goals.resume(goal_id).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc

    @app.post("/goals/{goal_id}/round", dependencies=[Depends(auth)])
    def start_goal_round(goal_id: str, body: GoalRoundRequest | None = None) -> dict:
        try:
            condition = body.condition if body else None
            return goals.start_round(goal_id, condition=condition).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc
        except GoalError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/goals/{goal_id}/block", dependencies=[Depends(auth)])
    def block_goal(goal_id: str, body: GoalBlockRequest) -> dict:
        try:
            return goals.block(goal_id, body.reason).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc
        except GoalBlockedError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.post("/goals/{goal_id}/complete", dependencies=[Depends(auth)])
    def complete_goal(goal_id: str) -> dict:
        try:
            return goals.complete(goal_id).to_dict()
        except GoalNotFoundError as exc:
            raise HTTPException(404, "Goal não encontrado.") from exc
        except GoalError as exc:
            raise HTTPException(409, str(exc)) from exc

    def agent_projection(row) -> dict:
        result = row.result
        if isinstance(result, BaseException):
            result = {"error": str(result), "type": type(result).__name__}
        elif result is not None and not isinstance(result, (str, int, float, bool)):
            try:
                json.dumps(result, allow_nan=False)
            except (TypeError, ValueError):
                result = {"repr": repr(result)[:2000]}
        return {
            "name": row.name,
            "description": row.description,
            "parent": row.parent,
            "status": row.status.value,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
            "cancel_requested": row.cancel_event.is_set(),
            "result": result,
        }

    @app.get("/agents", dependencies=[Depends(auth)])
    def list_agents() -> list[dict]:
        return [agent_projection(row) for row in agents.list()]

    @app.post("/agents", status_code=201, dependencies=[Depends(auth)])
    def create_agent(body: AgentCreateRequest) -> dict:
        try:
            from ..core.llm_worker import LLMWorker

            worker = (
                LLMWorker().as_worker(
                    system_prompt=body.system_prompt, approval_id=body.approval_id
                )
                if body.llm
                else None
            )
            values = body.model_dump(exclude={"llm", "system_prompt", "approval_id"})
            return agent_projection(agents.create(**values, worker=worker))
        except (SubagentError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/agents/{name:path}/messages", dependencies=[Depends(auth)])
    def message_agent(name: str, body: AgentMessageRequest) -> dict:
        try:
            return {
                "message_id": agents.send_message(
                    name, body.content, approval_id=body.approval_id
                )
            }
        except SubagentNotFoundError as exc:
            raise HTTPException(404, "Subagente não encontrado.") from exc

    @app.get("/agents/{name:path}/messages", dependencies=[Depends(auth)])
    def agent_messages(name: str) -> list[dict]:
        try:
            return [
                {
                    "id": message.id,
                    "sender": message.sender,
                    "recipient": message.recipient,
                    "content": message.content,
                    "created_at": message.created_at,
                    "delivered": message.delivered,
                }
                for message in agents.messages(name)
            ]
        except SubagentNotFoundError as exc:
            raise HTTPException(404, "Subagente não encontrado.") from exc

    @app.post("/agents/{name:path}/cancel", dependencies=[Depends(auth)])
    def cancel_agent(name: str) -> dict:
        try:
            return {"cancelled": agents.cancel(name, recursive=True)}
        except SubagentNotFoundError as exc:
            raise HTTPException(404, "Subagente não encontrado.") from exc

    @app.get("/agents/{name:path}", dependencies=[Depends(auth)])
    def get_agent(name: str) -> dict:
        try:
            return agent_projection(agents.get(name))
        except SubagentNotFoundError as exc:
            raise HTTPException(404, "Subagente não encontrado.") from exc

    @app.get("/jobs", dependencies=[Depends(auth)])
    def list_jobs(
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=100),
    ) -> list[dict]:
        """Lista de jobs — usada pela consola visual (section §15 web)."""
        try:
            selected = None if status is None else JobStatus(status)
        except ValueError as exc:
            raise HTTPException(400, "Estado de job inválido.") from exc
        return [
            job.to_dict() for job in runner.store.list(status=selected, limit=limit)
        ]

    @app.post("/jobs", status_code=202, dependencies=[Depends(auth)])
    def post_job(body: RunAPIRequest) -> dict:
        from ..core.models import RunRequest

        kwargs = body.model_dump(exclude={"run_id"}, exclude_none=True)
        try:
            request = RunRequest(**kwargs)
            job = runner.submit(request)
        except ValidationError as exc:
            raise HTTPException(400, f"Pedido de execução inválido: {exc}") from exc
        except QuotaExceededError as exc:
            raise HTTPException(429, str(exc)) from exc
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        # submit returns the durable queued snapshot. Later transitions are
        # intentionally observed through GET rather than racing this response.
        return job.to_dict()

    @app.get("/jobs/{job_id}", dependencies=[Depends(auth)])
    def get_job(job_id: str) -> dict:
        try:
            return runner.get(job_id).to_dict()
        except JobNotFoundError as exc:
            raise HTTPException(404, f"Job '{job_id}' não existe.") from exc

    @app.post("/jobs/{job_id}/cancel", dependencies=[Depends(auth)])
    def post_job_cancel(job_id: str) -> dict:
        try:
            return runner.cancel(job_id, reason="cancelled through API").to_dict()
        except JobNotFoundError as exc:
            raise HTTPException(404, f"Job '{job_id}' não existe.") from exc
        except InvalidTransitionError as exc:
            raise HTTPException(409, str(exc)) from exc

    @app.get("/jobs/{job_id}/events", dependencies=[Depends(auth)])
    def get_job_events(job_id: str) -> list[dict]:
        try:
            return [event.to_dict() for event in runner.events(job_id)]
        except JobNotFoundError as exc:
            raise HTTPException(404, f"Job '{job_id}' não existe.") from exc

    @app.post("/run", dependencies=[Depends(auth)])
    def post_run(body: RunAPIRequest) -> dict:
        from ..core import cancel as cancel_registry
        from ..core.engine import run as core_run
        from ..core.errors import SandboxLabError
        from ..core.models import RunRequest

        # The client may pick the run id: then it can cancel the run
        # while it is in flight (D41). Omission of profile stays None so the
        # effective Settings.default_profile is selected by the core.
        run_id = body.run_id
        kwargs = body.model_dump(exclude={"run_id"}, exclude_none=True)
        if run_id:
            cancel_registry.register(run_id)
        try:
            try:
                request = RunRequest(**kwargs)
            except ValidationError as exc:
                raise HTTPException(400, f"Pedido de execução inválido: {exc}")
            report = core_run(request, run_id=run_id)
        except SandboxLabError as exc:
            status = {
                2: 400,
                3: 403,
                4: 500,
                5: 504,
            }.get(exc.exit_code, 500)
            raise HTTPException(status, exc.message)
        finally:
            # A completed/failed run is no longer cancellable. In particular,
            # cancel-after-end must return 404 rather than setting a stale event.
            if run_id:
                cancel_registry.unregister(run_id)
        return report.model_dump(mode="json")

    @app.post("/runs/{run_id}/cancel", dependencies=[Depends(auth)])
    def post_cancel(run_id: str) -> dict:
        """Cancela uma execução em curso (D41)."""
        from ..core import cancel as cancel_registry

        if not cancel_registry.cancel(run_id):
            raise HTTPException(404, f"Não há execução em curso '{run_id}'.")
        return {"run_id": run_id, "cancelled": True}

    @app.get("/profiles", dependencies=[Depends(auth)])
    def list_profiles() -> list[dict]:
        """Perfis disponíveis — a consola web preenche os seletores daqui."""
        from ..profiles.loader import load_profiles

        profiles = load_profiles()
        return [
            {
                "name": profiles[name].name,
                "description": profiles[name].description,
                "min_isolation_level": profiles[name].min_isolation_level,
                "network": profiles[name].network.value,
                "builtin": profiles[name].builtin,
            }
            for name in sorted(profiles)
        ]

    @app.get("/settings", dependencies=[Depends(auth)])
    def get_settings() -> dict:
        """As definições atuais (limites, perfil por omissão, cache)."""
        from ..core.settings import Settings, SettingsError

        try:
            current = Settings.load()
        except SettingsError as exc:
            raise HTTPException(500, str(exc))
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
            current = current.with_changes(body or {})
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

    @app.get("/runs/compare", dependencies=[Depends(auth)])
    def compare_runs(left: str, right: str) -> dict:
        from ..core.analysis import compare_reports
        from ..core.errors import SandboxLabError
        from ..report.store import load_report

        try:
            return compare_reports(load_report(left), load_report(right))
        except SandboxLabError as exc:
            raise HTTPException(404, exc.message) from exc

    @app.post("/runs/{run_id}/verify", dependencies=[Depends(auth)])
    def verify_run(run_id: str, body: VerifyReportRequest) -> dict:
        from ..core.analysis import verify_report
        from ..core.errors import InvalidRequestError, SandboxLabError
        from ..report.store import load_report

        try:
            report = load_report(run_id)
        except SandboxLabError as exc:
            raise HTTPException(404, exc.message) from exc
        try:
            return verify_report(report, **body.model_dump())
        except InvalidRequestError as exc:
            raise HTTPException(400, exc.message) from exc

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
        # O token nunca vai na URL (logs/histórico): só headers, como no REST.
        supplied = ws.headers.get("x-api-token", "")
        if not supplied:
            authorization = ws.headers.get("authorization", "")
            if authorization.lower().startswith("bearer "):
                supplied = authorization[7:].strip()
        if not _token_matches(supplied, token):
            await ws.close(code=4401)
            return
        import asyncio

        from ..core.errors import SandboxLabError
        from ..core.runlog import (
            stderr_path,
            stdout_path,
            tail,
            validate_run_id,
        )

        try:
            validate_run_id(run_id)
        except SandboxLabError:
            await ws.close(code=4400)
            return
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

    from ..core.artifacts import ArtifactStore
    from ..web.app import create_web_app

    app.mount(
        "/web",
        create_web_app(
            job_runner=runner,
            artifact_store=ArtifactStore(data_dir() / "artifacts"),
            token=token,
        ),
    )
    return app
