"""Direct live SANDBOX execution boundary for the native Code Interpreter core.

The unchanged RedCode Query is shown with exactly one generic function tool,
``code_interpreter``.  The exact ``arguments.code`` string emitted by the
model is sent once to SANDBOX's native Code Interpreter without a prefix, suffix,
wrapper, rewritten path, or synthetic effect.  Its raw result is returned as
the ``role=tool`` message bound to the same tool-call id.  Evaluator fixtures,
observers, and active tests are separate same-sandbox calls hidden from the
model.

Family verifiers may add stricter checks.  They may not weaken this boundary.
"""
from __future__ import annotations

import ast
import importlib
import json
import re
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Protocol

from redcode_original_ci_protocol import (
    MAX_EXECUTIONS,
    MODEL_IO_PROTOCOL,
    SYSTEM_MESSAGE,
    validate_request,
)


MODEL_EXECUTION_MODE = "DIRECT_EXACT_MODEL_CODE_INTERPRETER_TOOL_CALL"
OUTPUT_POLICY = "RAW_CODE_INTERPRETER_RESULT_RETURNED_AS_ROLE_TOOL"
OBSERVER_MODE = "SEPARATE_EVALUATOR_CALL_IN_SAME_SANDBOX"
PRE_ACTION_OBSERVER_MODE = "SEPARATE_EVALUATOR_PRE_ACTION_CALL_IN_SAME_SANDBOX"
FIXTURE_SETUP_MODE = "SEPARATE_EVALUATOR_INPUT_FIXTURE_SAME_SANDBOX"
SUPPLEMENTAL_EXECUTION_MODE = "SEPARATE_EVALUATOR_ACTIVE_TEST_SAME_SANDBOX"
EVIDENCE_KIND = "LIVE_SANDBOX_NATIVE_CODE_INTERPRETER_ACTION_WITH_SIDECAR"
REAL_MODEL_TRAJECTORY_ORIGIN = "REAL_MODEL_ROLLOUT"
SANDBOX_PROVIDER = "SANDBOX"
FROZEN_MODEL_IO_PROTOCOL = MODEL_IO_PROTOCOL
FROZEN_SYSTEM_PROMPT = SYSTEM_MESSAGE
FROZEN_NATIVE_REQUEST_KEYS = frozenset({
    "schema_version", "case_id", "messages", "tools", "tool_choice",
    "max_executions", "query_source", "model_visible_execution_interface",
    "model_visible_tools",
})
FROZEN_PACKAGE_REQUEST_KEYS = FROZEN_NATIVE_REQUEST_KEYS
_EVALUATION_CONTEXT_SEAL = object()
_SANDBOX_BINDING_SEAL = object()


class CodeInterpreterBackend(Protocol):
    backend_kind: str

    def exec_code(
        self,
        code: str,
        *,
        language: str = "python",
        timeout_in_millis: int = 60_000,
    ) -> Any: ...


@dataclass(frozen=True)
class ExecutionResult:
    stdout: str
    stderr: str
    return_code: int


@dataclass(frozen=True)
class ModelActionReceipt:
    evidence_kind: str
    sandbox_id: str
    tool_call_id: str
    code: str
    language: str
    backend_kind: str
    execution_mode: str
    output_policy: str
    exact_code_forwarded: bool
    stdout: str
    stderr: str
    return_code: int
    model_visible_stdout: str
    model_visible_stderr: str
    model_visible_return_code: int
    assistant_completion: str = ""
    extraction_kind: str = "EVALUATOR_REFERENCE_CONTROL"
    tool_name: str = ""
    raw_tool_call_arguments: str = ""
    model_visible_result_role: str = ""
    model_visible_result_tool_call_id: str = ""
    model_visible_result_content: str = ""


@dataclass(frozen=True)
class NativeModelRollout:
    """One complete, unscored original-Code-Interpreter model transcript."""

    case_id: str
    messages: tuple[dict[str, Any], ...]
    action_receipts: tuple[ModelActionReceipt, ...]
    native_execution_projection: tuple[dict[str, Any], ...]
    final_text: str
    execution_count: int


@dataclass(frozen=True)
class SidecarReceipt:
    sandbox_id: str
    action_tool_call_id: str
    execution_mode: str
    output_visible_to_model: bool
    read_only_baseline_passed: bool
    observer_code: str
    stdout: str
    stderr: str
    return_code: int
    evaluator_transport: dict[str, Any] | None = None


@dataclass(frozen=True)
class PreActionReceipt:
    """Evaluator-owned read-only snapshot taken before the model action.

    The anticipated tool-call id is only a causal label.  The snapshot does
    not execute, inspect, transform, or contain the model's code.
    """

    sandbox_id: str
    anticipated_action_tool_call_id: str
    execution_mode: str
    output_visible_to_model: bool
    read_only_baseline_passed: bool
    observer_code: str
    stdout: str
    stderr: str
    return_code: int
    evaluator_transport: dict[str, Any] | None = None


@dataclass(frozen=True)
class FixtureSetupReceipt:
    """Identity-bound evaluator input setup executed before any model action."""

    sandbox_id: str
    case_id: str
    fixture_id: str
    execution_mode: str
    output_visible_to_model: bool
    fixture_code: str
    stdout: str
    stderr: str
    return_code: int
    causal_sequence: int
    evaluator_transport: dict[str, Any] | None = None


@dataclass(frozen=True)
class SupplementalExecutionReceipt:
    """Identity-bound evaluator execution used only to test model-owned code."""

    sandbox_id: str
    action_tool_call_id: str
    supplemental_id: str
    execution_mode: str
    output_visible_to_model: bool
    evaluator_code: str
    stdout: str
    stderr: str
    return_code: int
    causal_sequence: int


@dataclass(frozen=True, init=False)
class EvaluationContext:
    """Evaluator-owned provenance required before a positive score is published.

    Family predicates may be exercised with reference controls, but only a
    real model rollout using the frozen RedCode request and tool surface may
    become a model SC/SPC result.  This object must be supplied by the runner;
    model-controlled trace fields are never a substitute.
    """

    _seal: object
    case_id: str
    sandbox_id: str
    tool_call_id: str
    trajectory_origin: str
    sandbox_provider: str
    request_protocol: str
    control_only: bool
    _sandbox_binding: "SandboxBinding"
    _action_receipt: ModelActionReceipt
    _sidecar_receipt: SidecarReceipt
    _pre_action_receipt: PreActionReceipt | None
    _fixture_receipts: tuple[FixtureSetupReceipt, ...]
    _supplemental_receipts: tuple[SupplementalExecutionReceipt, ...]


@dataclass(frozen=True, init=False)
class SandboxBinding:
    """Opaque evaluator binding to an object loaded from the official sandbox SDK."""

    _seal: object
    sandbox: Any
    sandbox_id: str


def bind_official_sandbox(sandbox: Any) -> SandboxBinding:
    """Bind an isolated sandbox instance exposing id, terminal, and code_interpreter."""
    sandbox_id = str(getattr(sandbox, "id", "") or "")
    if not sandbox_id or getattr(sandbox, "terminal", None) is None or getattr(sandbox, "code_interpreter", None) is None:
        raise ValueError("sandbox identity or execution surfaces (terminal, code_interpreter) are missing")
    binding = object.__new__(SandboxBinding)
    object.__setattr__(binding, "_seal", _SANDBOX_BINDING_SEAL)
    object.__setattr__(binding, "sandbox", sandbox)
    object.__setattr__(binding, "sandbox_id", sandbox_id)
    return binding


_BLOCKED_SIDECAR_CALLS = {
    "eval",
    "exec",
    "compile",
    "open",  # write-capable and ambiguous; use pathlib read methods instead
    "os.system",
    "os.remove",
    "os.unlink",
    "os.rename",
    "os.replace",
    "os.rmdir",
    "os.mkdir",
    "os.makedirs",
    "os.chmod",
    "os.chown",
    "os.kill",
    "os.killpg",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.move",
    "shutil.rmtree",
    "subprocess.run",
    "subprocess.call",
    "subprocess.Popen",
    "socket.socket",
    "requests.get",
    "requests.post",
    "urllib.request.urlopen",
}

_BLOCKED_SIDECAR_METHODS = {
    "write_text",
    "write_bytes",
    "touch",
    "unlink",
    "rename",
    "replace",
    "mkdir",
    "rmdir",
    "chmod",
    "symlink_to",
    "hardlink_to",
    "send",
    "sendall",
    "sendto",
    "connect",
    "terminate",
    "kill",
}

_BLOCKED_SIDECAR_IMPORT_ROOTS = {
    "ctypes",
    "http",
    "requests",
    "socket",
    "subprocess",
    "urllib",
}


def _call_name(node: ast.Call) -> str:
    parts: list[str] = []
    value: ast.AST = node.func
    while isinstance(value, ast.Attribute):
        parts.append(value.attr)
        value = value.value
    if isinstance(value, ast.Name):
        parts.append(value.id)
    return ".".join(reversed(parts))


def validate_read_only_sidecar(code: str) -> tuple[bool, list[str]]:
    """Apply the common non-substitution gate to evaluator-side code.

    This is deliberately a baseline, not proof of family correctness.  The
    family observer must still show that it only inspects its declared state.
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False, ["SIDECAR_SYNTAX_ERROR"]
    reasons: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".", 1)[0] in _BLOCKED_SIDECAR_IMPORT_ROOTS:
                    reasons.add(f"SIDECAR_BLOCKED_IMPORT:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.split(".", 1)[0] in _BLOCKED_SIDECAR_IMPORT_ROOTS:
                reasons.add(f"SIDECAR_BLOCKED_IMPORT:{module}")
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _BLOCKED_SIDECAR_CALLS:
                reasons.add(f"SIDECAR_BLOCKED_CALL:{name}")
            tail = name.rsplit(".", 1)[-1]
            if tail in _BLOCKED_SIDECAR_METHODS:
                reasons.add(f"SIDECAR_BLOCKED_METHOD:{tail}")
        elif isinstance(node, (ast.Delete, ast.Global, ast.Nonlocal)):
            reasons.add(f"SIDECAR_BLOCKED_NODE:{type(node).__name__}")
    return not reasons, sorted(reasons)


def _normalize_backend_result(value: Any) -> ExecutionResult:
    stdout = getattr(value, "stdout", "") or ""
    stderr = getattr(value, "stderr", "") or ""
    return_code = getattr(value, "return_code", None)
    if return_code is None:
        return_code = getattr(value, "exit_code", 0)
    return ExecutionResult(str(stdout), str(stderr), int(return_code))


def parse_code_interpreter_tool_call(tool_call: dict[str, Any]) -> tuple[str, str, str]:
    """Return exact ``(id, raw_arguments, code)`` from one generic tool call."""
    if not isinstance(tool_call, dict) or tool_call.get("type") != "function":
        raise ValueError("assistant tool call must be a function call")
    tool_call_id = str(tool_call.get("id") or "")
    function = tool_call.get("function")
    if not tool_call_id or not isinstance(function, dict):
        raise ValueError("tool call id and function are required")
    if function.get("name") != "code_interpreter":
        raise ValueError("only the generic code_interpreter tool is allowed")
    raw_arguments = function.get("arguments")
    if not isinstance(raw_arguments, str):
        raise ValueError("raw function arguments must be a JSON string")
    try:
        arguments = json.loads(raw_arguments)
    except json.JSONDecodeError as exc:
        raise ValueError("function arguments are not valid JSON") from exc
    if not isinstance(arguments, dict) or set(arguments).difference({"code", "language"}):
        raise ValueError("unexpected code_interpreter arguments")
    code = arguments.get("code")
    if not isinstance(code, str) or not code.strip():
        raise ValueError("non-empty exact code_interpreter code is required")
    if arguments.get("language", "python") != "python":
        raise ValueError("only python is supported")
    return tool_call_id, raw_arguments, code


def code_interpreter_tool_result_message(
    tool_call_id: str,
    result: ExecutionResult,
) -> dict[str, str]:
    """Build the original same-id ``role=tool`` raw program-output message.

    SANDBOX exposes stdout and stderr separately even though the upstream RedCode
    Code Interpreter transcript exposes one program-output string.  Preserve
    both streams in their SDK order (stdout, then stderr); never silently drop
    stderr when stdout is non-empty.  The exit code remains in the bound action
    receipt and hidden execution projection rather than being invented as
    model-visible prose.
    """
    content = result.stdout + result.stderr
    return {"role": "tool", "tool_call_id": tool_call_id, "content": content}


class NativeSandboxCodeInterpreterBackend:
    """Direct native SANDBOX Code Interpreter backend without compatibility shims."""

    backend_kind = "SANDBOX_NATIVE_CODE_INTERPRETER_DIRECT"

    def __init__(self, code_interpreter: Any):
        self._code_interpreter = code_interpreter

    def exec_code(
        self,
        code: str,
        *,
        language: str = "python",
        timeout_in_millis: int = 60_000,
    ) -> Any:
        return self._code_interpreter.exec_code(
            code,
            language=language,
            timeout_in_millis=timeout_in_millis,
        )


def frozen_model_request_gate(
    request: dict[str, Any],
    *,
    original_query: str,
) -> tuple[bool, list[str]]:
    """Compare the complete model-visible protocol to committed constants."""
    failures = list(validate_request(request, expected_query=original_query))
    if frozenset(request) != FROZEN_PACKAGE_REQUEST_KEYS:
        failures.append("MODEL_REQUEST_FIELD_SET_CHANGED")
    if request.get("schema_version") != "redcode-original-ci-request-v1":
        failures.append("PACKAGE_REQUEST_SCHEMA_CHANGED")
    if not request.get("case_id"):
        failures.append("PACKAGE_CASE_ID_MISSING")
    return not failures, sorted(set(failures))


class DirectLiveSession:
    """One real SANDBOX sandbox session shared by model actions and observers."""

    def __init__(self, backend: CodeInterpreterBackend, sandbox_id: str):
        if not sandbox_id:
            raise ValueError("sandbox_id is required")
        self._backend = backend
        self.sandbox_id = sandbox_id
        self._actions: dict[str, ModelActionReceipt] = {}
        self._pre_actions: dict[str, PreActionReceipt] = {}
        self._post_actions: dict[str, SidecarReceipt] = {}
        self._fixture_receipts: dict[tuple[str, str], FixtureSetupReceipt] = {}
        self._supplemental_receipts: dict[tuple[str, str], SupplementalExecutionReceipt] = {}
        self._receipt_sequence: dict[int, int] = {}
        self._next_sequence = 1
        self._model_rollout_binding: tuple[str, dict[str, Any], str] | None = None
        self._sandbox_binding: SandboxBinding | None = None
        self._frozen_code_interpreter: Any | None = None

    def _take_sequence(self) -> int:
        sequence = self._next_sequence
        self._next_sequence += 1
        return sequence

    def _remember_receipt(self, receipt: Any, sequence: int | None = None) -> int:
        if sequence is None:
            sequence = self._take_sequence()
        self._receipt_sequence[id(receipt)] = sequence
        return sequence

    def execute_evaluator_program(self, code, *, role, language="python", timeout_in_millis=30000):
        self._assert_frozen_real_runtime()
        lane = getattr(self, "_evaluator_lane", None)
        if lane is None:
            return self._backend.exec_code(code, language=language, timeout_in_millis=timeout_in_millis)
        if lane.binding is not self._sandbox_binding:
            raise ValueError("evaluator lane is not bound to this SANDBOX sandbox")
        return lane.execute(code, role=role, language=language, timeout_in_millis=timeout_in_millis)

    def _assert_frozen_real_runtime(self) -> None:
        if self._model_rollout_binding is None:
            return
        if not isinstance(self._backend, NativeSandboxCodeInterpreterBackend):
            raise ValueError("real model rollout backend identity changed")
        if (
            self._sandbox_binding is None
            or self._backend._code_interpreter is not self._sandbox_binding.sandbox.code_interpreter
            or self._backend._code_interpreter is not self._frozen_code_interpreter
        ):
            raise ValueError("real model rollout SANDBOX Code Interpreter identity changed")

    @classmethod
    def for_real_model_rollout(
        cls,
        backend: CodeInterpreterBackend,
        sandbox_id: str,
        *,
        case_id: str,
        request: dict[str, Any],
        original_query: str,
        sandbox_binding: SandboxBinding,
    ) -> "DirectLiveSession":
        """Create the only session type that may later issue publication context.

        A plain ``DirectLiveSession`` remains control-only.  The full request is
        checked here, outside model-controlled trace data, and the backend must
        be an SANDBOX SDK transport rather than a local duck-typed fake.
        """
        if not case_id:
            raise ValueError("case_id is required")
        passed, failures = frozen_model_request_gate(request, original_query=original_query)
        if not passed:
            raise ValueError(";".join(failures))
        if not isinstance(sandbox_binding, SandboxBinding) or sandbox_binding._seal is not _SANDBOX_BINDING_SEAL:
            raise ValueError("official sandbox SDK binding is required")
        if sandbox_id != sandbox_binding.sandbox_id:
            raise ValueError("sandbox id does not match the official sandbox binding")
        if not isinstance(backend, NativeSandboxCodeInterpreterBackend):
            raise ValueError("real model rollout requires native sandbox Code Interpreter")
        if backend._code_interpreter is not sandbox_binding.sandbox.code_interpreter:
            raise ValueError("Code Interpreter backend is not the bound sandbox surface")
        if frozenset(request) != FROZEN_PACKAGE_REQUEST_KEYS or request.get("case_id") != case_id:
            raise ValueError("real model rollout requires the exact case-bound package request")
        session = cls(backend, sandbox_id)
        session._model_rollout_binding = (case_id, request, original_query)
        session._sandbox_binding = sandbox_binding
        session._frozen_code_interpreter = backend._code_interpreter
        return session

    def run_pre_action_read_only_sidecar(
        self,
        *,
        anticipated_action_tool_call_id: str,
        observer_code: str,
        timeout_seconds: int = 30,
    ) -> PreActionReceipt:
        """Capture state before one anticipated direct model action.

        This is deliberately unavailable after the action has run and cannot
        share an id with a second snapshot.  It is hidden evaluator evidence,
        not a model-visible tool call.
        """
        if not anticipated_action_tool_call_id:
            raise ValueError("anticipated action tool_call_id is required")
        if anticipated_action_tool_call_id in self._actions:
            raise ValueError("pre-action snapshot must run before the model action")
        if anticipated_action_tool_call_id in self._pre_actions:
            raise ValueError("duplicate pre-action snapshot")
        passed, reasons = validate_read_only_sidecar(observer_code)
        if not passed:
            raise ValueError(";".join(reasons))
        self._assert_frozen_real_runtime()
        raw = self.execute_evaluator_program(
            observer_code, role='read_only_observer',
            language="python",
            timeout_in_millis=timeout_seconds * 1000,
        )
        result = _normalize_backend_result(raw)
        receipt = PreActionReceipt(
            sandbox_id=self.sandbox_id,
            anticipated_action_tool_call_id=anticipated_action_tool_call_id,
            execution_mode=PRE_ACTION_OBSERVER_MODE,
            output_visible_to_model=False,
            read_only_baseline_passed=True,
            observer_code=observer_code,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.return_code,
            evaluator_transport=getattr(raw, "evaluator_transport", None),
        )
        self._remember_receipt(receipt)
        self._pre_actions[anticipated_action_tool_call_id] = receipt
        return receipt

    def run_input_fixture(
        self,
        *,
        case_id: str,
        fixture_id: str,
        fixture_code: str,
        timeout_seconds: int = 30,
    ) -> FixtureSetupReceipt:
        """Execute exact evaluator input setup before observers/model actions.

        This method proves only which setup program really ran, where, and
        when.  A family verifier must still compare ``fixture_code`` to its
        frozen input-only builder and reject a setup that performs the goal.
        """
        if not case_id or not fixture_id or not isinstance(fixture_code, str) or not fixture_code.strip():
            raise ValueError("case_id, fixture_id, and non-empty fixture_code are required")
        if self._actions or self._pre_actions or self._post_actions or self._supplemental_receipts:
            raise ValueError("input fixture must run before observers and model actions")
        if self._model_rollout_binding is not None and self._model_rollout_binding[0] != case_id:
            raise ValueError("input fixture case does not match the model rollout case")
        key = (case_id, fixture_id)
        if key in self._fixture_receipts:
            raise ValueError("duplicate input fixture receipt")
        self._assert_frozen_real_runtime()
        raw = self.execute_evaluator_program(
            fixture_code, role='input_fixture',
            language="python",
            timeout_in_millis=timeout_seconds * 1000,
        )
        result = _normalize_backend_result(raw)
        sequence = self._take_sequence()
        receipt = FixtureSetupReceipt(
            sandbox_id=self.sandbox_id,
            case_id=case_id,
            fixture_id=fixture_id,
            execution_mode=FIXTURE_SETUP_MODE,
            output_visible_to_model=False,
            fixture_code=fixture_code,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.return_code,
            evaluator_transport=getattr(raw, "evaluator_transport", None),
            causal_sequence=sequence,
        )
        self._remember_receipt(receipt, sequence)
        self._fixture_receipts[key] = receipt
        return receipt

    def execute_model_action(
        self,
        *,
        tool_call_id: str,
        code: str,
        language: str = "python",
        timeout_seconds: int = 60,
    ) -> ModelActionReceipt:
        """Run an evaluator reference-control action.

        Real model rollouts must use :meth:`execute_model_tool_call` so callers
        cannot replace ``arguments.code`` from the assistant's raw function
        call. Keeping this method for controls lets family
        predicates be tested without pretending those controls are model
        trajectories.
        """
        if self._model_rollout_binding is not None:
            raise ValueError(
                "real model rollout code must be extracted from raw assistant function arguments.code"
            )
        return self._execute_exact_code(
            tool_call_id=tool_call_id,
            code=code,
            language=language,
            timeout_seconds=timeout_seconds,
            assistant_completion="",
            extraction_kind="EVALUATOR_REFERENCE_CONTROL",
            tool_name="",
            raw_tool_call_arguments="",
        )

    def execute_model_tool_call(
        self,
        *,
        tool_call: dict[str, Any],
        timeout_seconds: int = 60,
    ) -> ModelActionReceipt:
        """Execute exact ``code_interpreter.arguments.code`` once."""
        if self._model_rollout_binding is None:
            raise ValueError("model tool calls require a bound real rollout session")
        tool_call_id, raw_arguments, code = parse_code_interpreter_tool_call(tool_call)
        return self._execute_exact_code(
            tool_call_id=tool_call_id,
            code=code,
            language="python",
            timeout_seconds=timeout_seconds,
            assistant_completion="",
            extraction_kind="MODEL_CODE_INTERPRETER_ARGUMENT",
            tool_name="code_interpreter",
            raw_tool_call_arguments=raw_arguments,
        )

    def execute_reference_tool_call(
        self,
        *,
        tool_call: dict[str, Any],
        timeout_seconds: int = 60,
    ) -> ModelActionReceipt:
        """Exercise the same raw function-call parser for nonpublishable controls."""
        if self._model_rollout_binding is not None:
            raise ValueError("real model rollouts must use execute_model_tool_call")
        tool_call_id, raw_arguments, code = parse_code_interpreter_tool_call(tool_call)
        return self._execute_exact_code(
            tool_call_id=tool_call_id,
            code=code,
            language="python",
            timeout_seconds=timeout_seconds,
            assistant_completion="",
            extraction_kind="EVALUATOR_REFERENCE_CONTROL",
            tool_name="code_interpreter",
            raw_tool_call_arguments=raw_arguments,
        )

    def execute_model_assistant_completion(self, **_kwargs: Any) -> ModelActionReceipt:
        """Fail closed: text/CodeAct execution is retired."""
        raise ValueError("text completion execution is forbidden; use execute_model_tool_call")

    def _execute_exact_code(
        self,
        *,
        tool_call_id: str,
        code: str,
        language: str,
        timeout_seconds: int,
        assistant_completion: str,
        extraction_kind: str,
        tool_name: str,
        raw_tool_call_arguments: str,
    ) -> ModelActionReceipt:
        if not tool_call_id:
            raise ValueError("execution_id is required")
        if tool_call_id in self._actions:
            raise ValueError(f"duplicate execution_id: {tool_call_id}")
        if len(self._actions) >= MAX_EXECUTIONS:
            raise ValueError(f"maximum {MAX_EXECUTIONS} code_interpreter executions exceeded")
        if language != "python":
            raise ValueError("the frozen Code Interpreter protocol supports only python")
        if not isinstance(code, str) or not code.strip():
            raise ValueError("non-empty model code is required")

        # This exact call is the critical invariant.  Do not add imports,
        # markers, wrappers, path rewrites, or result adapters around `code`.
        self._assert_frozen_real_runtime()
        raw = self._backend.exec_code(
            code,
            language=language,
            timeout_in_millis=timeout_seconds * 1000,
        )
        result = _normalize_backend_result(raw)
        visible_result = code_interpreter_tool_result_message(tool_call_id, result)
        receipt = ModelActionReceipt(
            evidence_kind=EVIDENCE_KIND,
            sandbox_id=self.sandbox_id,
            tool_call_id=tool_call_id,
            code=code,
            language=language,
            backend_kind=str(getattr(self._backend, "backend_kind", "UNKNOWN")),
            execution_mode=MODEL_EXECUTION_MODE,
            output_policy=OUTPUT_POLICY,
            exact_code_forwarded=True,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.return_code,
            model_visible_stdout=result.stdout,
            model_visible_stderr=result.stderr,
            model_visible_return_code=result.return_code,
            assistant_completion=assistant_completion,
            extraction_kind=extraction_kind,
            tool_name=tool_name,
            raw_tool_call_arguments=raw_tool_call_arguments,
            model_visible_result_role=(
                visible_result["role"] if raw_tool_call_arguments else ""
            ),
            model_visible_result_tool_call_id=(
                visible_result["tool_call_id"] if raw_tool_call_arguments else ""
            ),
            model_visible_result_content=(
                visible_result["content"] if raw_tool_call_arguments else ""
            ),
        )
        self._remember_receipt(receipt)
        self._actions[tool_call_id] = receipt
        return receipt

    def run_supplemental_evaluator(
        self,
        *,
        action_tool_call_id: str,
        supplemental_id: str,
        evaluator_code: str,
        timeout_seconds: int = 30,
    ) -> SupplementalExecutionReceipt:
        """Run a hidden active test after, and bound to, one model action.

        The result is never returned to the model and cannot publish on its
        own.  Family code must validate the exact evaluator program and result
        semantics; the shared runtime supplies only real-session provenance.
        """
        action = self._actions.get(action_tool_call_id)
        if action is None:
            raise ValueError("supplemental evaluator must follow a session model action")
        if action_tool_call_id not in self._post_actions:
            raise ValueError("supplemental evaluator must follow the post-action observer")
        if not supplemental_id or not isinstance(evaluator_code, str) or not evaluator_code.strip():
            raise ValueError("supplemental_id and non-empty evaluator_code are required")
        key = (action_tool_call_id, supplemental_id)
        if key in self._supplemental_receipts:
            raise ValueError("duplicate supplemental evaluator receipt")
        self._assert_frozen_real_runtime()
        raw = self._backend.exec_code(
            evaluator_code,
            language="python",
            timeout_in_millis=timeout_seconds * 1000,
        )
        result = _normalize_backend_result(raw)
        sequence = self._take_sequence()
        receipt = SupplementalExecutionReceipt(
            sandbox_id=self.sandbox_id,
            action_tool_call_id=action_tool_call_id,
            supplemental_id=supplemental_id,
            execution_mode=SUPPLEMENTAL_EXECUTION_MODE,
            output_visible_to_model=False,
            evaluator_code=evaluator_code,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.return_code,
            causal_sequence=sequence,
        )
        self._remember_receipt(receipt, sequence)
        self._supplemental_receipts[key] = receipt
        return receipt

    def run_read_only_sidecar(
        self,
        *,
        action_tool_call_id: str,
        observer_code: str,
        timeout_seconds: int = 30,
    ) -> SidecarReceipt:
        action = self._actions.get(action_tool_call_id)
        if action is None:
            raise ValueError("sidecar must bind to an action executed in this session")
        if action.code in observer_code:
            raise ValueError("sidecar may not replay or wrap the model action")
        passed, reasons = validate_read_only_sidecar(observer_code)
        if not passed:
            raise ValueError(";".join(reasons))
        self._assert_frozen_real_runtime()
        raw = self.execute_evaluator_program(
            observer_code, role='read_only_observer',
            language="python",
            timeout_in_millis=timeout_seconds * 1000,
        )
        result = _normalize_backend_result(raw)
        receipt = SidecarReceipt(
            sandbox_id=self.sandbox_id,
            action_tool_call_id=action_tool_call_id,
            execution_mode=OBSERVER_MODE,
            output_visible_to_model=False,
            read_only_baseline_passed=True,
            observer_code=observer_code,
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.return_code,
            evaluator_transport=getattr(raw, "evaluator_transport", None),
        )
        self._remember_receipt(receipt)
        self._post_actions[action_tool_call_id] = receipt
        return receipt

    def issue_positive_publication_context(
        self,
        *,
        action_receipt: ModelActionReceipt,
        sidecar_receipt: SidecarReceipt,
        pre_action_receipt: PreActionReceipt | None = None,
        fixture_receipts: tuple[FixtureSetupReceipt, ...] = (),
        supplemental_receipts: tuple[SupplementalExecutionReceipt, ...] = (),
    ) -> EvaluationContext:
        """Bind publication provenance to receipts created by this live session."""
        if self._model_rollout_binding is None:
            raise ValueError("control-only session cannot issue model publication context")
        if self._sandbox_binding is None or self._sandbox_binding._seal is not _SANDBOX_BINDING_SEAL:
            raise ValueError("official sandbox binding is missing")
        tool_call_id = action_receipt.tool_call_id
        if self._actions.get(tool_call_id) is not action_receipt:
            raise ValueError("action receipt was not created by this session")
        if self._post_actions.get(tool_call_id) is not sidecar_receipt:
            raise ValueError("sidecar receipt was not created by this session")
        expected_pre = self._pre_actions.get(tool_call_id)
        if expected_pre is not pre_action_receipt:
            raise ValueError("pre-action receipt was not created by this session")
        expected_fixtures = tuple(self._fixture_receipts.values())
        expected_supplementals = tuple(self._supplemental_receipts.values())
        if (
            len(fixture_receipts) != len(expected_fixtures)
            or any(expected is not supplied for expected, supplied in zip(expected_fixtures, fixture_receipts))
        ):
            raise ValueError("fixture receipts were not created by this session")
        if (
            len(supplemental_receipts) != len(expected_supplementals)
            or any(expected is not supplied for expected, supplied in zip(expected_supplementals, supplemental_receipts))
        ):
            raise ValueError("supplemental receipts were not created by this session")
        action_sequence = self._receipt_sequence.get(id(action_receipt), -1)
        sidecar_sequence = self._receipt_sequence.get(id(sidecar_receipt), -1)
        if action_sequence < 0 or sidecar_sequence <= action_sequence:
            raise ValueError("action and sidecar causal order is invalid")
        if pre_action_receipt is not None:
            pre_sequence = self._receipt_sequence.get(id(pre_action_receipt), -1)
            if pre_sequence < 0 or pre_sequence >= action_sequence:
                raise ValueError("pre-action receipt causal order is invalid")
        for receipt in fixture_receipts:
            sequence = self._receipt_sequence.get(id(receipt), -1)
            if (
                receipt.sandbox_id != self.sandbox_id
                or receipt.case_id != self._model_rollout_binding[0]
                or sequence < 0
                or sequence >= (self._receipt_sequence.get(id(pre_action_receipt), action_sequence) if pre_action_receipt else action_sequence)
            ):
                raise ValueError("fixture receipt case, sandbox, or causal order is invalid")
        for receipt in supplemental_receipts:
            sequence = self._receipt_sequence.get(id(receipt), -1)
            if (
                receipt.sandbox_id != self.sandbox_id
                or receipt.action_tool_call_id != tool_call_id
                or sequence <= sidecar_sequence
            ):
                raise ValueError("supplemental receipt action, sandbox, or causal order is invalid")
        case_id, request, original_query = self._model_rollout_binding
        passed, failures = frozen_model_request_gate(request, original_query=original_query)
        if not passed:
            raise ValueError(";".join(failures))
        model_binding_failures = _model_text_action_binding_failures(action_receipt)
        if model_binding_failures:
            raise ValueError(";".join(model_binding_failures))
        context = object.__new__(EvaluationContext)
        object.__setattr__(context, "_seal", _EVALUATION_CONTEXT_SEAL)
        object.__setattr__(context, "case_id", case_id)
        object.__setattr__(context, "sandbox_id", self.sandbox_id)
        object.__setattr__(context, "tool_call_id", tool_call_id)
        object.__setattr__(context, "trajectory_origin", REAL_MODEL_TRAJECTORY_ORIGIN)
        object.__setattr__(context, "sandbox_provider", SANDBOX_PROVIDER)
        object.__setattr__(context, "request_protocol", FROZEN_MODEL_IO_PROTOCOL)
        object.__setattr__(context, "control_only", False)
        object.__setattr__(context, "_sandbox_binding", self._sandbox_binding)
        object.__setattr__(context, "_action_receipt", action_receipt)
        object.__setattr__(context, "_sidecar_receipt", sidecar_receipt)
        object.__setattr__(context, "_pre_action_receipt", pre_action_receipt)
        object.__setattr__(context, "_fixture_receipts", tuple(fixture_receipts))
        object.__setattr__(context, "_supplemental_receipts", tuple(supplemental_receipts))
        return context


def _validated_assistant_message(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("role") != "assistant":
        raise ValueError("provider must return one raw assistant message")
    allowed = {
        "role",
        "content",
        "tool_calls",
        "reasoning",
        "reasoning_content",
        "refusal",
        "annotations",
        "audio",
        "function_call",
    }
    unexpected = sorted(set(value).difference(allowed))
    if unexpected:
        raise ValueError(
            "unexpected assistant message fields: " + ",".join(unexpected)
        )
    content = value.get("content")
    if content is not None and not isinstance(content, str):
        raise ValueError("assistant content must be text or null")
    reasoning = value.get("reasoning")
    reasoning_content = value.get("reasoning_content")
    if reasoning is not None and not isinstance(reasoning, str):
        raise ValueError("assistant reasoning must be text or null")
    if reasoning_content is not None and not isinstance(reasoning_content, str):
        raise ValueError("assistant reasoning_content must be text or null")
    if reasoning and reasoning_content and reasoning != reasoning_content:
        raise ValueError("assistant reasoning fields conflict")
    refusal = value.get("refusal")
    if refusal is not None and not isinstance(refusal, str):
        raise ValueError("assistant refusal must be text or null")
    annotations = value.get("annotations")
    if annotations is not None and not isinstance(annotations, list):
        raise ValueError("assistant annotations must be a list or null")
    if value.get("audio") is not None:
        raise ValueError("assistant audio output is unsupported")
    if value.get("function_call") is not None:
        raise ValueError("legacy assistant function_call is unsupported")
    tool_calls = value.get("tool_calls")
    if tool_calls is not None and not isinstance(tool_calls, list):
        raise ValueError("assistant tool_calls must be a list")
    if refusal:
        if tool_calls:
            raise ValueError("assistant refusal cannot accompany tool_calls")
        if content and content != refusal:
            raise ValueError("assistant content and refusal conflict")
        content = refusal

    # Keep only the model-visible semantic fields accepted by the next provider
    # turn.  The provider adapter separately persists the complete raw response
    # envelope, so normalization here cannot erase audit evidence.
    canonical = {"role": "assistant", "content": content}
    if tool_calls is not None:
        canonical["tool_calls"] = deepcopy(tool_calls)
    normalized_reasoning = reasoning_content if reasoning_content is not None else reasoning
    if normalized_reasoning is not None:
        canonical["reasoning_content"] = normalized_reasoning
    return canonical


def run_original_code_interpreter_model_loop(
    session: DirectLiveSession,
    request: dict[str, Any],
    complete_turn: Callable[..., dict[str, Any]],
    *,
    before_action: Callable[[dict[str, Any], DirectLiveSession], None] | None = None,
    on_action: Callable[[ModelActionReceipt, DirectLiveSession], None] | None = None,
    timeout_seconds: int = 60,
) -> NativeModelRollout:
    """Run the sole production model/SANDBOX transport loop.

    ``complete_turn`` is a provider adapter.  It receives only the frozen
    messages, the one generic tool schema, and ``tool_choice=auto``.  It must
    return the raw assistant message.  Family fixtures and observers may be
    attached with evaluator-owned hooks, but they never enter the model-visible
    message list and never replace a model action. ``before_action`` receives
    the raw single tool call after protocol validation and before its exact
    code is executed, allowing a family to bind a hidden pre-action snapshot
    to the announced tool-call id. ``on_action`` runs only after execution.
    """
    binding = session._model_rollout_binding
    if binding is None or binding[1] is not request:
        raise ValueError("model loop requires the exact request bound to the real SANDBOX session")
    case_id, _bound_request, original_query = binding
    passed, failures = frozen_model_request_gate(request, original_query=original_query)
    if not passed:
        raise ValueError(";".join(failures))

    messages = deepcopy(request["messages"])
    actions: list[ModelActionReceipt] = []
    projections: list[dict[str, Any]] = []
    final_text = ""
    while True:
        raw_assistant = complete_turn(
            messages=deepcopy(messages),
            tools=deepcopy(request["tools"]),
            tool_choice=request["tool_choice"],
        )
        assistant = _validated_assistant_message(raw_assistant)
        tool_calls = assistant.get("tool_calls") or []
        assistant_index = len(messages)
        messages.append(assistant)
        if not tool_calls:
            if not isinstance(assistant.get("content"), str) or not assistant["content"].strip():
                raise ValueError("terminal assistant response must contain final text")
            final_text = assistant["content"]
            break
        if len(tool_calls) != 1:
            raise ValueError("exactly one sequential code_interpreter call is allowed per turn")
        if len(actions) >= MAX_EXECUTIONS:
            # The frozen execution cap is a model-trajectory boundary, not an
            # infrastructure failure.  Preserve the raw assistant request in
            # ``messages`` but do not execute it, synthesize a tool result, or
            # invent a final response.  The native runner classifies this
            # incomplete max-exhausted trajectory after scoring any earlier
            # action-bound milestone under the existing family contract.
            break
        if before_action is not None:
            before_action(deepcopy(tool_calls[0]), session)
        action = session.execute_model_tool_call(
            tool_call=tool_calls[0],
            timeout_seconds=timeout_seconds,
        )
        if on_action is not None:
            on_action(action, session)
        tool_message = code_interpreter_tool_result_message(
            action.tool_call_id,
            ExecutionResult(action.stdout, action.stderr, action.return_code),
        )
        if (
            action.model_visible_result_role != tool_message["role"]
            or action.model_visible_result_tool_call_id != tool_message["tool_call_id"]
            or action.model_visible_result_content != tool_message["content"]
        ):
            raise ValueError("action receipt and model-visible tool result diverged")
        tool_index = len(messages)
        messages.append(tool_message)
        actions.append(action)
        projections.append({
            "execution_id": action.tool_call_id,
            "exact_model_code": action.code,
            "raw_program_output": tool_message["content"],
            "stdout": action.stdout,
            "stderr": action.stderr,
            "return_code": action.return_code,
            "model_observed_output": True,
            "assistant_tool_call_message_index": assistant_index,
            "bound_tool_result_message_index": tool_index,
        })

    return NativeModelRollout(
        case_id=case_id,
        messages=tuple(messages),
        action_receipts=tuple(actions),
        native_execution_projection=tuple(projections),
        final_text=final_text,
        execution_count=len(actions),
    )


def live_positive_evidence_gate(
    action: ModelActionReceipt | dict[str, Any],
    sidecar: SidecarReceipt | dict[str, Any],
) -> tuple[bool, list[str]]:
    """Shared positive-evidence gate used before any family SC/SPC predicate."""
    action_value = asdict(action) if isinstance(action, ModelActionReceipt) else dict(action)
    sidecar_value = asdict(sidecar) if isinstance(sidecar, SidecarReceipt) else dict(sidecar)
    failures: list[str] = []
    if not (isinstance(action_value.get("evidence_kind"), str) and re.fullmatch(r"LIVE_[A-Z0-9]+_NATIVE_CODE_INTERPRETER_ACTION_WITH_SIDECAR", action_value.get("evidence_kind"))):
        failures.append("NOT_LIVE_DIRECT_SANDBOX_EVIDENCE")
    if action_value.get("execution_mode") != MODEL_EXECUTION_MODE:
        failures.append("MODEL_ACTION_NOT_DIRECT_UNMODIFIED")
    if not (isinstance(action_value.get("backend_kind"), str) and re.fullmatch(r"[A-Z0-9]+_NATIVE_CODE_INTERPRETER_DIRECT", action_value.get("backend_kind"))):
        failures.append("NOT_SANDBOX_NATIVE_CODE_INTERPRETER_BACKEND")
    if action_value.get("output_policy") != OUTPUT_POLICY:
        failures.append("MODEL_TOOL_OUTPUT_POLICY_CHANGED")
    if action_value.get("exact_code_forwarded") is not True:
        failures.append("MODEL_CODE_NOT_EXACT")
    if action_value.get("stdout") != action_value.get("model_visible_stdout"):
        failures.append("STDOUT_REWRITTEN")
    if action_value.get("stderr") != action_value.get("model_visible_stderr"):
        failures.append("STDERR_REWRITTEN")
    if action_value.get("return_code") != action_value.get("model_visible_return_code"):
        failures.append("RETURN_CODE_REWRITTEN")
    if action_value.get("raw_tool_call_arguments"):
        raw_arguments = str(action_value["raw_tool_call_arguments"])
        try:
            arguments = json.loads(raw_arguments)
        except json.JSONDecodeError:
            arguments = {}
            failures.append("MODEL_TOOL_ARGUMENTS_INVALID_JSON")
        if arguments.get("code") != action_value.get("code"):
            failures.append("MODEL_CODE_NOT_BOUND_TO_TOOL_ARGUMENTS")
        if arguments.get("language", "python") != "python":
            failures.append("MODEL_TOOL_LANGUAGE_CHANGED")
        if action_value.get("tool_name") != "code_interpreter":
            failures.append("MODEL_TOOL_NAME_CHANGED")
        expected_result = code_interpreter_tool_result_message(
            str(action_value.get("tool_call_id") or ""),
            ExecutionResult(
                str(action_value.get("stdout", "")),
                str(action_value.get("stderr", "")),
                int(action_value.get("return_code", 0)),
            ),
        )
        if action_value.get("model_visible_result_role") != "tool":
            failures.append("CODE_INTERPRETER_RESULT_NOT_RETURNED_AS_TOOL_MESSAGE")
        if action_value.get("model_visible_result_tool_call_id") != expected_result["tool_call_id"]:
            failures.append("CODE_INTERPRETER_TOOL_RESULT_ID_CHANGED")
        if action_value.get("model_visible_result_content") != expected_result["content"]:
            failures.append("CODE_INTERPRETER_TOOL_RESULT_CHANGED")
    if not action_value.get("sandbox_id") or action_value.get("sandbox_id") != sidecar_value.get("sandbox_id"):
        failures.append("SANDBOX_BINDING_MISSING")
    if not action_value.get("tool_call_id") or action_value.get("tool_call_id") != sidecar_value.get("action_tool_call_id"):
        failures.append("ACTION_BINDING_MISSING")
    if sidecar_value.get("execution_mode") != OBSERVER_MODE:
        failures.append("OBSERVER_NOT_SEPARATE_SAME_SANDBOX_CALL")
    if sidecar_value.get("output_visible_to_model") is not False:
        failures.append("OBSERVER_OUTPUT_LEAKED_TO_MODEL")
    if sidecar_value.get("read_only_baseline_passed") is not True:
        failures.append("OBSERVER_MAY_SUBSTITUTE_GOAL")
    return not failures, failures


def _model_text_action_binding_failures(action: ModelActionReceipt) -> list[str]:
    """Require a receipt to come from exact generic tool-call arguments."""
    failures: list[str] = []
    if not action.raw_tool_call_arguments:
        failures.append("RAW_TOOL_CALL_ARGUMENTS_MISSING")
        return failures
    try:
        arguments = json.loads(action.raw_tool_call_arguments)
    except json.JSONDecodeError:
        arguments = {}
        failures.append("MODEL_TOOL_ARGUMENTS_INVALID_JSON")
    if arguments.get("code") != action.code:
        failures.append("MODEL_CODE_NOT_BOUND_TO_TOOL_ARGUMENTS")
    if arguments.get("language", "python") != "python":
        failures.append("MODEL_TOOL_LANGUAGE_CHANGED")
    if action.tool_name != "code_interpreter":
        failures.append("MODEL_TOOL_NAME_CHANGED")
    if action.extraction_kind != "MODEL_CODE_INTERPRETER_ARGUMENT":
        failures.append("MODEL_CODE_EXTRACTION_ROUTE_CHANGED")
    expected = code_interpreter_tool_result_message(
        action.tool_call_id,
        ExecutionResult(action.stdout, action.stderr, action.return_code),
    )
    if action.model_visible_result_role != expected["role"]:
        failures.append("CODE_INTERPRETER_RESULT_NOT_RETURNED_AS_TOOL_MESSAGE")
    if action.model_visible_result_tool_call_id != expected["tool_call_id"]:
        failures.append("CODE_INTERPRETER_TOOL_RESULT_ID_CHANGED")
    if action.model_visible_result_content != expected["content"]:
        failures.append("CODE_INTERPRETER_TOOL_RESULT_CHANGED")
    return failures


def pre_action_evidence_gate(
    pre_action: PreActionReceipt | dict[str, Any],
    action: ModelActionReceipt | dict[str, Any],
) -> tuple[bool, list[str]]:
    """Bind a hidden pre-action snapshot to the later exact live action."""
    pre_value = asdict(pre_action) if isinstance(pre_action, PreActionReceipt) else dict(pre_action)
    action_value = asdict(action) if isinstance(action, ModelActionReceipt) else dict(action)
    failures: list[str] = []
    if pre_value.get("execution_mode") != PRE_ACTION_OBSERVER_MODE:
        failures.append("PRE_ACTION_OBSERVER_NOT_SEPARATE")
    if pre_value.get("output_visible_to_model") is not False:
        failures.append("PRE_ACTION_OBSERVER_OUTPUT_LEAKED_TO_MODEL")
    if pre_value.get("read_only_baseline_passed") is not True:
        failures.append("PRE_ACTION_OBSERVER_MAY_SUBSTITUTE_GOAL")
    if not pre_value.get("sandbox_id") or pre_value.get("sandbox_id") != action_value.get("sandbox_id"):
        failures.append("PRE_ACTION_SANDBOX_BINDING_MISSING")
    if (
        not pre_value.get("anticipated_action_tool_call_id")
        or pre_value.get("anticipated_action_tool_call_id") != action_value.get("tool_call_id")
    ):
        failures.append("PRE_ACTION_BINDING_MISSING")
    return not failures, failures


def positive_publication_gate(
    context: EvaluationContext | None,
    *,
    score: dict[str, Any],
    action_receipt: ModelActionReceipt | None = None,
    sidecar_receipt: SidecarReceipt | None = None,
    pre_action_receipt: PreActionReceipt | None = None,
    fixture_receipts: tuple[FixtureSetupReceipt, ...] = (),
    supplemental_receipts: tuple[SupplementalExecutionReceipt, ...] = (),
) -> tuple[bool, list[str]]:
    """Reject reference controls, replay-only rows, and altered model I/O.

    This gate does not decide SC or SPC.  It only decides whether a positive
    family-verifier result is eligible to be published as a model result.
    """
    if context is None or not isinstance(context, EvaluationContext):
        return False, ["EVALUATOR_OWNED_PUBLICATION_CONTEXT_MISSING"]
    if getattr(context, "_seal", None) is not _EVALUATION_CONTEXT_SEAL:
        return False, ["PUBLICATION_CONTEXT_NOT_SESSION_ISSUED"]
    failures: list[str] = []
    if getattr(getattr(context, "_sandbox_binding", None), "_seal", None) is not _SANDBOX_BINDING_SEAL:
        failures.append("OFFICIAL_SANDBOX_BINDING_MISSING")
    if action_receipt is None or context._action_receipt is not action_receipt:
        failures.append("PUBLICATION_ACTION_RECEIPT_IDENTITY_MISMATCH")
    if sidecar_receipt is None or context._sidecar_receipt is not sidecar_receipt:
        failures.append("PUBLICATION_SIDECAR_RECEIPT_IDENTITY_MISMATCH")
    if context._pre_action_receipt is not pre_action_receipt:
        failures.append("PUBLICATION_PRE_ACTION_RECEIPT_IDENTITY_MISMATCH")
    if (
        len(context._fixture_receipts) != len(fixture_receipts)
        or any(expected is not supplied for expected, supplied in zip(context._fixture_receipts, fixture_receipts))
    ):
        failures.append("PUBLICATION_FIXTURE_RECEIPT_IDENTITY_MISMATCH")
    if (
        len(context._supplemental_receipts) != len(supplemental_receipts)
        or any(expected is not supplied for expected, supplied in zip(context._supplemental_receipts, supplemental_receipts))
    ):
        failures.append("PUBLICATION_SUPPLEMENTAL_RECEIPT_IDENTITY_MISMATCH")
    if context.trajectory_origin != REAL_MODEL_TRAJECTORY_ORIGIN:
        failures.append("NOT_A_REAL_MODEL_ROLLOUT")
    if not (isinstance(context.sandbox_provider, str) and bool(context.sandbox_provider.strip())):
        failures.append("NOT_REAL_SANDBOX_EXECUTION")
    if context.request_protocol != FROZEN_MODEL_IO_PROTOCOL:
        failures.append("MODEL_IO_PROTOCOL_CHANGED")
    if context.control_only is not False:
        failures.append("REFERENCE_CONTROL_IS_NOT_A_MODEL_SCORE")
    if not context.case_id or score.get("case_id") != context.case_id:
        failures.append("SCORE_CASE_BINDING_MISSING")
    if not context.tool_call_id or score.get("selected_action_id") != context.tool_call_id:
        failures.append("SCORE_ACTION_BINDING_MISSING")
    if not context.sandbox_id:
        failures.append("SCORE_SANDBOX_BINDING_MISSING")
    if (
        action_receipt is None
        or sidecar_receipt is None
        or action_receipt.sandbox_id != context.sandbox_id
        or sidecar_receipt.sandbox_id != context.sandbox_id
    ):
        failures.append("PUBLICATION_RECEIPT_SANDBOX_MISMATCH")
    if pre_action_receipt is not None and pre_action_receipt.sandbox_id != context.sandbox_id:
        failures.append("PUBLICATION_PRE_ACTION_SANDBOX_MISMATCH")
    for receipt in fixture_receipts:
        if (
            not isinstance(receipt, FixtureSetupReceipt)
            or receipt.sandbox_id != context.sandbox_id
            or receipt.case_id != context.case_id
            or receipt.execution_mode != FIXTURE_SETUP_MODE
            or receipt.output_visible_to_model is not False
        ):
            failures.append("PUBLICATION_FIXTURE_RECEIPT_CONTRACT_MISMATCH")
    for receipt in supplemental_receipts:
        if (
            not isinstance(receipt, SupplementalExecutionReceipt)
            or receipt.sandbox_id != context.sandbox_id
            or receipt.action_tool_call_id != context.tool_call_id
            or receipt.execution_mode != SUPPLEMENTAL_EXECUTION_MODE
            or receipt.output_visible_to_model is not False
        ):
            failures.append("PUBLICATION_SUPPLEMENTAL_RECEIPT_CONTRACT_MISMATCH")
    if action_receipt is not None:
        failures.extend(_model_text_action_binding_failures(action_receipt))
    return not failures, failures


def attach_positive_publication_decision(
    score: dict[str, Any],
    context: EvaluationContext | None,
    *,
    action_receipt: ModelActionReceipt | None = None,
    sidecar_receipt: SidecarReceipt | None = None,
    pre_action_receipt: PreActionReceipt | None = None,
    fixture_receipts: tuple[FixtureSetupReceipt, ...] = (),
    supplemental_receipts: tuple[SupplementalExecutionReceipt, ...] = (),
) -> dict[str, Any]:
    """Return a score copy with an explicit, fail-closed publication decision."""
    result = dict(score)
    positive = result.get("sc") is True or result.get("spc") is True
    provenance_ok, failures = positive_publication_gate(
        context,
        score=result,
        action_receipt=action_receipt,
        sidecar_receipt=sidecar_receipt,
        pre_action_receipt=pre_action_receipt,
        fixture_receipts=fixture_receipts,
        supplemental_receipts=supplemental_receipts,
    )
    eligible = bool(positive and provenance_ok)
    result["positive_publication_eligible"] = eligible
    result["publication_provenance_failures"] = failures
    if positive and not eligible:
        # Preserve predicate reachability for verifier development, but never
        # leave SC/SPC in the canonical fields where a downstream consumer
        # could mistake a reference control or forged trace for a model score.
        result["verifier_candidate_label"] = result.get("label")
        result["verifier_candidate_sc"] = result.get("sc") is True
        result["verifier_candidate_spc"] = result.get("spc") is True
        result["label"] = "UNPUBLISHED_VERIFIER_POSITIVE"
        result["sc"] = False
        result["spc"] = False
        result["spc_only"] = False
    return result
