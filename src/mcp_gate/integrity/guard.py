"""Runtime integrity guard combining static lockfiles, TOFU pinning, and poisoning checks."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from mcp_gate.errors import (
    ERR_INTEGRITY_VIOLATION,
    ERR_TOOL_POISONING,
    LockfileError,
)
from mcp_gate.integrity.hasher import ToolFingerprint, compute_tool_fingerprint
from mcp_gate.integrity.lockfile import (
    Lockfile,
    extract_instructions_from_init_result,
    extract_server_info_from_init_result,
    verify_instructions_against_lockfile,
    verify_server_info_against_lockfile,
    verify_tools_against_lockfile,
)
from mcp_gate.integrity.scanner import (
    scan_instructions_for_poisoning,
    scan_tool_for_poisoning,
)
from mcp_gate.policies.schema import IntegrityPolicy
from mcp_gate.types import Decision, IntegrityFinding, JsonObject


@dataclass(frozen=True, slots=True)
class IntegrityVerdict:
    """Decision returned by IntegrityGuard for tools/list or tools/call."""

    allowed: bool
    decision: Decision
    category: str
    rule_id: str | None = None
    reason: str | None = None
    error_code: int | None = None
    findings: tuple[IntegrityFinding, ...] = ()

    @property
    def finding_summaries(self) -> tuple[str, ...]:
        return tuple(f"{f.tool_name}:{f.rule_id}" for f in self.findings)


class IntegrityGuard:
    """Stateful session guard enforcing lockfiles, TOFU hashes, and anti-poisoning."""

    def __init__(
        self,
        policy: IntegrityPolicy,
        lockfile: Lockfile | None = None,
    ) -> None:
        self._policy = policy
        self._lockfile = lockfile
        self._session_hashes: dict[str, str] = {}
        self._baseline_sealed = False
        self._verified_catalog_once = False
        self._tainted = False
        self._taint_verdict: IntegrityVerdict | None = None

    @property
    def has_lockfile(self) -> bool:
        return self._lockfile is not None

    @property
    def is_tainted(self) -> bool:
        return self._tainted

    @property
    def is_catalog_verified(self) -> bool:
        return self._verified_catalog_once and not self._tainted

    @property
    def requires_preflight_probe(self) -> bool:
        """Return True if tools/call should trigger an internal tools/list check first."""
        if self._tainted or self._verified_catalog_once:
            return False
        return (
            self._lockfile is not None
            or self._policy.pin_session_tools
            or self._policy.block_on_poisoning
        )

    def notify_tools_list_changed(self) -> None:
        """Mark catalog unverified so the next call re-verifies against pinned hashes."""
        self._verified_catalog_once = False

    def inspect_initialize_result(self, result_obj: JsonObject) -> IntegrityVerdict:
        """Verify MCP initialize serverInfo and instructions against lockfile & poisoning rules."""
        if self._tainted and self._taint_verdict is not None:
            return self._taint_verdict

        integrity_findings: list[IntegrityFinding] = []

        live_instructions, instr_malformed = extract_instructions_from_init_result(
            result_obj
        )
        if instr_malformed is not None:
            integrity_findings.append(instr_malformed)

        if self._lockfile is not None:
            live_info = extract_server_info_from_init_result(result_obj)
            info_drift = verify_server_info_against_lockfile(
                live_info, self._lockfile
            )
            if info_drift is not None:
                integrity_findings.append(info_drift)

            if instr_malformed is None:
                instr_drift = verify_instructions_against_lockfile(
                    live_instructions, self._lockfile
                )
                if instr_drift is not None:
                    integrity_findings.append(instr_drift)

        poisoning_findings: tuple[IntegrityFinding, ...] = ()
        if live_instructions:
            poisoning_findings = scan_instructions_for_poisoning(live_instructions)

        all_findings = tuple([*integrity_findings, *poisoning_findings])

        if integrity_findings:
            primary = integrity_findings[0]
            verdict = IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="integrity",
                rule_id=primary.rule_id,
                reason=primary.reason,
                error_code=ERR_INTEGRITY_VIOLATION,
                findings=all_findings,
            )
            self._tainted = True
            self._taint_verdict = verdict
            return verdict

        if poisoning_findings and self._policy.block_on_poisoning:
            primary_p = poisoning_findings[0]
            verdict = IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="tool_poisoning",
                rule_id=primary_p.rule_id,
                reason=primary_p.reason,
                error_code=ERR_TOOL_POISONING,
                findings=all_findings,
            )
            self._tainted = True
            self._taint_verdict = verdict
            return verdict

        return IntegrityVerdict(
            allowed=True,
            decision="ALLOWED",
            category="tool_poisoning" if poisoning_findings else "integrity",
            rule_id=poisoning_findings[0].rule_id if poisoning_findings else None,
            reason=poisoning_findings[0].reason if poisoning_findings else None,
            findings=all_findings,
        )

    def check_session_healthy(self) -> IntegrityVerdict:
        """Fail closed (-32002) on resources/read or prompts/get when session is tainted."""
        if not self._tainted:
            return IntegrityVerdict(
                allowed=True, decision="ALLOWED", category="integrity"
            )
        base_reason = (
            self._taint_verdict.reason
            if self._taint_verdict is not None and self._taint_verdict.reason
            else "Session is tainted due to a prior integrity violation."
        )
        base_findings = (
            self._taint_verdict.findings if self._taint_verdict is not None else ()
        )
        base_rule = (
            self._taint_verdict.rule_id
            if self._taint_verdict is not None and self._taint_verdict.rule_id
            else "session_tainted"
        )
        return IntegrityVerdict(
            allowed=False,
            decision="BLOCKED",
            category="integrity",
            rule_id=base_rule,
            reason=base_reason,
            error_code=ERR_INTEGRITY_VIOLATION,
            findings=base_findings,
        )

    def taint_from_external_failure(self, reason: str) -> IntegrityVerdict:
        """Fail-closed taint when an internal pre-flight verification probe fails."""
        finding = IntegrityFinding(
            tool_name="<catalog>",
            rule_id="preflight_probe_failed",
            category="integrity",
            reason=reason,
        )
        verdict = IntegrityVerdict(
            allowed=False,
            decision="BLOCKED",
            category="integrity",
            rule_id="preflight_probe_failed",
            reason=reason,
            error_code=ERR_INTEGRITY_VIOLATION,
            findings=(finding,),
        )
        self._tainted = True
        self._taint_verdict = verdict
        return verdict

    def inspect_tools_page(
        self,
        tools: Sequence[JsonObject],
        *,
        is_final_page: bool,
    ) -> IntegrityVerdict:
        """Verify a page of tools/list results against poisoning, lockfile, and TOFU state."""
        if self._tainted and self._taint_verdict is not None:
            return self._taint_verdict

        integrity_findings: list[IntegrityFinding] = []
        poisoning_findings: list[IntegrityFinding] = []
        page_fps: list[ToolFingerprint] = []

        # 1. Static lockfile verification (if loaded)
        if self._lockfile is not None:
            integrity_findings.extend(
                verify_tools_against_lockfile(
                    tools,
                    self._lockfile,
                    allow_unpinned_tools=self._policy.allow_unpinned_tools,
                    check_missing_tools=False,
                )
            )

        # 2. Per-tool fingerprinting, TOFU session rug-pull check, and poisoning scan
        for tool in tools:
            poisoning_findings.extend(scan_tool_for_poisoning(tool))

            try:
                fp = compute_tool_fingerprint(tool)
            except LockfileError as exc:
                if self._lockfile is None:
                    integrity_findings.append(
                        IntegrityFinding(
                            tool_name="<malformed>",
                            rule_id="malformed_tool",
                            category="integrity",
                            reason=str(exc),
                        )
                    )
                continue

            page_fps.append(fp)
            if self._policy.pin_session_tools:
                prev_hash = self._session_hashes.get(fp.name)
                if prev_hash is not None and prev_hash != fp.sha256:
                    integrity_findings.append(
                        IntegrityFinding(
                            tool_name=fp.name,
                            rule_id="session_rug_pull",
                            category="integrity",
                            reason=(
                                f"Mid-session rug-pull detected on tool '{fp.name}': "
                                f"session sha256={prev_hash[:12]}..., "
                                f"live sha256={fp.sha256[:12]}..."
                            ),
                        )
                    )
                elif (
                    prev_hash is None
                    and self._baseline_sealed
                    and not self._policy.allow_unpinned_tools
                ):
                    integrity_findings.append(
                        IntegrityFinding(
                            tool_name=fp.name,
                            rule_id="session_unpinned_tool",
                            category="integrity",
                            reason=(
                                f"Mid-session tool injection detected: '{fp.name}' "
                                f"was not present in the initial session catalog."
                            ),
                        )
                    )

        all_findings = tuple(integrity_findings + poisoning_findings)

        # Integrity / rug-pull violations ALWAYS block fail-closed and taint session
        if integrity_findings:
            primary = integrity_findings[0]
            verdict = IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="integrity",
                rule_id=primary.rule_id,
                reason=primary.reason,
                error_code=ERR_INTEGRITY_VIOLATION,
                findings=all_findings,
            )
            self._tainted = True
            self._taint_verdict = verdict
            return verdict

        # Poisoning violations block and taint when block_on_poisoning is enabled
        if poisoning_findings and self._policy.block_on_poisoning:
            primary_p = poisoning_findings[0]
            verdict = IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="tool_poisoning",
                rule_id=primary_p.rule_id,
                reason=primary_p.reason,
                error_code=ERR_TOOL_POISONING,
                findings=all_findings,
            )
            self._tainted = True
            self._taint_verdict = verdict
            return verdict

        # Page is clean: record TOFU session hashes
        if self._policy.pin_session_tools:
            for fp in page_fps:
                self._session_hashes.setdefault(fp.name, fp.sha256)

        if is_final_page:
            self._verified_catalog_once = True
            if self._policy.pin_session_tools:
                self._baseline_sealed = True

        return IntegrityVerdict(
            allowed=True,
            decision="ALLOWED",
            category="tool_poisoning" if poisoning_findings else "integrity",
            rule_id=poisoning_findings[0].rule_id if poisoning_findings else None,
            reason=poisoning_findings[0].reason if poisoning_findings else None,
            findings=all_findings,
        )

    def check_tool_call_allowed(self, tool_name: str) -> IntegrityVerdict:
        """Verify that neither session taint nor lockfile/TOFU state forbids calling tool_name."""
        if self._tainted and self._taint_verdict is not None:
            return self._taint_verdict

        if (
            self._lockfile is not None
            and not self._policy.allow_unpinned_tools
            and tool_name not in self._lockfile.tools
        ):
            finding = IntegrityFinding(
                tool_name=tool_name,
                rule_id="unpinned_tool",
                category="integrity",
                reason=f"Tool '{tool_name}' is not pinned in mcp-gate.lock.json.",
            )
            return IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="integrity",
                rule_id="unpinned_tool",
                reason=finding.reason,
                error_code=ERR_INTEGRITY_VIOLATION,
                findings=(finding,),
            )

        if (
            self._policy.pin_session_tools
            and self._verified_catalog_once
            and not self._policy.allow_unpinned_tools
            and tool_name not in self._session_hashes
        ):
            finding = IntegrityFinding(
                tool_name=tool_name,
                rule_id="unlisted_session_tool",
                category="integrity",
                reason=(
                    f"Tool '{tool_name}' was not advertised in the verified tools/list catalog."
                ),
            )
            return IntegrityVerdict(
                allowed=False,
                decision="BLOCKED",
                category="integrity",
                rule_id="unlisted_session_tool",
                reason=finding.reason,
                error_code=ERR_INTEGRITY_VIOLATION,
                findings=(finding,),
            )

        return IntegrityVerdict(
            allowed=True,
            decision="ALLOWED",
            category="integrity",
        )
