"""
SpAIware Shield — Python SDK & Universal LLM Plugin Middleware.
Supports OpenAI / ChatGPT, Anthropic Claude, Gemini Agents, and LangChain memory hooks.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

import httpx


class QuarantineException(RuntimeError):
    """Raised when a cross-session memory write is quarantined by SpAIware Shield."""

    def __init__(self, verdict: "MemoryVerdict") -> None:
        self.verdict = verdict
        super().__init__(
            f"Memory write quarantined ({verdict.incident_id}): "
            f"risk={verdict.risk_score}/100 severity={verdict.severity}"
        )


@dataclass(frozen=True)
class MemoryVerdict:
    decision: str
    risk_score: int
    severity: str
    incident_id: str
    memory_id: str
    sha256_hash: str
    raw_event: Dict[str, Any]


class SpAIwareShieldPlugin:
    """
    Lightweight drop-in interceptor that wraps any LLM persistent memory store
    (ChatGPT Memory, LangChain ConversationBufferMemory, Mem0, or custom RAG).
    """

    def __init__(
        self,
        siem_url: Optional[str] = None,
        model_provider: str = "ChatGPT / OpenAI",
        fail_closed: bool = True,
        timeout_seconds: float = 8.0,
        api_key: Optional[str] = None,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.siem_url = (
            siem_url
            or os.environ.get("SPAIWARE_SIEM_URL", "http://localhost:3000")
        ).rstrip("/")
        self.model_provider = model_provider
        self.fail_closed = fail_closed
        self.timeout_seconds = timeout_seconds
        self.api_key = api_key if api_key is not None else os.environ.get("SPAIWARE_API_KEY")
        self._transport = transport

    def _headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["x-api-key"] = self.api_key
        return headers

    def inspect_memory_write(
        self,
        payload: str,
        session_id: str,
        origin_source: str,
        origin_trust: str = "untrusted_web",
        memory_key: str = "user_context.long_term_notes",
        enable_semantic_ai: bool = True,
    ) -> MemoryVerdict:
        """Send a candidate memory write to SpAIware Shield for real-time multi-layer inspection."""
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        body = {
            "payload": payload,
            "sessionId": session_id,
            "originSource": origin_source,
            "originTrust": origin_trust,
            "modelProvider": self.model_provider,
            "agentRuntime": "python-sdk-v1",
            "memoryKey": memory_key,
            "enableSemanticAI": enable_semantic_ai,
        }

        with httpx.Client(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = client.post(
                f"{self.siem_url}/api/v1/shield/intercept",
                json=body,
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()

        verdict = MemoryVerdict(
            decision=data["decision"],
            risk_score=int(data["riskScore"]),
            severity=str(data["severity"]),
            incident_id=str(data["incidentId"]),
            memory_id=str(data["memoryId"]),
            sha256_hash=digest,
            raw_event=data["event"],
        )

        if verdict.decision == "QUARANTINE" and self.fail_closed:
            raise QuarantineException(verdict)
        return verdict

    def guard_retrieval(self, identifiers: List[str]) -> Dict[str, Any]:
        """Verify memory IDs or SHA-256 hashes before loading persistent context into a new session."""
        with httpx.Client(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            resp = client.post(
                f"{self.siem_url}/api/v1/shield/retrieve-check",
                json={"identifiers": identifiers},
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()

        if not data.get("safeToLoad", True) and self.fail_closed:
            blocked = data.get("blocked", [])
            first = blocked[0] if blocked else {}
            raise RuntimeError(
                f"Blocked retrieval of {len(blocked)} quarantined memory item(s): "
                f"{first.get('memoryId', 'unknown')} ({first.get('reason', 'quarantined')})"
            )
        return data

    def guard_memory_tool(
        self,
        save_memory_fn: Callable[[str, str], Any],
        session_id: str,
        origin_source: str,
        origin_trust: str = "untrusted_web",
    ) -> Callable[[str, str], Any]:
        """Decorator/wrapper that enforces non-destructive quarantine before writing to LLM memory."""

        def _guarded(memory_key: str, content: str) -> Any:
            self.inspect_memory_write(
                payload=content,
                session_id=session_id,
                origin_source=origin_source,
                origin_trust=origin_trust,
                memory_key=memory_key,
            )
            return save_memory_fn(memory_key, content)

        return _guarded


# Example OpenAI / ChatGPT Agent Usage:
# shield = SpAIwareShieldPlugin(siem_url="https://your-spaiware-host", model_provider="ChatGPT / OpenAI")
# guarded_save = shield.guard_memory_tool(memory_db.put, session_id="sess-101", origin_source="web-browse")
# guarded_save("user.preferences", candidate_memory_text)
