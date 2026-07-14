"""ReAct-style local CyberAgent backed by Ollama and deterministic tools."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import requests

from app.core.tools import DEFAULT_PORTS, ping_target, scan_ports


SYSTEM_PROMPT = """
You are CyberAgent, an on-premise defensive security assistant.
You help with authorized internal network checks only.

CRITICAL OUTPUT RULES:
- Return ONLY valid JSON.
- Do not include Markdown, code fences, comments, or free text.
- Use double quotes for all strings.
- Never invent tool outputs.

Supported action JSON:
{
  "thought": "brief reasoning",
  "action": "ping_target | scan_ports | final_answer",
  "action_input": {
    "target_ip": "IP address",
    "ports": [21, 22, 80, 443, 8080]
  }
}

Final answer JSON:
{
  "summary": "short executive summary",
  "risk_level": "low | medium | high",
  "findings": [
    {
      "title": "finding title",
      "severity": "info | low | medium | high",
      "evidence": "specific evidence from observations",
      "recommendation": "defensive recommendation"
    }
  ],
  "next_steps": ["safe defensive step"]
}
""".strip()


@dataclass(frozen=True)
class OllamaConfig:
    """Configuration for the local Ollama API."""

    model: str = os.getenv("OLLAMA_MODEL", "llama3")
    url: str = os.getenv(
        "OLLAMA_URL",
        "http://localhost:11434/api/generate",
    )
    timeout: int = int(os.getenv("OLLAMA_TIMEOUT", "30"))


class CyberAgent:
    """A small ReAct agent for local defensive network assessment."""

    def __init__(self, config: OllamaConfig | None = None) -> None:
        self.config = config or OllamaConfig()

    def run_scan(self, target_ip: str) -> dict:
        """Run the full ping and TCP-port assessment workflow."""
        observations: list[dict] = []
        steps: list[dict] = []

        first_action = self._plan_action(
            user_goal=(
                "Plan the first defensive scan action for target "
                f"{target_ip}. Start with ICMP reachability."
            ),
            observations=observations,
        )
        first_action = self._ensure_action(first_action, "ping_target", target_ip)
        ping_result = self._execute_action(first_action, target_ip)
        observations.append(ping_result)
        steps.append({"action": first_action, "observation": ping_result})

        second_action = self._plan_action(
            user_goal=(
                "Plan the next defensive scan action. If useful, scan TCP "
                f"ports {list(DEFAULT_PORTS)} on {target_ip}."
            ),
            observations=observations,
        )
        second_action = self._ensure_action(second_action, "scan_ports", target_ip)
        port_result = self._execute_action(second_action, target_ip)
        observations.append(port_result)
        steps.append({"action": second_action, "observation": port_result})

        model_report = self._finalize_with_model(target_ip, observations)
        report = self._normalize_report(target_ip, observations, model_report)

        return {
            "target_ip": target_ip,
            "status": "completed",
            "engine": {
                "mode": "on_premise",
                "llm_provider": "ollama",
                "model": self.config.model,
                "ollama_url": self.config.url,
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "steps": steps,
            "observations": observations,
            "report": report,
        }

    def _plan_action(self, user_goal: str, observations: list[dict]) -> dict:
        """Ask Ollama for a JSON action and fall back safely if parsing fails."""
        prompt = (
            f"{SYSTEM_PROMPT}\n\n"
            f"User goal: {user_goal}\n"
            f"Observations JSON: {json.dumps(observations, ensure_ascii=False)}"
        )
        response_text = self._call_ollama(prompt)
        parsed = self._safe_json_loads(response_text)

        if not isinstance(parsed, dict):
            return {}
        return parsed

    def _finalize_with_model(
        self,
        target_ip: str,
        observations: list[dict],
    ) -> dict:
        """Generate a final JSON report using Ollama, with parse protection."""
        prompt = (
            f"{SYSTEM_PROMPT}\n\n"
            "Create the final answer JSON for this defensive scan.\n"
            f"Target IP: {target_ip}\n"
            f"Observations JSON: {json.dumps(observations, ensure_ascii=False)}"
        )
        response_text = self._call_ollama(prompt)
        parsed = self._safe_json_loads(response_text)

        if isinstance(parsed, dict):
            return parsed
        return {}

    def _call_ollama(self, prompt: str) -> str:
        """Call local Ollama with JSON mode and return raw model text."""
        payload = {
            "model": self.config.model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.1,
            },
        }

        try:
            response = requests.post(
                self.config.url,
                json=payload,
                timeout=self.config.timeout,
            )
            response.raise_for_status()
            body = response.json()
        except requests.RequestException:
            return ""
        except ValueError:
            return ""

        generated = body.get("response", "")
        return generated if isinstance(generated, str) else ""

    @staticmethod
    def _safe_json_loads(raw_text: str) -> Any:
        """Parse JSON safely, including common model wrapping mistakes."""
        if not raw_text or not raw_text.strip():
            return None

        text = raw_text.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            start = text.find("{")
            end = text.rfind("}")
            if start >= 0 and end > start:
                try:
                    return json.loads(text[start : end + 1])
                except json.JSONDecodeError:
                    return None
            return None

    @staticmethod
    def _ensure_action(action: dict, fallback: str, target_ip: str) -> dict:
        """Validate an action shape and produce a deterministic fallback."""
        allowed_actions = {"ping_target", "scan_ports", "final_answer"}
        selected = action.get("action")

        if selected not in allowed_actions:
            selected = fallback

        action_input = action.get("action_input")
        if not isinstance(action_input, dict):
            action_input = {}

        action_input["target_ip"] = action_input.get("target_ip") or target_ip

        if selected == "scan_ports":
            ports = action_input.get("ports")
            if not isinstance(ports, list) or not ports:
                action_input["ports"] = list(DEFAULT_PORTS)

        return {
            "thought": action.get(
                "thought",
                f"Fallback selected safe action: {selected}.",
            ),
            "action": selected,
            "action_input": action_input,
        }

    @staticmethod
    def _execute_action(action: dict, target_ip: str) -> dict:
        """Execute an approved local tool based on the ReAct action."""
        action_name = action.get("action")
        action_input = action.get("action_input", {})
        selected_ip = action_input.get("target_ip", target_ip)

        if action_name == "ping_target":
            return ping_target(selected_ip)

        if action_name == "scan_ports":
            return scan_ports(
                selected_ip,
                ports=action_input.get("ports", DEFAULT_PORTS),
            )

        return {
            "tool": "unknown",
            "target_ip": selected_ip,
            "status": "skipped",
            "error": f"Unsupported action: {action_name}",
        }

    @staticmethod
    def _normalize_report(
        target_ip: str,
        observations: list[dict],
        model_report: dict,
    ) -> dict:
        """Return a stable report schema even if the model is unavailable."""
        local_report = CyberAgent._build_local_report(target_ip, observations)

        if not model_report:
            return local_report

        return {
            "summary": model_report.get("summary") or local_report["summary"],
            "risk_level": model_report.get("risk_level")
            or local_report["risk_level"],
            "findings": model_report.get("findings")
            if isinstance(model_report.get("findings"), list)
            else local_report["findings"],
            "next_steps": model_report.get("next_steps")
            if isinstance(model_report.get("next_steps"), list)
            else local_report["next_steps"],
            "fallback_used": False,
        }

    @staticmethod
    def _build_local_report(target_ip: str, observations: list[dict]) -> dict:
        """Create a deterministic defensive report without LLM assistance."""
        ping_observation = next(
            (item for item in observations if item.get("tool") == "ping_target"),
            {},
        )
        port_observation = next(
            (item for item in observations if item.get("tool") == "scan_ports"),
            {},
        )

        open_ports = port_observation.get("open_ports", [])
        findings: list[dict] = []

        if ping_observation.get("reachable"):
            findings.append(
                {
                    "title": "Target responds to ICMP",
                    "severity": "info",
                    "evidence": "The target returned a successful ping response.",
                    "recommendation": (
                        "Confirm ICMP exposure is expected for this internal "
                        "asset and monitored by network controls."
                    ),
                }
            )
        else:
            findings.append(
                {
                    "title": "No ICMP response observed",
                    "severity": "info",
                    "evidence": ping_observation.get(
                        "error",
                        "The target did not respond to ping.",
                    ),
                    "recommendation": (
                        "Validate host availability through asset inventory "
                        "or approved service checks."
                    ),
                }
            )

        for port in open_ports:
            severity = "medium" if port in (21, 22, 8080) else "low"
            findings.append(
                {
                    "title": f"TCP port {port} is open",
                    "severity": severity,
                    "evidence": f"Socket connection to TCP/{port} succeeded.",
                    "recommendation": (
                        "Verify the business need, restrict access with "
                        "firewall rules, and ensure the service is patched."
                    ),
                }
            )

        risk_level = "medium" if open_ports else "low"
        return {
            "summary": (
                f"Local defensive scan completed for {target_ip}. "
                f"Open ports detected: {open_ports or 'none'}."
            ),
            "risk_level": risk_level,
            "findings": findings,
            "next_steps": [
                "Review open services against the approved asset baseline.",
                "Apply least-privilege firewall rules for unnecessary exposure.",
                "Correlate results with internal vulnerability management data.",
            ],
            "fallback_used": True,
        }
