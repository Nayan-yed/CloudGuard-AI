"""Hosted LLM adapter supporting Gemini and OpenAI-compatible providers.

Reads LLM_PROVIDER, LLM_API_KEY, LLM_MODEL, LLM_BASE_URL, and
LLM_TIMEOUT_SECONDS from environment variables. Never logs or prints API keys.
Retries transient Gemini HTTP 503 responses twice with short backoff, supports
per-call max_output_tokens, and rejects truncated outputs (MAX_TOKENS / length).
"""

from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod

import httpx

DEFAULT_LLM_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_OUTPUT_TOKENS = 2048
GEMINI_503_RETRY_DELAYS = (1.5, 3.0)


class LLMError(RuntimeError):
    """Raised when the hosted LLM call fails, times out, truncates, or rejects credentials/model."""

    def __init__(self, message: str, env_hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.env_hint = env_hint


class LLMAdapter(ABC):
    @abstractmethod
    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    ) -> str:
        """Send one structured JSON completion request and return raw JSON text."""


class HostedLLMAdapter(LLMAdapter):
    def __init__(
        self,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.provider = (
            provider if provider is not None else os.environ.get("LLM_PROVIDER", "")
        ).strip()
        self.api_key = (
            api_key if api_key is not None else os.environ.get("LLM_API_KEY", "")
        ).strip()
        self.model = (
            model if model is not None else os.environ.get("LLM_MODEL", "")
        ).strip()
        self.base_url = (
            base_url if base_url is not None else os.environ.get("LLM_BASE_URL", "")
        ).strip()

        if timeout_seconds is not None:
            self.timeout_seconds = timeout_seconds
        else:
            raw_timeout = os.environ.get("LLM_TIMEOUT_SECONDS", "").strip()
            try:
                self.timeout_seconds = (
                    float(raw_timeout) if raw_timeout else DEFAULT_LLM_TIMEOUT_SECONDS
                )
            except ValueError:
                self.timeout_seconds = DEFAULT_LLM_TIMEOUT_SECONDS

    def _is_gemini(self) -> bool:
        p = self.provider.lower()
        return "gemini" in p or "google" in p

    def generate_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS,
    ) -> str:
        if not self.api_key:
            raise LLMError(
                "LLM_API_KEY is not configured.",
                env_hint="LLM_API_KEY",
            )
        if not self.model:
            raise LLMError(
                "LLM_MODEL is not configured.",
                env_hint="LLM_MODEL",
            )

        if self._is_gemini():
            return self._call_gemini(system_prompt, user_prompt, max_output_tokens)
        return self._call_openai_compatible(system_prompt, user_prompt, max_output_tokens)

    def _call_gemini(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int,
    ) -> str:
        base = self.base_url.rstrip("/") or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{self.model}:generateContent"
        payload = {
            "systemInstruction": {
                "parts": [{"text": system_prompt}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}],
                }
            ],
            "generationConfig": {
                "temperature": 0.1,
                "maxOutputTokens": max_output_tokens,
                "responseMimeType": "application/json",
            },
        }

        resp: httpx.Response | None = None
        for attempt in range(len(GEMINI_503_RETRY_DELAYS) + 1):
            try:
                with httpx.Client(timeout=self.timeout_seconds) as client:
                    resp = client.post(
                        url,
                        headers={
                            "Content-Type": "application/json",
                            "x-goog-api-key": self.api_key,
                        },
                        json=payload,
                    )
            except httpx.TimeoutException as exc:
                raise LLMError(
                    f"LLM request timed out after {self.timeout_seconds:.0f}s."
                ) from exc
            except httpx.HTTPError as exc:
                raise LLMError(f"LLM network error: {type(exc).__name__}") from exc

            if resp.status_code == 503 and attempt < len(GEMINI_503_RETRY_DELAYS):
                time.sleep(GEMINI_503_RETRY_DELAYS[attempt])
                continue
            break

        assert resp is not None
        if resp.status_code in (401, 403):
            raise LLMError(
                f"Gemini API rejected credentials (HTTP {resp.status_code}). Check LLM_API_KEY.",
                env_hint="LLM_API_KEY",
            )
        if resp.status_code == 404 or (resp.status_code == 400 and "model" in resp.text.lower()):
            raise LLMError(
                f"Gemini API rejected model '{self.model}' (HTTP {resp.status_code}). Check LLM_MODEL.",
                env_hint="LLM_MODEL",
            )
        if resp.status_code >= 400:
            raise LLMError(f"Gemini API error (HTTP {resp.status_code}).")

        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            raise LLMError("Gemini API returned no candidates.")
        finish_reason = str(candidates[0].get("finishReason") or "").upper()
        if finish_reason == "MAX_TOKENS":
            raise LLMError(
                "Gemini output was truncated (MAX_TOKENS). Please select fewer findings or retry."
            )
        parts = candidates[0].get("content", {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts).strip()
        if not text:
            raise LLMError("Gemini API returned empty text.")
        return text

    def _call_openai_compatible(
        self,
        system_prompt: str,
        user_prompt: str,
        max_output_tokens: int,
    ) -> str:
        base = self.base_url.rstrip("/") or "https://api.openai.com/v1"
        url = f"{base}/chat/completions"
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "max_tokens": max_output_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(
                    url,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {self.api_key}",
                    },
                    json=payload,
                )
        except httpx.TimeoutException as exc:
            raise LLMError(
                f"LLM request timed out after {self.timeout_seconds:.0f}s."
            ) from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM network error: {type(exc).__name__}") from exc

        if resp.status_code in (401, 403):
            raise LLMError(
                f"LLM API rejected credentials (HTTP {resp.status_code}). Check LLM_API_KEY.",
                env_hint="LLM_API_KEY",
            )
        if resp.status_code == 404 or (resp.status_code == 400 and "model" in resp.text.lower()):
            raise LLMError(
                f"LLM API rejected model '{self.model}' (HTTP {resp.status_code}). Check LLM_MODEL.",
                env_hint="LLM_MODEL",
            )
        if resp.status_code >= 400:
            raise LLMError(f"LLM API error (HTTP {resp.status_code}).")

        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise LLMError("LLM API returned no choices.")
        finish_reason = str(choices[0].get("finish_reason") or "").lower()
        if finish_reason == "length":
            raise LLMError(
                "LLM output was truncated (length limit reached). Please select fewer findings or retry."
            )
        content = str(choices[0].get("message", {}).get("content") or "").strip()
        if not content:
            raise LLMError("LLM API returned empty content.")
        return content
