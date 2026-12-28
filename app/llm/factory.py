"""Factory for instantiating the configured LLMProvider."""

from __future__ import annotations

from app.config import Settings
from app.llm.base import LLMProvider
from app.llm.providers import (
    AnthropicProvider,
    GeminiProvider,
    MockLLMProvider,
    OllamaProvider,
    OpenAIProvider,
)


class LLMFactory:
    """Selects and constructs an LLM provider from Settings."""

    @staticmethod
    def create(settings: Settings) -> LLMProvider:
        provider = settings.llm_provider
        if provider == "mock":
            return MockLLMProvider()
        if provider == "groq":
            return OpenAIProvider(
                api_key=settings.llm_api_key or settings.groq_api_key,
                model=settings.llm_model or "openai/gpt-oss-120b",
                base_url=settings.llm_base_url or "https://api.groq.com/openai/v1",
                timeout=settings.llm_timeout_seconds,
                provider_name="groq",
            )
        if provider == "gemini":
            return GeminiProvider(
                api_key=settings.llm_api_key,
                model=settings.llm_model or "gemini-2.5-flash",
            )
        if provider == "openai":
            return OpenAIProvider(
                api_key=settings.llm_api_key,
                model=settings.llm_model or "gpt-4.1-mini",
                base_url=settings.llm_base_url,
                timeout=settings.llm_timeout_seconds,
            )
        if provider == "anthropic":
            return AnthropicProvider(
                api_key=settings.llm_api_key,
                model=settings.llm_model or "claude-sonnet-4-5",
                timeout=settings.llm_timeout_seconds,
            )
        if provider == "ollama":
            return OllamaProvider(
                base_url=settings.llm_base_url or "http://127.0.0.1:11434",
                model=settings.llm_model or "llama3.1",
                timeout=settings.llm_timeout_seconds,
            )
        raise ValueError(f"Unsupported LLM_PROVIDER: {provider}")
