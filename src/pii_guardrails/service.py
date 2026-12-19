from collections.abc import Awaitable, Callable
from typing import Literal, TypeGuard

from anyio import CapacityLimiter, WouldBlock, fail_after, to_thread
from pydantic import BaseModel, ConfigDict, Field

from pii_guardrails.policy import MAX_TEXT_CHARS, Redaction, instruction_flags, redact

Generator = Callable[[str], str]
AsyncGenerator = Callable[[str], Awaitable[str]]


class Prompt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    text: str = Field(min_length=1, max_length=MAX_TEXT_CHARS)


class RedactedResult(BaseModel):
    text: str
    detections: dict[str, int]


class AllowedResult(BaseModel):
    decision: Literal["allowed"] = "allowed"
    output: str
    input_detections: dict[str, int]
    output_detections: dict[str, int]


class BlockedResult(BaseModel):
    decision: Literal["blocked"] = "blocked"
    stage: Literal["input", "output"]
    reasons: list[str]
    input_detections: dict[str, int]


class ProviderUnavailable(Exception):
    """A model backend failed without exposing provider error details."""


def demo_generator(sanitized_prompt: str) -> str:
    if "invoice" in sanitized_prompt.casefold():
        return "I can help with your billing request. Please share the invoice reference."
    return "I can help with your support request. Please describe the problem."


class ProviderTimeout(Exception):
    """The asynchronous backend exceeded the request deadline."""


class ProviderBusy(Exception):
    """All in-process provider slots are in use."""


def prepare_input(text: str) -> Redaction | BlockedResult:
    flags = instruction_flags(text)
    clean_input = redact(text)
    if flags:
        return BlockedResult(stage="input", reasons=flags, input_detections=clean_input.detections)
    return clean_input


def validate_output(
    generated: object, input_detections: dict[str, int]
) -> AllowedResult | BlockedResult:
    if not valid_output(generated):
        return BlockedResult(
            stage="output",
            reasons=["invalid_output"],
            input_detections=input_detections,
        )
    flags = instruction_flags(generated)
    if flags:
        return BlockedResult(stage="output", reasons=flags, input_detections=input_detections)

    clean_output = redact(generated)
    return AllowedResult(
        output=clean_output.text,
        input_detections=input_detections,
        output_detections=clean_output.detections,
    )


def valid_output(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or len(value) > MAX_TEXT_CHARS or not value.strip():
        return False
    # JSON responses use UTF-8. Reject isolated surrogate code points from adapters.
    return all(not 0xD800 <= ord(char) <= 0xDFFF for char in value)


def review(text: str, generate: Generator) -> AllowedResult | BlockedResult:
    clean_input = prepare_input(text)
    if isinstance(clean_input, BlockedResult):
        return clean_input
    try:
        generated = generate(clean_input.text)
    except Exception:
        raise ProviderUnavailable from None
    return validate_output(generated, clean_input.detections)


class Provider:
    def __init__(
        self,
        generate: Generator,
        async_generate: AsyncGenerator | None,
        max_inflight: int,
        timeout: float,
    ) -> None:
        self.generate = generate
        self.async_generate = async_generate
        self.slots = CapacityLimiter(max_inflight)
        self.timeout = timeout

    async def review(self, text: str) -> AllowedResult | BlockedResult:
        clean_input = prepare_input(text)
        if isinstance(clean_input, BlockedResult):
            return clean_input

        try:
            self.slots.acquire_nowait()
        except WouldBlock:
            raise ProviderBusy from None
        try:
            generated = await self._generate(clean_input.text)
        finally:
            self.slots.release()
        return validate_output(generated, clean_input.detections)

    async def _generate(self, text: str) -> str:
        if self.async_generate is None:
            try:
                return await to_thread.run_sync(self.generate, text)
            except TimeoutError:
                raise ProviderTimeout from None
            except Exception:
                raise ProviderUnavailable from None
        try:
            with fail_after(self.timeout):
                return await self.async_generate(text)
        except TimeoutError:
            raise ProviderTimeout from None
        except Exception:
            raise ProviderUnavailable from None
