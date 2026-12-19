from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from pii_guardrails.policy import MAX_TEXT_CHARS, instruction_flags, redact

Generator = Callable[[str], str]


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


def review(text: str, generate: Generator) -> AllowedResult | BlockedResult:
    flags = instruction_flags(text)
    clean_input = redact(text)
    if flags:
        return BlockedResult(stage="input", reasons=flags, input_detections=clean_input.detections)

    try:
        generated = generate(clean_input.text)
    except Exception:
        raise ProviderUnavailable from None

    if not isinstance(generated, str) or len(generated) > MAX_TEXT_CHARS or not generated.strip():
        return BlockedResult(
            stage="output",
            reasons=["invalid_output"],
            input_detections=clean_input.detections,
        )

    flags = instruction_flags(generated)
    if flags:
        return BlockedResult(stage="output", reasons=flags, input_detections=clean_input.detections)

    clean_output = redact(generated)
    return AllowedResult(
        output=clean_output.text,
        input_detections=clean_input.detections,
        output_detections=clean_output.detections,
    )
