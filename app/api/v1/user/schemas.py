from pydantic import BaseModel, Field, field_validator
from typing import Optional
import re

def _clean_full_name(value: str) -> str:
    """Shared name sanitisation logic."""
    cleaned = value.strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not re.match(r"^[\w\s\-'.]+$", cleaned, flags=re.UNICODE):
        raise ValueError("Invalid characters in full name.")
    return cleaned

class OnboardingPayload (BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)

    @field_validator("full_name", mode="after")
    @classmethod
    def clean_name(cls, value: str) -> str:
      return _clean_full_name(value)

class UpdateProfilePayload (BaseModel):
    full_name: Optional[str] = Field(None, min_length=2, max_length=100)
    image: Optional[str] = None

    @field_validator("full_name", mode="after")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
      if value is None:
          return value
      return _clean_full_name(value)