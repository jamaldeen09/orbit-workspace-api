from pydantic import BaseModel, Field, field_validator
import re

class OnboardingPayload (BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)

    @field_validator("full_name", mode="after")
    @classmethod
    def clean_name(cls, value: str) -> str:
      cleaned = value.strip()
      cleaned = re.sub(r"\s+", " ", cleaned)
      if not re.match(r"^[\w\s\-'.]+$", cleaned, flags=re.UNICODE):
        raise ValueError("Invalid characters in full name.")
      return cleaned