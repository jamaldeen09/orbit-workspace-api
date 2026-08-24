from pydantic import BaseModel, Field, field_validator
from typing import Optional
from .services import _clean_full_name

class OnboardingPayload (BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)

    @field_validator("full_name", mode="after")
    @classmethod
    def clean_name(cls, value: str) -> str:
      return _clean_full_name(value)

class UpdateProfilePayload (BaseModel):
    full_name: Optional[str] = Field(None, min_length=2, max_length=100)
    image_url: Optional[str] = None

    @field_validator("full_name", mode="after")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
      if value is None:
          return value
      return _clean_full_name(value)