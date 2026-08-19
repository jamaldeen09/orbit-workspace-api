from pydantic import BaseModel, EmailStr, Field
from typing import TypedDict
from fastapi import HTTPException, Request, status
from fastapi.security import HTTPBearer

class SignupPayload(BaseModel):
    email: EmailStr

class LoginPayload (BaseModel):
   email: EmailStr

class VerifyOTPPayload(BaseModel):
    otp: str = Field(min_length=6, max_length=6)
    email: EmailStr

class AccessTokenSessionData(TypedDict):
    id: str
    ip_address: str
    user_agent: str
    onboarding_complete: bool
    
class RefreshTokenSessionData(TypedDict):
    id: str


class AccessTokenPayload(TypedDict):
    sub: str
    session: AccessTokenSessionData

class SessionPayload(AccessTokenPayload):
    onboarding_complete: bool

class RefreshTokenPayload(TypedDict):
    sub: str
    session: RefreshTokenSessionData

class RegisterUserWithSession_SessionPayload(TypedDict):
     ip_address: str
     user_agent: str

class RegisterSession_SessionPayload(RegisterUserWithSession_SessionPayload):
    user_id: str


class CustomHTTPBearer(HTTPBearer):
  async def __call__(self, request: Request):
    try:
      # Call the original HTTPBearer logic to extract credentials
      credentials = await super().__call__(request)
      return credentials
    except HTTPException as err:
      # Catch the default "Not authenticated" error and override it
      raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
           "success": False,
           "message": "Missing or invalid authentication token. Please login again."
        }
      )
    
class VerifyRefreshTokenPayload (TypedDict):
    ip_address: str
    user_agent: str
    session_id: str
    user_id: str
    onboarding_complete: bool