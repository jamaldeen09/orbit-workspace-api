import secrets
from datetime import datetime, timedelta, timezone
import jwt
from app.api.core.env import env_data
from .schemas import AccessTokenPayload, RefreshTokenPayload
import hashlib
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.core.models import User, Session
from app.api.core.upstash import redis_client
from .schemas import RegisterUserWithSession_SessionPayload, RegisterSession_SessionPayload, CustomHTTPBearer, VerifyRefreshTokenPayload, AccessTokenSessionData
from fastapi.responses import RedirectResponse
from fastapi import status
from urllib.parse import urlencode
from fastapi.security import HTTPAuthorizationCredentials
from fastapi import Depends, Request, Header
from app.api.core.database import get_db
from sqlalchemy import delete, select
import json
from fastapi.exceptions import HTTPException

def generate_otp() -> str:
    return "".join([str(secrets.randbelow(10)) for _ in range(6)])

def hash_(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

def get_ip_address(request: Request):
    # Check if behind a proxy, otherwise fallback to request.client.host
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for
    else:
        return  request.client.host

def compare_hash(raw: str, hash: str) -> bool:
    incoming_hash = hash_(raw)
    return secrets.compare_digest(incoming_hash, hash)

def create_access_token(payload: AccessTokenPayload) -> str:
    to_encode = payload.copy()

    # Set expiration time (15 minutes from now)
    expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})

    # Encode into a JWT string
    encoded_jwt = jwt.encode(
        to_encode, env_data["access_token_secret"], algorithm="HS256"
    )
    return encoded_jwt

def decode_token (token: str, secret: str):
    try:
        payload = jwt.decode(token, env_data[secret], algorithms=["HS256"])
        return payload
    except jwt.InvalidTokenError:
        return {"success": False,"message": "Invalid token."}
    except jwt.ExpiredSignatureError:
        return {"success": False, "message": "Token has expired. Please login again."}

def create_refresh_token(payload: RefreshTokenPayload) -> str:
    to_encode = payload.copy()

    # Set expiration time (7 days from now)
    expire = datetime.now(timezone.utc) + timedelta(days=7)
    to_encode.update({"exp": expire})

    # Encode into a JWT string
    encoded_jwt = jwt.encode(
        to_encode, env_data["refresh_token_secret"], algorithm="HS256"
    )
    return encoded_jwt

def get_token_expiration(token: str) -> datetime | None:
    try:
        # Decode without verifying the signature or expiration
        payload = jwt.decode(token, options={"verify_signature": False})

        # The 'exp' claim is stored as a Unix timestamp
        exp_timestamp = payload.get("exp")

        if exp_timestamp:
            # Convert Unix timestamp to a datetime object in UTC
            return datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)

        return None
    except jwt.PyJWTError as e:
        print(
            f"[Authentication Service] get_token_expiration failed to decode token: {e}"
        )
        return None

async def register_new_user_with_session(
    res_type: str,
    db_session: AsyncSession,
    user_payload: User,
    session_payload: RegisterUserWithSession_SessionPayload,
    success_message: str | None = None,
    success_redirect_url: str | None = None,
    error_redirect_url: str | None = None,
    consume_otp: bool = False,
):
    try:
        print(f"User payload:{user_payload}")
        # Create a new usr
        new_user = User(email=user_payload["email"])
        db_session.add(new_user)

        # Send the INSERT query to the database so it can become uncommited
        # and ready to be commited when the transaction ends
        await db_session.flush()

        # Create a new session
        new_session = Session(
            user_id=new_user.id,
            ip_address=session_payload["ip_address"],
            user_agent=session_payload["user_agent"]
        )
        db_session.add(new_session)

        # Send INSERT query here as well
        await db_session.flush()

        # Generate the refresh token
        refresh_token = create_refresh_token({"sub": new_user.id, "session": {"id": new_session.id}})

        # Get the expiration date of the refresh token so it can be
        # passed back into the uncommited session
        expires_at = get_token_expiration(refresh_token)

        # If the expiration date could not be extracted
        # raise an exception and end the transaction
        if not expires_at:
            raise Exception("Failed to decode token expiration")

        # Hash the token
        hashed_token = hash_(refresh_token)

        # Update the session to include the token and the expiration date
        new_session.token_hash = hashed_token
        new_session.expires_at = expires_at

        # Prepare the session payload
        session_payload = {
            "id": new_session.id,
            "ip_address": new_session.ip_address,
            "user_agent": new_session.user_agent,
            "onboarding_complete": False,
        }

        # Generate the access token
        # Get the expiration date of the access token
        access_token = create_access_token({"sub": new_user.id, "session": session_payload})
        access_token_expires_at = get_token_expiration(access_token)

        # Make sure access_token_expires_at exsists
        if not access_token_expires_at:
            raise Exception("Failed to decode token expiration")

        # Calculate the time remaining until expiration
        current_time = datetime.now(timezone.utc)
        time_remaining = access_token_expires_at - current_time
        ttl_seconds = max(1, int(time_remaining.total_seconds()))

        # Cache the client's session in redis
        await redis_client.setex(f"session:{new_session.id}", ttl_seconds, session_payload)

        # Delete the OTP
        if consume_otp:
            await redis_client.delete(f"otp:{user_payload["email"]}")

        # Explicitly commit everything to the database here
        await db_session.commit()

        if res_type == "auth":
            return {
                "success": True,
                "message": success_message,
                "data": {"access_token": access_token, "refresh_token": refresh_token}
            }
        else:
            base_url = success_redirect_url
            query_params = {"access_token": access_token, "refresh_token": refresh_token}
            query_string = urlencode(query_params)
            final_url = f"{base_url}?{query_string}"
            return RedirectResponse(url=final_url)
    except Exception as e:
        await db_session.rollback()
        print(f"Register new user with session failed: {e}")
        if "UniqueViolationError" in str(type(getattr(e, "orig", None))):
            if res_type == "auth":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "success": False,
                        "message": "An account with this email already exists.",
                    },
                )
            else:
                return RedirectResponse(url=error_redirect_url)
        else:
            if res_type == "auth":
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail={
                        "success": False,
                        "message": "Something went wrong. Please try again shortly.",
                    },
                )
            else:
                return RedirectResponse(url=error_redirect_url)

async def register_session(
    db_session: AsyncSession,
    session_payload: RegisterSession_SessionPayload,
    res_type: str,
    user_email: str | None = None,
    success_redirect_url: str | None = None,
    success_message: str | None = None,
    error_redirect_url: str | None = None,
    consume_otp: bool = False,
):
    try:
        # Create a new session
        new_session = Session(**session_payload)
        db_session.add(new_session)

        # Send INSERT query
        await db_session.flush()

        # Fetch the user associated with this session to check their full_name
        user_result = await db_session.execute(select(User.full_name).where(User.id == new_session.user_id))
        user_fullname = user_result.scalar_one_or_none()

        if not user_fullname:
          raise Exception("User not found for session.")
        
        is_onboarded = bool(user_fullname and user_fullname.strip())

        # Generate the refresh token
        refresh_token = create_refresh_token({"sub": new_session.user_id, "session": {"id": new_session.id}})

        # Get the expiration date of the refresh token so it can be
        # passed back into the uncommited session
        expires_at = get_token_expiration(refresh_token)

        # If the expiration date could not be extracted
        # raise an exception and end the transaction
        if not expires_at:
            raise Exception("Failed to decode token expiration")

        # Hash the token
        hashed_token = hash_(refresh_token)

        # Update the session to include the token and the expiration date
        new_session.token_hash = hashed_token
        new_session.expires_at = expires_at

        # Prepare the session payload
        session_payload = {
            "id": new_session.id,
            "ip_address": new_session.ip_address,
            "user_agent": new_session.user_agent,
            "onboarding_complete": is_onboarded
        }

        # Generate the access token  (expires in 15m)
        access_token = create_access_token({"sub": new_session.user_id, "session": session_payload})
        access_token_expires_at = get_token_expiration(access_token)

        # Make sure access_token_expires_at exsists
        if not access_token_expires_at:
            raise Exception("Failed to decode token expiration")

        # Calculate the time remaining until expiration
        current_time = datetime.now(timezone.utc)
        time_remaining = access_token_expires_at - current_time
        ttl_seconds = max(1, int(time_remaining.total_seconds()))

        # Cache the client's session in redis 
        await redis_client.setex(f"session:{new_session.id}", ttl_seconds, session_payload)

        # Delete the OTP
        if consume_otp:
            await redis_client.delete(f"otp:{user_email}")

        # Explicitly commit everything to the database
        await db_session.commit()

        if res_type == "auth":
            return {
                "success": True,
                "message": success_message,
                "data": {"access_token": access_token, "refresh_token": refresh_token}
            }
        else:
            base_url = success_redirect_url
            query_params = {"access_token": access_token, "refresh_token": refresh_token}
            query_string = urlencode(query_params)
            final_url = f"{base_url}?{query_string}"
            return RedirectResponse(url=final_url)
    except Exception as e:
        await db_session.rollback()
        if res_type == "auth":
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "success": False,
                    "message": "Something went wrong. Please try again shortly.",
                },
            )
        else:
            return RedirectResponse(url=error_redirect_url)
        
security = CustomHTTPBearer()
async def verify_session (credentials: HTTPAuthorizationCredentials = Depends(security)) -> AccessTokenSessionData:
    token = credentials.credentials
    payload: AccessTokenPayload = decode_token(token=token, secret="access_token_secret")

    # Extract necessary data
    session_id = payload["session"]["id"]
    ip_address = payload["session"]["ip_address"]
    user_agent = payload["session"]["user_agent"]
    onboarding_complete = payload["session"]["onboarding_complete"]
    session_raw: AccessTokenSessionData = await redis_client.get(f"session:{session_id}")

    if not session_raw:
        if not onboarding_complete:
            raise HTTPException(
              status_code=status.HTTP_403_FORBIDDEN,
              detail={
                  "success": False,
                  "message": (
                      "Please complete your profile setup to access this"
                      " resource."
                  ),
              },
            )

        # ======= Cache Miss ======= #
        access_token_expires_at = get_token_expiration(token=token)
        if not access_token_expires_at:
            raise Exception("Failed to decode token expiration")
        
        session_payload = {
            "id": session_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "onboarding_complete": onboarding_complete
        }

        # Calculate the time remaining until expiration
        time_remaining = access_token_expires_at - datetime.now(timezone.utc)
        ttl_seconds = max(1, int(time_remaining.total_seconds()))

        # Re-cache the session
        await redis_client.setex(f"session:{session_id}", ttl_seconds, session_payload)

        # Return the session payload
        return session_payload
    else:
        session = json.loads(session_raw)
        if not session["onboarding_complete"]:
           raise HTTPException(
              status_code=status.HTTP_403_FORBIDDEN,
              detail={
                  "success": False,
                  "message": (
                      "Please complete your profile setup to access this"
                      " resource."
                  ),
              },
            )
        
        # ======= Cache Hit ======= #
        return payload

async def verify_refresh_token (x_refresh_token: str | None = Header(default=None), db_session: AsyncSession = Depends(get_db)):
    if not x_refresh_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Unauthorized."
        })
    
    # Decode the refresh token
    payload: RefreshTokenPayload = decode_token(token=x_refresh_token, secret="refresh_token_secret")
    session_id = payload["session"]["id"]

    # Check if the session exists
    result = await db_session.execute(
      select(
          Session.id,
          Session.expires_at,
          Session.token_hash,
          Session.ip_address,
          Session.user_agent,
          Session.user_id,
          User.full_name,
      )
      .join(User, Session.user_id == User.id)
      .where(Session.id == session_id)
   )
    row = result.fetchone()

    if not row:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Session was not found."
        })
    
    # Check if it has expired
    current_time = datetime.now(timezone.utc)
    if current_time > row.expires_at:
        # Delete the session from the database
        try:
            await db_session.execute(delete(Session).where(Session.id == session_id))
            await db_session.commit()
            await redis_client.delete(f"session:{session_id}")
        except Exception as e: 
            await db_session.rollback()
            print(f"Failed to delete user's session: {e}")
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail={
                "success": False,
                "message": "Something went wrong. Please try again shortly.",
            })

        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Session has expired. Please login again."
        })
    
    comparison_result = compare_hash(x_refresh_token, row.token_hash)
    if not comparison_result:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Unauthorized."
        })
    
    res: VerifyRefreshTokenPayload = {
        "ip_address": row.ip_address, 
        "user_agent": row.user_agent,
        "session_id": session_id,
        "user_id": row.user_id,
        "onboarding_complete": bool(row.full_name and row.full_name.strip())
    }
    return res
   
    
