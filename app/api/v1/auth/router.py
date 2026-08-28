from fastapi import APIRouter, BackgroundTasks, Depends, status, Request
from fastapi.responses import JSONResponse
from .schemas import SignupPayload, VerifyOTPPayload, LoginPayload
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.core.database import get_db
from app.api.core.upstash import redis_client
from app.api.core.models import User
from sqlalchemy import select, delete
from .services import get_ip_address, verify_session, verify_refresh_token, create_access_token, initiate_email_verification, provision_otp_user, create_login_session, provision_oauth_user, create_oauth_login_session, get_token_expiration
from app.api.core.oauth import oauth
from app.api.core.env import env_data
from fastapi.exceptions import HTTPException
from .schemas import VerifyRefreshTokenPayload, SessionClaimsCache, SessionClaims
from app.api.core.models import Session
from datetime import datetime, timezone
from sqlalchemy.exc import OperationalError, ProgrammingError
import json
auth_router = APIRouter()

@auth_router.post("/signup")
async def signup (payload: SignupPayload, background_tasks: BackgroundTasks, db_session: AsyncSession = Depends(get_db)):
    # Extract the email from the request body and use it to check if the user has already been registered in the db
    email = payload.email
    result = await db_session.execute(select(User.id).where(User.email == email))
    user_id = result.scalar_one_or_none()

    # Prevent users that have already been registered from attempting to sign up again
    if user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "A user with your email address was found. Please login to continue.",
        })
    
    # Initiate email verification
    await initiate_email_verification(email=email, background_tasks=background_tasks)

    # Return a success response 
    return JSONResponse(status_code=status.HTTP_200_OK, content={
        "success": True,
        "message": "An OTP has been sent to your email. Please check your inbox.",
    })
      
@auth_router.post("/login")
async def login (payload: LoginPayload, background_tasks: BackgroundTasks, db_session: AsyncSession = Depends(get_db)):
    # Extract the email from the request body and use it to check if the user has been registered in the db
    email = payload.email
    result = await db_session.execute(select(User.id).where(User.email == email))
    user_id = result.scalar_one_or_none()

    # Prevent user's that have not been registered from attempting to log into
    # a non existent account
    if not user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "Your account was not found. Please create a new account to continue.",
        })
    
    # Initiate email verification
    await initiate_email_verification(email=email, background_tasks=background_tasks)

    # Return a success response
    return JSONResponse(status_code=status.HTTP_200_OK, content={
        "success": True,
        "message": "An OTP has been sent to your email. Please check your inbox.",
    })
   
@auth_router.post("/verify-otp")
async def verify_otp (request: Request, payload: VerifyOTPPayload, db_session: AsyncSession = Depends(get_db)):
    # Extract the OTP and the email from the request body
    otp = payload.otp
    email = payload.email

    # Check if an OTP was stored for that email
    stored_otp = await redis_client.get(f"otp:{email}")

    # If not prevent further action
    if not stored_otp:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
          "success": False,
          "message": "OTP has most likely expired or was never sent to you.",
        })
           
    # If the OTP does exist verify if the OTP provided by the client
    # is exactly the same as the one stored in redis
    if otp != stored_otp:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
          "success": False,
           "message": "Invalid OTP."
        })
    
    # Extract metadata which is going to be stored in the database
    # and also stored in the JWT payload
    user_agent = request.headers.get("user-agent", None)
    ip_address = get_ip_address(request=request)

    # Check if a user with the provided email exists in the database
    result = await db_session.execute(select(User.id, User.email).where(User.email == email))
    user = result.fetchone()

    # Invalidate the OTP now that it has been verified
    await redis_client.delete(f"otp:{email}")

    # If the user does not exist in the database, register the user in the database
    # and create a brand new session for the user
    if not user:
        return await provision_otp_user(
          db_session=db_session, email=email, 
          ip_address=ip_address, user_agent=user_agent
        )
    
    # If the user does exist in the database, register a new session for the user
    else:
        return await create_login_session(
          db_session=db_session, email=email, user_id=user.id,
          ip_address=ip_address, user_agent=user_agent
        )
      
@auth_router.get("/google")
async def login_via_oauth(request: Request):
  callback_url = env_data["google_callback_url"]
  return await oauth.create_client("google").authorize_redirect(request, callback_url)

@auth_router.get("/google/callback")
async def google_callback(request: Request, db_session: AsyncSession = Depends(get_db)):
  client = oauth.create_client("google")

  # Trade the code returned by the provider for access/id tokens
  token = await client.authorize_access_token(request)

  # Extract user info
  user_info = token.get("userinfo")
  email = user_info.get("email")

  # Check if the user exists in the database  
  result = await db_session.execute(select(User.id).where(User.email == email))
  user_id = result.scalar_one_or_none()

  # Extract additional metadata for the session
  user_agent = request.headers.get("user-agent", None)
  ip_address = get_ip_address(request=request)

  # If the user does not exist in the database, register the user in the database
  # and create a brand new session for the user
  if not user_id:
    return await provision_oauth_user(
       db_session=db_session, email=email, 
       ip_address=ip_address, user_agent=user_agent
    )

  # If the user does exist in the database, register a new session for the user
  else:
    return await create_oauth_login_session(
        db_session=db_session, email=email, user_id=user_id,
        ip_address=ip_address, user_agent=user_agent
    )

@auth_router.get("/session")
async def get_session (session_claims: SessionClaimsCache = Depends(verify_session)):
    return JSONResponse(status_code=status.HTTP_200_OK, content={
      "success": True,
      "message": "Successfully fetched session.",
      "data": {"session": session_claims}
    })
   
@auth_router.post("/refresh")
async def refresh (verify_refresh_token_payload: VerifyRefreshTokenPayload = Depends(verify_refresh_token)): 
    session_id = verify_refresh_token_payload["session_id"]
    ip_address = verify_refresh_token_payload["ip_address"]
    user_agent = verify_refresh_token_payload["user_agent"]
    onboarding_complete = verify_refresh_token_payload["onboarding_complete"]
    user_id = verify_refresh_token_payload["user_id"]

    # Create session claims
    session_claims: SessionClaims = {
       "id": session_id,
       "ip_address": ip_address,
       "user_agent": user_agent,
       "onboarding_complete": onboarding_complete,
    }

    # Generate a new access token
    access_token = create_access_token({"sub":user_id, "session":session_claims})
    access_token_expires_at = get_token_expiration(token=access_token)

    # If the expiration date was successfully extracted
    # recache the session
    if access_token_expires_at:
       # Calculate the time remaining until expiration
       time_remaining = access_token_expires_at - datetime.now(timezone.utc)
       ttl_seconds = max(1, int(time_remaining.total_seconds()))

       # Re-cache the session
       await redis_client.setex(f"session:{session_id}", ttl_seconds, json.dumps({**session_claims, "user_id": user_id}))

    return {
       "success": True,
       "message": "Token has been successfully refreshed.",
       "data": {"access_token": access_token}
    }

@auth_router.post("/logout")
async def logout (session_claims: SessionClaimsCache = Depends(verify_session), db_session: AsyncSession = Depends(get_db)):
   session_id = session_claims["id"]
   try:
      await db_session.execute(delete(Session).where(Session.id == session_id))
      await redis_client.delete(f"session:{session_id}")
      await db_session.commit()
      return JSONResponse(status_code=status.HTTP_200_OK, content={
        "success": True,
        "message": "You have been successfully logged out."
      })
   except Exception as e:
      await db_session.rollback()
      raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail={
         "success": False,
         "message": "Something went wrong. Please try again later.",
      })
   
@auth_router.delete("/users/me")
async def delete_user(
  session_claims: SessionClaimsCache = Depends(verify_session),
  db_session: AsyncSession = Depends(get_db),
):
  user_id = session_claims["user_id"]
  session_id = session_claims["id"]

  try:
    # Fetch and delete the user
    result = await db_session.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user:
      raise Exception("Your account was not found.")

    await db_session.delete(user)

    # Fetch and delete the session model from the database (if stored there)
    session_result = await db_session.execute(select(Session).where(Session.id == session_id))
    db_session_obj = session_result.scalar_one_or_none()

    if db_session_obj:
      await db_session.delete(db_session_obj)

    # Commit all database deletions
    await db_session.commit()

    # Delete the session from Redis
    await redis_client.delete(f"session:{session_id}")
    return None
  
  except OperationalError:
        await db_session.rollback()
        raise

  except ProgrammingError:
    await db_session.rollback()
    raise
  
  except Exception as e:
    await db_session.rollback()
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=str(e) or "Something went wrong.",
    )