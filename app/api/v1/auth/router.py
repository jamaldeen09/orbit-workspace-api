from fastapi import APIRouter, BackgroundTasks, Depends, status, Request
from fastapi.responses import JSONResponse
from .schemas import SignupPayload, VerifyOTPPayload, LoginPayload
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.core.database import get_db
from app.api.core.upstash import redis_client
from app.api.core.models import User
from .services import generate_otp
from sqlalchemy import select, delete
from app.api.utils.email import send_email
from .services import register_new_user_with_session, register_session, get_ip_address, verify_session, verify_refresh_token, create_access_token
from app.api.core.oauth import oauth
from app.api.core.env import env_data
from fastapi.exceptions import HTTPException
from .schemas import VerifyRefreshTokenPayload, AccessTokenSessionData
from app.api.core.models import Session
auth_router = APIRouter()

@auth_router.post("/signup")
async def signup (payload: SignupPayload, background_tasks: BackgroundTasks, session: AsyncSession = Depends(get_db)):
    # Extract the email from the payload
    # Check if the user already has a record in the database
    email = payload.email
    result = await session.execute(select(User.id).where(User.email == email))

    # Extract the User object
    user = result.scalar_one_or_none()
    if user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "A user with your email address was found. Please login to continue.",
        })
    
    # Generate an OTP
    otp = generate_otp()

    # Store the OTP in redis
    try:
        await redis_client.setex(f"otp:{email}", 600, otp)
    except Exception as e:
        print(f"[Authentication] Redis operation .setex() failed in /api/v1/auth/signup route: {e}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "Something went wrong. Please try again shortly.",
        })
    
    # Prepare to send an email to the user containing the otp (add it to background tasks)
    email_subject=f"Your verification code is: {otp}"
    html_content = f"""<div style="font-family:sans-serif;max-width:280px;padding:12px;font-size:12px;color:#333;">
  <b>Verification Code</b>
  <div style="background:#f3f4f6;padding:8px;text-align:center;letter-spacing:4px;font-size:20px;font-weight:bold;margin:8px 0;">{otp}</div>
  <span style="color:#666;">Expires in 10 mins.</span>
</div>"""
    background_tasks.add_task(send_email, email, email_subject, html_content)

    # Return a success response
    return JSONResponse(status_code=status.HTTP_200_OK, content={
        "success": True,
        "message": "An OTP has been sent to your email. Please check your inbox.",
    })

@auth_router.post("/login")
async def login (payload: LoginPayload, background_tasks: BackgroundTasks, session: AsyncSession = Depends(get_db)):
    # Extract the email from the payload
    # Check if the user already has a record in the database
    email = payload.email
    result = await session.execute(select(User.id).where(User.email == email))

    # Extract the User object
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "Your account was not found. Please create a new account to continue.",
        })
    
    # Generate an OTP
    otp = generate_otp()

    # Store the OTP in redis
    try:
        await redis_client.setex(f"otp:{email}", 600, otp)
    except Exception as e:
        print(f"[Authentication] Redis operation .setex() failed in /api/v1/auth/signup route: {e}")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
            "success": False,
            "message": "Something went wrong. Please try again shortly.",
        })
    
    # Prepare to send an email to the user containing the otp (add it to background tasks)
    email_subject=f"Your verification code is: {otp}"
    html_content = f"""<div style="font-family:sans-serif;max-width:280px;padding:12px;font-size:12px;color:#333;">
  <b>Verification Code</b>
  <div style="background:#f3f4f6;padding:8px;text-align:center;letter-spacing:4px;font-size:20px;font-weight:bold;margin:8px 0;">{otp}</div>
  <span style="color:#666;">Expires in 10 mins.</span>
</div>"""
    background_tasks.add_task(send_email, email, email_subject, html_content)

    # Return a success response
    return JSONResponse(status_code=status.HTTP_200_OK, content={
        "success": True,
        "message": "An OTP has been sent to your email. Please check your inbox.",
    })
   
@auth_router.post("/verify-otp")
async def verify_otp (request: Request, payload: VerifyOTPPayload, session: AsyncSession = Depends(get_db)):
    # Extract the otp and the user's email from the payload
    otp = payload.otp
    email = payload.email

    # Check if a user with that mail
    stored_otp = await redis_client.get(f"otp:{email}")

    # Check if the OTP exists in redis
    if not stored_otp:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
          "success": False,
          "message": "OTP has most likely expired or was never sent to you.",
        })
           
    # Check if the provided OTP matches the one stored
    if otp != stored_otp:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
          "success": False,
           "message": "Invalid OTP."
        })

    user_agent = request.headers.get("user-agent", None)
    ip_address = get_ip_address(request=request)
    result = await session.execute(select(User.id, User.email).where(User.email == email))
    row = result.fetchone()

    if not row:
       return await register_new_user_with_session(
        db_session=session,
        res_type="auth",
        user_payload={"email": email},
        consume_otp=True,
        session_payload={"ip_address": ip_address, "user_agent": user_agent},
        success_message="Your account has been successfully created.",
       )
    else:
       return await register_session(
        user_email=row.email,
        db_session=session,
        session_payload={
            "ip_address": ip_address,
            "user_agent": user_agent,
            "user_id": row.id,
        },
        res_type="auth",
        consume_otp=True,
        success_message="Logged in successfully.",
      )
      
@auth_router.get("/google")
async def login_via_oauth(request: Request):
  callback_url = env_data["google_callback_url"]
  return await oauth.create_client("google").authorize_redirect(request, callback_url)

@auth_router.get("/google/callback")
async def google_callback(request: Request, session: AsyncSession = Depends(get_db)):
  client = oauth.create_client("google")

  # Trade the code returned by the provider for access/id tokens
  token = await client.authorize_access_token(request)

  # Extract user info
  user_info = token.get("userinfo")
  email = user_info.get("email")

  # Check if the user exists in the database  
  result = await session.execute(select(User.id).where(User.email == email))

  # Extract the User object
  user_id = result.scalar_one_or_none()
  user_agent = request.headers.get("user-agent", None)
  ip_address = get_ip_address(request=request)

  if not user_id:
    return await register_new_user_with_session( 
        db_session=session,
        user_payload={"email":email}, 
        session_payload={"ip_address": ip_address, "user_agent": user_agent},
        success_redirect_url="http://localhost:3000/oauth/success",
        error_redirect_url="http://localhost:3000/oauth/error",
        res_type="oauth"
    )
  else:
    return await register_session(
        db_session=session,
        session_payload={"ip_address":ip_address, "user_agent": user_agent, "user_id": user_id},
        res_type="oauth",
        success_redirect_url="http://localhost:3000/oauth/success",
        error_redirect_url="http://localhost:3000/oauth/error",
    )

@auth_router.get("/session")
async def get_session (session_payload: AccessTokenSessionData = Depends(verify_session)):
    return JSONResponse(status_code=status.HTTP_200_OK, content={
      "success": True,
      "message": "Successfully fetched session",
      "data": session_payload
    })
   
@auth_router.post("/refresh")
async def refresh (verify_refresh_token_payload: VerifyRefreshTokenPayload = Depends(verify_refresh_token)): 
    # Generate a new access token
    access_token = create_access_token({
      "sub": verify_refresh_token_payload["user_id"],
      "session": {
        "id": verify_refresh_token_payload["session_id"],
        "ip_address": verify_refresh_token_payload["ip_address"],
        "user_agent": verify_refresh_token_payload["user_agent"],
        "onboarding_complete": verify_refresh_token_payload["onboarding_complete"]
      }
    })

    return {
       "success": True,
       "message": "Token has been successfully refreshed",
       "data": { "access_token": access_token }
    }

@auth_router.post("/logout")
async def logout (session_payload: AccessTokenSessionData = Depends(verify_session), db_session: AsyncSession = Depends(get_db)):
   session_id = session_payload["id"]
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