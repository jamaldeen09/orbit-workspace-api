import secrets
from datetime import datetime, timedelta, timezone
import jwt
from app.api.core.env import env_data
from .schemas import RefreshTokenPayload
import hashlib
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.core.models import User, Session
from app.api.core.upstash import redis_client
from .schemas import CustomHTTPBearer, SessionClaims, SessionClaimsCache
from fastapi.responses import RedirectResponse
from fastapi import status
from urllib.parse import urlencode
from fastapi.security import HTTPAuthorizationCredentials
from fastapi import Depends, Request, Header, BackgroundTasks
from app.api.core.database import get_db
from sqlalchemy import delete, select
import json
from app.api.utils.email import send_email
from fastapi.exceptions import HTTPException
from sqlalchemy.exc import OperationalError, ProgrammingError

def generate_otp() -> str:
    return "".join([str(secrets.randbelow(10)) for _ in range(6)])

def hash_(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

def get_ip_address(request: Request):
    # Check if behind a proxy, otherwise fallback to request.client.host
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    else:
        return  request.client.host

def compare_hash(raw: str, hash: str) -> bool:
    incoming_hash = hash_(raw)
    return secrets.compare_digest(incoming_hash, hash)

def create_access_token(payload: SessionClaims) -> str:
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
    except jwt.ExpiredSignatureError:
       raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
           "success": False,
           "message": "Token has expired. Please login again."
       })
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Invalid token.",
        })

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

async def create_user_session(db_session: AsyncSession, ip_address: str, user_agent: str, user_id: str, email: str,is_onboarded: bool = False):
    # Create a new session in the database with the provided
    # metadata, which is the minimum required to create a new row
    # in the "sessions" table
    new_session = Session(ip_address=ip_address, user_agent=user_agent, user_id=user_id)
    db_session.add(new_session)

    # Send the INSERT query to the database so we know that the
    # session is the first thing that gets created when the transaction
    # ends and the queries start getting commited
    await db_session.flush()

    # Generate a brand new refresh token
    # sub - This is the user's ID
    # session - This refers to metadata about the session that is encoded to the refresh token
    # session["id"] - This is the session's ID/Unique identifier
    refresh_token = create_refresh_token({"sub": new_session.user_id, "session": {"id": new_session.id}})

    # Extract the expiration date of the refresh token. This is done because we also need
    # to know WHEN the session expires, but right now at this point the "expires_at" field of 
    # the created session above is still None/Empty. So later on if we try to verify the session
    # to check if it has expired we can't do that without setting it's expiration date.

    # The expiration date IS the same as the refresh_token's expiration date because the refresh token
    # is what gets stored in the session .because it's long lived (7 days)
    refresh_token_expires_at = get_token_expiration(token=refresh_token)

    # Its possibly None so we need to make sure the expiration date exists, because its crucial.
    # if it does not exist we immediately end this transaction
    if not refresh_token_expires_at:
        raise Exception("Failed to decode refresh token's expiration")
        
    # Next we hash the refresh token before storing it in the database
    # because it's sensitive
    refresh_token_hash = hash_(raw=refresh_token)  

    # Set the session's token_hash column and expires_at column
    new_session.expires_at = refresh_token_expires_at
    new_session.token_hash = refresh_token_hash

    # Prepare the session claims that gets cached (useful later on, to decrease the latency of authenticated routes)
    # and also gets encoded for the access token's payload
    session_claims: SessionClaims = {
        "id": new_session.id,
        "ip_address": new_session.ip_address, 
        "user_agent": new_session.user_agent,
        "onboarding_complete": is_onboarded,
    }

    # Generate a brand new access token
    access_token = create_access_token({"sub": new_session.user_id,"session": session_claims})

    # Get the access token's expiration date. We do this because we want the ttl
    # of the redis cache that stores the session data to be EXACTLY the same as the 
    # access token (in 15 minutes).
    access_token_expires_at = get_token_expiration(access_token)

    # Its possibly None so we need to make sure the expiration date exists, because its crucial.
    # if it does not exist we immediately end this transaction
    if not access_token_expires_at:
        raise Exception("Failed to decode access token's expiration")
        
    # Calculate the time remaining until expiration
    current_time = datetime.now(timezone.utc)
    time_remaining = access_token_expires_at - current_time
    ttl_seconds = max(1, int(time_remaining.total_seconds()))

    # Cache the session in redis
    # We added user_id to the cache to improve user experience in the frontend
    session_claims_cache: SessionClaimsCache = {**session_claims, "user_id": new_session.user_id}
    cache = json.dumps(session_claims_cache)
    await redis_client.setex(f"session:{new_session.id}", ttl_seconds, cache)

    # Delete the OTP so it can never be reused. This is also crucial so
    # If it fails we end the transaction immediately, so users will not use
    # their OTP to create new sessions for no reason
    await redis_client.delete(f"otp:{email}")      

    # Commit everything to the database
    await db_session.commit()

    # Return the created access token and refresh token so it can be consume by other functions
    return {"access_token": access_token, "refresh_token": refresh_token}
    
async def provision_otp_user(db_session: AsyncSession, email: str, ip_address: str, user_agent: str):
    try:
        # Create a new user in the database using only the provided email
        # because that's the minimum data required to create a new row
        # in the "users" table
        new_user = User(email=email)
        db_session.add(new_user)

        # Send the INSERT query to the database so we know that the
        # user is the first thing that gets created when the transaction
        # ends and the queries start getting commited
        await db_session.flush()

        # Create a new sssion
        response_data = await create_user_session(
            db_session=db_session, ip_address=ip_address, user_agent=user_agent, 
            user_id=new_user.id, is_onboarded=False, email=email
        )

        # Return a 200 OK response (this is used in a fastapi route, so when we return a dictionary it defaults to 200 OK)
        return {
            "success": True,
            "message": "Your account has been successfully created.",
            "data": response_data
        }
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        # If an error occurs rollback the changes
        await db_session.rollback()
        print(f"Failed to register a new user and create a session(email={email}). Error: {e}")

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"success": False,"message": "Something went wrong. Please try again shortly.",},
        )
        
async def create_login_session(db_session: AsyncSession, email: str, ip_address: str, user_agent: str, user_id: str):
    try:
        # Fetch the user associated with this session to extract their fullname
        # from the full_name column, which can be used to determine if the user
        # has completed the onboarding process
        result = await db_session.execute(select(User.id, User.full_name).where(User.id == user_id))
        user = result.fetchone()

        # If somehow the user does not exist in the database we handle that here
        if not user:
            raise Exception("Your account was not found. Please create an account before proceeding.")
        
        # Prepare is_onboarded boolean
        is_onboarded = bool(user.full_name and user.full_name.strip())

        # Create a new sssion
        response_data = await create_user_session(
            db_session=db_session, ip_address=ip_address, user_agent=user_agent, 
            user_id=user_id, is_onboarded=is_onboarded, email=email
        )

        return {
            "success": True,
            "message": "You have been successfully logged into your account.",
            "data": response_data
        }
    
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        # If an error occurs rollback the changes
        await db_session.rollback()
        print(f"Failed to create a login session(email={email}). Error: {e}")

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={
                    "success": False,
                    "message": "Something went wrong. Please try again shortly.",
                },
            )

async def provision_oauth_user(db_session: AsyncSession, email: str, ip_address: str, user_agent: str):
    query_string: str | None = None
    base_url: str | None = None

    try:
        # Create a new user in the database using only the provided email
        # because that's the minimum data required to create a new row
        # in the "users" table
        new_user = User(email=email)
        db_session.add(new_user)

        # Send the INSERT query to the database so we know that the
        # user is the first thing that gets created when the transaction
        # ends and the queries start getting commited
        await db_session.flush()

        # Create a new session
        query_params = await create_user_session(
            db_session=db_session, ip_address=ip_address, user_agent=user_agent, 
            user_id=new_user.id, is_onboarded=False, email=email
        )
        
        # Prepare the url
        base_url = "http://localhost:3000/oauth/success"
        query_string = urlencode(query_params)

        # Redirect the user to the URL
        return RedirectResponse(url=f"{base_url}?{query_string}")
    
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        # If an error occurs rollback the changes
        await db_session.rollback()
        print(f"Failed to register a new user and create a session(email={email}). Error: {e}")

        base_url = "http://localhost:3000/oauth/error"
        query_string = urlencode({"error": "Something went wrong. Please try again shortly."})

        # Redirect the user to the URL
        return RedirectResponse(url=f"{base_url}?{query_string}")
    
async def create_oauth_login_session(db_session: AsyncSession, email: str, ip_address: str, user_agent: str, user_id: str):
    query_string: str | None = None
    base_url: str | None = None

    try:
        # Fetch the user associated with this session to extract their fullname
        # from the full_name column, which can be used to determine if the user
        # has completed the onboarding process
        result = await db_session.execute(select(User.id, User.full_name).where(User.id == user_id))
        user = result.fetchone()

        # If somehow the user does not exist in the database we handle that here
        if not user:
            raise Exception("Your account was not found. Please create an account before proceeding.")
        
        # Prepare is_onboarded boolean
        is_onboarded = bool(user.full_name and user.full_name.strip())

        # Create a new session
        query_params = await create_user_session(
            db_session=db_session, ip_address=ip_address, user_agent=user_agent, 
            user_id=user_id, is_onboarded=is_onboarded, email=email
        )

        # Prepare the url
        base_url = "http://localhost:3000/oauth/success"
        query_string = urlencode(query_params)

        # Redirect the user to the URL
        return RedirectResponse(url=f"{base_url}?{query_string}")
    
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        # If an error occurs rollback the changes
        await db_session.rollback()
        print(f"Failed to create a login session(email={email}). Error: {e}")

        base_url = "http://localhost:3000/oauth/error"
        query_string = urlencode({"error": "Something went wrong. Please try again shortly."})

        # Redirect the user to the URL
        return RedirectResponse(url=f"{base_url}?{query_string}")

async def verify_session(request: Request, credentials: HTTPAuthorizationCredentials = Depends(CustomHTTPBearer()), db_session: AsyncSession = Depends(get_db)):
  # Extract the access token   
  token = credentials.credentials

  # Decode the access token to get the payload
  payload = decode_token(token=token, secret="access_token_secret")

  # Extract metadata from the access token's payload   
  user_id = payload["sub"] 
  session_id = payload["session"]["id"]
  ip_address = payload["session"]["ip_address"]
  user_agent = payload["session"]["user_agent"]

  # Check redis for the session
  session_raw = await redis_client.get(f"session:{session_id}")

  if not session_raw:
    # Instead of trusting the JWT payload to know if the user
    # has completed the onboarding process. We check the database directly
    # in the cache miss
    result = await db_session.execute(select(User.id, User.full_name).where(User.id == user_id))
    user = result.fetchone()

    # Make sure the user exists
    if not user:
      raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, 
        detail={"success": False,"message": "Session is no longer valid. Please login again.",}
      )
    
    # Prepare is_onboarded boolean
    is_onboarded = bool(user.full_name and user.full_name.strip())

    # Prepare session claims
    session_claims: SessionClaimsCache = {
        "id": session_id,
        "ip_address": ip_address,
        "user_agent": user_agent,
        "user_id": user.id,
        "onboarding_complete": is_onboarded, 
    }

    # Get the access token's expiration date. We do this because we want the ttl
    # of the redis cache that stores the session data to be EXACTLY the same as the 
    # access token.
    access_token_expires_at = get_token_expiration(token=token)

    # Its possibly None so we need to make sure the expiration date exists, because its crucial.
    # if it does not exist we immediately raise an exception 
    if not access_token_expires_at:
      raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail={"success": False,"message": "Something went wrong. Please try again shortly."}
      )
    
    # Calculate the time remaining until expiration
    time_remaining = access_token_expires_at - datetime.now(timezone.utc)
    ttl_seconds = max(1, int(time_remaining.total_seconds()))

    # Re-cache the session
    await redis_client.setex(f"session:{session_id}", ttl_seconds, json.dumps(session_claims))
    return session_claims
  else:
    cache = json.loads(session_raw)

    # Extract the onboarding_complete boolean from the cache
    # Extract the current path from the request
    onboarding_complete = cache["onboarding_complete"]
    current_path = request.url.path

    # If the current path is the path where users complete their
    # profile setup but their profile has already been completed. 
    # Then raise an exception to prevent further action specifically for that route   
    if current_path == "/api/v1/users/onboarding" and onboarding_complete:
      raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={"success": False,"message": "Please complete your profile setup to access this resource."}
      )
  
    else:
      if not onboarding_complete:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"success":False, "message": "Please complete your profile setup to access this resource."}
        )
      
      return cache

async def verify_refresh_token (x_refresh_token: str | None = Header(default=None), db_session: AsyncSession = Depends(get_db)):
    # Verify if the refresh token was provided in the request's headers
    if not x_refresh_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Unauthorized."
        })
    
    # Decode the refresh token and extract the session id from the payload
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
    session_row = result.fetchone()

    # If the session does not exist in the database immediately
    # raise an exception
    if not session_row:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Session was not found."
        })
    
    # Verify if the session has expired
    current_time = datetime.now(timezone.utc)
    expires_at = session_row.expires_at if session_row.expires_at.tzinfo else session_row.expires_at.replace(tzinfo=timezone.utc)

    # If the session has expired delete it from the database
    # and from redis using a transaction
    if current_time > expires_at:
        try:
            await db_session.execute(delete(Session).where(Session.id == session_id))
            await redis_client.delete(f"session:{session_id}")
            # Commit changes
            await db_session.commit()

            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
              "success": False,
              "message": "Session has expired. Please login again."
            })
        
        except OperationalError:
          await db_session.rollback()
          raise

        except ProgrammingError:
          await db_session.rollback()
          raise

        except Exception as e: 
            # Rollback the changes
            await db_session.rollback()
            print(f"Failed to delete a session for user={session_row.user_id}. Error: {e}")
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail={
                "success": False,
                "message": "Something went wrong. Please try again shortly.",
            })
    
    # If the session has not expired yet compare the refresh token the client provided
    comparison_result = compare_hash(x_refresh_token, session_row.token_hash)

    # If it's not valid raise an exception
    if not comparison_result:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail={
            "success": False,
            "message": "Unauthorized."
        })
    
    is_onboarded = bool(session_row.full_name and session_row.full_name.strip())
    return {
        "ip_address": session_row.ip_address, "user_agent": session_row.user_agent,
        "session_id": session_id, "user_id": session_row.user_id,
        "onboarding_complete": is_onboarded
    }
       
async def initiate_email_verification (email: str, background_tasks: BackgroundTasks):
    # Generate an OTP
    otp = generate_otp()

    # Store the OTP in redis
    try:
      await redis_client.setex(f"otp:{email}", 600, otp)
    except Exception as e:
      print(f"[Authentication] Failed to initial email verification for '{email}'. Error: {e}")
        
      # If it fails raise an exception because the "otp:{email}" key is crucial
      raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={
        "success": False,
        "message": "Something went wrong. Please try again shortly.",
      })
    
    # Prepare to send an email to the user containing the otp (add it to background tasks, so as to not block the main thread)
    email_subject=f"Your verification code is: {otp}"
    html_content = f"""<div style="font-family:sans-serif;max-width:280px;padding:12px;font-size:12px;color:#333;">
  <b>Verification Code</b>
  <div style="background:#f3f4f6;padding:8px;text-align:center;letter-spacing:4px;font-size:20px;font-weight:bold;margin:8px 0;">{otp}</div>
  <span style="color:#666;">Expires in 10 mins.</span>
</div>"""
    background_tasks.add_task(send_email, email, email_subject, html_content)