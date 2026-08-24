from fastapi import APIRouter, Depends, status
from .schemas import OnboardingPayload, UpdateProfilePayload
from app.api.core.database import get_db
from sqlalchemy.ext.asyncio import AsyncSession
from app.api.v1.auth.services import verify_session, create_access_token, get_token_expiration
from app.api.v1.auth.schemas import SessionClaims
from sqlalchemy import update
from app.api.core.models import User
from fastapi.exceptions import HTTPException
from app.api.core.upstash import redis_client
from datetime import timezone, datetime
from app.api.v1.auth.schemas import SessionClaimsCache
import json
from sqlalchemy.exc import OperationalError, ProgrammingError
user_router = APIRouter()

@user_router.patch("/onboarding")
async def onboarding(payload: OnboardingPayload, session_claims: SessionClaimsCache = Depends(verify_session), db_session: AsyncSession = Depends(get_db)):
    user_id = session_claims["user_id"]
    session_id = session_claims["id"]
    ip_address = session_claims["ip_address"]
    user_agent = session_claims["user_agent"]
    try:
        # Update the user's full_name column
        await db_session.execute(update(User).where(User.id == user_id).values(full_name=payload.full_name))

        # Prepare the session claims
        session_claims: SessionClaims = {
            "id": session_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "onboarding_complete": True
        }

        # Generate a new access_token
        # Get the expiration date of the access token
        access_token = create_access_token({"sub": user_id, "session": session_claims})
        access_token_expires_at = get_token_expiration(access_token)

        # Make sure the expiration date exists
        if not access_token_expires_at:
            raise Exception("Could not decode access token's expiration.")

        # Calculate the time remaining until expiration
        current_time = datetime.now(timezone.utc)
        time_remaining = access_token_expires_at - current_time
        ttl_seconds = max(1, int(time_remaining.total_seconds()))

        # Cache the client's session in redis
        await redis_client.setex(f"session:{session_id}", ttl_seconds, json.dumps({**session_claims,"user_id":user_id}))

        # Commit the changes to redis
        await db_session.commit()

        # Return a success response
        return {
            "success":True,
            "message": "Successfully completed onboarding process.",
            "data": {"access_token": access_token}
        }
    
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        # Rollback the changes
        await db_session.rollback()
        print(f"[Users] Error occured in /api/v1/users/onboarding route: {e}")

        # Raise an exception
        raise HTTPException(
            status=status.HTTP_500_INTERNAL_SERVER_ERROR, 
            detail={"success": False,"message":"Something went wrong. Please try again shortly."}
        )

@user_router.patch("/profile/me")
async def update_profile(payload: UpdateProfilePayload, session_claims: SessionClaimsCache = Depends(verify_session), db_session: AsyncSession = Depends(get_db)):
    # Make sure at least one field is being updated
    if payload.full_name is None and payload.image_url is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"success": False, "message": "Please provide at least a full name or an image URL to update."}
        )

    user_id = session_claims["user_id"]
    session_id = session_claims["id"]
    ip_address = session_claims["ip_address"]
    user_agent = session_claims["user_agent"]
    try:
        # Build update values dynamically based on what was provided
        update_values = {}
        if payload.full_name is not None:
            update_values["full_name"] = payload.full_name
        if payload.image_url is not None:
            update_values["image"] = payload.image_url

        # Update the user's profile in the database
        await db_session.execute(update(User).where(User.id == user_id).values(**update_values))

        # Determine onboarding status after the update
        # If the user just set their full_name for the first time, they are now onboarded
        is_onboarded = session_claims.get("onboarding_complete", False)
        if payload.full_name is not None:
            is_onboarded = True

        # Prepare the session claims
        session_claims: SessionClaims = {
            "id": session_id,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "onboarding_complete": is_onboarded
        }

        # Generate a new access token with updated session claims
        access_token = create_access_token({"sub": user_id, "session": session_claims})
        access_token_expires_at = get_token_expiration(access_token)

        # Make sure the expiration date exists
        if not access_token_expires_at:
            raise Exception("Could not decode access token's expiration.")

        # Calculate the time remaining until expiration
        current_time = datetime.now(timezone.utc)
        time_remaining = access_token_expires_at - current_time
        ttl_seconds = max(1, int(time_remaining.total_seconds()))

        # Re-cache the session in redis
        await redis_client.setex(f"session:{session_id}", ttl_seconds, json.dumps({**session_claims, "user_id": user_id}))

        # Commit the changes to the database
        await db_session.commit()

        return {
            "success": True,
            "message": "Your profile has been successfully updated.",
            "data": {"access_token": access_token}
        }
    
    except OperationalError:
        await db_session.rollback()
        raise

    except ProgrammingError:
        await db_session.rollback()
        raise

    except Exception as e:
        await db_session.rollback()
        print(f"[Users] Error occurred in /api/v1/users/profile route: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"success": False, "message": "Something went wrong. Please try again shortly."}
        )