from fastapi import APIRouter
from app.api.v1.auth.router import auth_router
from app.api.v1.user.router import user_router
from app.api.utils.upload import validate_and_upload_image
from fastapi import Depends, status
from pydantic import BaseModel
from app.api.v1.auth.services import verify_session
from app.api.v1.auth.schemas import SessionClaimsCache
import cloudinary.uploader
from fastapi.exceptions import HTTPException

api_router = APIRouter()

class DeleteImagePayload (BaseModel):
    public_id: str

@api_router.post("/upload/image")
async def upload_image (upload_result = Depends(validate_and_upload_image(max_file_size=5_000_000))):
    url = upload_result["url"]
    public_id = upload_result["public_id"]
    return {"success":True,"message":"Successfully uploaded image.","data":{"url":url,"public_id":public_id}}

@api_router.delete("/image")
async def delete_image(payload: DeleteImagePayload, _: SessionClaimsCache = Depends(verify_session)):
    result = cloudinary.uploader.destroy(payload.public_id)
    if result.get("result") != "ok":
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"success":False,"message":"Something went wrong."}
        )
    return {"success":True,"message":"Image has been successfully deleted."}

api_router.include_router(auth_router, prefix="/auth", tags=["Authentication"])
api_router.include_router(user_router, prefix="/users", tags=["Users"])