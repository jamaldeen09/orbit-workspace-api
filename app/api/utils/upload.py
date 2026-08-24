from cloudinary.uploader import upload
from fastapi import File, HTTPException, UploadFile, status
from app.api.v1.auth.services import verify_session
from fastapi import Depends
from app.api.v1.auth.schemas import SessionClaimsCache

def format_file_size(size_in_bytes: int) -> str:
  # Define units and their byte thresholds
  units = ["bytes", "KB", "MB", "GB", "TB"]
  
  if size_in_bytes == 0:
    return "0 bytes"
  
  unit_index = 0
  size = float(size_in_bytes)
  
  # Scale down/divide until the size fits nicely in the current unit tier (< 1024)
  while size >= 1024 and unit_index < len(units) - 1:
    size /= 1024.0
    unit_index += 1
    
  # Format to 1 decimal place if it's a fraction, or integer if it's a whole number
  if size.is_integer():
    return f"{int(size)} {units[unit_index]}"
  else:
    return f"{size:.1f} {units[unit_index]}"
  
def validate_and_upload_image(max_file_size: int, on_invalid_file_type: str = "Invalid file type. Only images are allowed."):
  async def upload_dependency(file: UploadFile = File(...), session_payload: SessionClaimsCache = Depends(verify_session)):
    user_id = session_payload["user_id"]

    # Validate that it's actually an image
    if not file.content_type or not file.content_type.startswith("image/"):
      raise HTTPException(
          status_code=status.HTTP_400_BAD_REQUEST,
          detail={
              "success": False,
              "message": on_invalid_file_type,
          },
      )

    # Add a file size limit check
    file.file.seek(0, 2)  # <- Move cursor to end of file to check size
    file_size = file.file.tell()
    file.file.seek(0)  # <- Reset cursor back to the beginning

    if file_size > max_file_size:
      formatted_file_size = format_file_size(max_file_size)
      raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail={
            "success": False,
            "message": f"Image size exceeds the {formatted_file_size} limit.",
        },
      )

    try:
      # Upload to Cloudinary using the file stream
      upload_result = upload(file.file, folder=f"user:{user_id}/uploads")
      secure_url = upload_result.get("secure_url")
      public_id = upload_result.get("public_id")

      if not secure_url:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail={
          "success": False,
          "message": "Failed to retrieve the image URL from the upload service. Please try again."
        })

      # Return just the secure URL string
      return {"url":secure_url,"public_id":public_id}

    except Exception as e:
      print("Validate and upload image failed:", e)
      raise HTTPException(
          status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
          detail={
              "success": False,
              "message": f"Failed to upload image. Please try again.",
          },
      )

  return upload_dependency
