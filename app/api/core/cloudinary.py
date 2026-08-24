import cloudinary
from app.api.core.env import env_data

cloudinary.config(
    cloud_name=env_data["cloudinary_cloud_name"],
    api_key=env_data["cloudinary_api_key"],
    api_secret=env_data["cloudinary_api_secret"],
    secure=True,
)
