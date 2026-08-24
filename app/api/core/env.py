import os, sys
from dotenv import load_dotenv
from pydantic import BaseModel, ValidationError
from app.api.utils.validators import format_errors
load_dotenv()

class EnvData (BaseModel):
    database_url: str
    resend_api_key: str
    access_token_secret: str
    refresh_token_secret: str
    google_callback_url: str
    session_secret: str
    cloudinary_cloud_name: str
    cloudinary_api_key: str
    cloudinary_api_secret: str


env_data = {
    "database_url": os.getenv("DATABASE_URL"),
    "resend_api_key": os.getenv("RESEND_API_KEY"),
    "access_token_secret": os.getenv("ACCESS_TOKEN_SECRET"),
    "refresh_token_secret": os.getenv("REFRESH_TOKEN_SECRET"),
    "google_callback_url": os.getenv("GOOGLE_CALLBACK_URL"),
    "session_secret": os.getenv("SESSION_SECRET"),
    "cloudinary_cloud_name": os.getenv("CLOUDINARY_CLOUD_NAME"),
    "cloudinary_api_key": os.getenv("CLOUDINARY_API_KEY"),
    "cloudinary_api_secret": os.getenv("CLOUDINARY_API_SECRET"),
}


def parse_env():
    try:
        EnvData.model_validate(env_data)
    except ValidationError as e:
        errors = e.errors()
        print(format_errors(errors))
        sys.exit(1)

parse_env()