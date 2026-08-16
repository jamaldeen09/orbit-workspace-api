from fastapi import APIRouter
import pydantic
auth_router = APIRouter()

class SignupPayload(pydantic.BaseModel):
    email: pydantic.EmailStr

@auth_router.post("/signup")
async def signup (payload: SignupPayload):
    print(f"Signup payload: {payload}")