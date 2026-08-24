from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError, HTTPException
from fastapi.responses import JSONResponse
from app.api.v1.api import api_router
from app.api.utils.validators import format_errors
from sqlalchemy.exc import OperationalError, ProgrammingError
from starlette.middleware.sessions import SessionMiddleware
from app.api.core.env import env_data
app = FastAPI(title="Orbit Auth Service")
app.add_middleware(SessionMiddleware, secret_key=env_data["session_secret"])

# Handles validation exception that occur globally
@app.exception_handler(RequestValidationError)
async def custom_validation_error_handler(request: Request, exc: RequestValidationError):
    custom_errors = format_errors(exc.errors())
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={
            "success": False,
            "message": "Looks like you sent some invalid data. Please fix the highlighted fields.",
            "error": { "validation_errors": custom_errors }
        },
    )

# Handles connection issues
@app.exception_handler(OperationalError)
async def database_connection_exception_handler(request: Request, exc: OperationalError):
    print(f"[Exception] OperationalError: {exc}")
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "success": False,
            "message": "Database service is currently unavailable. Please try again later.",
        },
    )


# Handles database schema issues
@app.exception_handler(ProgrammingError)
async def programming_error_handler(request: Request, exc: ProgrammingError):
    print(f"[Exception] ProgrammingError: {exc}")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "success": False,
            "message": "A database schema error occurred. Please contact support.",
        },
    )

@app.exception_handler(HTTPException)
async def custom_http_exception_handler(request: Request, exc: HTTPException):
  return JSONResponse(
    status_code=exc.status_code,
    content=exc.detail,
  )

app.include_router(api_router, prefix="/api/v1")
