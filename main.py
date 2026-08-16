from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app import api

app = FastAPI(title="Orbit Workspace API")

@app.exception_handler(RequestValidationError)
async def custom_validation_error_handler(request: Request, exc: RequestValidationError):
    custom_errors: list[dict[str, str]] = []
    exc_errors = exc.errors()

    for error in exc_errors:
        field = str(error["loc"][-1])
        message = str(error["msg"])
        custom_errors.append({
            "field": field,
            "message": message,
        })

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={
            "success": False,
            "message": "Looks like you sent some invalid data. Please fix the highlighted fields.",
            "error": { "validation_errors": custom_errors }
        },
    )

app.include_router(api.api_router, prefix="/api/v1")