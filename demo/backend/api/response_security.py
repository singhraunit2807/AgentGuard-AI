
import logging
from fastapi.exceptions import RequestValidationError

logger = logging.getLogger(__name__)
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()"
}


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)

                for name, value in HEADERS.items():
                    headers[name] = value

            await send(message)

        return await self.app(scope, receive, secure_send)


async def validation_error(request, exc):
    if request.url.path == '/api/v1/scan':
        logger.warning('SCAN_INPUT_INVALID stage=request_schema')
    return JSONResponse(
        {"detail": "Invalid request data"},
        status_code=422,
        headers=HEADERS
    )


async def internal_error(request, exc):
    return JSONResponse(
        {"detail": "Internal server error"},
        status_code=500,
        headers=HEADERS
    )


def install_security(app):
    app.add_middleware(SecurityHeaders)

    app.add_exception_handler(
        RequestValidationError, validation_error
    )

    app.add_exception_handler(
        Exception, internal_error
    )
