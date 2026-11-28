from contextlib import asynccontextmanager
import logging
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from app.config import get_settings
from app.core.rate_limit import RateLimitMiddleware
from app.db.mongo import close_mongo_connection, connect_to_mongo
from app.db.seed import seed_database
from app.routers import agents, approvals, auth, dashboard, ethics, investigations, logs, reports, settings as settings_router

logger = logging.getLogger("cybermind")
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = await connect_to_mongo()
    await seed_database(db)
    yield
    await close_mongo_connection()


app = FastAPI(
    title="CYBERMIND API",
    version="0.2.0",
    docs_url="/api/docs" if settings.APP_ENV == "development" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(
    RateLimitMiddleware,
    max_requests_per_minute=settings.RATE_LIMIT_PER_MINUTE,
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": str(exc.detail)},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": "Invalid request payload."},
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled server exception")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "demo_mode": settings.is_demo_mode,
    }


app.include_router(auth.router)
app.include_router(ethics.router)
app.include_router(logs.router)
app.include_router(investigations.router)
app.include_router(agents.router)
app.include_router(approvals.router)
app.include_router(reports.router)
app.include_router(dashboard.router)
app.include_router(settings_router.router)
