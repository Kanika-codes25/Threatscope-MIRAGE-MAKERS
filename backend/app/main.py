
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import engine, Base
from app import models
from app.routes import scans


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    print("ThreatScope API started.")
    yield
    print("ThreatScope API stopped.")


app = FastAPI(
    title=settings.PROJECT_NAME,
    description=(
        "Website Security Assessment and "
        "Threat Intelligence Platform"
    ),
    version=settings.VERSION,
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

app.include_router(scans.router, prefix="/api/v1")


@app.get("/", tags=["System"])
async def root():
    return {
        "success": True,
        "service": "ThreatScope",
        "status": "operational",
        "version": settings.VERSION
    }


@app.get("/api/health", tags=["System"])
async def health():
    return {
        "success": True,
        "status": "healthy"
    }
