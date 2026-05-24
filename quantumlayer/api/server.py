"""FastAPI server for QuantumLayer platform.

Provides REST API endpoints for quantum threat analysis,
key management, vault operations, and migration services.
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from quantumlayer.api.routes import router
from quantumlayer.core.lattice import LatticeKeyPair
from quantumlayer.core.hash_signatures import SPHINCSKeyPair
from quantumlayer.threat.analyzer import QuantumThreatAnalyzer

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    logger.info("QuantumLayer API starting up...")
    # Initialize shared resources
    app.state.analyzer = QuantumThreatAnalyzer()
    app.state.start_time = time.time()
    yield
    logger.info("QuantumLayer API shutting down...")


def create_app(
    title: str = "QuantumLayer API",
    version: str = "1.0.0",
    debug: bool = False,
) -> FastAPI:
    """Create and configure the FastAPI application.

    Args:
        title: API title for docs.
        version: API version string.
        debug: Enable debug mode.

    Returns:
        Configured FastAPI application.
    """
    app = FastAPI(
        title=title,
        description=(
            "Quantum-resistant blockchain security platform. "
            "Analyze wallets for quantum vulnerabilities, manage quantum-safe keys, "
            "and execute key migrations across multiple blockchains."
        ),
        version=version,
        lifespan=lifespan,
        docs_url="/docs" if debug else None,
        redoc_url="/redoc" if debug else None,
    )

    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include routes
    app.include_router(router, prefix="/api/v1")

    # Health check
    @app.get("/health")
    async def health():
        return {
            "status": "healthy",
            "version": version,
            "uptime": time.time() - getattr(app.state, "start_time", time.time()),
        }

    return app
