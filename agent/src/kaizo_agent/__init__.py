"""Keizo Agent: protección en tiempo real para webs y APIs.

Uso rápido::

    # FastAPI / Starlette
    from kaizo_agent import KaizoMiddleware
    app.add_middleware(KaizoMiddleware, api_key="kz_...", endpoint="https://kaizo.app")

    # Flask / Django (WSGI)
    from kaizo_agent import KaizoWSGIMiddleware
    app.wsgi_app = KaizoWSGIMiddleware(app.wsgi_app, api_key="kz_...")

    # Cualquier app (PHP, Node, Ruby...): modo proxy
    $ kaizo-agent proxy --upstream http://127.0.0.1:3000 --port 8080
"""

__version__ = "0.2.0"

from .config import AgentConfig
from .engine import Decision, Kaizo, Match
from .events import SecurityEvent
from .middleware.asgi import KaizoMiddleware
from .middleware.wsgi import KaizoWSGIMiddleware
from .request import InspectedRequest

__all__ = [
    "AgentConfig",
    "Decision",
    "InspectedRequest",
    "Kaizo",
    "KaizoMiddleware",
    "KaizoWSGIMiddleware",
    "Match",
    "SecurityEvent",
    "__version__",
]
