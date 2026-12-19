"""Security inventory of every API route: sign-in requirement, rate-limit buckets, HTTP methods.

    python -m tools.route_inventory            # prints a Markdown table

Read from the live FastAPI app (each route's dependency tree), not from source text, so it can't
drift from what actually runs. tests/test_route_inventory.py turns it into a CI policy.
"""
from dataclasses import dataclass, field

from fastapi.routing import APIRoute
from starlette.routing import Route

from app.core import security

WRITE_METHODS = security.WRITE_METHODS
DOC_ROUTES = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


@dataclass
class RouteInfo:
    methods: tuple[str, ...]
    path: str
    endpoint: str
    signed_in: bool = False
    exemption: str | None = None
    limits: list[str] = field(default_factory=list)

    @property
    def writes(self) -> bool:
        return bool(WRITE_METHODS & set(self.methods))


def _walk(dependant, info: RouteInfo) -> None:
    for dep in dependant.dependencies:
        call = dep.call
        if reason := getattr(call, "write_exemption", None):
            info.exemption = reason
        elif getattr(call, "__qualname__", "") == "rate_limit.<locals>.dep":
            cells = dict(zip(call.__code__.co_freevars, (c.cell_contents for c in call.__closure__)))
            info.limits.append(f'{cells["bucket"]} ({cells["limit_attr"]})')
        elif call in (security.current_user, security.current_session):
            info.signed_in = True
        _walk(dep, info)


def _routes(routes, context_check):
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router"):    # FastAPI >= 0.168 keeps included routers nested
            context_check(route.include_context)
            yield from _routes(route.original_router.routes, context_check)
        elif type(route) is Route and route.path in DOC_ROUTES:
            continue                                 # FastAPI's own OpenAPI/docs pages, no app logic
        else:
            # A Mount (sub-app, static files) or any other route type would hide its endpoints.
            raise RuntimeError(f"unrecognised route {route!r}: teach tools/route_inventory.py about it")


def _no_include_extras(ctx) -> None:
    # Prefixes and dependencies given to include_router() would not appear on the routes walked
    # here. Aegis sets both on the APIRouter itself; fail loudly if that ever changes.
    if ctx.prefix or ctx.dependencies:
        raise RuntimeError(f"include_router() adds prefix/dependencies for {ctx.included_router}; "
                           "extend tools/route_inventory.py before relying on it")


def inventory(app) -> list[RouteInfo]:
    out = []
    for route in _routes(app.routes, _no_include_extras):
        info = RouteInfo(tuple(sorted(route.methods)), route.path, f"{route.endpoint.__module__}.{route.endpoint.__name__}")
        _walk(route.dependant, info)
        if info.signed_in and info.writes and not info.exemption and not info.limits:
            info.limits.append("write (rate_limit_write)")
        out.append(info)
    return sorted(out, key=lambda r: (r.path, r.methods))


def markdown(routes: list[RouteInfo]) -> str:
    lines = ["| Method | Path | Signed in | Rate limits |", "|---|---|---|---|"]
    for r in routes:
        label = f"Exempt: {r.exemption}" if r.exemption else ", ".join(r.limits) or "—"
        lines.append(f"| {','.join(r.methods)} | `{r.path}` | {'yes' if r.signed_in else '**no**'} | "
                     f"{label} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    from app.main import app
    print(markdown(inventory(app)), end="")
