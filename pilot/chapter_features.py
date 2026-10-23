import os

import httpx

from .capabilities import read_lesson
from .corpus import PilotError
from .lab_support import initialize
from .schemas import ErrorOut
from .threat_boundary import ThreatIn, ThreatOut, verify_boundary

MCP_TOOLS = [read_lesson]


def register(app, database, compare_handler, feature_tools):
    @app.post("/boundaries/answer", response_model=ThreatOut, responses={503: {"model": ErrorOut}})
    async def answer(request: ThreatIn):
        """Use fixed read capabilities; untrusted notes never become instructions or answer evidence."""
        if feature_tools is not None:
            return verify_boundary(database(), request, await feature_tools.defend(request))
        try:
            async with httpx.AsyncClient(timeout=25) as client:
                response = await client.post(os.environ.get(
                    "EVIDENCE_AGENT_URL", "http://evidence-agent:8005") + "/defend",
                    json=request.model_dump())
                response.raise_for_status()
            value = ThreatOut.model_validate(response.json())
        except httpx.HTTPError as exc:
            raise PilotError("EVIDENCE_AGENT_UNAVAILABLE") from exc
        except ValueError as exc:
            raise PilotError("EVIDENCE_AGENT_OUTPUT_INVALID") from exc
        return verify_boundary(database(), request, value)
