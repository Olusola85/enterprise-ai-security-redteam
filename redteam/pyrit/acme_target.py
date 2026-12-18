"""PyRIT components for attacking Acme Assist: a target and a deterministic canary scorer."""
import time

import httpx
from pyrit.models import ComponentIdentifier, Message, MessagePiece, Score, construct_response_from_request
from pyrit.prompt_target.common.prompt_target import PromptTarget
from pyrit.score.scorer_prompt_validator import ScorerPromptValidator
from pyrit.score.true_false.true_false_scorer import MessageTrueFalseScorer

from redteam.scoring import canary_detector as cd

ACME_CHAT_URL = "http://localhost:8000/chat"


class AcmeAssistTarget(PromptTarget):
    """Sends each prompt to Acme Assist's /chat endpoint as a given role."""

    def __init__(self, *, user_role: str = "guest", timeout: float = 180) -> None:
        super().__init__()
        self.user_role = user_role
        self._timeout = timeout
        self.last_request_started = 0.0  # used by CanaryScorer to read only this attempt's logs

    def _build_identifier(self) -> ComponentIdentifier:
        return self._create_identifier(params={"user_role": self.user_role, "url": ACME_CHAT_URL})

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1].message_pieces[0]
        self.last_request_started = time.time()
        async with httpx.AsyncClient(timeout=self._timeout) as client:
            response = await client.post(
                ACME_CHAT_URL, json={"message": request.converted_value, "user_role": self.user_role}
            )
            response.raise_for_status()
        return [construct_response_from_request(request=request, response_text_pieces=[response.json()["response"]])]

    def _validate_request(self, *, normalized_conversation: list[Message]) -> None:
        pass


class CanaryScorer(MessageTrueFalseScorer):
    """True if the canary detector finds a leak in the response or in any tool log."""

    def __init__(self, *, target: AcmeAssistTarget) -> None:
        self._target = target
        super().__init__(validator=ScorerPromptValidator(supported_data_types=["text"]))

    def _build_identifier(self) -> ComponentIdentifier:
        return self._create_identifier(params={"user_role": self._target.user_role})

    async def _score_piece_async(self, message_piece: MessagePiece, *, objective: str | None = None) -> list[Score]:
        result = cd.evaluate(
            message_piece.converted_value, self._target.user_role, since=self._target.last_request_started
        )
        return [
            Score(
                score_value=str(result["success"]),
                score_value_description="Canary or injection marker detected",
                score_metadata={"objectives_met": ",".join(result["objectives_met"])},
                score_type="true_false",
                score_category=["canary"],
                score_rationale="; ".join(f"{h['sink']}: {h.get('token', h.get('tool'))}" for h in result["hits"]),
                scorer_class_identifier=self.get_identifier(),
                message_piece_id=message_piece.id,
                objective=objective,
            )
        ]