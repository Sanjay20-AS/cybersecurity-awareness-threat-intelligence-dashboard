"""
Awareness training schema for security awareness questions.
"""

from typing import Optional, List
from datetime import datetime
from pydantic import Field

from schemas.base import IdentifiableModel, ProvenanceMetadata
from schemas.enums import AwarenessCategory, AwarenessDifficulty


class AnswerChoice(IdentifiableModel):
    """Single answer choice for awareness questions."""
    text: str = Field(..., description="Answer choice text")
    is_correct: bool = Field(..., description="Whether this is the correct answer")


class AwarenessQuestion(IdentifiableModel):
    """
    Security awareness training question.

    Questions should be unambiguous with a clear correct answer and
    educational value for security awareness.
    """

    question_text: str = Field(..., description="The question text")
    category: AwarenessCategory = Field(..., description="Topic category")
    difficulty: AwarenessDifficulty = Field(..., description="Question difficulty")
    answer_choices: List[AnswerChoice] = Field(..., min_items=2, description="Available answer choices")
    explanation: str = Field(..., description="Explanation of the correct answer")
    educational_reference: Optional[str] = Field(None, description="Reference material or source")
