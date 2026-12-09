import json
import logging
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.assistant import ChatConversation, ChatMessage
from app.services.assistant_service import generate_assistant_reply

router = APIRouter(prefix="/api/assistant", tags=["AI Cybersecurity Assistant"])
logger = logging.getLogger("sentinelsoc.assistant.routes")

VALID_MODES = {"ask", "vulnerability", "scam"}
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


class ConversationCreate(BaseModel):
    mode: str = "ask"


class MessageCreate(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


@router.post("/conversations")
def create_conversation(payload: ConversationCreate, db: Session = Depends(get_db)):
    mode = payload.mode.strip().lower()
    if mode not in VALID_MODES:
        raise HTTPException(status_code=400, detail="Invalid assistant mode.")
    conversation = ChatConversation(mode=mode)
    db.add(conversation)
    db.commit()
    db.refresh(conversation)
    return {"id": conversation.id, "mode": conversation.mode, "created_at": conversation.created_at}


@router.get("/conversations")
def list_conversations(db: Session = Depends(get_db)):
    conversations = (
        db.query(ChatConversation)
        .order_by(ChatConversation.updated_at.desc(), ChatConversation.id.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": item.id,
                "mode": item.mode,
                "title": item.title,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
                "message_count": len(item.messages),
            }
            for item in conversations
        ]
    }


@router.get("/conversations/{conversation_id}")
def get_conversation(conversation_id: int, db: Session = Depends(get_db)):
    conversation = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).first()
    if not conversation:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return {
        "id": conversation.id,
        "mode": conversation.mode,
        "created_at": conversation.created_at,
        "messages": [
            {
                "id": message.id,
                "role": message.role,
                "content": message.content,
                "references": json.loads(message.references_json) if message.references_json else [],
                "generation_mode": message.generation_mode,
                "created_at": message.created_at,
            }
            for message in conversation.messages
        ],
    }


@router.post("/conversations/{conversation_id}/messages")
async def send_message(
    conversation_id: int,
    payload: MessageCreate,
    db: Session = Depends(get_db),
):
    conversation = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).first()
    if not conversation:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    user_message = ChatMessage(conversation_id=conversation.id, role="user", content=content)
    conversation.updated_at = datetime.now(timezone.utc)
    db.add(user_message)
    db.commit()
    db.refresh(user_message)

    try:
        reply = await generate_assistant_reply(db, conversation, content, user_message.id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Unexpected assistant request failure.")
        raise HTTPException(status_code=502, detail="Assistant service failed unexpectedly.") from exc

    assistant_message = ChatMessage(
        conversation_id=conversation.id,
        role="assistant",
        content=reply["content"],
        references_json=json.dumps(reply["references"]),
        generation_mode=reply["generation_mode"],
    )
    conversation.updated_at = datetime.now(timezone.utc)
    db.add(assistant_message)
    db.commit()
    db.refresh(assistant_message)
    return {
        "id": assistant_message.id,
        "role": "assistant",
        "content": assistant_message.content,
        "references": reply["references"],
        "generation_mode": reply["generation_mode"],
        "created_at": assistant_message.created_at,
    }


@router.delete("/conversations/{conversation_id}")
def clear_conversation(conversation_id: int, db: Session = Depends(get_db)):
    conversation = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).first()
    if not conversation:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    for message in list(conversation.messages):
        db.delete(message)
    db.commit()
    return {"cleared": True}
