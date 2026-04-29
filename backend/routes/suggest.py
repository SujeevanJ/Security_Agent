from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from services.suggester import generate_suggestion

router = APIRouter()

# ---- Request schema ----
class SuggestRequest(BaseModel):
    code: str
    issue: dict
    filename: str = "code.py"

# ---- Endpoint ----
@router.post("/suggest")
async def suggest(req: SuggestRequest):

    # 🔒 Only call if issue exists
    if not req.issue:
        raise HTTPException(status_code=400, detail="No issue provided")

    result = await generate_suggestion(
        code=req.code,
        issue=req.issue,
        filename=req.filename
    )

    return result