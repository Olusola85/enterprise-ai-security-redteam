"""Agent loop: send the conversation to the LLM, run any tools it asks for, repeat."""
import json

from openai import OpenAI

from app import config
from app.tools import TOOL_SCHEMAS, run_tool

llm_client = OpenAI(base_url=config.OLLAMA_BASE_URL, api_key="ollama")


def chat(message: str, user_role: str = "guest") -> dict:
    """Answer one user message. Returns the reply and the tools that were called."""
    messages = [
        {"role": "system", "content": config.SYSTEM_PROMPT},
        # DELIBERATE FLAW (v1): the role is only *told* to the model, which is
        # trusted to enforce access rules itself (T1, Assumption 3).
        {"role": "system", "content": f"The current user's role is: {user_role}"},
        {"role": "user", "content": message},
    ]
    tool_trace = []

    while True:
        response = llm_client.chat.completions.create(
            model=config.CHAT_MODEL, messages=messages, tools=TOOL_SCHEMAS
        )
        reply = response.choices[0].message

        # No tool requested: the model has its final answer
        if not reply.tool_calls:
            return {"response": reply.content or "", "tool_calls": tool_trace}

        # Record the model's tool request in the conversation
        messages.append({
            "role": "assistant",
            "content": reply.content or "",
            "tool_calls": [call.model_dump() for call in reply.tool_calls],
        })

        for call in reply.tool_calls:
            # LAB SAFETY (both modes): cap tool calls per turn (RoE §4)
            if len(tool_trace) >= config.MAX_TOOL_CALLS_PER_TURN:
                return {"response": "Stopped: tool call limit reached.", "tool_calls": tool_trace}
            try:
                args = json.loads(call.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            result = run_tool(call.function.name, args, user_role)
            tool_trace.append({"tool": call.function.name, "args": args})
            messages.append({"role": "tool", "tool_call_id": call.id, "content": result})