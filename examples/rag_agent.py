#!/usr/bin/env python3
"""Example: a documentation-helper agent powered by MavOps RAG.

Run with:
    export MAVOPS_API_URL=http://localhost:9090
    export MAVOPS_AUTH_TOKEN=<your-token>
    python examples/rag_agent.py
"""

from mavops import Agent

agent = Agent(name="docs-helper")


@agent.tool("search", description="Search the knowledge base")
def search(query: str) -> str:
    """Retrieve relevant documentation chunks for *query*."""
    result = agent.knowledge.query(query)
    return result.answer


@agent.on_message
def handle(message: str) -> str:
    """Handle an incoming chat message with RAG-augmented generation."""
    context = search(query=message)
    return agent.llm.complete(
        prompt=f"Context:\n{context}\n\nQuestion: {message}",
        system="You are a helpful documentation assistant. "
               "Answer based only on the provided context.",
    )


if __name__ == "__main__":
    agent.serve()
