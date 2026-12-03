from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field
from .llm_tools.RAGSearch import seek_knowledge

class SeekKnowledgeInput(BaseModel):
    prompt: str = Field(description="search query optimized with security jargon and specific terms based on findings — e.g. 'LOLBIN abuse via certutil for payload delivery'")
    collection_name: str = Field(description="choose 'threat_intel_kb' for emerging threats and attack vectors, 'global_policy_kb' for company policies and compliance rules")

knowledge_seeker = StructuredTool.from_function(
    func=seek_knowledge,
    name="seek_knowledge",
    description="retrieve information from the knowledge base about threat intel or company policies to support your analysis",
    args_schema=SeekKnowledgeInput
)