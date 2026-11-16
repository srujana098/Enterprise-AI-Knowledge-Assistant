"""Enterprise AI Knowledge Assistant - Bedrock Knowledge Base RAG."""

import os
import re

import boto3
import streamlit as st
from botocore.exceptions import BotoCoreError, ClientError

# Use the existing Bedrock resources. No AWS credentials are stored in code.
AWS_REGION = "us-east-1"
KNOWLEDGE_BASE_ID = "RHNVCPAZV0"
INFERENCE_PROFILE_ID = "us.amazon.nova-micro-v1:0"
NUMBER_OF_RESULTS = 3

# Starting point ONLY, not a universal similarity cutoff. Tune on real queries.
# You may set KB_MIN_RELEVANCE_SCORE in Streamlit Secrets if necessary.
MIN_RELEVANCE_SCORE = float(os.environ.get("KB_MIN_RELEVANCE_SCORE", "0.50"))
NO_SUPPORT_MESSAGE = (
    "I couldn't find sufficiently relevant information in the Knowledge Base "
    "to answer that question. Please ask about the available AWS support documents."
)


def answer_is_unsupported(answer: str) -> bool:
    """Recognize explicit evidence insufficiency, without hiding normal advice.

    Bedrock can cite unrelated excerpts while explaining it cannot answer.
    Wording varies, so we don't rely on one literal refusal sentence.
    """
    text = " ".join(answer.casefold().split())
    patterns = (
        r"\b(?:i|we|the model|the assistant)\s+(?:cannot|can't|couldn't|could not|am unable to|is unable to|are unable to)\s+(?:find|determine|provide|answer|verify|identify|infer)\b",
        r"\b(?:cannot|can't|unable to|could not|couldn't)\s+(?:find|determine|provide|answer)\s+(?:enough|sufficient|relevant|the answer|information)\b",
        r"\b(?:not enough|insufficient|no sufficient)\s+(?:relevant\s+)?(?:information|data|evidence|context|details)\b",
        r"\b(?:no|no matching|no relevant)\s+(?:relevant\s+|supporting\s+)?(?:information|documents|sources|results|evidence)\s+(?:is|are|was|were)?\s*(?:available|found|provided|retrieved)?\b",
        r"\b(?:knowledge base|search results|retrieved results|provided (?:search results|documents|context|sources))\b.{0,230}\b(?:do not|don't|does not|doesn't|cannot|can't|lack|unrelated|irrelevant|insufficient|not relevant|no information)\b",
        r"\b(?:unrelated|not relevant|irrelevant)\s+to\s+(?:the\s+)?(?:question|request|topic|query|weather|information)\b",
        r"\b(?:not available|not present|not found|not included|not mentioned)\s+in\s+(?:the\s+)?(?:knowledge base|search results|documents|sources|provided context)\b",
        r"\b(?:cannot|can't)\s+be\s+(?:answered|determined)\s+from\b",
    )
    return any(re.search(pattern, text) for pattern in patterns)


def has_sufficient_retrieval_support(retrieval_results: list, threshold: float) -> bool:
    """Permit generation only when Bedrock retrieval has a likely source.

    Scores are optional and their scale varies with KB configuration. If no
    scores are returned, rely on the later answer-level safeguard instead.
    """
    if not retrieval_results:
        return False
    scores = [
        item["score"]
        for item in retrieval_results
        if isinstance(item.get("score"), (int, float))
    ]
    return max(scores) >= threshold if scores else True


def extract_sources(citations: list) -> list:
    """Remove duplicate document references from the cited response."""
    sources = []
    seen = set()
    for citation in citations:
        for reference in citation.get("retrievedReferences", []):
            location = reference.get("location", {})
            uri = location.get("s3Location", {}).get("uri", "")
            source_key = uri or repr(location)
            if source_key in seen:
                continue
            seen.add(source_key)
            name = uri.rsplit("/", 1)[-1] if uri else "Knowledge Base source"
            excerpt = reference.get("content", {}).get("text", "")
            sources.append({"name": name, "excerpt": excerpt[:450]})
    return sources


st.set_page_config(page_title="Enterprise AI Knowledge Assistant", page_icon="🤖")
st.title("🤖 Enterprise AI Knowledge Assistant")
st.caption("Powered by Amazon Bedrock & RAG | Deployed on Streamlit Cloud ☁️")
st.info("Answers come from your existing Amazon Bedrock Knowledge Base.")

if "messages" not in st.session_state:
    st.session_state.messages = []
if "bedrock_session_id" not in st.session_state:
    st.session_state.bedrock_session_id = None

if st.sidebar.button("Start new conversation"):
    st.session_state.messages = []
    st.session_state.bedrock_session_id = None
    st.rerun()

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.write(message["content"])
        # Also hide stale, irrelevant references in existing chat history.
        if message.get("sources") and not answer_is_unsupported(message["content"]):
            with st.expander("View source documents"):
                for source in message["sources"]:
                    st.markdown(f"**{source['name']}**")
                    if source["excerpt"]:
                        st.caption(source["excerpt"])

question = st.chat_input("Ask a question about your AWS documents...")
if question:
    st.session_state.messages.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.write(question)

    with st.chat_message("assistant"):
        with st.spinner("Checking documents and generating an answer..."):
            try:
                runtime = boto3.client("bedrock-agent-runtime", region_name=AWS_REGION)

                # PRE-CHECK: Unlike RetrieveAndGenerate, Retrieve returns scores.
                # Reject low-relevance retrieval before using the generation model.
                retrieval = runtime.retrieve(
                    knowledgeBaseId=KNOWLEDGE_BASE_ID,
                    retrievalQuery={"text": question},
                    retrievalConfiguration={
                        "vectorSearchConfiguration": {
                            "numberOfResults": NUMBER_OF_RESULTS
                        }
                    },
                )
                results = retrieval.get("retrievalResults", [])

                if not has_sufficient_retrieval_support(results, MIN_RELEVANCE_SCORE):
                    # A rejected turn must not be included in subsequent model context.
                    # Start a fresh Bedrock session when the next question is valid.
                    st.session_state.bedrock_session_id = None
                    answer = NO_SUPPORT_MESSAGE
                    sources = []
                else:
                    bedrock = boto3.client("bedrock", region_name=AWS_REGION)
                    profile = bedrock.get_inference_profile(
                        inferenceProfileIdentifier=INFERENCE_PROFILE_ID
                    )
                    request = {
                        "input": {"text": question},
                        "retrieveAndGenerateConfiguration": {
                            "type": "KNOWLEDGE_BASE",
                            "knowledgeBaseConfiguration": {
                                "knowledgeBaseId": KNOWLEDGE_BASE_ID,
                                "modelArn": profile["inferenceProfileArn"],
                                "retrievalConfiguration": {
                                    "vectorSearchConfiguration": {
                                        "numberOfResults": NUMBER_OF_RESULTS
                                    }
                                },
                            },
                        },
                    }
                    if st.session_state.bedrock_session_id:
                        request["sessionId"] = st.session_state.bedrock_session_id

                    response = runtime.retrieve_and_generate(**request)
                    answer = response["output"]["text"]

                    # POST-CHECK: suppress citations if the answer itself
                    # explicitly says there is no support for the requested topic.
                    if answer_is_unsupported(answer):
                        sources = []
                        st.session_state.bedrock_session_id = None
                    else:
                        sources = extract_sources(response.get("citations", []))
                        st.session_state.bedrock_session_id = response.get("sessionId")

                st.write(answer)
                if sources:
                    with st.expander("View source documents"):
                        for source in sources:
                            st.markdown(f"**{source['name']}**")
                            if source["excerpt"]:
                                st.caption(source["excerpt"])
                else:
                    st.caption("No supporting Knowledge Base sources for this question.")

                st.session_state.messages.append(
                    {"role": "assistant", "content": answer, "sources": sources}
                )
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code", "AWS error")
                st.error(f"AWS request failed: {code}. Check Bedrock permissions and model access.")
            except (BotoCoreError, KeyError, ValueError) as error:
                st.error(f"Unable to complete the AWS request: {type(error).__name__}.")


   
                   
