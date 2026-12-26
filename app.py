"""Enterprise AI Knowledge Assistant — secure RAG development version."""
import os
from request_limiter import allow_request

import boto3
import streamlit as st
from botocore.config import Config

from secure_rag import (MAX_QUESTION, NO_SUPPORT, RESPONSE_SCHEMA_VERSION, SecurityStop, event_log, prepare_chat_history,
                        process, verify_settings)

SETTINGS = (
    "AWS_REGION", "KNOWLEDGE_BASE_ID", "BEDROCK_GUARDRAIL_ID",
    "BEDROCK_GUARDRAIL_VERSION", "BEDROCK_MODEL_ARN",
    "APP_INTEGRITY_MANIFEST_B64", "APP_INTEGRITY_SIGNATURE_B64",
    "APP_INTEGRITY_PUBLIC_KEY_B64", "APP_INTEGRITY_MANIFEST_SHA256",
    "APP_INTEGRITY_PUBLIC_KEY_SHA256", "KB_MIN_RELEVANCE_SCORE",
)


def config_value(name):
    value = os.environ.get(name)
    if value is not None:
        return value
    try:
        return st.secrets.get(name)
    except Exception:
        return None


def render_message(message):
    # Plain text prevents rendering model/user-supplied links or remote images.
    with st.chat_message(message["role"]):
        st.text(message["content"])
        if message["role"] == "assistant" and message["content"] == NO_SUPPORT:
            st.caption("Try one of these questions about the available guides.")
            st.text("Why can't I connect to my EC2 instance?\n"
                    "How do I fix an S3 Access Denied error?\n"
                    "How do I investigate a CloudWatch alarm?")
        if message.get("sources"):
            with st.expander("View checked source excerpts"):
                for source in message["sources"]:
                    st.text(f"[{source['id']}] {source['name']}")
                    st.text(source["excerpt"])


st.set_page_config(page_title="Enterprise AI Knowledge Assistant", page_icon="🤖")
st.title("🤖 Enterprise AI Knowledge Assistant")
st.caption("Amazon Bedrock · RAG · Cloud security")
st.info("Ask about the three approved AWS support documents. The assistant checks "
        "questions, document integrity, answers and source excerpts. It gives advice; "
        "it cannot change AWS resources.")

# Verify protected configuration before rendering chat history or accepting input.
try:
    values = {k: config_value(k) for k in SETTINGS}
    if values["KB_MIN_RELEVANCE_SCORE"] is None:
        values["KB_MIN_RELEVANCE_SCORE"] = "0.50"
    settings = verify_settings(values)
except SecurityStop as exc:
    event_log(exc.event)
    st.error("Security configuration could not be verified. Please contact the owner.")
    st.stop()
except Exception:
    event_log("configuration_error")
    st.error("Security configuration could not be verified. Please contact the owner.")
    st.stop()

# Never reuse unverified history or answers saved before a response-format correction.
pin = (values["APP_INTEGRITY_MANIFEST_SHA256"], values["APP_INTEGRITY_PUBLIC_KEY_SHA256"],
       settings.guardrail_id, settings.guardrail_version, settings.model_arn, settings.threshold)
history_key = prepare_chat_history(st.session_state, pin)

if st.sidebar.button("Start new conversation"):
    st.session_state[history_key] = []
    st.rerun()
st.sidebar.caption(f"Answer checks version: {RESPONSE_SCHEMA_VERSION}")
st.sidebar.caption("Each question is checked separately. Previous messages are not sent to the model.")

for message in st.session_state.get(history_key, []):
    render_message(message)

question = st.chat_input("Ask about your AWS support documents...", max_chars=MAX_QUESTION)
if question and not allow_request(st.session_state):
    event_log("rate_limited")
    st.warning("Request limit reached. Please try again later.")
elif question:
    with st.spinner("Checking your question, documents and answer..."):
        try:
            client_settings = Config(connect_timeout=5, read_timeout=90,
                                     retries={"total_max_attempts": 1, "mode": "standard"})
            runtime = boto3.client("bedrock-runtime", region_name=settings.region, config=client_settings)
            retrieval = boto3.client("bedrock-agent-runtime", region_name=settings.region, config=client_settings)
            s3 = boto3.client("s3", region_name=settings.region, config=client_settings)
            turn = process(question, settings, runtime, retrieval, s3)
        except Exception:
            event_log("security_check_error")
            st.error("The assistant could not complete its security checks. Please try again later.")
        else:
            # Store and render only the checked result. Never store the raw input.
            user = {"role": "user", "content": turn.question}
            assistant = {"role": "assistant", "content": turn.answer, "sources": [
                {"id": s.id, "name": s.name, "excerpt": s.excerpt} for s in turn.sources]}
            st.session_state[history_key] = (st.session_state[history_key] + [user, assistant])[-24:]
            render_message(user)
            render_message(assistant)
