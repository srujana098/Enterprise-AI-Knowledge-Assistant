import boto3
import streamlit as st
from botocore.exceptions import BotoCoreError, ClientError

# Existing resources: do not create or change the knowledge base.
AWS_REGION = "us-east-1"
KNOWLEDGE_BASE_ID = "RHNVCPAZV0"
INFERENCE_PROFILE_ID = "us.amazon.nova-micro-v1:0"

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
        if message.get("sources"):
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
        with st.spinner("Searching documents and generating an answer..."):
            try:
                bedrock = boto3.client("bedrock", region_name=AWS_REGION)
                runtime = boto3.client("bedrock-agent-runtime", region_name=AWS_REGION)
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
                                "vectorSearchConfiguration": {"numberOfResults": 3}
                            },
                        },
                    },
                }
                if st.session_state.bedrock_session_id:
                    request["sessionId"] = st.session_state.bedrock_session_id

                result = runtime.retrieve_and_generate(**request)
                st.session_state.bedrock_session_id = result.get("sessionId")
                answer = result["output"]["text"]
                st.write(answer)

                sources = []
                seen = set()
                for citation in result.get("citations", []):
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

                if sources:
                    with st.expander("View source documents"):
                        for source in sources:
                            st.markdown(f"**{source['name']}**")
                            if source["excerpt"]:
                                st.caption(source["excerpt"])
                else:
                    st.caption("No source citations were returned for this answer.")

                st.session_state.messages.append(
                    {"role": "assistant", "content": answer, "sources": sources}
                )
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code", "AWS error")
                st.error(f"AWS request failed: {code}. Check Bedrock permissions and model access.")
            except (BotoCoreError, KeyError) as error:
                st.error(f"Unable to complete the AWS request: {type(error).__name__}.")



   
                   
