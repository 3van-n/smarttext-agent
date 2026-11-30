
import os
import re
import time
import hmac
import hashlib
from collections import Counter

from flask import Flask, request, jsonify, abort

app = Flask(__name__)

SECRET = os.environ.get("AGENTIC_MARKET_SECRET", "")

app.config["MAX_CONTENT_LENGTH"] = 32768


def verify_signature(payload, signature, timestamp):
    if not SECRET:
        return False

    try:
        ts = int(timestamp)
        if abs(int(time.time()) - ts) > 300:
            return False

        parts = dict(
            p.split("=", 1)
            for p in signature.split(",")
            if "=" in p
        )

        if parts.get("t") != str(ts) or "v1" not in parts:
            return False

        message = str(ts).encode() + b"." + payload
        expected = hmac.new(
            SECRET.encode(),
            message,
            hashlib.sha256
        ).hexdigest()

        return hmac.compare_digest(expected, parts["v1"])

    except (ValueError, TypeError):
        return False


def clean_text(text):
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def summarize(text):
    sentences = re.split(r"(?<=[.!?])\s+", clean_text(text))
    return " ".join(sentences[:3])


def keywords(text):
    stopwords = {
        "the", "and", "for", "that", "with", "this",
        "from", "are", "was", "una", "che", "per",
        "con", "del", "della", "sono", "come", "non",
        "gli", "delle", "dalla", "nella", "nel"
    }

    words = re.findall(r"\b[\w'-]{3,}\b", text.lower())
    filtered = [w for w in words if w not in stopwords]

    return [
        word for word, count in Counter(filtered).most_common(10)
    ]


@app.get("/health")
def health():
    return jsonify({"status": "online"})


@app.post("/agent")
def agent():
    raw_body = request.get_data()

    if not verify_signature(
        raw_body,
        request.headers.get("X-AgenticMarket-Signature", ""),
        request.headers.get("X-AgenticMarket-Timestamp", "")
    ):
        abort(401)

    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    action = data.get("action", "clean")

    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Text is required"}), 400

    if action == "clean":
        result = clean_text(text)

    elif action == "summarize":
        result = summarize(text)

    elif action == "keywords":
        result = keywords(text)

    elif action == "extract_emails":
        result = re.findall(
            r"[\w.+-]+@[\w-]+\.[\w.-]+",
            text
        )

    else:
        return jsonify({"error": "Unsupported action"}), 400

    return jsonify({
        "success": True,
        "action": action,
        "result": result
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8080))
    )
