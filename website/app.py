from flask import Flask, send_from_directory, request
from detector.scam_detector import analyze_message

app = Flask(__name__, static_folder=None)


@app.get("/")
@app.get("/index.html")
def home():
    return send_from_directory(app.root_path, "index.html")


@app.get("/support")
@app.get("/support.html")
def support():
    return send_from_directory(app.root_path, "support.html")


@app.get("/health")
def health():
    return {"status": "ok", "purpose": "educational simulation"}

@app.post("/analyze")
def analyze():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return {"error": "JSON data is required"}, 400

    message = data.get("message")

    if not isinstance(message, str) or not message.strip():
        return {"error": "A message is required"}, 400

    if len(message) > 2000:
        return {"error": "Message is too long"}, 400

    result = analyze_message(message)

    page_text = data.get("page_text", "")

    if isinstance(page_text, str):
        from detector.scam_detector import SUPPORT_PHONE, VIRUS_WARNING

        if VIRUS_WARNING.search(page_text) and SUPPORT_PHONE.search(page_text):
            if "virus_warning_with_support_phone" not in result["indicators"]:
                result["indicators"].append("virus_warning_with_support_phone")
                result["score"] = max(result["score"], 40)
                result["classification"] = "Suspicious"


    return result
# Local demonstration controller.
demo_state = {"message": None, "version": 0}


@app.route("/demo-message", methods=["GET", "POST"])
def demo_message():
    if request.method == "GET":
        return demo_state

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return {"error": "JSON data is required"}, 400

    message = data.get("message")

    if not isinstance(message, str) or not message.strip():
        return {"error": "A message is required"}, 400

    if len(message) > 2000:
        return {"error": "Message is too long"}, 400

    demo_state["message"] = message.strip()
    demo_state["version"] += 1

    return {"status": "updated", "version": demo_state["version"]}
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
