from flask import Flask, send_from_directory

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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
