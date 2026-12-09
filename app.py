
from flask import Flask, jsonify, render_template

app = Flask(__name__)


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/health")
def health():
    return jsonify({
        "system": "DIABLO Anti-Theft",
        "status": "online"
    })


if __name__ == "__main__":
    app.run(debug=True)
