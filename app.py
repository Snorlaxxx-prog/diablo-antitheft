
import os
import psycopg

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


@app.route("/db-check")
def database_check():
    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1")
                result = cursor.fetchone()

        return jsonify({
            "system": "DIABLO Anti-Theft",
            "database": "PostgreSQL",
            "status": "connected",
            "test": result[0]
        })

    except Exception:
        app.logger.exception("Database connection failed")
        return jsonify({
            "status": "error",
            "message": "Database connection failed"
        }), 500


if __name__ == "__main__":
    app.run(debug=True)
