
import os
import secrets
import hashlib
import psycopg

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

SERVER_URL = "https://diablo-antitheft.onrender.com"


def get_database_url():
    return os.environ.get("DATABASE_URL")


def generate_pairing_code():
    characters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(characters) for _ in range(8))


def hash_pairing_code(code):
    return hashlib.sha256(code.encode()).hexdigest()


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
    database_url = get_database_url()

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


@app.route("/api/pairing/request", methods=["POST"])
def request_pairing():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}
    device_name = data.get("device_name")

    if not isinstance(device_name, str) or not device_name.strip():
        return jsonify({
            "status": "error",
            "message": "Device name is required"
        }), 400

    device_name = device_name.strip()

    if len(device_name) > 100:
        return jsonify({
            "status": "error",
            "message": "Device name is too long"
        }), 400

    pairing_code = generate_pairing_code()
    code_hash = hash_pairing_code(pairing_code)

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:

                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS pending_pairings (
                        code_hash VARCHAR(64) PRIMARY KEY,
                        device_name VARCHAR(100) NOT NULL,
                        created_at TIMESTAMPTZ DEFAULT NOW(),
                        expires_at TIMESTAMPTZ NOT NULL,
                        used_at TIMESTAMPTZ
                    )
                """)

                cursor.execute("""
                    DELETE FROM pending_pairings
                    WHERE expires_at < NOW() OR used_at IS NOT NULL
                """)

                cursor.execute("""
                    INSERT INTO pending_pairings (
                        code_hash,
                        device_name,
                        expires_at
                    )
                    VALUES (
                        %s,
                        %s,
                        NOW() + INTERVAL '5 minutes'
                    )
                """, (code_hash, device_name))

        return jsonify({
            "status": "success",
            "system": "DIABLO Anti-Theft",
            "device_name": device_name,
            "pairing_code": pairing_code,
            "expires_in_seconds": 300
        }), 201

    except Exception:
        app.logger.exception("Pairing code generation failed")
        return jsonify({
            "status": "error",
            "message": "Could not generate pairing code"
        }), 500


if __name__ == "__main__":
    app.run(debug=True)
