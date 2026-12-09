
import os
import secrets
import hashlib
import hmac
import uuid
import math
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


def verify_admin_key(provided_key):
    admin_key = os.environ.get("DIABLO_ADMIN_KEY")

    if not admin_key or not isinstance(provided_key, str):
        return False

    return hmac.compare_digest(provided_key, admin_key)


def validate_device_credentials(data):
    device_id = data.get("device_id")
    device_token = data.get("device_token")

    if not isinstance(device_id, str) or not isinstance(device_token, str):
        return None

    try:
        device_id = str(uuid.UUID(device_id))
    except ValueError:
        return None

    if not 20 <= len(device_token) <= 256:
        return None

    token_hash = hashlib.sha256(device_token.encode()).hexdigest()

    return device_id, token_hash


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


@app.route("/api/pairing/confirm", methods=["POST"])
def confirm_pairing():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}

    code = data.get("pairing_code")
    admin_key = data.get("admin_key")

    if not verify_admin_key(admin_key):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    if not isinstance(code, str):
        return jsonify({
            "status": "error",
            "message": "Pairing code is required"
        }), 400

    code = code.strip().upper()

    if len(code) != 8:
        return jsonify({
            "status": "error",
            "message": "Invalid pairing code"
        }), 400

    code_hash = hash_pairing_code(code)

    device_id = str(uuid.uuid4())
    device_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(device_token.encode()).hexdigest()

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:

                cursor.execute("""
                    SELECT device_name
                    FROM pending_pairings
                    WHERE code_hash = %s
                      AND used_at IS NULL
                      AND expires_at > NOW()
                    FOR UPDATE
                """, (code_hash,))

                pairing = cursor.fetchone()

                if not pairing:
                    return jsonify({
                        "status": "error",
                        "message": "Invalid, expired, or already used pairing code"
                    }), 400

                device_name = pairing[0]

                cursor.execute("""
                    INSERT INTO devices (
                        device_id,
                        device_name,
                        pairing_token_hash
                    )
                    VALUES (%s, %s, %s)
                """, (device_id, device_name, token_hash))

                cursor.execute("""
                    UPDATE pending_pairings
                    SET used_at = NOW()
                    WHERE code_hash = %s
                """, (code_hash,))

        return jsonify({
            "status": "success",
            "message": "Device successfully paired",
            "device_id": device_id,
            "device_name": device_name,
            "device_token": device_token
        }), 200

    except Exception:
        app.logger.exception("Device pairing failed")
        return jsonify({
            "status": "error",
            "message": "Could not complete device pairing"
        }), 500


@app.route("/api/device/authenticate", methods=["POST"])
def authenticate_device():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    UPDATE devices
                    SET last_seen = NOW()
                    WHERE device_id = %s
                      AND pairing_token_hash = %s
                      AND is_active = TRUE
                    RETURNING device_name
                """, (device_id, token_hash))

                device = cursor.fetchone()

        if not device:
            return jsonify({
                "status": "error",
                "message": "Device authentication failed"
            }), 401

        return jsonify({
            "status": "success",
            "message": "Device authenticated successfully",
            "device_name": device[0]
        }), 200

    except Exception:
        app.logger.exception("Device authentication failed")
        return jsonify({
            "status": "error",
            "message": "Authentication service unavailable"
        }), 500


@app.route("/api/device/location", methods=["POST"])
def update_device_location():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    latitude = data.get("latitude")
    longitude = data.get("longitude")
    accuracy = data.get("accuracy")

    values = (latitude, longitude, accuracy)

    if any(
        isinstance(value, bool) or not isinstance(value, (int, float))
        for value in values
    ):
        return jsonify({
            "status": "error",
            "message": "Valid GPS coordinates and accuracy are required"
        }), 400

    if not all(math.isfinite(value) for value in values):
        return jsonify({
            "status": "error",
            "message": "GPS values must be finite numbers"
        }), 400

    if not -90 <= latitude <= 90:
        return jsonify({
            "status": "error",
            "message": "Invalid latitude"
        }), 400

    if not -180 <= longitude <= 180:
        return jsonify({
            "status": "error",
            "message": "Invalid longitude"
        }), 400

    if not 0 <= accuracy <= 100000:
        return jsonify({
            "status": "error",
            "message": "Invalid location accuracy"
        }), 400

    device_id, token_hash = credentials

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    UPDATE devices
                    SET last_latitude = %s,
                        last_longitude = %s,
                        location_accuracy = %s,
                        last_seen = NOW()
                    WHERE device_id = %s
                      AND pairing_token_hash = %s
                      AND is_active = TRUE
                    RETURNING device_name
                """, (
                    latitude,
                    longitude,
                    accuracy,
                    device_id,
                    token_hash
                ))

                device = cursor.fetchone()

        if not device:
            return jsonify({
                "status": "error",
                "message": "Device authentication failed"
            }), 401

        return jsonify({
            "status": "success",
            "message": "Device location updated",
            "device_name": device[0],
            "location": {
                "latitude": latitude,
                "longitude": longitude,
                "accuracy": accuracy
            }
        }), 200

    except Exception:
        app.logger.exception("Location update failed")
        return jsonify({
            "status": "error",
            "message": "Could not update device location"
        }), 500


@app.route("/api/admin/devices", methods=["POST"])
def get_admin_devices():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key")

    if not verify_admin_key(admin_key):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT
                        device_id,
                        device_name,
                        last_latitude,
                        last_longitude,
                        location_accuracy,
                        last_seen,
                        paired_at,
                        is_active
                    FROM devices
                    ORDER BY paired_at DESC
                """)

                rows = cursor.fetchall()

        devices = []

        for row in rows:
            devices.append({
                "device_id": str(row[0]),
                "device_name": row[1],
                "latitude": row[2],
                "longitude": row[3],
                "accuracy": row[4],
                "last_seen": row[5].isoformat() if row[5] else None,
                "paired_at": row[6].isoformat() if row[6] else None,
                "is_active": row[7]
            })

        return jsonify({
            "status": "success",
            "devices": devices
        }), 200

    except Exception:
        app.logger.exception("Admin device list request failed")
        return jsonify({
            "status": "error",
            "message": "Could not retrieve device information"
        }), 500


if __name__ == "__main__":
    app.run(debug=True)
