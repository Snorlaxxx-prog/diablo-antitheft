
import os
import secrets
import hashlib
import hmac
import uuid
import math
import json
import psycopg

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

SERVER_URL = "https://diablo-antitheft.onrender.com"

ALLOWED_COMMANDS = {
    "ring",
    "refresh_location",
    "lock_screen"
}

MAX_RING_MESSAGE_LENGTH = 300
EMPTY_SESSION_ID = str(uuid.UUID(int=0))


# =====================================================
# DATABASE
# =====================================================

def get_database_url():
    return os.environ.get("DATABASE_URL")


def get_db():
    database_url = get_database_url()

    if not database_url:
        raise RuntimeError("DATABASE_URL is not configured")

    return psycopg.connect(database_url, connect_timeout=10)


def ensure_remote_schema(cursor):
    cursor.execute("""
        ALTER TABLE devices
        ADD COLUMN IF NOT EXISTS battery_level INTEGER
    """)

    cursor.execute("""
        ALTER TABLE devices
        ADD COLUMN IF NOT EXISTS internet_connected BOOLEAN
    """)

    cursor.execute("""
        ALTER TABLE devices
        ADD COLUMN IF NOT EXISTS tracking_active BOOLEAN
    """)

    cursor.execute("""
        ALTER TABLE devices
        ADD COLUMN IF NOT EXISTS status_updated_at TIMESTAMPTZ
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS diablo_remote_commands (
            command_id UUID PRIMARY KEY,
            device_id UUID NOT NULL REFERENCES devices(device_id)
                ON DELETE CASCADE,
            command_type VARCHAR(40) NOT NULL,
            command_message VARCHAR(300) NOT NULL DEFAULT '',
            status VARCHAR(20) NOT NULL DEFAULT 'pending',
            result_message VARCHAR(500),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            delivered_at TIMESTAMPTZ,
            acknowledged_at TIMESTAMPTZ,
            expires_at TIMESTAMPTZ NOT NULL
        )
    """)

    cursor.execute("""
        ALTER TABLE diablo_remote_commands
        ADD COLUMN IF NOT EXISTS command_message
        VARCHAR(300) NOT NULL DEFAULT ''
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_diablo_remote_commands_device_status
        ON diablo_remote_commands(device_id, status, created_at)
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS webrtc_signals (
            signal_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            device_id UUID NOT NULL REFERENCES devices(device_id)
                ON DELETE CASCADE,
            session_id UUID NOT NULL,
            sender VARCHAR(20) NOT NULL,
            recipient VARCHAR(20) NOT NULL,
            signal_type VARCHAR(20) NOT NULL,
            payload TEXT NOT NULL,
            created_at TIMESTAMPTZ DEFAULT NOW(),
            consumed BOOLEAN DEFAULT FALSE
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_webrtc_signals_pending
        ON webrtc_signals(
            device_id,
            session_id,
            recipient,
            consumed,
            created_at
        )
    """)

    cursor.execute("""
        DELETE FROM webrtc_signals
        WHERE created_at < NOW() - INTERVAL '1 hour'
    """)


# =====================================================
# SECURITY AND VALIDATION
# =====================================================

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
    if not isinstance(data, dict):
        return None

    device_id = data.get("device_id")
    device_token = data.get("device_token")

    if not isinstance(device_id, str):
        return None

    if not isinstance(device_token, str):
        return None

    try:
        device_id = str(uuid.UUID(device_id))
    except ValueError:
        return None

    if not 20 <= len(device_token) <= 256:
        return None

    token_hash = hashlib.sha256(
        device_token.encode()
    ).hexdigest()

    return device_id, token_hash


def validate_uuid(value):
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


def verify_active_device(cursor, device_id, token_hash):
    cursor.execute("""
        SELECT device_name
        FROM devices
        WHERE device_id = %s
          AND pairing_token_hash = %s
          AND is_active = TRUE
        LIMIT 1
    """, (device_id, token_hash))

    return cursor.fetchone()


def verify_active_admin_device(cursor, device_id):
    cursor.execute("""
        SELECT device_name
        FROM devices
        WHERE device_id = %s
          AND is_active = TRUE
        LIMIT 1
    """, (device_id,))

    return cursor.fetchone()


# =====================================================
# WEBRTC SIGNALING HELPERS
# =====================================================

def save_webrtc_signal(
    cursor,
    device_id,
    session_id,
    sender,
    recipient,
    signal_type,
    payload
):
    if signal_type not in {"offer", "answer", "ice", "stop"}:
        return False

    if not isinstance(payload, dict):
        return False

    cursor.execute("""
        INSERT INTO webrtc_signals (
            device_id,
            session_id,
            sender,
            recipient,
            signal_type,
            payload
        )
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (
        device_id,
        session_id,
        sender,
        recipient,
        signal_type,
        json.dumps(payload)
    ))

    return True


def get_webrtc_signals(cursor, device_id, session_id, recipient):
    cursor.execute("""
        SELECT
            signal_id,
            sender,
            signal_type,
            payload,
            created_at
        FROM webrtc_signals
        WHERE device_id = %s
          AND session_id = %s
          AND recipient = %s
          AND consumed = FALSE
          AND created_at > NOW() - INTERVAL '1 hour'
        ORDER BY created_at ASC
        LIMIT 100
        FOR UPDATE SKIP LOCKED
    """, (device_id, session_id, recipient))

    rows = cursor.fetchall()
    signals = []

    for row in rows:
        try:
            payload = json.loads(row[3])
        except (TypeError, json.JSONDecodeError):
            payload = {}

        signals.append({
            "signal_id": str(row[0]),
            "sender": row[1],
            "signal_type": row[2],
            "payload": payload,
            "created_at": row[4].isoformat() if row[4] else None
        })

        cursor.execute("""
            UPDATE webrtc_signals
            SET consumed = TRUE
            WHERE signal_id = %s
        """, (row[0],))

    return signals


def discover_admin_webrtc_session(cursor, device_id):
    cursor.execute("""
        SELECT session_id
        FROM webrtc_signals
        WHERE device_id = %s
          AND sender = 'device'
          AND recipient = 'admin'
          AND signal_type = 'offer'
          AND consumed = FALSE
          AND created_at > NOW() - INTERVAL '1 hour'
        ORDER BY created_at DESC
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    """, (device_id,))

    row = cursor.fetchone()

    if not row:
        return None, []

    session_id = str(row[0])

    signals = get_webrtc_signals(
        cursor,
        device_id,
        session_id,
        "admin"
    )

    return session_id, signals


# =====================================================
# DASHBOARD
# =====================================================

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
    try:
        with get_db() as connection:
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


# =====================================================
# DEVICE PAIRING
# =====================================================

@app.route("/api/pairing/request", methods=["POST"])
def request_pairing():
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
        with get_db() as connection:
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
                    WHERE expires_at < NOW()
                       OR used_at IS NOT NULL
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

    token_hash = hashlib.sha256(
        device_token.encode()
    ).hexdigest()

    try:
        with get_db() as connection:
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


# =====================================================
# DEVICE AUTHENTICATION
# =====================================================

@app.route("/api/device/authenticate", methods=["POST"])
def authenticate_device():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials

    try:
        with get_db() as connection:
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


# =====================================================
# LOCATION UPDATES
# =====================================================

@app.route("/api/device/location", methods=["POST"])
def update_device_location():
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
        with get_db() as connection:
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


# =====================================================
# DEVICE STATUS
# =====================================================

@app.route("/api/device/status", methods=["POST"])
def update_device_status():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    battery_level = data.get("battery_level")
    internet_connected = data.get("internet_connected")
    tracking_active = data.get("tracking_active")

    if (
        isinstance(battery_level, bool)
        or not isinstance(battery_level, int)
        or not 0 <= battery_level <= 100
    ):
        return jsonify({
            "status": "error",
            "message": "Battery level must be between 0 and 100"
        }), 400

    if not isinstance(internet_connected, bool):
        return jsonify({
            "status": "error",
            "message": "Internet status must be true or false"
        }), 400

    if not isinstance(tracking_active, bool):
        return jsonify({
            "status": "error",
            "message": "Tracking status must be true or false"
        }), 400

    device_id, token_hash = credentials

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                cursor.execute("""
                    UPDATE devices
                    SET battery_level = %s,
                        internet_connected = %s,
                        tracking_active = %s,
                        status_updated_at = NOW(),
                        last_seen = NOW()
                    WHERE device_id = %s
                      AND pairing_token_hash = %s
                      AND is_active = TRUE
                    RETURNING device_name
                """, (
                    battery_level,
                    internet_connected,
                    tracking_active,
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
            "message": "Device status updated"
        }), 200

    except Exception:
        app.logger.exception("Device status update failed")

        return jsonify({
            "status": "error",
            "message": "Could not update device status"
        }), 500


# =====================================================
# CREATE REMOTE COMMAND
# =====================================================

@app.route("/api/admin/commands", methods=["POST"])
def create_remote_command():
    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    device_id = validate_uuid(data.get("device_id"))
    command_type = data.get("command")

    if not device_id:
        return jsonify({
            "status": "error",
            "message": "Invalid device ID"
        }), 400

    if not isinstance(command_type, str) or command_type not in ALLOWED_COMMANDS:
        return jsonify({
            "status": "error",
            "message": "Unsupported command"
        }), 400

    command_message = data.get("message", "")

    if command_type == "ring":
        if not isinstance(command_message, str):
            return jsonify({
                "status": "error",
                "message": "Ring message must be text"
            }), 400

        command_message = command_message.strip()

        if len(command_message) > MAX_RING_MESSAGE_LENGTH:
            return jsonify({
                "status": "error",
                "message": "Ring message is too long"
            }), 400
    else:
        command_message = ""

    command_id = str(uuid.uuid4())

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_admin_device(cursor, device_id)

                if not device:
                    return jsonify({
                        "status": "error",
                        "message": "Device not found or inactive"
                    }), 404

                cursor.execute("""
                    INSERT INTO diablo_remote_commands (
                        command_id,
                        device_id,
                        command_type,
                        command_message,
                        expires_at
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        NOW() + INTERVAL '5 minutes'
                    )
                """, (
                    command_id,
                    device_id,
                    command_type,
                    command_message
                ))

        return jsonify({
            "status": "success",
            "message": "Remote command queued",
            "command_id": command_id,
            "command": command_type,
            "command_message": command_message,
            "device_name": device[0],
            "expires_in_seconds": 300
        }), 201

    except Exception:
        app.logger.exception("Remote command creation failed")

        return jsonify({
            "status": "error",
            "message": "Could not create remote command"
        }), 500


# =====================================================
# DEVICE COMMAND POLLING
# =====================================================

@app.route("/api/device/commands", methods=["POST"])
def get_device_commands():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_device(
                    cursor,
                    device_id,
                    token_hash
                )

                if not device:
                    return jsonify({
                        "status": "error",
                        "message": "Device authentication failed"
                    }), 401

                cursor.execute("""
                    UPDATE diablo_remote_commands
                    SET status = 'expired'
                    WHERE device_id = %s
                      AND status IN ('pending', 'delivered')
                      AND expires_at <= NOW()
                """, (device_id,))

                cursor.execute("""
                    SELECT
                        command_id,
                        command_type,
                        command_message
                    FROM diablo_remote_commands
                    WHERE device_id = %s
                      AND expires_at > NOW()
                      AND (
                          status = 'pending'
                          OR (
                              status = 'delivered'
                              AND delivered_at < NOW() - INTERVAL '45 seconds'
                          )
                      )
                    ORDER BY created_at ASC
                    LIMIT 10
                    FOR UPDATE SKIP LOCKED
                """, (device_id,))

                rows = cursor.fetchall()
                commands = []

                for row in rows:
                    cursor.execute("""
                        UPDATE diablo_remote_commands
                        SET status = 'delivered',
                            delivered_at = NOW()
                        WHERE command_id = %s
                    """, (row[0],))

                    commands.append({
                        "command_id": str(row[0]),
                        "command": row[1],
                        "message": row[2] or ""
                    })

        return jsonify({
            "status": "success",
            "commands": commands
        }), 200

    except Exception:
        app.logger.exception("Device command retrieval failed")

        return jsonify({
            "status": "error",
            "message": "Could not retrieve device commands"
        }), 500


# =====================================================
# ACKNOWLEDGE COMMAND
# =====================================================

@app.route("/api/device/commands/ack", methods=["POST"])
def acknowledge_device_command():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "status": "error",
            "message": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials

    command_id = validate_uuid(data.get("command_id"))
    result = data.get("result")
    message = data.get("message", "")

    if not command_id:
        return jsonify({
            "status": "error",
            "message": "Invalid command ID"
        }), 400

    if result not in ("success", "failed"):
        return jsonify({
            "status": "error",
            "message": "Result must be success or failed"
        }), 400

    if not isinstance(message, str):
        return jsonify({
            "status": "error",
            "message": "Invalid result message"
        }), 400

    message = message[:500]

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                cursor.execute("""
                    UPDATE diablo_remote_commands
                    SET status = %s,
                        result_message = %s,
                        acknowledged_at = NOW()
                    WHERE command_id = %s
                      AND device_id = %s
                      AND status = 'delivered'
                      AND EXISTS (
                          SELECT 1
                          FROM devices
                          WHERE devices.device_id = %s
                            AND devices.pairing_token_hash = %s
                            AND devices.is_active = TRUE
                      )
                    RETURNING command_id
                """, (
                    "acknowledged" if result == "success" else "failed",
                    message,
                    command_id,
                    device_id,
                    device_id,
                    token_hash
                ))

                acknowledged = cursor.fetchone()

        if not acknowledged:
            return jsonify({
                "status": "error",
                "message": "Command not found, expired, or not authorized"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Command result received"
        }), 200

    except Exception:
        app.logger.exception("Command acknowledgement failed")

        return jsonify({
            "status": "error",
            "message": "Could not acknowledge command"
        }), 500


# =====================================================
# REMOVE DEVICE
# =====================================================

@app.route("/api/admin/devices/remove", methods=["POST"])
def remove_admin_device():
    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    device_id = validate_uuid(data.get("device_id"))

    if not device_id:
        return jsonify({
            "status": "error",
            "message": "Invalid device ID"
        }), 400

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    UPDATE devices
                    SET is_active = FALSE
                    WHERE device_id = %s
                      AND is_active = TRUE
                    RETURNING device_name
                """, (device_id,))

                device = cursor.fetchone()

        if not device:
            return jsonify({
                "status": "error",
                "message": "Device not found or already removed"
            }), 404

        return jsonify({
            "status": "success",
            "message": "Device successfully removed",
            "device_name": device[0]
        }), 200

    except Exception:
        app.logger.exception("Device removal failed")

        return jsonify({
            "status": "error",
            "message": "Could not remove device"
        }), 500


# =====================================================
# ADMIN DEVICE LIST
# =====================================================

@app.route("/api/admin/devices", methods=["POST"])
def get_admin_devices():
    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                cursor.execute("""
                    SELECT
                        device_id,
                        device_name,
                        last_latitude,
                        last_longitude,
                        location_accuracy,
                        last_seen,
                        paired_at,
                        is_active,
                        battery_level,
                        internet_connected,
                        tracking_active,
                        status_updated_at
                    FROM devices
                    WHERE is_active = TRUE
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
                "is_active": row[7],
                "battery_level": row[8],
                "internet_connected": row[9],
                "tracking_active": row[10],
                "status_updated_at": row[11].isoformat() if row[11] else None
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


# =====================================================
# WEBRTC: DEVICE SENDS OFFER / ICE / STOP
# =====================================================

@app.route("/api/device/webrtc/signal", methods=["POST"])
def device_webrtc_signal():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "success": False,
            "error": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials

    session_id = validate_uuid(data.get("session_id"))
    signal_type = data.get("signal_type")
    payload = data.get("payload", {})

    if not session_id:
        return jsonify({
            "success": False,
            "error": "Valid session ID is required"
        }), 400

    if signal_type not in {"offer", "ice", "stop"}:
        return jsonify({
            "success": False,
            "error": "Invalid device signal type"
        }), 400

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "Invalid payload"
        }), 400

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_device(
                    cursor,
                    device_id,
                    token_hash
                )

                if not device:
                    return jsonify({
                        "success": False,
                        "error": "Unauthorized device"
                    }), 401

                save_webrtc_signal(
                    cursor,
                    device_id,
                    session_id,
                    "device",
                    "admin",
                    signal_type,
                    payload
                )

        return jsonify({
            "success": True,
            "message": "WebRTC signal received",
            "session_id": session_id
        }), 200

    except Exception:
        app.logger.exception("Device WebRTC signal failed")

        return jsonify({
            "success": False,
            "error": "Could not process WebRTC signal"
        }), 500


# =====================================================
# WEBRTC: DEVICE RECEIVES ANSWER / ICE / STOP
# =====================================================

@app.route("/api/device/webrtc/messages", methods=["POST"])
def device_webrtc_messages():
    data = request.get_json(silent=True) or {}
    credentials = validate_device_credentials(data)

    if not credentials:
        return jsonify({
            "success": False,
            "error": "Invalid device credentials"
        }), 401

    device_id, token_hash = credentials
    session_id = validate_uuid(data.get("session_id"))

    if not session_id:
        return jsonify({
            "success": False,
            "error": "Valid session ID is required"
        }), 400

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_device(
                    cursor,
                    device_id,
                    token_hash
                )

                if not device:
                    return jsonify({
                        "success": False,
                        "error": "Unauthorized device"
                    }), 401

                signals = get_webrtc_signals(
                    cursor,
                    device_id,
                    session_id,
                    "device"
                )

        return jsonify({
            "success": True,
            "session_id": session_id,
            "signals": signals
        }), 200

    except Exception:
        app.logger.exception("Device WebRTC polling failed")

        return jsonify({
            "success": False,
            "error": "Could not retrieve WebRTC messages"
        }), 500


# =====================================================
# WEBRTC: ADMIN SENDS ANSWER / ICE / STOP
# =====================================================

@app.route("/api/admin/webrtc/signal", methods=["POST"])
def admin_webrtc_signal():
    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "success": False,
            "error": "Administrator authorization failed"
        }), 401

    device_id = validate_uuid(data.get("device_id"))
    session_id = validate_uuid(data.get("session_id"))

    signal_type = data.get("signal_type")
    payload = data.get("payload", {})

    if not device_id or not session_id:
        return jsonify({
            "success": False,
            "error": "Valid device ID and session ID are required"
        }), 400

    if signal_type not in {"answer", "ice", "stop"}:
        return jsonify({
            "success": False,
            "error": "Invalid administrator signal type"
        }), 400

    if not isinstance(payload, dict):
        return jsonify({
            "success": False,
            "error": "Invalid payload"
        }), 400

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_admin_device(
                    cursor,
                    device_id
                )

                if not device:
                    return jsonify({
                        "success": False,
                        "error": "Device not found or inactive"
                    }), 404

                save_webrtc_signal(
                    cursor,
                    device_id,
                    session_id,
                    "admin",
                    "device",
                    signal_type,
                    payload
                )

        return jsonify({
            "success": True,
            "message": "WebRTC signal sent",
            "session_id": session_id
        }), 200

    except Exception:
        app.logger.exception("Admin WebRTC signal failed")

        return jsonify({
            "success": False,
            "error": "Could not send WebRTC signal"
        }), 500


# =====================================================
# WEBRTC: ADMIN DISCOVERS / RECEIVES DEVICE OFFER / ICE
# =====================================================

@app.route("/api/admin/webrtc/messages", methods=["POST"])
def admin_webrtc_messages():
    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "success": False,
            "error": "Administrator authorization failed"
        }), 401

    device_id = validate_uuid(data.get("device_id"))
    session_id = validate_uuid(data.get("session_id"))

    if not device_id:
        return jsonify({
            "success": False,
            "error": "Valid device ID is required"
        }), 400

    # The all-zero UUID is treated as a request to discover
    # the latest pending phone-created WebRTC session.
    if session_id == EMPTY_SESSION_ID:
        session_id = None

    try:
        with get_db() as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                device = verify_active_admin_device(
                    cursor,
                    device_id
                )

                if not device:
                    return jsonify({
                        "success": False,
                        "error": "Device not found or inactive"
                    }), 404

                if session_id:
                    signals = get_webrtc_signals(
                        cursor,
                        device_id,
                        session_id,
                        "admin"
                    )
                else:
                    session_id, signals = discover_admin_webrtc_session(
                        cursor,
                        device_id
                    )

        return jsonify({
            "success": True,
            "session_id": session_id,
            "signals": signals
        }), 200

    except Exception:
        app.logger.exception("Admin WebRTC polling failed")

        return jsonify({
            "success": False,
            "error": "Could not retrieve WebRTC messages"
        }), 500


# =====================================================
# APPLICATION START
# =====================================================

if __name__ == "__main__":
    app.run(debug=False)
