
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

ALLOWED_COMMANDS = {
    "ring",
    "refresh_location",
    "lock_screen"
}

MAX_RING_MESSAGE_LENGTH = 300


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

    # Adds the message column to existing installations.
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


# =====================================================
# DEVICE PAIRING
# =====================================================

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


# =====================================================
# DEVICE AUTHENTICATION
# =====================================================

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


# =====================================================
# LOCATION UPDATES
# =====================================================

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


# =====================================================
# DEVICE STATUS
# =====================================================

@app.route("/api/device/status", methods=["POST"])
def update_device_status():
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
        with psycopg.connect(database_url, connect_timeout=10) as connection:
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
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    device_id = data.get("device_id")
    command_type = data.get("command")

    if not isinstance(device_id, str):
        return jsonify({
            "status": "error",
            "message": "Device ID is required"
        }), 400

    try:
        device_id = str(uuid.UUID(device_id))
    except ValueError:
        return jsonify({
            "status": "error",
            "message": "Invalid device ID"
        }), 400

    if not isinstance(command_type, str) or command_type not in ALLOWED_COMMANDS:
        return jsonify({
            "status": "error",
            "message": "Unsupported command"
        }), 400

    # Only Ring commands use a custom message.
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
                "message": (
                    f"Ring message cannot exceed "
                    f"{MAX_RING_MESSAGE_LENGTH} characters"
                )
            }), 400
    else:
        command_message = ""

    command_id = str(uuid.uuid4())

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
            with connection.cursor() as cursor:
                ensure_remote_schema(cursor)

                cursor.execute("""
                    SELECT device_name
                    FROM devices
                    WHERE device_id = %s
                      AND is_active = TRUE
                """, (device_id,))

                device = cursor.fetchone()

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
                ensure_remote_schema(cursor)

                cursor.execute("""
                    SELECT device_name
                    FROM devices
                    WHERE device_id = %s
                      AND pairing_token_hash = %s
                      AND is_active = TRUE
                """, (device_id, token_hash))

                device = cursor.fetchone()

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

    command_id = data.get("command_id")
    result = data.get("result")
    message = data.get("message", "")

    try:
        command_id = str(uuid.UUID(command_id))
    except (ValueError, TypeError):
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
        with psycopg.connect(database_url, connect_timeout=10) as connection:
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

@app.route("/api/admin/devices/remove", methods=["POST"])
def remove_admin_device():
    database_url = get_database_url()

    if not database_url:
        return jsonify({
            "status": "error",
            "message": "Database configuration missing"
        }), 500

    data = request.get_json(silent=True) or {}

    if not verify_admin_key(data.get("admin_key")):
        return jsonify({
            "status": "error",
            "message": "Administrator authorization failed"
        }), 401

    device_id = data.get("device_id")

    try:
        device_id = str(uuid.UUID(device_id))
    except (ValueError, TypeError):
        return jsonify({
            "status": "error",
            "message": "Invalid device ID"
        }), 400

    try:
        with psycopg.connect(database_url, connect_timeout=10) as connection:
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


if __name__ == "__main__":
    app.run(debug=False)
