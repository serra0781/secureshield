from flask import Flask, request, jsonify
from flask_bcrypt import Bcrypt
import jwt
import json
import os
import logging
from datetime import datetime, timedelta, timezone
from functools import wraps

app = Flask(__name__)
bcrypt = Bcrypt(app)

# ─── CONFIG ───────────────────────────────────────────────────────────────────
SECRET_KEY = "supersecretkey_secureshield_2026"
TOKEN_EXPIRY_MINUTES = 30
DB_FILE = "users.json"

# ─── LOGGING (Task 6) ─────────────────────────────────────────────────────────
security_logger = logging.getLogger("security")
security_logger.setLevel(logging.WARNING)
_handler = logging.FileHandler("security.log")
_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
security_logger.addHandler(_handler)
security_logger.propagate = False

# ─── IN-MEMORY BLACKLIST (Task 5) ─────────────────────────────────────────────
token_blacklist = set()

# ─── SIMPLE JSON DATABASE ─────────────────────────────────────────────────────
def load_users():
    if not os.path.exists(DB_FILE):
        return {}
    with open(DB_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(DB_FILE, "w") as f:
        json.dump(users, f, indent=2)

# ─── JWT DECORATOR (Task 3) ───────────────────────────────────────────────────
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization", "")

        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]

        if not token:
            security_logger.warning(f"No token provided | Route: {request.path} | IP: {request.remote_addr}")
            return jsonify({"error": "Token missing"}), 401

        if token in token_blacklist:
            security_logger.warning(f"Blacklisted token used | Route: {request.path} | IP: {request.remote_addr}")
            return jsonify({"error": "Token has been revoked. Please login again."}), 401

        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            request.current_user = payload
        except jwt.ExpiredSignatureError:
            security_logger.warning(f"Expired token | Route: {request.path} | IP: {request.remote_addr}")
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            security_logger.warning(f"Invalid/tampered token | Route: {request.path} | IP: {request.remote_addr}")
            return jsonify({"error": "Invalid token. Signature verification failed."}), 401

        return f(*args, **kwargs)
    return decorated

# ─── ADMIN DECORATOR (Task 4) ─────────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.current_user.get("role") != "admin":
            security_logger.warning(
                f"403 FORBIDDEN | User: {request.current_user.get('username')} "
                f"| Role: {request.current_user.get('role')} "
                f"| Attempted: {request.method} {request.path}"
            )
            return jsonify({"error": "Access denied. Admin role required."}), 403
        return f(*args, **kwargs)
    return decorated

# ─── ROUTES ───────────────────────────────────────────────────────────────────

# Task 1: Secure Password Storage
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    role = data.get("role", "user").strip()

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    if role not in ["user", "admin"]:
        return jsonify({"error": "Role must be 'user' or 'admin'"}), 400

    users = load_users()
    if username in users:
        return jsonify({"error": "Username already exists"}), 409

    hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")
    users[username] = {"password": hashed_pw, "role": role}
    save_users(users)

    return jsonify({"message": f"User '{username}' registered successfully with role '{role}'"}), 201

# Task 2: JWT Issuance
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    users = load_users()
    user = users.get(username)

    if not user or not bcrypt.check_password_hash(user["password"], password):
        return jsonify({"error": "Invalid username or password"}), 401

    payload = {
        "username": username,
        "role": user["role"],
        "exp": datetime.now(timezone.utc) + timedelta(minutes=TOKEN_EXPIRY_MINUTES)
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")

    return jsonify({
        "message": "Login successful",
        "token": token,
        "role": user["role"]
    }), 200

# Task 5: Token Revocation (Logout / Blacklist)
@app.route("/logout", methods=["POST"])
@token_required
def logout():
    token = request.headers.get("Authorization").split(" ")[1]
    token_blacklist.add(token)
    return jsonify({"message": "Logged out successfully. Token has been revoked."}), 200

# Task 4: GET /profile — User + Admin
@app.route("/profile", methods=["GET"])
@token_required
def profile():
    user = request.current_user
    return jsonify({
        "message": "Profile retrieved successfully",
        "username": user["username"],
        "role": user["role"]
    }), 200

# Task 4: DELETE /user/<id> — Admin only
@app.route("/user/<user_id>", methods=["DELETE"])
@token_required
@admin_required
def delete_user(user_id):
    users = load_users()
    if user_id not in users:
        return jsonify({"error": f"User '{user_id}' not found"}), 404

    del users[user_id]
    save_users(users)
    return jsonify({"message": f"User '{user_id}' deleted successfully"}), 200

# ─── MAIN ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, port=5000)