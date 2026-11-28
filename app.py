from flask import Flask, request, jsonify
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity
)
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os

app = Flask(__name__)
app.config['JWT_SECRET_KEY'] = 'viva-college-secure-jwt-secret-key-2026'
jwt = JWTManager(app)

DB_NAME = 'task_manager.db'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'Pending',
            user_id INTEGER,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.commit()
    conn.close()

init_db()

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({"error": "Username and password are required"}), 400
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM users WHERE username = ?", (data['username'],))
    if cursor.fetchone():
        conn.close()
        return jsonify({"error": "Username already exists"}), 409
    
    hashed_password = generate_password_hash(data['password'])
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (data['username'], hashed_password))
    conn.commit()
    conn.close()
    
    return jsonify({"message": "User registered successfully!"}), 201

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({"error": "Username and password are required"}), 400
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, password_hash FROM users WHERE username = ?", (data['username'],))
    user = cursor.fetchone()
    conn.close()
    
    if not user or not check_password_hash(user[1], data['password']):
        return jsonify({"error": "Invalid username or password"}), 401
    
    access_token = create_access_token(identity=str(user[0]))
    return jsonify({"access_token": access_token, "username": data['username']}), 200

@app.route('/api/tasks', methods=['GET'])
@jwt_required()
def get_tasks():
    current_user_id = int(get_jwt_identity())
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, description, status FROM tasks WHERE user_id = ?", (current_user_id,))
    rows = cursor.fetchall()
    conn.close()
    
    tasks = [{"id": r[0], "title": r[1], "description": r[2], "status": r[3]} for r in rows]
    return jsonify({"tasks": tasks}), 200

@app.route('/api/tasks', methods=['POST'])
@jwt_required()
def create_task():
    current_user_id = int(get_jwt_identity())
    data = request.get_json()
    if not data or not data.get('title'):
        return jsonify({"error": "Task title is required"}), 400
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO tasks (title, description, status, user_id) VALUES (?, ?, ?, ?)",
        (data['title'], data.get('description', ''), data.get('status', 'Pending'), current_user_id)
    )
    conn.commit()
    task_id = cursor.lastrowid
    conn.close()
    
    return jsonify({
        "message": "Task created successfully",
        "task": {"id": task_id, "title": data['title'], "description": data.get('description', ''), "status": data.get('status', 'Pending')}
    }), 201

@app.route('/api/tasks/<int:task_id>', methods=['PUT'])
@jwt_required()
def update_task(task_id):
    current_user_id = int(get_jwt_identity())
    data = request.get_json()
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM tasks WHERE id = ? AND user_id = ?", (task_id, current_user_id))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"error": "Task not found or unauthorized"}), 404
    
    cursor.execute(
        "UPDATE tasks SET title = COALESCE(?, title), description = COALESCE(?, description), status = COALESCE(?, status) WHERE id = ?",
        (data.get('title'), data.get('description'), data.get('status'), task_id)
    )
    conn.commit()
    conn.close()
    return jsonify({"message": "Task updated successfully"}), 200

@app.route('/api/tasks/<int:task_id>', methods=['DELETE'])
@jwt_required()
def delete_task(task_id):
    current_user_id = int(get_jwt_identity())
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM tasks WHERE id = ? AND user_id = ?", (task_id, current_user_id))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"error": "Task not found or unauthorized"}), 404
    
    cursor.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Task deleted successfully"}), 200

@app.route('/')
def home():
    return jsonify({
        "message": "Welcome to VIVA Task Manager API",
        "endpoints": {
            "register": "POST /api/register",
            "login": "POST /api/login",
            "tasks": "GET/POST /api/tasks"
        }
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)