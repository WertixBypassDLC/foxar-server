import asyncio
import json
import os
import bcrypt
import uvicorn
import secrets
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from pymongo import MongoClient

app = FastAPI()

# Подключение к MongoDB
MONGO_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
client = MongoClient(MONGO_URI)
db = client["foxar_db"]
users_collection = db["users"]

class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            
    # Функция для рассылки сообщений чата всем игрокам
    async def broadcast_chat(self, sender_nick: str, message: str):
        payload = json.dumps({
            "status": "chat",
            "sender": sender_nick,
            "message": message
        })
        for connection in self.active_connections:
            try:
                await connection.send_text(payload)
            except:
                pass

manager = ConnectionManager()

@app.websocket("/")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            try:
                request = json.loads(data)
                req_type = request.get("type")
                
                username = request.get("username", "").strip()
                password = request.get("password", "")
                hwid = request.get("hwid", "")

                if req_type == "register":
                    if len(username) < 3 or len(password) < 4:
                        await websocket.send_json({"status": "error", "message": "Слишком короткий логин или пароль"})
                        continue
                        
                    if users_collection.find_one({"username": username}):
                        await websocket.send_json({"status": "error", "message": "Этот логин уже занят!"})
                        continue

                    # Хэшируем пароль (максимальная защита)
                    hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
                    
                    users_collection.insert_one({
                        "username": username,
                        "password_hash": hashed_pw.decode('utf-8'),
                        "hwid": hwid,
                        "irc_nick": f"irc_{username}",
                        "banned": False
                    })
                    await websocket.send_json({"status": "success", "message": "Регистрация успешна!"})

                elif req_type == "login":
                    user = users_collection.find_one({"username": username})
                    if not user:
                        await websocket.send_json({"status": "error", "message": "Пользователь не найден"})
                        continue
                        
                    if user.get("banned"):
                        await websocket.send_json({"status": "error", "message": "Аккаунт заблокирован!"})
                        continue

                    if not bcrypt.checkpw(password.encode('utf-8'), user["password_hash"].encode('utf-8')):
                        await websocket.send_json({"status": "error", "message": "Неверный пароль"})
                        continue

                    if user["hwid"] != hwid:
                        await websocket.send_json({"status": "error", "message": "Ошибка HWID! Попытка зайти с другого ПК."})
                        continue

                    # Генерируем простой токен сессии
                    session_token = secrets.token_hex(16)
                    
                    await websocket.send_json({
                        "status": "success",
                        "message": "Успешный вход!",
                        "irc_nick": user["irc_nick"],
                        "token": session_token
                    })

                elif req_type == "chat":
                    # Получаем сообщение от игрока и отправляем всем
                    chat_msg = request.get("message", "")
                    sender_nick = request.get("irc_nick", "Аноним")
                    if chat_msg:
                        await manager.broadcast_chat(sender_nick, chat_msg)

            except json.JSONDecodeError:
                await websocket.send_json({"status": "error", "message": "Неверный формат данных"})
                
    except WebSocketDisconnect:
        manager.disconnect(websocket)

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=7860)