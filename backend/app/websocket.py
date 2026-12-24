import asyncio

from fastapi import WebSocket

from backend.app.observability import WS_CONNECTIONS


class WebSocketManager:
     def __init__(self):
          self.connections: dict[WebSocket, str] = {}
          self.lock = asyncio.Lock()
     async def connect(self, websocket: WebSocket, user_email: str) -> None:
          await websocket.accept()
          async with self.lock:
               self.connections[websocket] = user_email
               WS_CONNECTIONS.set(len(self.connections))
     async def disconnect(self, websocket: WebSocket) -> None:
          async with self.lock:
               self.connections.pop(websocket, None)
               WS_CONNECTIONS.set(len(self.connections))
     async def broadcast(self, message: dict) -> None:
          dead = []
          for ws in list(self.connections):
               try:
                    await asyncio.wait_for(ws.send_json(message), timeout=0.5)
               except Exception:
                    dead.append(ws)
          for ws in dead:
               await self.disconnect(ws)
manager = WebSocketManager()
