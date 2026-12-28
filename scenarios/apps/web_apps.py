"""Small but real applications for the false-positive corpus (no project code of ours runs
inside them besides this launcher). usage: python web_apps.py KIND PORT

  flask    Flask app (werkzeug dev server, threaded)
  fastapi  FastAPI app under uvicorn
  aiohttp  aiohttp web application
  poller   requests.Session polling a local HTTP server (client-side app)
"""
import sys

kind, port = sys.argv[1], int(sys.argv[2])

if kind == "flask":
    from flask import Flask, jsonify
    app = Flask(__name__)

    @app.route("/")
    def index():
        return jsonify(ok=True, items=[i * i for i in range(10)])

    app.run(host="127.0.0.1", port=port, threaded=True)

elif kind == "fastapi":
    import uvicorn
    from fastapi import FastAPI
    from pydantic import BaseModel
    app = FastAPI()

    class Item(BaseModel):
        name: str
        price: float

    @app.get("/")
    def index():
        return {"ok": True}

    @app.post("/items")
    def create(item: Item):
        return item

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")

elif kind == "aiohttp":
    from aiohttp import web

    async def index(request):
        return web.json_response({"ok": True})

    app = web.Application()
    app.router.add_get("/", index)
    web.run_app(app, host="127.0.0.1", port=port, print=None)

elif kind == "poller":
    import time
    import requests
    s = requests.Session()
    while True:
        try:
            s.get(f"http://127.0.0.1:{port}/", timeout=2)
        except requests.RequestException:
            pass
        time.sleep(2)
