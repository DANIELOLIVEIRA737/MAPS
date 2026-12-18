"""Servidor local do Mapa de ciberataques (para o ecrã do escritório ou para testar).

Repete a recolha do collector.py de 10 em 10 minutos e serve a página em http://127.0.0.1:8787
Só usa a biblioteca padrão do Python.

    python server.py                 só este computador
    python server.py --lan           também outros computadores/TVs da rede do escritório
"""
import argparse, os, threading, time
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler

import collector

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
EVERY_MIN = 10

def loop():
    while True:
        t0 = time.time()
        try:
            print(time.strftime("%H:%M"), "recolha:", "%d ameaças, %d notícias, %d alertas de Portugal" % collector.run_once(DATA))
        except Exception as e:
            print("recolha falhou:", e)
        time.sleep(max(60, EVERY_MIN * 60 - (time.time() - t0)))

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=HERE, **k)

    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self):
        path = self.path.split("?")[0].split("#")[0]
        if path in ("/", "/index.html"):
            self.path = "/index.html"
            return super().do_GET()
        if path in ("/data/events.json", "/data/news.json", "/data/alerts.json"):
            self.path = path
            return super().do_GET()
        self.send_error(404)  # não serve mais nada desta pasta

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--lan", action="store_true", help="aceitar ligações de outros aparelhos da rede")
    a = ap.parse_args()
    threading.Thread(target=loop, daemon=True).start()
    host = "0.0.0.0" if a.lan else "127.0.0.1"
    print(f"Mapa de ciberataques em http://127.0.0.1:{a.port}   (ecrã: http://127.0.0.1:{a.port}/#tv)   Ctrl+C para parar")
    if not os.path.exists(os.path.join(DATA, "events.json")):
        print("Primeira recolha em curso (1 a 3 minutos)…")
    ThreadingHTTPServer((host, a.port), Handler).serve_forever()
