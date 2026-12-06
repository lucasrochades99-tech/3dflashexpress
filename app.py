
import os
import io
import csv
import secrets
import hashlib
import zipfile
import re
import hmac
import psycopg
import qrcode

from urllib.parse import urlsplit, parse_qs
from flask import (
    Flask, request, redirect, abort, session,
    send_file, render_template_string
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

def banco():
    conn = psycopg.connect(os.environ["DATABASE_URL"])
    conn.execute("""
        CREATE TABLE IF NOT EXISTS placas (
            codigo TEXT PRIMARY KEY,
            ativacao TEXT NOT NULL,
            empresa TEXT,
            link TEXT
        )
    """)
    return conn

def hash_codigo(valor):
    return hashlib.sha256(valor.encode()).hexdigest()

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    return session["csrf"]

def verificar_csrf():
    if not hmac.compare_digest(
        csrf(), request.form.get("csrf", "")
    ):
        abort(403)

def administrador():
    senha = os.environ.get("ADMIN_PASSWORD")
    auth = request.authorization
    if not senha or not app.secret_key:
        abort(503)
    if not auth or not hmac.compare_digest(
        auth.password or "", senha
    ) or auth.username != "admin":
        return False
    return True

def login():
    return (
        "Acesso administrativo",
        401,
        {"WWW-Authenticate": 'Basic realm="Connect"'}
    )

def link_valido(link):
    try:
        u = urlsplit(link)
        if u.scheme != "https":
            return False
        if u.netloc == "g.page":
            return bool(re.fullmatch(
                r"/r/[A-Za-z0-9_-]+/review/?", u.path
            ))
        if u.netloc == "search.google.com":
            return (
                u.path == "/local/writereview"
                and bool(parse_qs(u.query).get("placeid"))
            )
        return False
    except ValueError:
        return False

@app.after_request
def proteger_resposta(resposta):
    resposta.headers["Cache-Control"] = "no-store"
    resposta.headers["X-Content-Type-Options"] = "nosniff"
    resposta.headers["Referrer-Policy"] = "no-referrer"
    return resposta

BASE = """
<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<meta name="viewport"
content="width=device-width, initial-scale=1">
<title>3D Flash Express Connect</title>
<style>
body {
    background:#08111f;
    color:white;
    font-family:Arial,sans-serif;
    margin:0;
    padding:24px;
}
main {
    max-width:750px;
    margin:auto;
    background:#132238;
    padding:25px;
    border-radius:16px;
}
h1 {color:#38bdf8;}
input,button {
    box-sizing:border-box;
    width:100%;
    padding:14px;
    margin:8px 0;
    border-radius:8px;
    border:0;
}
button {
    background:#0284c7;
    color:white;
    font-weight:bold;
    cursor:pointer;
}
a {color:#7dd3fc;}
article {
    padding:12px;
    border-bottom:1px solid #334155;
}
</style>
</head>
<body>
<main>
<h1>3D FLASH EXPRESS</h1>
<p>CONNECT | NFC + QR CODE</p>
{% block conteudo %}{% endblock %}
</main>
</body>
</html>
"""

from jinja2 import DictLoader
app.jinja_loader = DictLoader({"base": BASE})

@app.route("/")
def inicio():
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Bem-vindo ao Connect</h2>
    <p>Plataforma de plaquinhas inteligentes.</p>
    <a href="/admin">Painel administrativo</a>
    {% endblock %}
    """)

@app.route("/admin")
def painel():
    if not administrador():
        return login()

    with banco() as conn:
        placas = conn.execute(
            "SELECT codigo, empresa FROM placas ORDER BY codigo"
        ).fetchall()

    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Painel administrativo</h2>
    <p>Total de plaquinhas: {{ placas|length }}</p>

    <form method="post" action="/gerar">
    <input type="hidden" name="csrf" value="{{ token }}">
    <label>Quantidade de plaquinhas</label>
    <input type="number" name="quantidade"
           min="1" max="100" value="20" required>
    <button>Gerar lote de QR Codes</button>
    </form>

    <h2>Minhas plaquinhas</h2>
    {% for codigo, empresa in placas %}
    <article>
    {{ codigo }} — {{ empresa or "Disponível para ativação" }}
    <br>
    <a href="/p/{{ codigo }}">Abrir plaquinha</a>
    </article>
    {% endfor %}
    {% endblock %}
    """, placas=placas, token=csrf())

@app.post("/gerar")
def gerar():
    if not administrador():
        return login()

    verificar_csrf()

    try:
        quantidade = int(request.form["quantidade"])
    except (ValueError, KeyError):
        abort(400)

    if not 1 <= quantidade <= 100:
        abort(400)

    base = os.environ["BASE_URL"].rstrip("/")
    pacote = io.BytesIO()
    tabela = io.StringIO()
    escritor = csv.writer(tabela, delimiter=";")
    escritor.writerow(["Plaquinha", "Link NFC", "Codigo de ativacao"])

    with banco() as conn:
        with zipfile.ZipFile(pacote, "w") as arquivo:
            for _ in range(quantidade):
                codigo = secrets.token_hex(8)
                ativacao = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
                link = f"{base}/p/{codigo}"

                conn.execute(
                    "INSERT INTO placas (codigo, ativacao) VALUES (%s, %s)",
                    (codigo, hash_codigo(ativacao))
                )

                qr = qrcode.QRCode(
                    error_correction=qrcode.constants.ERROR_CORRECT_M,
                    box_size=12,
                    border=4
                )
                qr.add_data(link)
                qr.make(fit=True)

                imagem = io.BytesIO()
                qr.make_image(
                    fill_color="black",
                    back_color="white"
                ).save(imagem, format="PNG")

                arquivo.writestr(
                    f"{codigo}.png", imagem.getvalue()
                )

                escritor.writerow([codigo, link, ativacao])

            arquivo.writestr(
                "plaquinhas.csv",
                tabela.getvalue().encode("utf-8-sig")
            )

    pacote.seek(0)
    return send_file(
        pacote,
        mimetype="application/zip",
        as_attachment=True,
        download_name="plaquinhas-connect.zip"
    )

@app.route("/p/<codigo>", methods=["GET", "POST"])
def plaquinha(codigo):
    if not app.secret_key:
        abort(503)

    erro = ""

    with banco() as conn:
        placa = conn.execute(
            "SELECT ativacao, empresa, link FROM placas WHERE codigo=%s",
            (codigo,)
        ).fetchone()

        if not placa:
            abort(404)

        if placa[2]:
            return redirect(placa[2], code=302)

        if request.method == "POST":
            verificar_csrf()
            if conn.execute("SELECT to_regclass('limite_ativacao')").fetchone()[0] is None:
                conn.execute("SELECT pg_advisory_xact_lock(384715)")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS limite_ativacao (
                        codigo TEXT PRIMARY KEY,
                        inicio TIMESTAMPTZ NOT NULL,
                        tentativas INTEGER NOT NULL
                    )
                """)

            tentativa = conn.execute("""
                INSERT INTO limite_ativacao (codigo, inicio, tentativas)
                VALUES (%s, now(), 1)
                ON CONFLICT (codigo) DO UPDATE SET
                    tentativas = CASE
                        WHEN limite_ativacao.inicio <= now() - interval '15 minutes'
                        THEN 1 ELSE limite_ativacao.tentativas + 1 END,
                    inicio = CASE
                        WHEN limite_ativacao.inicio <= now() - interval '15 minutes'
                        THEN now() ELSE limite_ativacao.inicio END
                WHERE limite_ativacao.inicio <= now() - interval '15 minutes'
                    OR limite_ativacao.tentativas < 10
                RETURNING tentativas
            """, (codigo,)).fetchone()

            if tentativa is None:
                return "Limite de tentativas. Tente novamente em 15 minutos.", 429

            ativacao = request.form.get("ativacao", "")
            empresa = request.form.get("empresa", "").strip()
            link = request.form.get("link", "").strip()

            if not hmac.compare_digest(
                hash_codigo(ativacao), placa[0]
            ):
                erro = "Código de ativação incorreto."

            elif not empresa or len(empresa) > 150:
                erro = "Informe o nome da empresa."

            elif not link_valido(link):
                erro = "Informe um link oficial de avaliação do Google."

            else:
                resultado = conn.execute(
                    """UPDATE placas SET empresa=%s, link=%s
                    WHERE codigo=%s AND link IS NULL""",
                    (empresa, link, codigo)
                )
                if resultado.rowcount == 1:
                    return redirect(link, code=302)

                erro = "Esta plaquinha já foi ativada."

    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Ative sua plaquinha</h2>
    <p>Configure sua empresa para receber avaliações.</p>

    {% if erro %}<p>{{ erro }}</p>{% endif %}

    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <input name="empresa" placeholder="Nome da empresa" required>
    <input name="ativacao" placeholder="Código de ativação" required>
    <input name="link" type="url"
           placeholder="Link de avaliação do Google" required>
    <button>Ativar minha plaquinha</button>
    </form>
    {% endblock %}
    """, erro=erro, token=csrf())

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
