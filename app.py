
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
from werkzeug.security import generate_password_hash, check_password_hash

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
    if conn.execute("SELECT count(*) FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='placas' AND column_name IN ('email','senha_cliente','versao_cliente')").fetchone()[0] != 3 or conn.execute("SELECT to_regclass('limite_cliente')").fetchone()[0] is None:
        conn.execute("SELECT pg_advisory_xact_lock(384716)")
        conn.execute("ALTER TABLE placas ADD COLUMN IF NOT EXISTS email TEXT")
        conn.execute("ALTER TABLE placas ADD COLUMN IF NOT EXISTS senha_cliente TEXT")
        conn.execute("ALTER TABLE placas ADD COLUMN IF NOT EXISTS versao_cliente TEXT")
        conn.execute("""CREATE TABLE IF NOT EXISTS limite_cliente (
            codigo TEXT PRIMARY KEY, inicio TIMESTAMPTZ NOT NULL, tentativas INTEGER NOT NULL
        )""")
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
    <p><a href="/cliente">Gerenciar minha plaquinha</a></p>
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
    <a href="/p/{{ codigo }}">Abrir plaquinha</a> | <a href="/admin/placas/{{ codigo }}/editar">Editar</a> | <a href="/admin/placas/{{ codigo }}/resetar">Resetar</a>
    </article>
    {% endfor %}
    {% endblock %}
    """, placas=placas, token=csrf())

@app.route("/admin/placas/<codigo>/editar", methods=["GET", "POST"])
def editar_placa(codigo):
    if not administrador():
        return login()
    erro = ""
    with banco() as conn:
        placa = conn.execute(
            "SELECT empresa, link FROM placas WHERE codigo=%s",
            (codigo,)
        ).fetchone()
        if not placa:
            abort(404)
        empresa, link = placa
        if request.method == "POST":
            verificar_csrf()
            empresa = request.form.get("empresa", "").strip()
            link = request.form.get("link", "").strip()
            if not empresa or len(empresa) > 150:
                erro = "Informe o nome da empresa (até 150 caracteres)."
            elif not link_valido(link):
                erro = "Informe um link oficial de avaliação do Google."
            else:
                conn.execute(
                    "UPDATE placas SET empresa=%s, link=%s WHERE codigo=%s",
                    (empresa, link, codigo)
                )
                return redirect("/admin", code=303)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Editar plaquinha</h2>
    <p>{{ codigo }}</p>
    {% if erro %}<p>{{ erro }}</p>{% endif %}
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <label>Nome da empresa</label>
    <input name="empresa" value="{{ empresa or '' }}" maxlength="150" required>
    <label>Link de avaliação do Google</label>
    <input name="link" type="url" value="{{ link or '' }}" required>
    <button>Salvar alterações</button>
    </form>
    <a href="/admin">Cancelar / Voltar</a>
    {% endblock %}
    """, codigo=codigo, empresa=empresa, link=link, erro=erro, token=csrf())


@app.route("/admin/placas/<codigo>/resetar", methods=["GET", "POST"])
def resetar_placa(codigo):
    if not administrador():
        return login()
    novo_codigo = None
    with banco() as conn:
        placa = conn.execute(
            "SELECT empresa FROM placas WHERE codigo=%s",
            (codigo,)
        ).fetchone()
        if not placa:
            abort(404)
        if request.method == "POST":
            verificar_csrf()
            if request.form.get("confirmar") != "sim":
                abort(400)
            novo_codigo = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
            conn.execute(
                "UPDATE placas SET empresa=NULL, link=NULL, email=NULL, senha_cliente=NULL, versao_cliente=NULL, ativacao=%s WHERE codigo=%s",
                (hash_codigo(novo_codigo), codigo)
            )
            conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", (codigo,))
            if conn.execute("SELECT to_regclass('limite_ativacao')").fetchone()[0] is not None:
                conn.execute("DELETE FROM limite_ativacao WHERE codigo=%s", (codigo,))
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Resetar plaquinha</h2>
    <p>{{ codigo }}</p>
    {% if novo_codigo %}
    <p>Plaquinha liberada para nova ativação. O QR Code e o NFC permanecem iguais.</p>
    <p>Novo código de ativação (guarde agora):</p>
    <input readonly value="{{ novo_codigo }}" onclick="this.select()">
    <p>O código anterior não funciona mais. Este novo código só é mostrado nesta tela.</p>
    <a href="/admin">Voltar ao painel</a>
    {% else %}
    <p>Empresa atual: {{ empresa or "Disponível para ativação" }}</p>
    <p>Esta ação apaga os dados da empresa e invalida o código de ativação anterior. O endereço da plaquinha será preservado.</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <input type="hidden" name="confirmar" value="sim">
    <button style="background:#b91c1c">Confirmar reset e gerar novo código</button>
    </form>
    <a href="/admin">Cancelar / Voltar</a>
    {% endif %}
    {% endblock %}
    """, codigo=codigo, empresa=placa[0], novo_codigo=novo_codigo, token=csrf())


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

            elif not email_valido(request.form.get("email", "").strip()):
                erro = "Informe um e-mail válido."

            elif not senha_valida(request.form.get("senha", "")):
                erro = "A senha deve ter entre 10 e 128 caracteres."

            else:
                resultado = conn.execute(
                    """UPDATE placas SET empresa=%s, link=%s, email=%s, senha_cliente=%s, versao_cliente=%s
                    WHERE codigo=%s AND link IS NULL AND ativacao=%s AND senha_cliente IS NULL""",
                    (empresa, link, request.form["email"].strip(), generate_password_hash(request.form["senha"]), secrets.token_hex(24), codigo, placa[0])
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
    <input name="email" type="email" maxlength="254" placeholder="Seu e-mail" required>
    <input name="senha" type="password" minlength="10" maxlength="128" autocomplete="new-password" placeholder="Crie uma senha (mínimo 10 caracteres)" required>
    <button>Ativar minha plaquinha</button>
    <p><a href="/cliente">Gerenciar minha plaquinha</a></p>
    </form>
    {% endblock %}
    """, erro=erro, token=csrf())

def email_valido(email):
    return len(email) <= 254 and bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email))

def senha_valida(senha):
    return 10 <= len(senha) <= 128

def limitar_cliente(conn, codigo):
    return conn.execute("""
        INSERT INTO limite_cliente (codigo, inicio, tentativas)
        VALUES (%s, now(), 1)
        ON CONFLICT (codigo) DO UPDATE SET
            tentativas=CASE WHEN limite_cliente.inicio <= now()-interval '15 minutes'
                THEN 1 ELSE limite_cliente.tentativas+1 END,
            inicio=CASE WHEN limite_cliente.inicio <= now()-interval '15 minutes'
                THEN now() ELSE limite_cliente.inicio END
        WHERE limite_cliente.inicio <= now()-interval '15 minutes'
            OR limite_cliente.tentativas < 10
        RETURNING tentativas
    """, (codigo,)).fetchone() is not None

def abrir_sessao_cliente(codigo, versao):
    session.clear()
    session["cliente_codigo"] = codigo
    session["cliente_versao"] = versao

@app.route("/cliente", methods=["GET", "POST"])
def cliente():
    if not app.secret_key:
        abort(503)
    erro = ""
    if request.method == "POST":
        verificar_csrf()
        codigo = request.form.get("codigo", "").strip().lower()
        senha = request.form.get("senha", "")
        erro = "Identificador ou senha incorretos."
        if re.fullmatch(r"[0-9a-f]{16}", codigo) and len(senha) <= 128:
            with banco() as conn:
                placa = conn.execute("SELECT senha_cliente, versao_cliente FROM placas WHERE codigo=%s AND link IS NOT NULL FOR UPDATE", (codigo,)).fetchone()
                if placa:
                    if not limitar_cliente(conn, codigo):
                        return "Limite de tentativas. Tente novamente em 15 minutos.", 429
                    if placa[0] and check_password_hash(placa[0], senha):
                        conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", (codigo,))
                        abrir_sessao_cliente(codigo, placa[1])
                        return redirect("/cliente/painel", code=303)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Gerenciar minha plaquinha</h2>
    {% if erro %}<p>{{ erro }}</p>{% endif %}
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <input name="codigo" placeholder="Identificador da plaquinha" maxlength="16" required>
    <input type="password" name="senha" autocomplete="current-password" maxlength="128" placeholder="Senha" required>
    <button>Entrar</button>
    </form>
    <p>O identificador é o código de 16 caracteres no final do endereço NFC ou QR Code.</p>
    <p><a href="/cliente/cadastrar">Já ativei minha plaquinha, mas ainda não tenho senha</a></p>
    <p>Esqueceu a senha? Entre em contato com o administrador.</p>
    <a href="/">Voltar</a>
    {% endblock %}
    """, erro=erro, token=csrf())

@app.route("/cliente/cadastrar", methods=["GET", "POST"])
def cadastrar_cliente():
    if not app.secret_key:
        abort(503)
    erro = ""
    if request.method == "POST":
        verificar_csrf()
        codigo = request.form.get("codigo", "").strip().lower()
        ativacao = request.form.get("ativacao", "").strip().upper()
        email = request.form.get("email", "").strip()
        senha = request.form.get("senha", "")
        erro = "Não foi possível cadastrar. Confira os códigos ou procure o administrador."
        if re.fullmatch(r"[0-9a-f]{16}", codigo) and len(ativacao) == 8 and email_valido(email) and senha_valida(senha):
            with banco() as conn:
                placa = conn.execute("SELECT ativacao, senha_cliente FROM placas WHERE codigo=%s AND link IS NOT NULL FOR UPDATE", (codigo,)).fetchone()
                if placa:
                    if not limitar_cliente(conn, codigo):
                        return "Limite de tentativas. Tente novamente em 15 minutos.", 429
                    if not placa[1] and hmac.compare_digest(hash_codigo(ativacao), placa[0]):
                        versao = secrets.token_hex(24)
                        conn.execute("UPDATE placas SET email=%s, senha_cliente=%s, versao_cliente=%s WHERE codigo=%s", (email, generate_password_hash(senha), versao, codigo))
                        conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", (codigo,))
                        abrir_sessao_cliente(codigo, versao)
                        return redirect("/cliente/painel", code=303)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Cadastrar acesso de plaquinha já ativada</h2>
    {% if erro %}<p>{{ erro }}</p>{% endif %}
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <input name="codigo" maxlength="16" placeholder="Identificador da plaquinha" required>
    <input name="ativacao" maxlength="8" placeholder="Código de ativação original" required>
    <input type="email" name="email" maxlength="254" placeholder="Seu e-mail" required>
    <input type="password" name="senha" minlength="10" maxlength="128" autocomplete="new-password" placeholder="Crie uma senha" required>
    <button>Cadastrar acesso</button>
    </form>
    <a href="/cliente">Voltar</a>
    {% endblock %}
    """, erro=erro, token=csrf())

@app.route("/cliente/painel", methods=["GET", "POST"])
def painel_cliente():
    codigo = session.get("cliente_codigo")
    versao = session.get("cliente_versao")
    if not codigo or not versao:
        return redirect("/cliente")
    erro = ""
    with banco() as conn:
        placa = conn.execute("SELECT empresa, link, email, senha_cliente FROM placas WHERE codigo=%s AND versao_cliente=%s AND link IS NOT NULL FOR UPDATE", (codigo, versao)).fetchone()
        if not placa or not placa[3]:
            session.clear()
            return redirect("/cliente")
        empresa, link, email, senha_hash = placa
        if request.method == "POST":
            verificar_csrf()
            empresa = request.form.get("empresa", "").strip()
            link = request.form.get("link", "").strip()
            nova = request.form.get("nova_senha", "")
            atual = request.form.get("senha_atual", "")
            if not empresa or len(empresa)>150 or not link_valido(link):
                erro = "Confira o nome da empresa e o link oficial de avaliação."
            elif nova and (not senha_valida(nova) or len(atual)>128):
                erro = "A nova senha deve ter entre 10 e 128 caracteres."
            elif nova and not limitar_cliente(conn, codigo):
                return "Limite de tentativas. Tente novamente em 15 minutos.", 429
            elif nova and not check_password_hash(senha_hash, atual):
                erro = "Senha atual incorreta."
            else:
                if nova:
                    versao = secrets.token_hex(24)
                    conn.execute("UPDATE placas SET empresa=%s, link=%s, senha_cliente=%s, versao_cliente=%s WHERE codigo=%s", (empresa, link, generate_password_hash(nova), versao, codigo))
                    abrir_sessao_cliente(codigo, versao)
                    conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", (codigo,))
                else:
                    conn.execute("UPDATE placas SET empresa=%s, link=%s WHERE codigo=%s", (empresa, link, codigo))
                return redirect("/cliente/painel?salvo=1", code=303)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Minha plaquinha</h2>
    <p>Identificador: {{ codigo }}</p>
    <p>E-mail cadastrado: {{ email }} (ainda não verificado)</p>
    {% if erro %}<p>{{ erro }}</p>{% elif salvo %}<p>Alterações salvas!</p>{% endif %}
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <label>Nome da empresa</label>
    <input name="empresa" value="{{ empresa }}" maxlength="150" required>
    <label>Link de avaliação do Google</label>
    <input type="url" name="link" value="{{ link }}" required>
    <h3>Alterar senha (opcional)</h3>
    <input type="password" name="senha_atual" autocomplete="current-password" maxlength="128" placeholder="Senha atual">
    <input type="password" name="nova_senha" autocomplete="new-password" minlength="10" maxlength="128" placeholder="Nova senha">
    <button>Salvar alterações</button>
    </form>
    <form action="/cliente/sair" method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <button>Sair</button>
    </form>
    {% endblock %}
    """, codigo=codigo, empresa=empresa, link=link, email=email, erro=erro, salvo=request.args.get("salvo")=="1", token=csrf())

@app.post("/cliente/sair")
def sair_cliente():
    verificar_csrf()
    session.clear()
    return redirect("/cliente", code=303)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
