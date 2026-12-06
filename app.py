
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
import json
import urllib.request
from urllib.parse import quote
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
    if conn.execute("SELECT to_regclass('contas_cliente')").fetchone()[0] is None or not conn.execute("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='placas' AND column_name='conta_email')").fetchone()[0]:
        conn.execute("SELECT pg_advisory_xact_lock(384717)")
        conn.execute("""CREATE TABLE IF NOT EXISTS contas_cliente (
            email TEXT PRIMARY KEY, senha TEXT NOT NULL, versao TEXT NOT NULL,
            verificado BOOLEAN NOT NULL DEFAULT FALSE,
            token_hash TEXT, token_tipo TEXT, token_expira TIMESTAMPTZ
        )""")
        conn.execute("ALTER TABLE placas ADD COLUMN IF NOT EXISTS conta_email TEXT REFERENCES contas_cliente(email)")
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
    <p>Entre na área do cliente para ativar e gerenciar suas plaquinhas.</p>
    <p><a href="/cliente" style="display:inline-block;background:#0284c7;color:white;padding:14px 22px;border-radius:8px;font-weight:bold;text-decoration:none">Acessar área do cliente</a></p>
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
    <p><a href="/gestao">Acessar gestão de impressão 3D</a></p>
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
                "UPDATE placas SET empresa=NULL, link=NULL, email=NULL, senha_cliente=NULL, versao_cliente=NULL, conta_email=NULL, ativacao=%s WHERE codigo=%s",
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

@app.route("/p/<codigo>", methods=["GET"])
def plaquinha(codigo):
    if not app.secret_key:
        abort(503)
    with banco() as conn:
        placa = conn.execute("SELECT link FROM placas WHERE codigo=%s", (codigo,)).fetchone()
    if not placa:
        abort(404)
    if placa[0]:
        return redirect(placa[0], code=302)
    return redirect("/cliente/vincular?placa=" + quote(codigo), code=302)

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

def abrir_sessao_cliente(email, versao):
    session.clear()
    session["conta_email"] = email
    session["conta_versao"] = versao

def conta_atual(conn, bloquear=False):
    email = session.get("conta_email")
    versao = session.get("conta_versao")
    if not email or not versao:
        return None
    sql = "SELECT email, senha, versao, verificado FROM contas_cliente WHERE email=%s AND versao=%s"
    return conn.execute(sql + (" FOR UPDATE" if bloquear else ""), (email, versao)).fetchone()

def email_form():
    return request.form.get("email", "").strip().lower()

def pagina_cliente(titulo, corpo, erro="", **dados):
    return render_template_string("""
    {% extends "base" %}{% block conteudo %}
    <h2>{{ titulo }}</h2>
    {% if erro %}<p>{{ erro }}</p>{% endif %}
    """ + corpo + """{% endblock %}""", titulo=titulo, erro=erro, token=csrf(), **dados)

def enviar_email(email, assunto, mensagem):
    chave = os.environ.get("RESEND_API_KEY")
    remetente = os.environ.get("EMAIL_FROM")
    if not chave or not remetente:
        return False
    try:
        dados = json.dumps({"from": remetente, "to": [email], "subject": assunto, "text": mensagem}).encode()
        req = urllib.request.Request("https://api.resend.com/emails", data=dados,
            headers={"Authorization": "Bearer " + chave, "Content-Type": "application/json", "User-Agent": "3DFlashExpress/1.0"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resposta:
            return 200 <= resposta.status < 300
    except Exception:
        app.logger.warning("Falha no envio de email transacional")
        return False

def emitir_token(conn, email, tipo):
    base = os.environ.get("BASE_URL", "").rstrip("/")
    if not base.startswith("https://") or not os.environ.get("RESEND_API_KEY") or not os.environ.get("EMAIL_FROM"):
        return False
    token = secrets.token_urlsafe(32)
    conn.execute("""UPDATE contas_cliente SET token_hash=%s, token_tipo=%s,
        token_expira=now()+interval '30 minutes' WHERE email=%s""", (hash_codigo(token), tipo, email))
    caminho = "/cliente/redefinir" if tipo == "reset" else "/cliente/verificar"
    url = base + caminho + "?token=" + quote(token)
    assunto = "Redefinição de senha" if tipo == "reset" else "Confirme seu e-mail"
    if enviar_email(email, assunto + " - 3D Flash Express", "Acesse este link em até 30 minutos: " + url):
        return True
    conn.execute("UPDATE contas_cliente SET token_hash=NULL, token_tipo=NULL, token_expira=NULL WHERE email=%s", (email,))
    return False

@app.route("/cliente", methods=["GET", "POST"])
def cliente():
    if not app.secret_key:
        abort(503)
    erro = ""
    destino = request.args.get("placa", "")
    if not re.fullmatch(r"[0-9a-f]{16}", destino):
        destino = ""
    if request.method == "POST":
        verificar_csrf()
        email = email_form()
        senha = request.form.get("senha", "")
        erro = "E-mail ou senha incorretos."
        if email_valido(email) and len(senha) <= 128:
            with banco() as conn:
                if not limitar_cliente(conn, "login:" + email):
                    return "Limite de tentativas. Tente novamente em 15 minutos.", 429
                conta = conn.execute("SELECT senha, versao FROM contas_cliente WHERE email=%s FOR UPDATE", (email,)).fetchone()
                if conta is None:
                    # Migração somente após comprovar senha antiga; nunca agrupar por e-mail sozinho.
                    antigas = conn.execute("SELECT codigo, senha_cliente FROM placas WHERE lower(trim(email))=%s AND senha_cliente IS NOT NULL AND conta_email IS NULL AND link IS NOT NULL ORDER BY codigo LIMIT 25", (email,)).fetchall()
                    correspondentes = [codigo for codigo, senha_hash in antigas if check_password_hash(senha_hash, senha)]
                    if correspondentes:
                        versao = secrets.token_hex(24)
                        criada = conn.execute("INSERT INTO contas_cliente(email,senha,versao) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING RETURNING email", (email, generate_password_hash(senha), versao)).fetchone()
                        if criada:
                            for codigo in correspondentes:
                                antiga_hash = next(h for c,h in antigas if c==codigo)
                                conn.execute("UPDATE placas SET conta_email=%s, senha_cliente=NULL, versao_cliente=NULL WHERE codigo=%s AND conta_email IS NULL AND senha_cliente=%s", (email, codigo, antiga_hash))
                            conta = (generate_password_hash(senha), versao)
                if conta and check_password_hash(conta[0], senha):
                    conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", ("login:" + email,))
                    abrir_sessao_cliente(email, conta[1])
                    return redirect("/cliente/vincular?placa="+destino if destino else "/cliente/painel", code=303)
    return pagina_cliente("Acesso do cliente", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input name="email" type="email" maxlength="254" placeholder="Seu e-mail" autocomplete="username" required>
    <input name="senha" type="password" maxlength="128" placeholder="Senha" autocomplete="current-password" required>
    <button>Entrar</button></form>
    <p><a href="/cliente/cadastrar{% if destino %}?placa={{ destino }}{% endif %}">Criar conta</a></p>
    <p><a href="/cliente/esqueci">Esqueci minha senha</a></p>
    <a href="/">Voltar</a>
    """, erro, destino=destino)

@app.route("/cliente/cadastrar", methods=["GET", "POST"])
def cadastrar_cliente():
    if not app.secret_key:
        abort(503)
    erro = ""
    destino = request.args.get("placa", "")
    if not re.fullmatch(r"[0-9a-f]{16}", destino):
        destino = ""
    if request.method == "POST":
        verificar_csrf()
        email, senha = email_form(), request.form.get("senha", "")
        if email_valido(email) and senha_valida(senha):
            with banco() as conn:
                if not limitar_cliente(conn, "cadastro:" + email):
                    return "Limite de tentativas.", 429
                antiga = conn.execute("SELECT 1 FROM placas WHERE lower(trim(email))=%s AND senha_cliente IS NOT NULL AND conta_email IS NULL LIMIT 1", (email,)).fetchone()
                versao = secrets.token_hex(24)
                criada = None if antiga else conn.execute("INSERT INTO contas_cliente(email,senha,versao) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING RETURNING email", (email, generate_password_hash(senha), versao)).fetchone()
                if criada:
                    abrir_sessao_cliente(email, versao)
                    return redirect("/cliente/vincular?placa="+destino if destino else "/cliente/painel", code=303)
            erro = "Não foi possível criar a conta. Se já tem cadastro, entre com sua senha."
        else:
            erro = "Informe e-mail válido e senha de 10 a 128 caracteres."
    return pagina_cliente("Criar conta", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input type="email" name="email" maxlength="254" placeholder="E-mail" required>
    <input type="password" name="senha" minlength="10" maxlength="128" autocomplete="new-password" placeholder="Crie uma senha" required>
    <button>Criar conta</button></form>
    <a href="/cliente">Já tenho conta</a>
    """, erro)

@app.route("/cliente/vincular", methods=["GET", "POST"])
def vincular_cliente():
    erro = ""
    pedir_senha_antiga = False
    ativacao = empresa = link = ""
    destino = request.args.get("placa", "")
    if not re.fullmatch(r"[0-9a-f]{16}", destino):
        destino = ""
    with banco() as conn:
        conta = conta_atual(conn, bloquear=request.method=="POST")
        if not conta:
            return redirect("/cliente?placa="+destino)
        if request.method == "POST":
            verificar_csrf()
            ativacao = request.form.get("ativacao", "").strip().upper()
            empresa = request.form.get("empresa", "").strip()
            link = request.form.get("link", "").strip()
            if not limitar_cliente(conn, "vincular:"+conta[0]):
                return "Limite de tentativas. Tente novamente em 15 minutos.", 429
            if re.fullmatch(r"[A-Z2-9]{8}", ativacao):
                # Código de ativação é secreto; só vincular se houver correspondência única.
                placas = conn.execute("SELECT codigo, empresa, link, senha_cliente, email FROM placas WHERE ativacao=%s AND conta_email IS NULL ORDER BY codigo FOR UPDATE", (hash_codigo(ativacao),)).fetchall()
                if len(placas)==1 and (not destino or placas[0][0]==destino):
                    codigo, empresa_antiga, link_antigo, senha_antiga, email_antigo = placas[0]
                    senha_legado = request.form.get("senha_antiga", "")
                    legado_ok = not senha_antiga or (len(senha_legado)<=128 and check_password_hash(senha_antiga, senha_legado))
                    if not legado_ok:
                        pedir_senha_antiga = True
                        erro = "Informe também a senha antiga desta plaquinha."
                    elif link_antigo or (empresa and len(empresa)<=150 and link_valido(link)):
                        conn.execute("UPDATE placas SET conta_email=%s, email=%s, empresa=%s, link=%s, senha_cliente=NULL, versao_cliente=NULL WHERE codigo=%s", (conta[0], conta[0], empresa_antiga if link_antigo else empresa, link_antigo or link, codigo))
                        conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", ("vincular:"+conta[0],))
                        return redirect("/cliente/painel", code=303)
                    else:
                        erro = "Informe nome da empresa e link oficial de avaliação do Google."
            if not erro:
                erro = "Código inválido, já utilizado ou não disponível."
    return pagina_cliente("Adicionar plaquinha", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input name="ativacao" maxlength="8" placeholder="Código de ativação (8 caracteres)" value="{{ ativacao }}" required>
    <p>Para plaquinhas novas, informe os dados abaixo. Se já estiver ativada, os dados existentes serão mantidos.</p>
    <input name="empresa" maxlength="150" placeholder="Nome da empresa" value="{{ empresa }}">
    <input name="link" type="url" placeholder="Link de avaliação do Google" value="{{ link }}">
    {% if pedir_senha_antiga %}
    <label>Esta plaquinha possui uma senha cadastrada na versão anterior.</label>
    <input name="senha_antiga" type="password" maxlength="128" autocomplete="current-password" placeholder="Senha antiga da plaquinha" required>
    {% endif %}
    <button>Vincular plaquinha</button></form><a href="/cliente/painel">Voltar</a>
    """, erro, pedir_senha_antiga=pedir_senha_antiga, ativacao=ativacao, empresa=empresa, link=link)

@app.route("/cliente/painel", methods=["GET", "POST"])
def painel_cliente():
    erro = ""
    with banco() as conn:
        conta = conta_atual(conn, bloquear=request.method=="POST")
        if not conta:
            session.clear()
            return redirect("/cliente")
        email = conta[0]
        if request.method == "POST":
            verificar_csrf()
            acao = request.form.get("acao")
            if acao == "senha":
                atual, nova = request.form.get("senha_atual",""), request.form.get("nova_senha","")
                if not limitar_cliente(conn, "login:"+email):
                    return "Limite de tentativas.", 429
                if len(atual)<=128 and senha_valida(nova) and check_password_hash(conta[1], atual):
                    versao = secrets.token_hex(24)
                    conn.execute("UPDATE contas_cliente SET senha=%s, versao=%s, token_hash=NULL, token_tipo=NULL, token_expira=NULL WHERE email=%s", (generate_password_hash(nova), versao, email))
                    abrir_sessao_cliente(email, versao)
                    return redirect("/cliente/painel?salvo=1", code=303)
                erro = "Confira a senha atual e a nova senha."
            elif acao == "verificar":
                if not limitar_cliente(conn, "email:"+email):
                    return "Limite de tentativas.", 429
                erro = "Confira sua caixa de entrada." if emitir_token(conn,email,"verify") else "Envio de e-mail indisponível no momento."
            elif acao == "editar":
                codigo = request.form.get("codigo","")
                empresa, link = request.form.get("empresa","").strip(), request.form.get("link","").strip()
                if empresa and len(empresa)<=150 and link_valido(link):
                    res = conn.execute("UPDATE placas SET empresa=%s, link=%s WHERE codigo=%s AND conta_email=%s AND link IS NOT NULL", (empresa,link,codigo,email))
                    if res.rowcount==1:
                        return redirect("/cliente/painel?salvo=1", code=303)
                erro = "Não foi possível salvar. Confira os dados."
            else:
                abort(400)
        placas = conn.execute("SELECT codigo,empresa,link FROM placas WHERE conta_email=%s AND link IS NOT NULL ORDER BY empresa,codigo", (email,)).fetchall()
    return pagina_cliente("Minhas plaquinhas", """
    <p>{{ email }}</p>
    {% if not verificado %}<p>E-mail ainda não verificado.</p><form method="post"><input type="hidden" name="csrf" value="{{ token }}"><button name="acao" value="verificar">Verificar e-mail</button></form>{% endif %}
    {% if salvo %}<p>Alterações salvas!</p>{% endif %}
    <p><a href="/cliente/vincular">Adicionar nova plaquinha</a></p>
    {% for codigo,empresa,link in placas %}
    <article><form method="post">
    <input type="hidden" name="csrf" value="{{ token }}"><input type="hidden" name="codigo" value="{{ codigo }}">
    <label>Empresa</label><input name="empresa" value="{{ empresa }}" maxlength="150" required>
    <label>Link de avaliação</label><input name="link" type="url" value="{{ link }}" required>
    <button name="acao" value="editar">Salvar plaquinha</button></form></article>
    {% else %}<p>Nenhuma plaquinha vinculada.</p>{% endfor %}
    <h3>Alterar senha da conta</h3><form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input type="password" name="senha_atual" placeholder="Senha atual" maxlength="128" required>
    <input type="password" name="nova_senha" placeholder="Nova senha" minlength="10" maxlength="128" required>
    <button name="acao" value="senha">Alterar senha</button></form>
    <form method="post" action="/cliente/sair"><input type="hidden" name="csrf" value="{{ token }}"><button>Sair</button></form>
    """, erro, email=email, placas=placas, verificado=conta[3], salvo=request.args.get("salvo")=="1")

@app.route("/cliente/esqueci", methods=["GET","POST"])
def esqueci_cliente():
    mensagem = ""
    if request.method=="POST":
        verificar_csrf()
        email = email_form()
        if email_valido(email):
            with banco() as conn:
                if limitar_cliente(conn,"email:"+email):
                    conta = conn.execute("SELECT verificado FROM contas_cliente WHERE email=%s FOR UPDATE",(email,)).fetchone()
                    if conta and conta[0]:
                        emitir_token(conn,email,"reset")
        mensagem = "Se o e-mail estiver cadastrado e verificado, você receberá instruções quando o serviço de envio estiver disponível."
    return pagina_cliente("Esqueci minha senha", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input type="email" name="email" maxlength="254" placeholder="E-mail cadastrado" required><button>Enviar link de recuperação</button></form>
    <a href="/cliente">Voltar</a>
    """, mensagem)

@app.route("/cliente/verificar", methods=["GET","POST"])
@app.route("/cliente/redefinir", methods=["GET","POST"])
def token_cliente():
    tipo = "reset" if request.path.endswith("redefinir") else "verify"
    segredo = request.args.get("token","")
    erro = ""
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", segredo):
        return "Link inválido ou expirado.", 400
    if request.method=="POST":
        verificar_csrf()
        with banco() as conn:
            conta = conn.execute("SELECT email FROM contas_cliente WHERE token_hash=%s AND token_tipo=%s AND token_expira>now() FOR UPDATE",(hash_codigo(segredo),tipo)).fetchone()
            if not conta:
                return "Link inválido ou expirado.",400
            if tipo=="reset":
                senha=request.form.get("senha","")
                if not senha_valida(senha):
                    erro="Use uma senha de 10 a 128 caracteres."
                else:
                    conn.execute("UPDATE contas_cliente SET senha=%s,versao=%s,token_hash=NULL,token_tipo=NULL,token_expira=NULL WHERE email=%s",(generate_password_hash(senha),secrets.token_hex(24),conta[0]))
                    session.clear()
                    return redirect("/cliente",code=303)
            else:
                conn.execute("UPDATE contas_cliente SET verificado=TRUE,token_hash=NULL,token_tipo=NULL,token_expira=NULL WHERE email=%s",(conta[0],))
                return redirect("/cliente",code=303)
    return pagina_cliente("Redefinir senha" if tipo=="reset" else "Confirmar e-mail", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    {% if redefinir %}<input type="password" name="senha" minlength="10" maxlength="128" placeholder="Nova senha" required>{% endif %}
    <button>Confirmar</button></form>
    """, erro, redefinir=tipo=="reset")

@app.post("/cliente/sair")
def sair_cliente():
    verificar_csrf()
    session.clear()
    return redirect("/cliente", code=303)



GESTAO_HTML = """
<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Gestão | 3D Flash Express</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px system-ui,sans-serif;background:#f1f5f9;color:#172337}a{color:inherit;text-decoration:none}aside{position:fixed;inset:0 auto 0 0;width:242px;background:#101c30;color:#dbe5f2;padding:24px 14px;overflow:auto}.brand{font-size:19px;font-weight:850;color:#fff;padding:0 10px 22px}.brand b{color:#38bdf8}nav small{display:block;color:#94a3b8;padding:16px 12px 6px;font-size:11px;letter-spacing:1px}nav a,nav span{display:block;padding:11px 12px;border-radius:7px;margin:2px 0}nav a:hover,nav a.active{background:#075985;color:white}nav span{color:#94a3b8}nav span small{display:inline;padding:0;letter-spacing:0;font-size:10px;float:right}main{margin-left:242px;min-height:100vh}header{background:white;border-bottom:1px solid #dbe3ee;padding:18px 28px;display:flex;justify-content:space-between;align-items:center}header small{color:#64748b}.page{padding:26px;max-width:1600px;margin:auto}h1{font-size:26px;margin:0 0 8px}h2{font-size:19px;margin:0 0 20px}p{line-height:1.5}.muted{color:#64748b}.layout{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:20px;align-items:start}.panel{background:white;border:1px solid #dbe3ee;border-radius:12px;padding:22px}.steps{display:flex;gap:5px;flex-wrap:wrap;margin-bottom:22px}.steps button{flex:1;min-width:80px;background:#eaf0f7;color:#334155;font-size:12px;padding:10px 5px}.steps button.active{background:#0369a1;color:white}button,.action{border:0;background:#0369a1;color:white;font:600 14px system-ui;padding:12px 18px;border-radius:7px;cursor:pointer;display:inline-block}button.secondary{background:#e2e8f0;color:#334155}button:disabled{opacity:.4;cursor:default}.fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:17px}label{display:block;font-weight:600;font-size:13px}input,textarea{display:block;width:100%;margin-top:7px;padding:12px;border:1px solid #cbd5e1;border-radius:7px;font:inherit;background:white;color:#172337}textarea{resize:vertical}.wide{grid-column:1/-1}.actions{display:flex;justify-content:space-between;margin-top:25px}.summary{position:sticky;top:20px}.summary p{display:flex;justify-content:space-between;gap:10px;border-bottom:1px solid #e2e8f0;padding:9px 0;margin:0;font-size:13px}.price{background:#e0f2fe;padding:16px;border-radius:8px;margin:12px 0;color:#075985}.price strong{display:block;font-size:29px;margin-top:4px}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}.cards .panel{min-height:145px}.error{color:#b91c1c;font-size:13px}.mobile{display:none}
@media(max-width:1050px){.layout{grid-template-columns:minmax(0,1fr)}.summary{position:static}}@media(max-width:720px){aside{display:none;position:static;width:auto}aside.open{display:block}main{margin:0}.mobile{display:inline-block}.page{padding:15px}header{padding:12px}.fields{grid-template-columns:1fr}.panel{padding:16px}}
</style></head><body>
<aside id="sidebar"><div class="brand"><b>3D</b> FLASH EXPRESS</div><nav><small>GESTÃO</small><a href="/gestao" class="{{ 'active' if not calc else '' }}">Visão geral</a><a href="/gestao/calculadora" class="{{ 'active' if calc else '' }}">Calculadora inteligente</a><small>COMERCIAL</small>{% for item in ['Projetos','Clientes','Vitrine','Orçamentos','Vendas','Canais de venda','Marketplaces'] %}<span>{{item}} <small>Em breve</small></span>{% endfor %}<small>OPERAÇÃO</small>{% for item in ['Produção','Estoque','Máquinas','Consignados','Financeiro'] %}<span>{{item}} <small>Em breve</small></span>{% endfor %}<small>CONNECT</small><a href="/admin">Gerenciar plaquinhas</a><a href="/">Página inicial</a></nav></aside>
<main><header><div><button class="mobile" type="button" onclick="document.getElementById('sidebar').classList.toggle('open')">Menu</button> <b>Gestão de impressão 3D</b></div><small>Administrador</small></header><div class="page">
{% if not calc %}<h1>Visão geral</h1><p class="muted">Bem-vindo à área de gestão da 3D Flash Express.</p><div class="cards"><div class="panel"><h2>Calculadora inteligente</h2><p>Simule custos, preço de venda e lucro.</p><a class="action" href="/gestao/calculadora">Novo cálculo</a></div><div class="panel"><h2>Connect</h2><p>Administre suas plaquinhas NFC e QR Code.</p><a class="action" href="/admin">Abrir Connect</a></div><div class="panel"><h2>Projetos e operação</h2><p class="muted">Cadastro, estoque, produção e vendas em desenvolvimento.</p></div></div>
{% else %}<h1>Calculadora inteligente</h1><p class="muted">Novo projeto · simulação de um lote</p><div class="layout"><section class="panel"><div class="steps" id="steps">{% for s in ['Projeto','Material','Impressão','Custos','Taxas'] %}<button type="button" data-step="{{loop.index0}}">{{loop.index}}. {{s}}</button>{% endfor %}</div>
<form id="calc" novalidate>
<section data-page="0"><h2>Informações do projeto</h2><div class="fields"><label>Nome do projeto<input id="projeto" placeholder="Ex.: Chaveiro personalizado" maxlength="150"></label><label>Cliente<input id="cliente" placeholder="Nome do cliente" maxlength="150"></label><label class="wide">Descrição<textarea id="descricao" rows="4" maxlength="1000" placeholder="Detalhes do produto"></textarea></label></div></section>
{% for grupo,titulo,campos in grupos %}<section data-page="{{grupo}}" hidden><h2>{{titulo}}</h2><div class="fields">{% for id,nome,valor,passo in campos %}<label>{{nome}}<input id="{{id}}" type="number" min="{{1 if id in ['qtd','vida_util'] else 0}}" step="{{passo}}" value="{{valor}}" required></label>{% endfor %}</div></section>{% endfor %}
<div class="actions"><button class="secondary" type="button" id="back">Anterior</button><button type="button" id="next">Continuar</button></div></form><p class="muted">Simulação local. Projetos e estoque ainda não são salvos.</p></section>
<section class="panel summary"><h2>Preço de venda</h2><div class="price">Preço final por peça<strong id="preco">—</strong></div><label>Modo de cálculo<select id="modo" style="width:100%;padding:10px;margin:8px 0"><option value="margem">Margem desejada (%)</option><option value="markup">Markup sobre custo de produção (%)</option><option value="manual">Meu preço de venda (R$)</option></select></label><label id="rotulo_ajuste">Margem desejada (%)<input id="ajuste" type="number" min="0" step="0.01" value="20"></label><label>Desconto por peça<input id="desconto" type="number" min="0" step="0.01" value="0"></label><select id="tipo_desconto" style="width:100%;padding:10px;margin:8px 0"><option value="pct">Porcentagem (%)</option><option value="rs">Reais (R$)</option></select><div id="resultado" aria-live="polite"></div><div id="erro" class="error"></div><h2 style="margin-top:20px">Composição do custo por peça</h2><div id="barra_custo" style="display:flex;height:9px;border-radius:6px;overflow:hidden"></div><div id="composicao"></div></section></div>
<script>
const form=document.getElementById('calc'),out=document.getElementById('resultado'),err=document.getElementById('erro'),price=document.getElementById('preco'),modo=document.getElementById('modo'),ajuste=document.getElementById('ajuste'),desconto=document.getElementById('desconto'),tipo=document.getElementById('tipo_desconto'),comp=document.getElementById('composicao'),barra=document.getElementById('barra_custo');
const n=id=>document.getElementById(id).valueAsNumber,brl=v=>v.toLocaleString('pt-BR',{style:'currency',currency:'BRL'}),pct=v=>v.toLocaleString('pt-BR',{maximumFractionDigits:2})+'%';let step=0;
function show(s){step=Math.max(0,Math.min(4,s));document.querySelectorAll('[data-page]').forEach(el=>el.hidden=Number(el.dataset.page)!==step);document.querySelectorAll('[data-step]').forEach(el=>el.classList.toggle('active',Number(el.dataset.step)===step));document.getElementById('back').disabled=step===0;document.getElementById('next').textContent=step===4?'Revisar cálculo':'Continuar'}
document.querySelectorAll('[data-step]').forEach(el=>el.addEventListener('click',()=>show(Number(el.dataset.step))));document.getElementById('back').onclick=()=>show(step-1);document.getElementById('next').onclick=()=>{if(step<4)show(step+1);else calculate()};

const escolhas={margem:20,markup:60,manual:0};let anterior='margem';
modo.onchange=()=>{escolhas[anterior]=ajuste.value;anterior=modo.value;ajuste.value=escolhas[anterior];document.getElementById('rotulo_ajuste').firstChild.textContent=modo.options[modo.selectedIndex].text;calculate()};
function row(el,label,value){const p=document.createElement('p'),a=document.createElement('span'),b=document.createElement('b');a.textContent=label;b.textContent=value;p.append(a,b);el.append(p)}
function calculate(){out.textContent='';err.textContent='';price.textContent='—';comp.textContent='';barra.textContent='';const inputs=[...form.querySelectorAll('input[type=number]'),ajuste,desconto];if(inputs.some(el=>!el.validity.valid||!Number.isFinite(el.valueAsNumber))){err.textContent='Preencha os valores numéricos corretamente.';return}
const q=n('qtd'),h=n('horas')+n('minutos')/60,material=(n('gramas')+n('purga'))/1000*n('kg'),energia=h*n('watts')/1000*n('kwh'),maquina=h*n('valor_maquina')/n('vida_util'),mao=n('trabalho')*n('valorhora'),extras=n('extras')+q*n('embalagem'),base=material+energia+maquina+mao+extras,risco=base*n('risco')/100,custo=base+risco,taxa=n('taxa')/100,fixa=n('fixa'),v=ajuste.valueAsNumber;
if(q<1||!Number.isInteger(q)||taxa>=1||(modo.value==='margem'&&taxa+v/100>=1)){err.textContent='Quantidade inválida ou taxas e margem incompatíveis.';return}
let bruto=modo.value==='manual'?v:modo.value==='markup'?(custo/q*(1+v/100)+fixa)/(1-taxa):(custo/q+fixa)/(1-taxa-v/100);
bruto=Math.ceil((bruto-1e-10)*100)/100;const d=desconto.valueAsNumber;const p=Math.round((tipo.value==='pct'?bruto*(1-d/100):bruto-d)*100)/100;if(p<0||!Number.isFinite(p)){err.textContent='Desconto maior que o preço ou valor inválido.';return}
const tarifas=p*taxa+fixa,total=custo/q+tarifas,lucro=p-total;
price.textContent=brl(p);row(out,'Custo total por peça',brl(total));row(out,'Lucro por peça',brl(lucro));row(out,'Margem real',p>0?pct(lucro/p*100):'—');row(out,'Markup real sobre produção',custo>0?pct(lucro/(custo/q)*100):'—');row(out,'Venda do lote',brl(p*q));row(out,'Lucro do lote',brl(lucro*q));row(out,'Retorno da máquina (estimativa)',lucro>0&&n('valor_maquina')>0?Math.ceil(n('valor_maquina')/lucro)+' peças':'—');if(lucro<0)err.textContent='Atenção: preço abaixo do custo total.';
for(const [label,val,color] of [['Filamento',material/q,'#0ea5e9'],['Energia',energia/q,'#eab308'],['Depreciação',maquina/q,'#8b5cf6'],['Mão de obra',mao/q,'#64748b'],['Extras e embalagem',extras/q,'#f97316'],['Reserva para perdas',risco/q,'#14b8a6'],['Taxas e impostos',tarifas,'#ef4444']]){row(comp,label+(total>0?' ('+pct(val/total*100)+')':''),brl(val));if(total>0&&val>0){const seg=document.createElement('span');seg.style.flex=String(val);seg.style.background=color;barra.append(seg)}}}
form.addEventListener('input',calculate);form.addEventListener('submit',e=>{e.preventDefault();calculate()});[ajuste,desconto,tipo].forEach(el=>el.addEventListener('input',calculate));show(0);calculate();
</script>{% endif %}</div></main></body></html>
"""

@app.route("/gestao")
def gestao():
    if not administrador():
        return login()
    return render_template_string(GESTAO_HTML, calc=False)

@app.route("/gestao/calculadora")
def calculadora_gestao():
    if not administrador():
        return login()
    return render_template_string(GESTAO_HTML, calc=True, grupos=[
        (1,"Material e quantidade",[
            ("qtd","Peças no lote",1,1),
            ("kg","Filamento (R$/kg)",0,0.01),
            ("gramas","Material do lote (g)",0,0.01),
            ("purga","Desperdício e purga (g)",0,0.01)]),
        (2,"Configuração da impressão",[
            ("horas","Horas de impressão",0,1),
            ("minutos","Minutos adicionais",0,1),
            ("watts","Potência média (W)",0,0.01),
            ("kwh","Energia (R$/kWh)",0,0.01),
            ("valor_maquina","Valor de aquisição da impressora (R$)",0,0.01),
            ("vida_util","Vida útil estimada da impressora (horas)",5000,1)]),
        (3,"Custos adicionais",[
            ("trabalho","Horas de trabalho manual no lote",0,0.01),
            ("valorhora","Mão de obra (R$/hora)",0,0.01),
            ("extras","Outros custos do lote (R$)",0,0.01),
            ("embalagem","Embalagem por peça (R$)",0,0.01),
            ("risco","Reserva para perdas (%)",0,0.01)]),
        (4,"Taxas e margem",[
            ("taxa","Taxas e impostos sobre a venda (%)",0,0.01),
            ("fixa","Taxa fixa por peça (R$)",0,0.01)])
    ])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
