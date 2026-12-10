
import os
import io
import secrets
import hashlib
import zipfile
import re
import hmac
import psycopg
import qrcode
import json
import urllib.error
import urllib.request
from urllib.parse import quote
from werkzeug.security import generate_password_hash, check_password_hash

from urllib.parse import urlsplit, parse_qs
from flask import (
    Flask, request, redirect, abort, session,
    send_file, render_template_string, jsonify, flash, get_flashed_messages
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
    if not conn.execute("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='placas' AND column_name='ativacao_nonce')").fetchone()[0]:
        conn.execute("SELECT pg_advisory_xact_lock(384718)")
        conn.execute("ALTER TABLE placas ADD COLUMN IF NOT EXISTS ativacao_nonce TEXT")
    if not conn.execute("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='placas' AND column_name='numero')").fetchone()[0]:
        conn.execute("SELECT pg_advisory_xact_lock(384720)")
        if not conn.execute("SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='placas' AND column_name='numero')").fetchone()[0]:
            conn.execute("ALTER TABLE placas ADD COLUMN numero BIGINT")
            conn.execute("""WITH numeradas AS (
                SELECT codigo, row_number() OVER (ORDER BY codigo) AS numero
                FROM placas
            ) UPDATE placas AS p SET numero=n.numero
              FROM numeradas AS n WHERE p.codigo=n.codigo""")
            conn.execute("CREATE SEQUENCE placas_numero_seq AS BIGINT")
            conn.execute("ALTER SEQUENCE placas_numero_seq OWNED BY placas.numero")
            conn.execute("SELECT setval('placas_numero_seq', COALESCE(MAX(numero), 1), COUNT(*) > 0) FROM placas")
            conn.execute("ALTER TABLE placas ALTER COLUMN numero SET DEFAULT nextval('placas_numero_seq')")
            conn.execute("ALTER TABLE placas ALTER COLUMN numero SET NOT NULL")
            conn.execute("ALTER TABLE placas ADD CONSTRAINT placas_numero_unico UNIQUE (numero)")
    return conn

def hash_codigo(valor):
    return hashlib.sha256(valor.encode()).hexdigest()

ALFABETO_ATIVACAO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

def derivar_codigo_ativacao(nonce):
    if not nonce or not app.secret_key:
        return None
    digest = hmac.new(app.secret_key.encode("utf-8"),
                      ("connect:ativacao:v1:" + nonce).encode("ascii"),
                      hashlib.sha256).digest()
    valor = int.from_bytes(digest[:5], "big")
    return "".join(ALFABETO_ATIVACAO[(valor >> shift) & 31]
                   for shift in range(35, -1, -5))

def novo_codigo_ativacao(conn):
    conn.execute("SELECT pg_advisory_xact_lock(384719)")
    while True:
        nonce = secrets.token_hex(32)
        codigo = derivar_codigo_ativacao(nonce)
        if not codigo:
            abort(503)
        if not conn.execute("SELECT 1 FROM placas WHERE ativacao=%s", (hash_codigo(codigo),)).fetchone():
            return codigo, nonce

def codigo_ativacao_guardado(nonce, codigo_hash):
    codigo = derivar_codigo_ativacao(nonce)
    if codigo and hmac.compare_digest(hash_codigo(codigo), codigo_hash):
        return codigo
    return None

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
            "SELECT codigo, empresa, numero FROM placas ORDER BY numero"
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
    {% for codigo, empresa, numero in placas %}
    <article>
    <strong style="color:#38bdf8">{{ "%02d"|format(numero) }}</strong> — {{ codigo }} — {{ empresa or "Disponível para ativação" }}
    <br>
    <a href="/p/{{ codigo }}">Abrir plaquinha</a> | <a href="/admin/placas/{{ codigo }}/codigo">Código de ativação</a> | <a href="/admin/placas/{{ codigo }}/editar">Editar</a> | <a href="/admin/placas/{{ codigo }}/resetar">Resetar</a> | <a href="/admin/placas/{{ codigo }}/excluir" style="color:#fca5a5">Excluir</a>
    </article>
    {% endfor %}
    {% endblock %}
    """, placas=placas, token=csrf())

@app.route("/admin/placas/<codigo>/codigo", methods=["GET", "POST"])
def consultar_codigo_placa(codigo):
    if not administrador():
        return login()
    if request.method == "POST":
        verificar_csrf()
    mensagem = ""
    sucesso = False
    with banco() as conn:
        placa = conn.execute("""SELECT p.empresa, p.ativacao, p.ativacao_nonce,
            p.conta_email, p.email, c.verificado, p.numero
            FROM placas p LEFT JOIN contas_cliente c ON c.email=p.conta_email
            WHERE p.codigo=%s""" + (" FOR UPDATE OF p" if request.method == "POST" else ""), (codigo,)).fetchone()
        if not placa:
            abort(404)
        empresa, codigo_hash, nonce, conta_email, email_legado, verificado, numero = placa
        ativacao = codigo_ativacao_guardado(nonce, codigo_hash)
        email_cadastrado = conta_email or email_legado
        if request.method == "POST":
            acao = request.form.get("acao")
            if acao == "substituir":
                if request.form.get("confirmar") != "sim":
                    abort(400)
                ativacao, nonce = novo_codigo_ativacao(conn)
                conn.execute("UPDATE placas SET ativacao=%s, ativacao_nonce=%s WHERE codigo=%s",
                             (hash_codigo(ativacao), nonce, codigo))
                mensagem = "Novo código gerado. O anterior foi invalidado. Cadastro, QR Code e NFC preservados."
                sucesso = True
            elif acao == "enviar":
                destino = email_cadastrado or request.form.get("email", "").strip().lower()
                if not ativacao:
                    mensagem = "Não há código recuperável. Consulte o Word original ou gere um substituto."
                elif conta_email and not verificado:
                    mensagem = "O cliente precisa verificar o e-mail da conta antes do envio."
                elif not email_valido(destino):
                    mensagem = "Informe um e-mail válido."
                else:
                    assunto = "Código de ativação - 3D Flash Express Connect"
                    corpo = ("Seu código de ativação: " + ativacao +
                             "\nNúmero de série: " + f"{numero:02d} - {codigo}" +
                             "\nAcesse https://3dflashexpress.com.br/cliente"
                             "\nNão compartilhe seu código com terceiros.")
                    if conta_email:
                        corpo += "\nSua plaquinha já está vinculada à sua conta. Entre nela para gerenciar a plaquinha."
                    sucesso = enviar_email(destino, assunto, corpo)
                    mensagem = "Código enviado por e-mail com sucesso." if sucesso else "Não foi possível enviar o e-mail. Você ainda pode copiar o código."
            else:
                abort(400)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Código de ativação</h2>
    <p>Número de série: {{ "%02d"|format(numero) }} — {{ codigo }}</p>
    <p>Empresa: {{ empresa or "Disponível para ativação" }}</p>
    {% if mensagem %}<p role="status" style="color:{{ '#86efac' if sucesso else '#fca5a5' }}">{{ mensagem }}</p>{% endif %}
    {% if ativacao %}
    <label for="codigo-ativacao">Código atual</label>
    <input id="codigo-ativacao" readonly value="{{ ativacao }}" autocomplete="off" onclick="this.select()">
    <button type="button" id="copiar-codigo">Copiar código</button>
    <p id="status-copia" role="status"></p>
    <script>
    document.getElementById("copiar-codigo").addEventListener("click", async () => {
        const campo = document.getElementById("codigo-ativacao");
        const status = document.getElementById("status-copia");
        try {
            await navigator.clipboard.writeText(campo.value);
            status.textContent = "Código copiado!";
        } catch (_) {
            campo.select();
            status.textContent = "Código selecionado. Pressione Ctrl+C ou use a opção Copiar.";
        }
    });
    </script>
    {% if conta_email and not verificado %}
    <p>O e-mail da conta precisa ser verificado antes do envio.</p>
    {% else %}
    <form method="post" onsubmit="return confirm('Enviar o código de ativação ao destinatário informado?')">
    <input type="hidden" name="csrf" value="{{ token }}">
    {% if email_cadastrado %}
    <p>Destinatário cadastrado: {{ email_cadastrado }}</p>
    {% else %}
    <label for="destino">E-mail do cliente</label>
    <input id="destino" name="email" type="email" maxlength="254" required>
    <p>Confira o endereço antes de enviar.</p>
    {% endif %}
    <button name="acao" value="enviar">Reenviar código por e-mail</button>
    </form>
    {% endif %}
    {% else %}
    <p>O código original não está disponível para consulta. Ele continua válido se estiver no Word original. Nenhum código foi alterado.</p>
    {% endif %}
    {% if conta_email %}
    <p>Esta plaquinha já está vinculada à conta {{ conta_email }}. O código não permite vinculá-la a outra conta enquanto estiver ativa. Para reaproveitá-la, use Resetar somente se tiver autorização do cliente.</p>
    {% endif %}
    <details>
    <summary>Gerar código substituto</summary>
    <p>Invalida o código anterior, inclusive o impresso. Não altera o QR Code, NFC, empresa, link ou conta vinculada.</p>
    <form method="post" onsubmit="return confirm('Substituir o código atual? O código anterior deixará de funcionar.')">
    <input type="hidden" name="csrf" value="{{ token }}">
    <label><input type="checkbox" name="confirmar" value="sim" required style="width:auto"> Confirmo a substituição do código.</label>
    <button name="acao" value="substituir" style="background:#b91c1c">Gerar novo código</button>
    </form>
    </details>
    <p><a href="/admin">Voltar ao painel</a></p>
    {% endblock %}
    """, codigo=codigo, numero=numero, empresa=empresa, ativacao=ativacao, conta_email=conta_email,
         email_cadastrado=email_cadastrado, verificado=verificado, mensagem=mensagem,
         sucesso=sucesso, token=csrf())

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
            novo_codigo, nonce = novo_codigo_ativacao(conn)
            conn.execute(
                "UPDATE placas SET empresa=NULL, link=NULL, email=NULL, senha_cliente=NULL, versao_cliente=NULL, conta_email=NULL, ativacao=%s, ativacao_nonce=%s WHERE codigo=%s",
                (hash_codigo(novo_codigo), nonce, codigo)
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
    <p>O código anterior não funciona mais. Você pode consultar o novo código a qualquer momento no painel administrativo.</p>
    <p><a href="/admin/placas/{{ codigo }}/codigo">Copiar ou enviar código por e-mail</a></p>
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


@app.route("/admin/placas/<codigo>/excluir", methods=["GET", "POST"])
def excluir_placa(codigo):
    if not administrador():
        return login()
    if request.method == "POST":
        verificar_csrf()
        if request.form.get("confirmar") != "sim":
            abort(400)
    with banco() as conn:
        placa = conn.execute("SELECT empresa FROM placas WHERE codigo=%s", (codigo,)).fetchone()
        if not placa:
            abort(404)
        if request.method == "POST":
            conn.execute("DELETE FROM limite_cliente WHERE codigo=%s", (codigo,))
            if conn.execute("SELECT to_regclass('limite_ativacao')").fetchone()[0] is not None:
                conn.execute("DELETE FROM limite_ativacao WHERE codigo=%s", (codigo,))
            conn.execute("DELETE FROM placas WHERE codigo=%s", (codigo,))
            return redirect("/admin", code=303)
    return render_template_string("""
    {% extends "base" %}
    {% block conteudo %}
    <h2>Excluir plaquinha definitivamente</h2>
    <p>Código: {{ codigo }}</p>
    <p>Empresa: {{ empresa or "Disponível para ativação" }}</p>
    <p>Esta ação é irreversível. O QR Code e o NFC desta plaquinha deixarão de funcionar. A conta do cliente e as demais plaquinhas serão preservadas.</p>
    <form method="post">
    <input type="hidden" name="csrf" value="{{ token }}">
    <button name="confirmar" value="sim" style="background:#b91c1c">Confirmar exclusão definitiva</button>
    </form>
    <a href="/admin">Cancelar / Voltar</a>
    {% endblock %}
    """, codigo=codigo, empresa=placa[0], token=csrf())


def documento_ativacao(registros, base):
    from docx import Document
    from docx.shared import Cm, Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT, WD_ROW_HEIGHT_RULE
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.top_margin = sec.bottom_margin = Cm(1)
    sec.left_margin = sec.right_margin = Cm(1)
    normal = doc.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = Pt(9)
    normal.paragraph_format.space_after = Pt(2)
    normal.paragraph_format.line_spacing = 1

    def linha(cell, texto, tamanho=9, negrito=False, azul=False, primeira=False):
        p = cell.paragraphs[0] if primeira else cell.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(texto)
        r.font.size = Pt(tamanho)
        r.bold = negrito
        if azul:
            r.font.color.rgb = RGBColor.from_string("0369A1")
        return p

    for inicio in range(0, len(registros), 8):
        if inicio:
            doc.add_page_break()
        grupo = registros[inicio:inicio+8]
        tabela = doc.add_table(rows=(len(grupo)+1)//2, cols=2)
        tabela.alignment = WD_TABLE_ALIGNMENT.CENTER
        tabela.autofit = False
        tabela.style = "Table Grid"
        for coluna in tabela.columns:
            coluna.width = Cm(9.5)
        for row in tabela.rows:
            row.height = Cm(6.35)
            row.height_rule = WD_ROW_HEIGHT_RULE.AT_LEAST
            trpr = row._tr.get_or_add_trPr()
            trpr.append(OxmlElement("w:cantSplit"))
            for cell in row.cells:
                cell.width = Cm(9.5)
                cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        for i, (numero, codigo, link, ativacao) in enumerate(grupo):
            cell = tabela.cell(i//2, i%2)
            linha(cell, "3D FLASH EXPRESS", 13, True, True, True)
            linha(cell, "CONNECT | NFC + QR CODE", 8)
            linha(cell, "ATIVE SUA PLAQUINHA", 10, True)
            linha(cell, "Código de ativação", 9)
            linha(cell, ativacao, 20, True, True)
            linha(cell, "1. Acesse https://3dflashexpress.com.br/cliente", 8)
            linha(cell, "2. Crie sua conta ou entre com sua senha.", 9)
            linha(cell, "3. Adicione uma plaquinha e informe o código.", 9)
            linha(cell, "4. Pesquise sua empresa e confirme a ativação.", 9)
            linha(cell, f"ID: {numero:02d} - {codigo}", 8)
            linha(cell, "Link NFC: " + link, 7)
            linha(cell, "Mantenha seu código em segurança.", 8, True)
    saida = io.BytesIO()
    doc.save(saida)
    return saida.getvalue()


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
    registros = []

    with banco() as conn:
        with zipfile.ZipFile(pacote, "w") as arquivo:
            for _ in range(quantidade):
                codigo = secrets.token_hex(8)
                ativacao, nonce = novo_codigo_ativacao(conn)
                link = f"{base}/p/{codigo}"

                numero = conn.execute(
                    "INSERT INTO placas (codigo, ativacao, ativacao_nonce) VALUES (%s, %s, %s) RETURNING numero",
                    (codigo, hash_codigo(ativacao), nonce)
                ).fetchone()[0]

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
                    f"{numero:02d}-{codigo}.png", imagem.getvalue()
                )

                registros.append((numero, codigo, link, ativacao))

            arquivo.writestr(
                "cartoes-de-ativacao.docx",
                documento_ativacao(registros, base)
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
    return 4 <= len(senha) <= 128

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
            erro = "Informe e-mail válido e senha de 4 a 128 caracteres."
    return pagina_cliente("Criar conta", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input type="email" name="email" maxlength="254" placeholder="E-mail" required>
    <input type="password" name="senha" minlength="4" maxlength="128" autocomplete="new-password" placeholder="Crie uma senha" required>
    <button>Criar conta</button></form>
    <a href="/cliente">Já tenho conta</a>
    """, erro)

@app.post("/cliente/pesquisar-empresa")
def pesquisar_empresa():
    verificar_csrf()
    chave = os.environ.get("GOOGLE_PLACES_API_KEY", "").strip()
    if not chave:
        return jsonify(erro="Pesquisa indisponível. Use o link manual."), 503
    consulta = request.form.get("consulta", "").strip()
    if not 3 <= len(consulta) <= 150:
        return jsonify(erro="Informe o nome da empresa e, se possível, a cidade."), 400
    with banco() as conn:
        conta = conta_atual(conn)
        if not conta:
            return jsonify(erro="Entre novamente na sua conta."), 401
        if not limitar_cliente(conn, "places:" + conta[0]):
            return jsonify(erro="Limite de consultas. Tente em 15 minutos ou use o link manual."), 429
        if not limitar_cliente(conn, "places:global"):
            return jsonify(erro="Pesquisa temporariamente limitada. Use o link manual."), 429
    try:
        dados = json.dumps({"textQuery": consulta, "languageCode": "pt-BR",
                            "regionCode": "BR", "pageSize": 5}).encode()
        req = urllib.request.Request("https://places.googleapis.com/v1/places:searchText",
            data=dados, method="POST", headers={
                "Content-Type": "application/json", "X-Goog-Api-Key": chave,
                "X-Goog-FieldMask": "places.id,places.displayName,places.formattedAddress"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            resposta = json.load(resp)
        resultados = []
        for lugar in resposta.get("places", []):
            pid = lugar.get("id", "")
            nome = lugar.get("displayName", {}).get("text", "")
            if re.fullmatch(r"[A-Za-z0-9_-]{1,255}", pid) and nome:
                resultados.append({"nome": nome[:150], "endereco": lugar.get("formattedAddress", ""),
                    "link": "https://search.google.com/local/writereview?placeid=" + quote(pid, safe="")})
        return jsonify(resultados=resultados)
    except urllib.error.HTTPError as exc:
        app.logger.warning("Google Places HTTP %s", exc.code)
    except Exception:
        app.logger.warning("Falha na consulta Google Places")
    return jsonify(erro="Pesquisa indisponível no momento. Você pode inserir o link manualmente."), 503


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
                        flash(codigo, "placa_vinculada")
                        return redirect("/cliente/painel", code=303)
                    else:
                        erro = "Informe nome da empresa e link oficial de avaliação do Google."
            if not erro:
                erro = "Código inválido, já utilizado ou não disponível."
    return pagina_cliente("Adicionar plaquinha", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    <input name="ativacao" maxlength="8" placeholder="Código de ativação (8 caracteres)" value="{{ ativacao }}" required>
    <p>Para plaquinhas novas, informe os dados abaixo. Se já estiver ativada, os dados existentes serão mantidos.</p>
    {% if pesquisa_disponivel %}
    <section class="busca-google" style="margin:16px 0">
    <label>Pesquisar empresa pelo Google Maps</label>
    <input class="consulta-google" maxlength="150" placeholder="Nome da empresa + cidade" autocomplete="off">
    <button type="button" class="buscar-google">Pesquisar empresa</button>
    <div class="resultados-google" aria-live="polite"></div>
    <p style="font-size:12px;color:#ddd">Google Maps · <a href="https://policies.google.com/privacy" target="_blank" rel="noopener">Privacidade</a> · <a href="https://maps.google.com/help/terms_maps/" target="_blank" rel="noopener">Termos</a></p>
    </section>
    <p>Ou preencha manualmente:</p>
    {% endif %}
    <input name="empresa" maxlength="150" placeholder="Nome da empresa" value="{{ empresa }}">
    <input name="link" type="url" placeholder="Link de avaliação do Google" value="{{ link }}">
    {% if pedir_senha_antiga %}
    <label>Esta plaquinha possui uma senha cadastrada na versão anterior.</label>
    <input name="senha_antiga" type="password" maxlength="128" autocomplete="current-password" placeholder="Senha antiga da plaquinha" required>
    {% endif %}
    <button>Vincular plaquinha</button></form><a href="/cliente/painel">Voltar</a>
    <script>
    document.querySelectorAll(".busca-google").forEach(function(box) {
      const form = box.closest("form");
      const query = box.querySelector(".consulta-google");
      const button = box.querySelector(".buscar-google");
      const results = box.querySelector(".resultados-google");
      query.addEventListener("keydown", function(event) {
        if (event.key === "Enter") { event.preventDefault(); button.click(); }
      });
      button.addEventListener("click", async function() {
        results.textContent = "Pesquisando...";
        button.disabled = true;
        try {
          const data = new URLSearchParams();
          data.set("csrf", form.elements.csrf.value);
          data.set("consulta", query.value);
          const response = await fetch("/cliente/pesquisar-empresa", {method:"POST", body:data});
          const payload = await response.json();
          results.textContent = "";
          if (!response.ok) { results.textContent = payload.erro || "Pesquisa indisponível."; return; }
          if (!payload.resultados.length) { results.textContent = "Nenhum resultado. Tente incluir a cidade ou use o link manual."; return; }
          payload.resultados.forEach(function(place) {
            const item = document.createElement("button");
            item.type = "button";
            item.style.textAlign = "left";
            item.textContent = place.nome + " — " + place.endereco;
            item.addEventListener("click", function() {
              form.elements.empresa.value = place.nome;
              form.elements.link.value = place.link;
              results.textContent = "Empresa selecionada: " + place.nome + " — " + place.endereco;
            });
            results.appendChild(item);
          });
        } catch (e) {
          results.textContent = "Não foi possível pesquisar. Use o link manual.";
        } finally { button.disabled = false; }
      });
    });
    </script>
    """, erro, pedir_senha_antiga=pedir_senha_antiga, ativacao=ativacao, empresa=empresa, link=link, pesquisa_disponivel=bool(os.environ.get("GOOGLE_PLACES_API_KEY")))

@app.route("/cliente/painel", methods=["GET", "POST"])
def painel_cliente():
    erro = ""
    editar_codigo = None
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
                editar_codigo = codigo
                empresa, link = request.form.get("empresa","").strip(), request.form.get("link","").strip()
                if empresa and len(empresa)<=150 and link_valido(link):
                    atual = conn.execute("SELECT empresa, link FROM placas WHERE codigo=%s AND conta_email=%s AND link IS NOT NULL FOR UPDATE", (codigo,email)).fetchone()
                    if atual:
                        if atual[0] == empresa and atual[1] == link:
                            flash(codigo, "placa_igual")
                        else:
                            conn.execute("UPDATE placas SET empresa=%s, link=%s WHERE codigo=%s AND conta_email=%s AND link IS NOT NULL", (empresa,link,codigo,email))
                            flash(codigo, "placa_salva")
                        return redirect("/cliente/painel", code=303)
                erro = "Não foi possível salvar. Confira os dados."
            else:
                abort(400)
        placas = conn.execute("SELECT codigo,empresa,link FROM placas WHERE conta_email=%s AND link IS NOT NULL ORDER BY empresa,codigo", (email,)).fetchall()
    avisos = {codigo: categoria for categoria, codigo in get_flashed_messages(with_categories=True) if categoria in ("placa_vinculada", "placa_igual", "placa_salva")}
    return pagina_cliente("Minhas plaquinhas", """
    <p>{{ email }}</p>
    
    {% if salvo %}<p>Alterações salvas!</p>{% endif %}
    <p><a href="/cliente/vincular">Adicionar nova plaquinha</a></p>
    {% for codigo,empresa,link in placas %}
    <article>
    <h3 style="margin:4px 0 8px;overflow-wrap:anywhere">{{ empresa }}</h3>
    <p style="color:#86efac;font-weight:bold" role="status">&#10003; {% if avisos.get(codigo) == "placa_vinculada" %}Plaquinha vinculada com sucesso!{% elif avisos.get(codigo) == "placa_salva" %}Concluído! Plaquinha salva com sucesso!{% elif avisos.get(codigo) == "placa_igual" %}Esta plaquinha já está salva. Nenhuma alteração necessária.{% else %}Plaquinha salva e ativa{% endif %}</p>
    <details{% if editar_codigo == codigo and erro %} open{% endif %} style="margin:12px 0">
    <summary style="cursor:pointer;color:#7dd3fc;font-weight:bold">Editar plaquinha</summary>
    <form method="post" style="margin-top:12px">
    <input type="hidden" name="csrf" value="{{ token }}"><input type="hidden" name="codigo" value="{{ codigo }}">
    {% if pesquisa_disponivel %}
    <section class="busca-google" style="margin:16px 0">
    <label>Pesquisar empresa pelo Google Maps</label>
    <input class="consulta-google" maxlength="150" placeholder="Nome da empresa + cidade" autocomplete="off">
    <button type="button" class="buscar-google">Pesquisar empresa</button>
    <div class="resultados-google" aria-live="polite"></div>
    <p style="font-size:12px;color:#ddd">Google Maps · <a href="https://policies.google.com/privacy" target="_blank" rel="noopener">Privacidade</a> · <a href="https://maps.google.com/help/terms_maps/" target="_blank" rel="noopener">Termos</a></p>
    </section>
    <p>Ou preencha manualmente:</p>
    {% endif %}
    <label>Empresa</label><input name="empresa" value="{{ empresa }}" maxlength="150" required>
    <label>Link de avaliação</label><input name="link" type="url" value="{{ link }}" required>
    <button name="acao" value="editar">Salvar plaquinha</button></form></details></article>
    {% else %}<p>Nenhuma plaquinha vinculada.</p>{% endfor %}
    {% if not verificado %}
    <details style="margin:20px 0"{% if erro == "Confira sua caixa de entrada." or erro == "Envio de e-mail indisponível no momento." %} open{% endif %}>
    <summary style="cursor:pointer;color:#7dd3fc">Verificar e-mail (opcional)</summary>
    <p>Você já pode ativar e gerenciar suas plaquinhas. Confirme seu e-mail apenas para habilitar a recuperação de senha e o envio seguro de códigos.</p>
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}"><button name="acao" value="verificar">Enviar e-mail de confirmação</button></form>
    </details>
    {% endif %}
    <details{% if erro == "Confira a senha atual e a nova senha." %} open{% endif %} style="margin:20px 0">
    <summary style="cursor:pointer;font-weight:bold">Alterar senha da conta</summary>
    <form method="post" style="margin-top:12px"><input type="hidden" name="csrf" value="{{ token }}">
    <input type="password" name="senha_atual" placeholder="Senha atual" maxlength="128" autocomplete="current-password" required>
    <input type="password" name="nova_senha" placeholder="Nova senha" minlength="4" maxlength="128" autocomplete="new-password" required>
    <button name="acao" value="senha">Alterar senha</button></form></details>
    <form method="post" action="/cliente/sair"><input type="hidden" name="csrf" value="{{ token }}"><button>Sair</button></form>
    <script>
    document.querySelectorAll(".busca-google").forEach(function(box) {
      const form = box.closest("form");
      const query = box.querySelector(".consulta-google");
      const button = box.querySelector(".buscar-google");
      const results = box.querySelector(".resultados-google");
      query.addEventListener("keydown", function(event) {
        if (event.key === "Enter") { event.preventDefault(); button.click(); }
      });
      button.addEventListener("click", async function() {
        results.textContent = "Pesquisando...";
        button.disabled = true;
        try {
          const data = new URLSearchParams();
          data.set("csrf", form.elements.csrf.value);
          data.set("consulta", query.value);
          const response = await fetch("/cliente/pesquisar-empresa", {method:"POST", body:data});
          const payload = await response.json();
          results.textContent = "";
          if (!response.ok) { results.textContent = payload.erro || "Pesquisa indisponível."; return; }
          if (!payload.resultados.length) { results.textContent = "Nenhum resultado. Tente incluir a cidade ou use o link manual."; return; }
          payload.resultados.forEach(function(place) {
            const item = document.createElement("button");
            item.type = "button";
            item.style.textAlign = "left";
            item.textContent = place.nome + " — " + place.endereco;
            item.addEventListener("click", function() {
              form.elements.empresa.value = place.nome;
              form.elements.link.value = place.link;
              results.textContent = "Empresa selecionada: " + place.nome + " — " + place.endereco;
            });
            results.appendChild(item);
          });
        } catch (e) {
          results.textContent = "Não foi possível pesquisar. Use o link manual.";
        } finally { button.disabled = false; }
      });
    });
    </script>
    """, erro, email=email, placas=placas, avisos=avisos, editar_codigo=editar_codigo, verificado=conta[3], salvo=request.args.get("salvo")=="1", pesquisa_disponivel=bool(os.environ.get("GOOGLE_PLACES_API_KEY")))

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
                    erro="Use uma senha de 4 a 128 caracteres."
                else:
                    conn.execute("UPDATE contas_cliente SET senha=%s,versao=%s,token_hash=NULL,token_tipo=NULL,token_expira=NULL WHERE email=%s",(generate_password_hash(senha),secrets.token_hex(24),conta[0]))
                    session.clear()
                    return redirect("/cliente",code=303)
            else:
                conn.execute("UPDATE contas_cliente SET verificado=TRUE,token_hash=NULL,token_tipo=NULL,token_expira=NULL WHERE email=%s",(conta[0],))
                return redirect("/cliente",code=303)
    return pagina_cliente("Redefinir senha" if tipo=="reset" else "Confirmar e-mail", """
    <form method="post"><input type="hidden" name="csrf" value="{{ token }}">
    {% if redefinir %}<input type="password" name="senha" minlength="4" maxlength="128" placeholder="Nova senha" required>{% endif %}
    <button>Confirmar</button></form>
    """, erro, redefinir=tipo=="reset")

@app.post("/cliente/sair")
def sair_cliente():
    verificar_csrf()
    session.clear()
    return redirect("/cliente", code=303)



if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
