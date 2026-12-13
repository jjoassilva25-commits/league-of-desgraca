
from flask import Flask, request, redirect, session, render_template_string, jsonify
import sqlite3
import os
import secrets
import hashlib
import hmac
import base64
import re
import smtplib
import json
import time
import unicodedata
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from email.message import EmailMessage
from datetime import datetime, timedelta
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from builds_sync import buscar_builds_campeao

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(minutes=30)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)


# PROTEÇÃO CSRF: valida formulários e requisições POST feitas pelo navegador.
@app.before_request
def proteger_requisicoes():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token

    if request.method == "POST":
        dados_json = request.get_json(silent=True) if request.is_json else None
        token_enviado = (
            request.form.get("_csrf_token")
            or request.headers.get("X-CSRF-Token", "")
            or ((dados_json or {}).get("_csrf_token", "") if isinstance(dados_json, dict) else "")
        )
        if not token_enviado or not secrets.compare_digest(token, str(token_enviado)):
            return "Requisição inválida ou expirada. Atualize a página e tente novamente.", 400


@app.after_request
def inserir_token_csrf(response):
    if response.mimetype == "text/html":
        token = session.get("_csrf_token", "")
        if token:
            html = response.get_data(as_text=True)
            meta = '<meta name="csrf-token" content="' + token + '">'
            if "</head>" in html and 'name="csrf-token"' not in html:
                html = html.replace("</head>", meta + "\n</head>", 1)
            padrao = re.compile(r'(<form\b[^>]*\bmethod\s*=\s*["\']post["\'][^>]*>)', re.IGNORECASE)
            html = padrao.sub(
                lambda m: m.group(1) + '<input type="hidden" name="_csrf_token" value="' + token + '">',
                html
            )
            response.set_data(html)

    # Telemetria é secundária: nunca deve segurar uma requisição do usuário.
    # Use uma conexão curta e descarte somente a métrica se o SQLite estiver ocupado.
    if not request.path.startswith(("/static/", "/desenvolvedor")) and request.path != "/api/chat":
        banco_metricas = None
        try:
            banco_metricas = sqlite3.connect("jogadores.db", timeout=0.15)
            banco_metricas.execute("PRAGMA busy_timeout = 150")
            banco_metricas.execute(
                "INSERT INTO eventos_site (rota, metodo, status) VALUES (?, ?, ?)",
                (request.path[:180], request.method[:10], int(response.status_code))
            )
            banco_metricas.commit()
        except sqlite3.OperationalError:
            pass
        except Exception:
            pass
        finally:
            if banco_metricas is not None:
                banco_metricas.close()

    return response


# CONFIGURAÇÃO DO GMAIL
SMTP_EMAIL = os.environ.get("SMTP_EMAIL", "")
SMTP_SENHA_APP = os.environ.get("SMTP_SENHA_APP", "")

# BANCO DE DADOS
def conectar():
    # Timeout moderado para operações reais do usuário; telemetria é separada.
    banco = sqlite3.connect("jogadores.db", timeout=5)
    banco.execute("PRAGMA busy_timeout = 5000")
    banco.execute("PRAGMA synchronous = NORMAL")
    return banco


def criar_banco():
    banco = conectar()
    # WAL permite leituras simultâneas enquanto uma gravação acontece.
    # O busy_timeout reduz falhas quando duas gravações coincidem.
    banco.execute("PRAGMA journal_mode = WAL")
    cursor = banco.cursor()

    # TABELA DE JOGADORES
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS jogadores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            senha TEXT NOT NULL
        )
    """)

    # CONTAS DE DESENVOLVEDOR (senha armazenada como hash PBKDF2)
    banco.execute("""
        CREATE TABLE IF NOT EXISTS desenvolvedores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            senha_hash TEXT NOT NULL,
            nome TEXT NOT NULL DEFAULT '',
            email TEXT NOT NULL DEFAULT '',
            nivel TEXT NOT NULL DEFAULT 'DESENVOLVEDOR'
        )
    """)
    # Migração compatível com bancos já existentes.
    colunas_dev = {linha[1] for linha in banco.execute("PRAGMA table_info(desenvolvedores)")}
    for coluna, definicao in (
        ("nome", "TEXT NOT NULL DEFAULT ''"),
        ("email", "TEXT NOT NULL DEFAULT ''"),
        ("nivel", "TEXT NOT NULL DEFAULT 'DESENVOLVEDOR'"),
    ):
        if coluna not in colunas_dev:
            banco.execute(f"ALTER TABLE desenvolvedores ADD COLUMN {coluna} {definicao}")

    # Tentativas de acesso MASTER: apenas HMAC do endereço é persistido.
    banco.execute("""
        CREATE TABLE IF NOT EXISTS tentativas_acesso_master (
            cliente_hash TEXT PRIMARY KEY,
            tentativas INTEGER NOT NULL DEFAULT 0,
            bloqueado_ate REAL NOT NULL DEFAULT 0,
            atualizado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
    """)

    # CHAT GLOBAL
    banco.execute("""
        CREATE TABLE IF NOT EXISTS mensagens_chat (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT NOT NULL,
            mensagem TEXT NOT NULL,
            criada_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
    """)

    # MONITORAMENTO DO SITE: registra rota, método e status, sem IP ou dados pessoais.
    banco.execute("""
        CREATE TABLE IF NOT EXISTS eventos_site (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rota TEXT NOT NULL,
            metodo TEXT NOT NULL,
            status INTEGER NOT NULL,
            criado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
    """)
    banco.execute("""
        CREATE INDEX IF NOT EXISTS idx_eventos_site_data
        ON eventos_site(criado_em)
    """)

    # Conta de desenvolvedor existente, configurada por variáveis de ambiente.
    dev_usuario = os.environ.get("DEVELOPER_USER", "").strip()
    dev_hash = os.environ.get("DEVELOPER_PASSWORD_HASH", "").strip()
    if dev_usuario and dev_hash:
        banco.execute(
            """
            INSERT INTO desenvolvedores (usuario, senha_hash, nome, email, nivel)
            VALUES (?, ?, ?, ?, 'DESENVOLVEDOR')
            ON CONFLICT(usuario) DO UPDATE SET senha_hash = excluded.senha_hash
            """,
            (dev_usuario, dev_hash, dev_usuario, "")
        )

    # Conta MASTER independente. O hash é configurado como segredo no ambiente,
    # nunca armazenado no repositório ou em texto puro no banco.
    master_usuario = os.environ.get("MASTER_USER", "master").strip() or "master"
    master_hash = os.environ.get("MASTER_PASSWORD_HASH", "").strip()
    master_access_key = os.environ.get("MASTER_ACCESS_KEY", "")
    if master_usuario and (master_hash or len(master_access_key) >= 32):
        banco.execute(
            """
            INSERT INTO desenvolvedores (usuario, senha_hash, nome, email, nivel)
            VALUES (?, ?, ?, ?, 'MASTER')
            ON CONFLICT(usuario) DO UPDATE SET
                senha_hash = excluded.senha_hash,
                nome = excluded.nome,
                email = excluded.email,
                nivel = 'MASTER'
            """,
            (
                master_usuario,
                master_hash or "ACESSO_EXCLUSIVO_POR_CHAVE",
                os.environ.get("MASTER_DISPLAY_NAME", master_usuario).strip(),
                os.environ.get("MASTER_EMAIL", "").strip().lower()
            )
        )

    # TABELA DE ITENS
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS itens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            descricao TEXT,
            imagem TEXT
        )
    """)

    # BUILDS PRÓPRIAS / CURADORIA EDITORIAL
    banco.execute("""
        CREATE TABLE IF NOT EXISTS builds_curadas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campeao TEXT NOT NULL,
            rota TEXT NOT NULL,
            titulo TEXT NOT NULL,
            itens TEXT NOT NULL,
            runas TEXT DEFAULT '',
            feiticos TEXT DEFAULT '',
            ordem_habilidades TEXT DEFAULT '',
            observacao TEXT DEFAULT '',
            fonte_nome TEXT NOT NULL,
            fonte_url TEXT NOT NULL,
            patch TEXT DEFAULT '',
            prioridade INTEGER NOT NULL DEFAULT 0,
            ativo INTEGER NOT NULL DEFAULT 1,
            atualizado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
    """)
    # Migração compatível: adiciona dados amostrais às builds já cadastradas.
    colunas_builds = {
        linha[1] for linha in banco.execute("PRAGMA table_info(builds_curadas)").fetchall()
    }
    novas_colunas_builds = {
        "amostra_inicio": "TEXT NOT NULL DEFAULT ''",
        "amostra_fim": "TEXT NOT NULL DEFAULT ''",
        "partidas": "INTEGER NOT NULL DEFAULT 0",
        "vitorias_amostra": "INTEGER NOT NULL DEFAULT 0",
        "presenca": "REAL NOT NULL DEFAULT 0"
    }
    for nome, tipo in novas_colunas_builds.items():
        if nome not in colunas_builds:
            banco.execute(f"ALTER TABLE builds_curadas ADD COLUMN {nome} {tipo}")

    banco.execute("""
        CREATE INDEX IF NOT EXISTS idx_builds_curadas_busca
        ON builds_curadas(campeao, rota, ativo, prioridade DESC)
    """)
    # BUILDS EDITORIAIS EXTERNAS: dados separados das amostras estatísticas.
    banco.execute("""
        CREATE TABLE IF NOT EXISTS builds_externas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campeao TEXT NOT NULL,
            rota TEXT NOT NULL,
            titulo TEXT NOT NULL,
            itens TEXT NOT NULL,
            runas TEXT DEFAULT '',
            feiticos TEXT DEFAULT '',
            ordem_habilidades TEXT DEFAULT '',
            observacao TEXT DEFAULT '',
            fonte_nome TEXT NOT NULL,
            fonte_url TEXT NOT NULL,
            patch TEXT DEFAULT '',
            data_fonte TEXT NOT NULL,
            atualizado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            UNIQUE(campeao, rota, titulo, fonte_url)
        )
    """)
    # BUILDS DE JOGADORES BR: somente registros com jogador, amostra e fonte verificáveis.
    banco.execute("""
        CREATE TABLE IF NOT EXISTS builds_jogadores_br (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campeao TEXT NOT NULL,
            rota TEXT NOT NULL,
            player_key TEXT NOT NULL,
            player_nick TEXT NOT NULL,
            player_tag TEXT NOT NULL DEFAULT '',
            elo TEXT NOT NULL DEFAULT '',
            titulo TEXT NOT NULL,
            itens TEXT NOT NULL,
            runas TEXT DEFAULT '',
            feiticos TEXT DEFAULT '',
            ordem_habilidades TEXT DEFAULT '',
            observacao TEXT DEFAULT '',
            patch TEXT DEFAULT '',
            servidor TEXT NOT NULL DEFAULT 'BR',
            amostra_inicio TEXT NOT NULL,
            amostra_fim TEXT NOT NULL,
            partidas INTEGER NOT NULL,
            vitorias INTEGER NOT NULL,
            fonte_url TEXT NOT NULL,
            atualizado_em TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
    """)
    banco.execute("""
        CREATE INDEX IF NOT EXISTS idx_builds_jogadores_br_busca
        ON builds_jogadores_br(campeao, servidor, amostra_fim, partidas)
    """)

    # Builds editoriais não são pré-preenchidas para um único campeão.
    # Cada registro externo deve entrar por uma fonte identificável e ser
    # exibido com sua data; isso evita dar vantagem artificial ao Aatrox
    # em instalações novas. Registros já existentes no banco são preservados.


    # VERIFICAR COLUNAS DOS JOGADORES
    colunas = {
        linha[1]
        for linha in banco.execute(
            "PRAGMA table_info(jogadores)"
        ).fetchall()
    }

    novas_colunas = {
        "nick": "TEXT DEFAULT ''",
        "elo": "TEXT DEFAULT 'Sem elo'",
        "vitorias": "INTEGER DEFAULT 0",
        "derrotas": "INTEGER DEFAULT 0",
        "campeao": "TEXT DEFAULT ''",
        "foto": "TEXT DEFAULT ''",
        "id_wildrift": "TEXT DEFAULT ''",
        "email": "TEXT DEFAULT ''",
        "email_verificado": "INTEGER DEFAULT 0",
        "email_codigo_hash": "TEXT DEFAULT ''",
        "email_codigo_expira": "TEXT DEFAULT ''",
        "recuperacao_codigo_hash": "TEXT DEFAULT ''",
        "recuperacao_codigo_expira": "TEXT DEFAULT ''"
    }

    for nome, tipo in novas_colunas.items():
        if nome not in colunas:
            banco.execute(
                f"ALTER TABLE jogadores ADD COLUMN {nome} {tipo}"
            )

    banco.commit()
    banco.close()

# BUSCA GLOBAL E META
CAMPEOES_PESQUISA = [
    "Aatrox",
    "Ahri",
    "Akali",
    "Akshan",
    "Alistar",
    "Ambessa",
    "Amumu",
    "Annie",
    "Ashe",
    "Aurelion Sol",
    "Aurora",
    "Bardo",
    "Blitzcrank",
    "Brand",
    "Braum",
    "Caitlyn",
    "Camille",
    "Cho'Gath",
    "Corki",
    "Darius",
    "Diana",
    "Dr. Mundo",
    "Draven",
    "Ekko",
    "Evelynn",
    "Ezreal",
    "Fiddlesticks",
    "Fiora",
    "Fizz",
    "Galio",
    "Garen",
    "Gnar",
    "Gragas",
    "Graves",
    "Gwen",
    "Hecarim",
    "Heimerdinger",
    "Hwei",
    "Irelia",
    "Janna",
    "Jarvan IV",
    "Jax",
    "Jayce",
    "Jhin",
    "Jinx",
    "K'Sante",
    "Kai'Sa",
    "Kalista",
    "Karma",
    "Kassadin",
    "Katarina",
    "Kayle",
    "Kayn",
    "Kennen",
    "Kha'Zix",
    "Kindred",
    "Kog'Maw",
    "Lee Sin",
    "Leona",
    "Lillia",
    "Lissandra",
    "Lucian",
    "Lulu",
    "Lux",
    "Malphite",
    "Maokai",
    "Master Yi",
    "Mel",
    "Milio",
    "Miss Fortune",
    "Mordekaiser",
    "Morgana",
    "Nami",
    "Nasus",
    "Nautilus",
    "Nidalee",
    "Nilah",
    "Nocturne",
    "Norra",
    "Nunu e Willump",
    "Olaf",
    "Orianna",
    "Ornn",
    "Pantheon",
    "Poppy",
    "Pyke",
    "Rakan",
    "Rammus",
    "Rek'Sai",
    "Rell",
    "Renekton",
    "Rengar",
    "Riven",
    "Rumble",
    "Ryze",
    "Samira",
    "Senna",
    "Seraphine",
    "Sett",
    "Shen",
    "Shyvana",
    "Singed",
    "Sion",
    "Sivir",
    "Skarner",
    "Smolder",
    "Sona",
    "Soraka",
    "Swain",
    "Sylas",
    "Syndra",
    "Taliyah",
    "Talon",
    "Teemo",
    "Thresh",
    "Tristana",
    "Tryndamere",
    "Twisted Fate",
    "Twitch",
    "Urgot",
    "Varus",
    "Vayne",
    "Veigar",
    "Vel'Koz",
    "Vex",
    "Vi",
    "Viego",
    "Viktor",
    "Vladimir",
    "Volibear",
    "Warwick",
    "Wukong",
    "Xayah",
    "Xin Zhao",
    "Yasuo",
    "Yone",
    "Yunara",
    "Yuumi",
    "Zed",
    "Zeri",
    "Ziggs",
    "Zilean",
    "Zoe",
    "Zyra"
]

@app.route("/buscar")
def buscar():
    termo = request.args.get("q", "").strip()[:70]
    normalizar = lambda valor: unicodedata.normalize("NFKD", valor).encode("ascii", "ignore").decode("ascii").casefold()
    encontrados = [nome for nome in CAMPEOES_PESQUISA if termo and normalizar(termo) in normalizar(nome)]
    if not termo:
        conteudo = """<section class="card"><h1>Busca do League Of Desgraça</h1><p>Digite o nome de um campeão ou explore as seções do portal.</p><a class="botao" href="/campeoes">Explorar campeões</a> <a class="botao" href="/builds">Ver builds</a> <a class="botao" href="/itens">Ver itens</a></section>"""
    elif encontrados:
        itens = "".join(f'<a class="resultado-busca" href="/campeao/{quote(nome)}"><span>⚔</span><b>{escape(nome)}</b><span>Ver campeão →</span></a>' for nome in encontrados)
        conteudo = f'<section class="card"><span class="inicio-selo">RESULTADOS DA BUSCA</span><h1>Resultados para “{escape(termo)}”</h1><div class="resultados-busca">{itens}</div></section>'
    else:
        conteudo = f'<section class="card"><span class="inicio-selo">NENHUM RESULTADO</span><h1>Não encontramos “{escape(termo)}”</h1><p>Tente outro nome ou navegue pelas seções do portal.</p><a class="botao" href="/campeoes">Ver campeões</a> <a class="botao" href="/builds">Explorar builds</a></section>'
    return pagina("Busca", conteudo)


@app.route("/meta")
def meta():
    conteudo = """
    <section class="meta-hero">
        <span class="inicio-selo">ESTRATÉGIA E EVOLUÇÃO</span>
        <h1>Meta do Wild Rift</h1>
        <p>Encontre campeões para estudar, explore combinações e consulte as builds disponíveis no portal.</p>
        <div class="inicio-acoes"><a class="botao" href="/builds">Explorar builds</a><a class="botao botao-secundario" href="/campeoes">Ver campeões</a></div>
    </section>
    <section class="meta-grid">
        <a class="atalho-jogo" href="/campeoes"><span class="atalho-icone">⚔</span><span class="atalho-texto"><b>Campeões</b><small>Conheça os estilos de jogo.</small></span></a>
        <a class="atalho-jogo" href="/builds"><span class="atalho-icone">▱</span><span class="atalho-texto"><b>Builds</b><small>Consulte combinações disponíveis.</small></span></a>
        <a class="atalho-jogo" href="/itens"><span class="atalho-icone">✦</span><span class="atalho-texto"><b>Itens</b><small>Veja efeitos e possibilidades.</small></span></a>
    </section>
    <p class="meta-nota">As tendências mudam conforme atualizações e balanceamentos. Consulte as páginas de campeões e builds para conferir as informações disponíveis.</p>
    """
    return pagina("Meta", conteudo)


# PAGINA INICIAL
@app.route("/")
def inicio():
    if "usuario" in session:
        saudacao = f'Bem-vindo de volta, {escape(session["usuario"])}!'
        acao_conta = '<a class="hero-cta hero-cta-secundario" href="/perfil">Meu perfil <span>→</span></a>'
    else:
        saudacao = "O seu hub completo de <em>Wild Rift!</em>"
        acao_conta = '<a class="hero-cta hero-cta-secundario" href="/cadastro">Criar minha conta <span>→</span></a>'

    atalhos = """
    <section class="inicio-atalhos" aria-label="Áreas do portal">
        <a class="atalho-jogo" href="/campeoes"><span class="atalho-icone">♜</span><span class="atalho-texto"><b>Campeões</b><small>Veja todos os campeões do Wild Rift.</small></span></a>
        <a class="atalho-jogo" href="/builds"><span class="atalho-icone">⚔</span><span class="atalho-texto"><b>Builds</b><small>As melhores combinações disponíveis.</small></span></a>
        <a class="atalho-jogo" href="/itens"><span class="atalho-icone">▱</span><span class="atalho-texto"><b>Itens</b><small>Conheça os itens e efeitos.</small></span></a>
        <a class="atalho-jogo" href="/jogadores"><span class="atalho-icone">🏆</span><span class="atalho-texto"><b>Ranking</b><small>Veja os jogadores da comunidade.</small></span></a>
        <a class="atalho-jogo" href="/meta"><span class="atalho-icone">▥</span><span class="atalho-texto"><b>Meta</b><small>Tendências e estratégias em destaque.</small></span></a>
    </section>
    """
    destaques = """
    <section class="destaques-semana">
        <div class="secao-titulo"><h2><span>ϟ</span> Destaques da Semana</h2><a href="/campeoes">Ver mais <b>›</b></a></div>
        <div class="destaques-grade">
            <a class="destaque-campeao" href="/campeao/Aatrox"><img src="https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Aatrox_0.jpg" alt="Aatrox" loading="lazy"><span><b>Aatrox</b><small>O campeão Darkin</small></span></a>
            <a class="destaque-campeao" href="/campeao/Jinx"><img src="https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Jinx_0.jpg" alt="Jinx" loading="lazy"><span><b>Jinx</b><small>A Mina-Louca de Zaun</small></span></a>
            <a class="destaque-campeao" href="/campeao/Yasuo"><img src="https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Yasuo_0.jpg" alt="Yasuo" loading="lazy"><span><b>Yasuo</b><small>O Imperdoável</small></span></a>
            <a class="destaque-campeao" href="/campeao/Ahri"><img src="https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Ahri_0.jpg" alt="Ahri" loading="lazy"><span><b>Ahri</b><small>A Raposa de Nove Caudas</small></span></a>
        </div>
    </section>
    """
    conteudo = f"""
    <section class="home-hero">
        <div class="hero-mascote"><img src="/static/poro-league-desgraca.webp" alt="Poro mascote do League Of Desgraça"></div>
        <div class="hero-copy">
            <span class="hero-coroa">♛</span><span class="hero-overline">LEAGUE OF</span>
            <h1>DESGRAÇA</h1><h2>{saudacao}</h2>
            <p>Builds, campeões, itens, meta, ranking, dicas e muito mais para você evoluir no Wild Rift.</p>
            <div class="hero-acoes"><a class="hero-cta" href="/campeoes"><span>⚔</span> Explorar Campeões <b>›</b></a><a class="hero-cta hero-cta-secundario" href="/meta"><span>↗</span> Ver o Meta Atual <b>›</b></a>{acao_conta}</div>
        </div>
    </section>
    {atalhos}
    {destaques}
    """
    return pagina("Início", conteudo)


# CADASTRO

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():

    if request.method == "POST":
        usuario = request.form["usuario"].strip()
        senha = request.form["senha"]

        if not usuario or len(usuario) > 30:
            return pagina("Cadastro", """
            <div class="card">
                <h2>Nome inválido!</h2>
                <a href="/cadastro">Voltar</a>
            </div>
            """)

        if len(senha) < 6:
            return pagina("Cadastro", """
            <div class="card">
                <h2>A senha precisa ter pelo menos 6 caracteres!</h2>
                <a href="/cadastro">Voltar</a>
            </div>
            """)

        senha_hash = generate_password_hash(senha)

        try:
            banco = conectar()
            banco.execute(
                "INSERT INTO jogadores (usuario, senha) VALUES (?, ?)",
                (usuario, senha_hash)
            )
            banco.commit()
            banco.close()

            return pagina("Sucesso", """
            <div class="card">
                <h2>CONTA CRIADA! 🎉</h2>
                <p>Seu cadastro foi realizado.</p>
                <a class="botao" href="/login">FAZER LOGIN</a>
            </div>
            """)

        except sqlite3.IntegrityError:
            return pagina("Cadastro", """
            <div class="card">
                <h2>Esse usuário já existe!</h2>
                <a href="/cadastro">Tentar novamente</a>
            </div>
            """)

    conteudo = """
    <div class="card">
        <h2>CRIAR CONTA</h2>

        <form method="POST">
            <label>Nome de jogador:</label>
            <input name="usuario" maxlength="30"
                   placeholder="Digite seu usuário" required>

            <label>Senha:</label>
            <input type="password" name="senha"
                   minlength="6" 
                   placeholder="Mínimo 6 caracteres"
                   required>

            <button type="submit">CADASTRAR</button>
        </form>
    </div>
    """

    return pagina("Cadastro", conteudo)


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        usuario = request.form["usuario"].strip()
        senha = request.form["senha"]

        banco = conectar()

        jogador = banco.execute(
            "SELECT senha FROM jogadores WHERE usuario = ?",
            (usuario,)
        ).fetchone()

        banco.close()

        if jogador and check_password_hash(jogador[0], senha):
            session["usuario"] = usuario
            return redirect("/")

        return pagina("Login", """
        <div class="card">
            <h2>Usuário ou senha incorretos!</h2>
            <a href="/login">Tentar novamente</a>
        </div>
        """)

    conteudo = """
    <div class="card">
        <h2>ENTRAR NA CONTA</h2>

        <form method="POST">
            <label>Usuário:</label>
            <input name="usuario" required>

            <label>Senha:</label>
            <input type="password" name="senha" required>

            <button type="submit">ENTRAR</button>
        </form>
        <p><a href="/recuperar-senha">Esqueci minha senha</a></p>
    </div>
    """

    return pagina("Login", conteudo)



# ==========================================================
# VINCULAÇÃO DE E-MAIL E RECUPERAÇÃO DE SENHA
# ==========================================================

def enviar_codigo_email(destinatario, codigo, assunto, finalidade):
    """Envia códigos por API HTTPS (Resend) ou SMTP apenas quando explicitamente escolhido."""
    texto = (
        f"Seu código para {finalidade} no League Of Desgraça é: {codigo}\n\n"
        "Este código expira em 10 minutos. Se você não solicitou isso, ignore este e-mail."
    )
    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    email_from = os.environ.get("EMAIL_FROM", "").strip()

    # Render Free bloqueia SMTP de saída nas portas 25, 465 e 587.
    # A API HTTPS do Resend funciona sem depender dessas portas.
    if resend_key:
        if not email_from:
            raise RuntimeError("Configure EMAIL_FROM com um remetente verificado no provedor de e-mail.")
        payload = json.dumps({
            "from": email_from,
            "to": [destinatario],
            "subject": assunto,
            "text": texto
        }).encode("utf-8")
        requisicao = Request(
            "https://api.resend.com/emails",
            data=payload,
            headers={
                "Authorization": "Bearer " + resend_key,
                "Content-Type": "application/json"
            },
            method="POST"
        )
        try:
            with urlopen(requisicao, timeout=20) as resposta:
                retorno = json.loads(resposta.read().decode("utf-8"))
            if not isinstance(retorno, dict) or not retorno.get("id"):
                raise RuntimeError("O provedor de e-mail não confirmou o envio.")
            return retorno["id"]
        except HTTPError as erro:
            detalhe = erro.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError("Falha no envio pelo provedor de e-mail (HTTP "
                               + str(erro.code) + "): " + detalhe) from erro
        except URLError as erro:
            raise RuntimeError("Não foi possível conectar ao provedor de e-mail.") from erro

    # SMTP fica disponível somente como alternativa explicitamente selecionada,
    # por exemplo em ambiente local; não é adequado ao Render Free.
    if os.environ.get("EMAIL_PROVIDER", "").strip().lower() == "smtp":
        if not SMTP_EMAIL or not SMTP_SENHA_APP:
            raise RuntimeError("Configure SMTP_EMAIL e SMTP_SENHA_APP para usar SMTP.")
        mensagem = EmailMessage()
        mensagem["Subject"] = assunto
        mensagem["From"] = SMTP_EMAIL
        mensagem["To"] = destinatario
        mensagem.set_content(texto)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as servidor:
            servidor.login(SMTP_EMAIL, SMTP_SENHA_APP)
            servidor.send_message(mensagem)
        return "smtp-enviado"

    raise RuntimeError("Configure RESEND_API_KEY e EMAIL_FROM no Render para habilitar e-mails.")


def gerar_codigo():
    return f"{secrets.randbelow(1000000):06d}"


def hash_codigo(codigo):
    return hashlib.sha256(codigo.encode("utf-8")).hexdigest()


@app.route("/vincular-email", methods=["GET", "POST"], strict_slashes=False)
def vincular_email():
    if "usuario" not in session:
        return redirect("/login")

    usuario = session["usuario"]

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return pagina("Vincular e-mail", """
                <div class="card"><h2>E-mail inválido.</h2>
                <a class="botao" href="/vincular-email">Tentar novamente</a></div>
            """)

        banco = conectar()
        existente = banco.execute(
            "SELECT usuario FROM jogadores WHERE email=? AND usuario<>?",
            (email, usuario)
        ).fetchone()
        if existente:
            banco.close()
            return pagina("Vincular e-mail", """
                <div class="card"><h2>Esse e-mail já está vinculado a outra conta.</h2>
                <a class="botao" href="/vincular-email">Voltar</a></div>
            """)

        codigo = gerar_codigo()
        expira = (datetime.utcnow() + timedelta(minutes=10)).isoformat()
        banco.execute("""
            UPDATE jogadores
            SET email=?, email_verificado=0,
                email_codigo_hash=?, email_codigo_expira=?
            WHERE usuario=?
        """, (email, hash_codigo(codigo), expira, usuario))
        banco.commit()
        banco.close()

        try:
            enviar_codigo_email(
                email, codigo, "Confirme seu e-mail - League Of Desgraça",
                "confirmar seu e-mail"
            )
        except Exception:
            banco = conectar()
            banco.execute("""
                UPDATE jogadores
                SET email_codigo_hash='', email_codigo_expira=''
                WHERE usuario=?
            """, (usuario,))
            banco.commit()
            banco.close()
            return pagina("Erro no envio", """
                <div class="card"><h2>Não foi possível enviar o e-mail.</h2>
                <p>O envio depende das variáveis SMTP_EMAIL e SMTP_SENHA_APP configuradas no Render.</p>
                <a class="botao" href="/vincular-email">Tentar novamente</a></div>
            """)

        return redirect("/confirmar-email")

    banco = conectar()
    registro = banco.execute(
        "SELECT email, email_verificado FROM jogadores WHERE usuario=?",
        (usuario,)
    ).fetchone()
    banco.close()
    email_atual = escape(registro[0] or "") if registro else ""
    status = ("E-mail verificado ✅" if registro and registro[1]
              else "E-mail ainda não verificado.")
    conteudo = f"""
    <div class="card">
        <h2>📧 VINCULAR E-MAIL</h2>
        <p>{status}</p>
        <form method="POST">
            <label>Seu endereço de e-mail:</label>
            <input type="email" name="email" value="{email_atual}"
                   placeholder="voce@gmail.com" required>
            <button type="submit">ENVIAR CÓDIGO</button>
        </form>
    </div>
    """
    return pagina("Vincular e-mail", conteudo)


@app.route("/confirmar-email", methods=["GET", "POST"])
def confirmar_email():
    if "usuario" not in session:
        return redirect("/login")

    if request.method == "POST":
        codigo = request.form.get("codigo", "").strip()
        if not re.fullmatch(r"\d{6}", codigo):
            return pagina("Confirmar e-mail", """
                <div class="card"><h2>Digite o código de 6 números.</h2>
                <a class="botao" href="/confirmar-email">Voltar</a></div>
            """)

        banco = conectar()
        registro = banco.execute("""
            SELECT email_codigo_hash, email_codigo_expira
            FROM jogadores WHERE usuario=?
        """, (session["usuario"],)).fetchone()

        valido = False
        if registro and registro[0] and registro[1]:
            try:
                valido = (
                    secrets.compare_digest(registro[0], hash_codigo(codigo))
                    and datetime.fromisoformat(registro[1]) >= datetime.utcnow()
                )
            except ValueError:
                valido = False

        if valido:
            banco.execute("""
                UPDATE jogadores
                SET email_verificado=1,
                    email_codigo_hash='', email_codigo_expira=''
                WHERE usuario=?
            """, (session["usuario"],))
            banco.commit()
            banco.close()
            return pagina("E-mail confirmado", """
                <div class="card"><h2> E-MAIL CONFIRMADO! ✅</h2>
                <p>Seu e-mail está pronto para recuperação de senha.</p>
                <a class="botao" href="/perfil">IR PARA MEU PERFIL</a>
                <a href="/">Voltar ao início</a></div>
            """)

        banco.close()
        return pagina("Código inválido", """
            <div class="card"><h2>Código inválido ou expirado.</h2>
            <a class="botao" href="/vincular-email">Solicitar outro código</a></div>
        """)

    return pagina("Confirmar e-mail", """
        <div class="card">
            <h2>🔐 CONFIRMAR E-MAIL</h2>
            <p>Digite o código de 6 números enviado para seu e-mail.</p>
            <form method="POST">
                <input name="codigo" inputmode="numeric" pattern="[0-9]{6}"
                       maxlength="6" placeholder="000000" required>
                <button type="submit">CONFIRMAR</button>
            </form>
        </div>
    """)


@app.route("/recuperar-senha", methods=["GET", "POST"])
def recuperar_senha():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        session.pop("recuperacao_usuario", None)

        banco = conectar()
        registro = banco.execute("""
            SELECT usuario FROM jogadores
            WHERE lower(email)=? AND email_verificado=1
        """, (email,)).fetchone()

        # A resposta é igual para e-mails existentes e inexistentes.
        if registro:
            usuario = registro[0]
            codigo = gerar_codigo()
            expira = (datetime.utcnow() + timedelta(minutes=10)).isoformat()
            banco.execute("""
                UPDATE jogadores
                SET recuperacao_codigo_hash=?, recuperacao_codigo_expira=?
                WHERE usuario=?
            """, (hash_codigo(codigo), expira, usuario))
            banco.commit()
            session["recuperacao_usuario"] = usuario
        banco.close()

        if registro:
            try:
                enviar_codigo_email(
                    email, codigo, "Recuperação de senha - League Of Desgraça",
                    "redefinir sua senha"
                )
            except Exception:
                banco = conectar()
                banco.execute("""
                    UPDATE jogadores
                    SET recuperacao_codigo_hash='', recuperacao_codigo_expira=''
                    WHERE usuario=?
                """, (usuario,))
                banco.commit()
                banco.close()
                session.pop("recuperacao_usuario", None)
                return pagina("Erro no envio", """
                    <div class="card"><h2>Não foi possível enviar o código.</h2>
                    <p>Confira a configuração do Gmail no main.py.</p>
                    <a class="botao" href="/recuperar-senha">Tentar novamente</a></div>
                """)

        return pagina("Recuperação de senha", """
            <div class="card">
                <h2>📩 SOLICITAÇÃO RECEBIDA</h2>
                <p>Se existir uma conta com esse e-mail verificado, enviaremos um código.</p>
                <a class="botao" href="/redefinir-senha">CONTINUAR</a>
                <a href="/login">Voltar ao login</a>
            </div>
        """)

    return pagina("Recuperar senha", """
        <div class="card">
            <h2>🔑 ESQUECI MINHA SENHA</h2>
            <p>Informe o e-mail verificado vinculado à sua conta.</p>
            <form method="POST">
                <input type="email" name="email" placeholder="Seu e-mail" required>
                <button type="submit">ENVIAR CÓDIGO</button>
            </form>
            <a href="/login">Voltar ao login</a>
        </div>
    """)


@app.route("/redefinir-senha", methods=["GET", "POST"])
def redefinir_senha():
    usuario = session.get("recuperacao_usuario")
    if not usuario:
        return redirect("/recuperar-senha")

    if request.method == "POST":
        codigo = request.form.get("codigo", "").strip()
        senha = request.form.get("senha", "")
        confirmar = request.form.get("confirmar", "")

        if not re.fullmatch(r"\d{6}", codigo):
            erro = "O código deve ter 6 números."
        elif len(senha) < 6:
            erro = "A nova senha precisa ter pelo menos 6 caracteres."
        elif senha != confirmar:
            erro = "As senhas não conferem."
        else:
            erro = ""

        if erro:
            return pagina("Redefinir senha", f"""
                <div class="card"><h2>{escape(erro)}</h2>
                <a class="botao" href="/redefinir-senha">Tentar novamente</a></div>
            """)

        banco = conectar()
        registro = banco.execute("""
            SELECT recuperacao_codigo_hash, recuperacao_codigo_expira
            FROM jogadores WHERE usuario=?
        """, (usuario,)).fetchone()

        valido = False
        if registro and registro[0] and registro[1]:
            try:
                valido = (
                    secrets.compare_digest(registro[0], hash_codigo(codigo))
                    and datetime.fromisoformat(registro[1]) >= datetime.utcnow()
                )
            except ValueError:
                valido = False

        if not valido:
            banco.close()
            return pagina("Código inválido", """
                <div class="card"><h2>Código inválido ou expirado.</h2>
                <a class="botao" href="/recuperar-senha">Solicitar outro código</a></div>
            """)

        banco.execute("""
            UPDATE jogadores
            SET senha=?, recuperacao_codigo_hash='',
                recuperacao_codigo_expira=''
            WHERE usuario=?
        """, (generate_password_hash(senha), usuario))
        banco.commit()
        banco.close()
        session.pop("recuperacao_usuario", None)

        return pagina("Senha alterada", """
            <div class="card"><h2>SENHA ALTERADA! ✅</h2>
            <p>Agora você pode entrar com sua nova senha.</p>
            <a class="botao" href="/login">FAZER LOGIN</a></div>
        """)

    return pagina("Redefinir senha", """
        <div class="card">
            <h2>🔐 REDEFINIR SENHA</h2>
            <form method="POST">
                <label>Código recebido:</label>
                <input name="codigo" inputmode="numeric" pattern="[0-9]{6}"
                       maxlength="6" placeholder="000000" required>
                <label>Nova senha:</label>
                <input type="password" name="senha" minlength="6" required>
                <label>Confirmar nova senha:</label>
                <input type="password" name="confirmar" minlength="6" required>
                <button type="submit">SALVAR NOVA SENHA</button>
            </form>
        </div>
    """)




# RANKING PUBLICO
@app.route("/jogadores")
def jogadores():

    banco = conectar()

    lista = banco.execute("""
        SELECT usuario, nick, elo, vitorias,
               derrotas, id_wildrift
        FROM jogadores
        ORDER BY vitorias DESC, derrotas ASC
    """).fetchall()

    banco.close()

    conteudo = """
    <div class="card">
        <h2>🏆 RANKING LEAGUE OF DESGRAÇA</h2>
        <p>Os guerreiros da comunidade!</p>
    </div>
    """

    if lista:
        for posicao, jogador in enumerate(lista, 1):

            usuario, nick, elo, vitorias, derrotas, id_wildrift = jogador

            nome = escape(nick or usuario)
            elo = escape(elo or "Sem elo")
            id_jogo = escape(id_wildrift or "Não informado")

            total = vitorias + derrotas
            taxa = round((vitorias / total) * 100, 1) if total > 0 else 0

            conteudo += f"""
            <div class="card jogador">
                <h2>#{posicao} - {nome}</h2>

                <p>ID Wild Rift: {id_jogo}</p>
                <p>Elo: {elo}</p>
                <p>Vitórias: {vitorias}</p>
                <p>Derrotas: {derrotas}</p>
                <p>Taxa de vitória: {taxa}%</p>
            </div>
            """
    else:
        conteudo += """
        <div class="card">
            <p>Nenhum jogador cadastrado ainda.</p>
        </div>
        """

    return pagina("Ranking", conteudo)


# VISUAL GLOBAL — IDENTIDADE E-SPORTS
def pagina(titulo, conteudo):
    return render_template_string("""
    <!DOCTYPE html>
    <html lang="pt-br">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <meta name="theme-color" content="#10051d">
        <title>{{ titulo }} - LEAGUE OF DESGRACA</title>
        <link rel="icon" type="image/webp" href="{{ url_for('static', filename='poro-league-desgraca.webp') }}">
        <style>
            :root {
                color-scheme: dark;
                --fundo: #080b16;
                --painel: rgba(15, 20, 38, .92);
                --painel-2: rgba(21, 28, 50, .94);
                --linha: rgba(89, 118, 255, .30);
                --roxo: #9b65ff;
                --azul: #35c8ff;
                --texto: #f4f6ff;
                --suave: #aeb8d2;
            }
            * { box-sizing: border-box; }
            html { min-height: 100%; scroll-behavior: smooth; }
            body {
                margin: 0; min-height: 100vh; color: var(--texto);
                font-family: Inter, "Segoe UI", Arial, sans-serif;
                background-color: var(--fundo);
                background-image:
                    radial-gradient(ellipse at 12% 5%, rgba(83, 62, 190, .27), transparent 38%),
                    radial-gradient(ellipse at 88% 18%, rgba(0, 155, 220, .16), transparent 34%),
                    linear-gradient(135deg, rgba(5, 8, 18, .88), rgba(7, 11, 24, .82)),
                    url("{{ url_for('static', filename='wildrift2.svg') }}");
                background-position: center top;
                background-size: cover;
                background-attachment: fixed;
                line-height: 1.55;
            }
            a { color: #9ddfff; }
            header {
                position: relative; overflow: hidden; text-align: left;
                padding: 30px max(24px, calc((100% - 1320px) / 2));
                background: linear-gradient(105deg, rgba(9, 13, 29, .98), rgba(25, 22, 58, .94) 58%, rgba(9, 32, 54, .94));
                border-bottom: 1px solid rgba(87, 151, 255, .42);
                box-shadow: 0 12px 35px rgba(0,0,0,.34);
            }
            header:after {
                content: ""; position: absolute; width: 38%; height: 2px;
                right: 0; bottom: 0;
                background: linear-gradient(90deg, transparent, var(--azul), var(--roxo));
                box-shadow: 0 0 18px var(--azul);
            }
            header h1 {
                margin: 0; color: #fff; font-size: clamp(22px, 3vw, 32px);
                font-weight: 900; letter-spacing: 2px;
                text-shadow: 0 0 22px rgba(116, 105, 255, .55);
            }
            header p { margin: 5px 0 0; color: #aebee5; letter-spacing: 1.2px; font-size: 12px; text-transform: uppercase; }
            .menu-toggle {
                position:absolute; left:20px; top:50%; transform:translateY(-50%);
                width:46px; height:42px; display:flex; flex-direction:column;
                justify-content:center; align-items:center; gap:6px; padding:7px;
                margin:0; border:1px solid rgba(115,177,255,.55); border-radius:8px;
                background:rgba(8,14,31,.88); cursor:pointer; z-index:5;
            }
            .menu-toggle span { display:block; width:23px; height:2px; border-radius:2px; background:#eaf7ff; transition:transform .2s, opacity .2s; }
            .menu-overlay { position:fixed; inset:0; z-index:40; background:rgba(0,0,0,.66); opacity:0; visibility:hidden; transition:opacity .22s,visibility .22s; }
            .menu-drawer {
                position:fixed; z-index:41; inset:0 auto 0 0; width:min(340px,86vw);
                padding:22px 18px; overflow-y:auto; color:#fff;
                background:linear-gradient(160deg,#111a32,#090d1b 72%);
                border-right:1px solid rgba(74,178,255,.48);
                box-shadow:18px 0 50px rgba(0,0,0,.48);
                transform:translateX(-105%); transition:transform .25s ease;
            }
            body.menu-aberto .menu-overlay { opacity:1; visibility:visible; }
            body.menu-aberto .menu-drawer { transform:translateX(0); }
            .menu-topo { position:relative; display:block; padding:8px 0 20px; border-bottom:1px solid rgba(120,155,255,.24); }
            .menu-banner {
                position:relative; isolation:isolate; width:100%; min-width:0; height:132px; overflow:hidden;
                display:flex; align-items:flex-end; padding:14px;
                border:1px solid rgba(87,207,255,.7); border-radius:11px;
                background:linear-gradient(90deg,rgba(5,10,24,.72),rgba(5,10,24,.08) 72%);
                box-shadow:0 0 20px rgba(53,200,255,.16), inset 0 0 24px rgba(0,0,0,.25);
            }
            .menu-banner-slide { position:absolute; inset:0; z-index:-1; background-position:center 28%; background-size:cover; opacity:0; animation:menu-banner-rotacao 24s infinite; transform:scale(1.04); }
            .menu-banner-slide:nth-child(1) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Aatrox_0.jpg"); animation-delay:0s; }
            .menu-banner-slide:nth-child(2) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Ahri_0.jpg"); animation-delay:4s; }
            .menu-banner-slide:nth-child(3) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Akali_0.jpg"); animation-delay:8s; }
            .menu-banner-slide:nth-child(4) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Jinx_0.jpg"); animation-delay:12s; }
            .menu-banner-slide:nth-child(5) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/LeeSin_0.jpg"); animation-delay:16s; }
            .menu-banner-slide:nth-child(6) { background-image:url("https://ddragon.leagueoflegends.com/cdn/img/champion/splash/Lux_0.jpg"); animation-delay:20s; }
            @keyframes menu-banner-rotacao {
                0%,16.66% { opacity:1; transform:scale(1.10); }
                20%,100% { opacity:0; transform:scale(1.02); }
            }
            .menu-banner strong { position:relative; z-index:1; color:#fff; font-size:13px; letter-spacing:1.2px; text-shadow:0 2px 8px #000; }
            .menu-banner small { display:block; color:#b9eaff; font-size:10px; letter-spacing:1px; margin-top:2px; }
            .menu-fechar { position:absolute; z-index:3; top:15px; right:10px; margin:0; background:rgba(4,9,20,.88); }
            @media(max-width:380px) { .menu-banner { height:112px; padding:10px; } }
            @media(prefers-reduced-motion:reduce) { .menu-banner-slide { animation:none; opacity:0; } .menu-banner-slide:first-child { opacity:1; } }
            .menu-topo strong { display:block; font-size:16px; letter-spacing:1px; }
            .menu-topo small { color:#aebee5; }
            .menu-fechar { margin-left:auto; min-width:38px; width:38px; padding:4px; }
            .menu-links { display:grid; gap:9px; padding-top:18px; }
            .menu-links a { display:block; padding:13px 14px; color:#eaf2ff; text-decoration:none; font-weight:800; font-size:13px; letter-spacing:.5px; border:1px solid rgba(113,146,255,.25); border-radius:8px; background:linear-gradient(120deg,rgba(34,48,82,.8),rgba(13,22,43,.95)); }
            .menu-links a:hover { border-color:#35c8ff; background:linear-gradient(110deg,#50338d,#0b617e); }
            @media (max-width:600px) { .menu-toggle { left:12px; top:14px; transform:none; } header { padding-left:68px; } }
            nav {
                display: flex; align-items: center; justify-content: center;
                flex-wrap: wrap; gap: 9px; padding: 13px 20px;
                background: rgba(7, 10, 22, .92);
                border-bottom: 1px solid rgba(107, 130, 255, .22);
                backdrop-filter: blur(16px);
            }
            nav a {
                position: relative; color: #dce5ff; text-decoration: none;
                padding: 10px 15px; border: 1px solid rgba(122, 145, 255, .24);
                border-radius: 7px; background: linear-gradient(135deg, rgba(32, 39, 73, .88), rgba(15, 23, 45, .95));
                font-size: 12px; font-weight: 800; letter-spacing: .7px;
                transition: transform .2s ease, border-color .2s ease, box-shadow .2s ease, background .2s ease;
            }
            nav a:hover {
                color: #fff; transform: translateY(-2px);
                border-color: var(--azul);
                background: linear-gradient(110deg, rgba(75, 49, 139, .95), rgba(13, 87, 120, .95));
                box-shadow: 0 0 18px rgba(53, 200, 255, .19);
            }
            main { width: min(100% - 44px, 1360px); margin: 34px auto 55px; padding: 0; min-height: 52vh; }
            main > * { min-width: 0; }
            h1, h2, h3, h4 { line-height: 1.2; }
            h2 { color: #c8b4ff; letter-spacing: .35px; }
            p { color: #d6def3; }
            .card, .grupo-itens, .build-secao, .build-campeao, .jogador {
                color: var(--texto) !important;
                background: linear-gradient(145deg, rgba(20, 27, 49, .96), rgba(10, 15, 30, .96)) !important;
                border: 1px solid var(--linha) !important;
                border-radius: 13px !important;
                box-shadow: 0 12px 32px rgba(0,0,0,.26), inset 0 1px 0 rgba(255,255,255,.035) !important;
                backdrop-filter: blur(12px);
            }
            .card { padding: clamp(18px, 2.4vw, 28px); margin: 0 0 20px; }
            .card h2, .grupo-itens h3, .build-secao h3 { color: #c8b4ff; }
            input, select, textarea {
                width: 100%; max-width: 100%; padding: 13px 15px; margin: 8px 0 14px;
                color: #fff; background: rgba(5, 10, 24, .96);
                border: 1px solid rgba(112, 139, 255, .42); border-radius: 8px;
                font: inherit; outline: none; transition: border-color .2s, box-shadow .2s;
            }
            input:focus, select:focus, textarea:focus {
                border-color: var(--azul); box-shadow: 0 0 0 3px rgba(53,200,255,.12);
            }
            label { display: inline-block; color: #dbe5ff; font-weight: 700; margin-top: 7px; }
            button, .botao, .build-fonte-link {
                display: inline-flex; align-items: center; justify-content: center; gap: 8px;
                min-height: 43px; padding: 11px 19px; margin: 7px 5px 7px 0;
                color: #fff !important; text-decoration: none; text-align: center;
                font-size: 13px; font-weight: 900; letter-spacing: .65px;
                border: 1px solid rgba(139, 174, 255, .68); border-radius: 7px;
                background: linear-gradient(110deg, #6339c8, #285eae 58%, #087c9c);
                box-shadow: 0 5px 18px rgba(47, 87, 205, .24), inset 0 1px 0 rgba(255,255,255,.18);
                cursor: pointer; transition: transform .18s ease, filter .18s ease, box-shadow .18s ease;
            }
            button:hover, .botao:hover, .build-fonte-link:hover {
                filter: brightness(1.2); transform: translateY(-2px);
                box-shadow: 0 8px 23px rgba(53, 160, 255, .32), 0 0 14px rgba(155,101,255,.2);
            }
            button:active, .botao:active { transform: translateY(1px) scale(.98); }

            /* Efeitos leves de habilidade nos botões e links de navegação */
            @keyframes efeito-corte {
                0% { opacity: 0; transform: translateX(-120%) skewX(-25deg); }
                35% { opacity: .95; }
                100% { opacity: 0; transform: translateX(220%) skewX(-25deg); }
            }
            @keyframes efeito-energia {
                0% { box-shadow: 0 0 0 rgba(53,200,255,0); }
                45% { box-shadow: 0 0 24px rgba(53,200,255,.75), inset 0 0 18px rgba(155,101,255,.35); }
                100% { box-shadow: 0 0 0 rgba(53,200,255,0); }
            }
            .efeito-habilidade { position: relative; overflow: hidden; isolation: isolate; }
            .efeito-habilidade::after {
                content: ""; position: absolute; z-index: 2; pointer-events: none;
                top: -35%; left: -35%; width: 28%; height: 170%;
                background: linear-gradient(90deg, transparent, rgba(255,255,255,.9), rgba(83,220,255,.55), transparent);
                opacity: 0;
            }
            .efeito-habilidade.animando::after { animation: efeito-corte .48s ease-out; }
            .efeito-habilidade.animando { animation: efeito-energia .55s ease-out; }
            button, .botao, .build-fonte-link, nav a, .atalho-jogo, .campeao-card, .filtro-item {
                -webkit-tap-highlight-color: transparent;
                touch-action: manipulation;
            }
            @media (prefers-reduced-motion: reduce) {
                .efeito-habilidade.animando, .efeito-habilidade.animando::after { animation: none !important; }
            }
            a:focus-visible, button:focus-visible { outline: 2px solid var(--azul); outline-offset: 3px; }
            .jogador { padding: 18px; margin: 12px 0; }
            .destaque { color: #8fe7ff; }
            .grade-campeoes { display: grid; grid-template-columns: repeat(auto-fill, minmax(155px, 1fr)); gap: 15px; }
            .campeao-card {
                min-height: 90px; display: flex; align-items: center; justify-content: center;
                padding: 16px 10px; color: #f5f5ff; text-align: center; font-weight: 900;
                background: linear-gradient(145deg, rgba(36,43,77,.97), rgba(14,20,39,.98));
                border: 1px solid rgba(108,145,255,.38); border-radius: 9px;
                box-shadow: 0 8px 20px rgba(0,0,0,.22);
                transition: transform .2s, border-color .2s, box-shadow .2s;
            }
            .campeao-card:hover { background: linear-gradient(145deg, #453080, #12516c); border-color: var(--azul); transform: translateY(-4px); box-shadow: 0 12px 26px rgba(30,145,220,.2); }
            .inicio-hero {
                position: relative; overflow: hidden; min-height: 430px; padding: clamp(35px, 6vw, 78px);
                display: flex; flex-direction: column; justify-content: center; align-items: flex-start;
                text-align: left; border: 1px solid rgba(116,151,255,.48); border-radius: 14px;
                background: linear-gradient(90deg, rgba(6,10,24,.98), rgba(11,18,39,.84) 60%, rgba(15,28,56,.35)),
                    url("{{ url_for('static', filename='wildrift2.svg') }}") center/cover;
                box-shadow: 0 22px 55px rgba(0,0,0,.4);
            }
            .inicio-selo { color: #78dfff; font-size: 11px; letter-spacing: 2.4px; font-weight: 900; }
            .inicio-hero h2 { max-width: 780px; margin: 14px 0; color: white; font-size: clamp(30px, 5vw, 54px); font-weight: 950; text-shadow: 0 5px 25px #000; }
            .inicio-hero p { max-width: 650px; color: #dce7ff; font-size: clamp(15px, 2vw, 19px); line-height: 1.7; }
            .inicio-acoes { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
            .inicio-atalhos { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 15px; margin-top: 22px; }
            .atalho-jogo {
                min-width: 0; display: flex; align-items: center; gap: 13px; padding: 18px;
                color: white; text-decoration: none; border: 1px solid rgba(107,145,255,.34);
                border-radius: 10px; background: linear-gradient(145deg, rgba(24,32,59,.97), rgba(10,16,32,.98));
                box-shadow: 0 9px 24px rgba(0,0,0,.25); transition: transform .2s, border-color .2s, box-shadow .2s;
            }
            .atalho-jogo:hover { transform: translateY(-4px); border-color: var(--azul); box-shadow: 0 12px 28px rgba(37,151,220,.19); }
            .atalho-icone { flex: 0 0 52px; width: 52px; height: 52px; display: grid; place-items: center; border-radius: 9px; background: linear-gradient(135deg,#7545d7,#176f9c); }
            .atalho-icone svg { width: 34px; height: 34px; fill: none; stroke: white; stroke-width: 2.5; }
            .atalho-texto { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
            .atalho-texto b { font-size: 13px; letter-spacing: .8px; }
            .atalho-texto small { color: var(--suave); font-size: 11px; }
            .atalho-seta { margin-left: auto; color: var(--azul); font-size: 25px; }
            .inicio-hero .botao-secundario { background: linear-gradient(110deg,#202b4b,#151d34); }
            .itens-container, .build-container { max-width: 1240px; margin: auto; }
            .grupo-itens { padding: 20px; margin: 22px 0; }
            .grupo-cabecalho { border-color: rgba(96,147,255,.4); }
            .item-card, .build-item, .build-runa, .build-habilidade {
                color: white; background: linear-gradient(145deg, rgba(31,40,70,.98), rgba(13,19,37,.98));
                border: 1px solid rgba(111,145,255,.32); border-radius: 9px;
                box-shadow: 0 7px 18px rgba(0,0,0,.2);
            }
            .item-card h3 { color: #a9dfff; }
            .item-preco { color: #8fe7ff; }
            .itens-aviso, .itens-fonte { background: rgba(16,25,48,.92); border: 1px solid var(--linha); border-radius: 9px; }
            .filtro-item { color: white; background: #172342; border: 1px solid #5269a5; border-radius: 6px; }
            .filtro-item.ativo { background: linear-gradient(110deg,#6339c8,#087c9c); border-color: var(--azul); }
            .build-campeao { padding: 24px; }
            .build-secao { padding: 20px; margin: 20px 0; }
            footer { text-align: center; padding: 28px 20px; color: #8998bd; background: rgba(5,8,18,.82); border-top: 1px solid rgba(107,130,255,.2); font-size: 12px; letter-spacing: .5px; }
            @media (min-width: 1500px) { main { width: min(100% - 64px, 1440px); } }
            @media (max-width: 900px) {
                .inicio-atalhos { grid-template-columns: repeat(2,minmax(0,1fr)); }
                main { width: min(100% - 32px, 1360px); }
            }
            @media (max-width: 600px) {
                body { background-attachment: scroll; }
                header { padding: 22px 18px; }
                nav { justify-content: flex-start; gap: 7px; padding: 10px; }
                nav a { padding: 9px 11px; font-size: 10px; }
                main { width: calc(100% - 22px); margin: 18px auto 35px; }
                .inicio-hero { min-height: 360px; padding: 28px 20px; align-items: flex-start; }
                .inicio-hero h2 { font-size: 30px; }
                .inicio-hero p { font-size: 15px; }
                .inicio-atalhos { grid-template-columns: 1fr; gap: 10px; }
                .atalho-jogo { padding: 13px; }
                .grade-campeoes { grid-template-columns: repeat(2,minmax(0,1fr)); gap: 9px; }
                .campeao-card { min-height: 76px; padding: 12px 7px; }
                .card, .grupo-itens, .build-secao { padding: 14px; }
                button, .botao { max-width: 100%; }
            }
            @media (prefers-reduced-motion: reduce) {
                *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; animation-duration: .01ms !important; animation-iteration-count: 1 !important; }
            }
            /* PORO — mascote e assistente flutuante */
            .poro-botao{position:fixed;right:22px;bottom:22px;z-index:1000;width:76px;height:76px;padding:0;margin:0;border-radius:50%;display:grid;place-items:center;border:2px solid #d98aff;background:radial-gradient(circle at 34% 22%,#fff 0,#f7eaff 48%,#6c2ba5 100%);box-shadow:0 9px 30px #0009,0 0 0 5px #c76bff25,0 0 28px #a52cff99;cursor:pointer;animation:poro-flutuar 3s ease-in-out infinite;transition:transform .2s,box-shadow .2s}
            .poro-botao:hover{transform:translateY(-4px) scale(1.06);box-shadow:0 12px 34px #000a,0 0 0 7px #d98aff40,0 0 34px #b84cffcc}
            .poro-avatar-svg{width:100%;height:100%;display:block;object-fit:cover;border-radius:50%;overflow:hidden;filter:drop-shadow(0 2px 2px #416b8060)}
            .poro-botao .poro-avatar-svg{width:68px;height:68px}.poro-ponto{position:absolute;right:1px;top:1px;width:13px;height:13px;border:2px solid #081020;border-radius:50%;background:#55e69b}
            @keyframes poro-flutuar{0%,100%{transform:translateY(0) rotate(-2deg)}50%{transform:translateY(-7px) rotate(2deg)}}
            .poro-painel{position:fixed;right:22px;bottom:112px;z-index:1001;width:min(380px,calc(100vw - 28px));height:min(560px,calc(100dvh - 140px));display:none;flex-direction:column;overflow:hidden;color:#f5f8ff;background:linear-gradient(155deg,#21143c,#090f20 78%);border:1px solid #c77bffad;border-radius:20px;box-shadow:0 18px 55px #000a,0 0 30px #a52cff33}
            .poro-painel.aberto{display:flex;animation:poro-entrada .24s ease-out}
            @keyframes poro-entrada{from{opacity:0;transform:translateY(12px) scale(.97)}to{opacity:1;transform:translateY(0) scale(1)}}
            .poro-topo{display:flex;align-items:center;gap:11px;padding:13px 15px;background:linear-gradient(110deg,#48216e,#30245a);border-bottom:1px solid #c77bff66}
            .poro-mini{width:48px;height:48px;flex:0 0 48px;display:grid;place-items:center;border-radius:50%;background:radial-gradient(circle at 35% 25%,#fff,#dff5ff);border:1px solid #bdeaff;box-shadow:0 2px 10px #0005}.poro-mini .poro-avatar-svg{width:45px;height:45px}
            .poro-titulo{flex:1;min-width:0}.poro-titulo strong{display:block;font-size:14px;letter-spacing:1px}.poro-titulo small{color:#b9d9f4;font-size:11px}
            .poro-fechar{min-width:35px;width:35px;height:35px;padding:0;margin:0;border-radius:9px}
            .poro-mensagens{flex:1;min-height:0;overflow:auto;padding:14px;display:flex;flex-direction:column;gap:10px}
            .poro-msg{max-width:88%;padding:10px 12px;border-radius:13px;font-size:13px;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere}
            .poro-msg.bot{align-self:flex-start;color:#eaf6ff;background:#202f4b;border:1px solid #75b2ff33;border-bottom-left-radius:4px}.poro-msg.user{align-self:flex-end;color:#fff;background:linear-gradient(120deg,#6339c8,#087c9c);border-bottom-right-radius:4px}
            .poro-digitando{color:#9dc8e7;font-size:11px;padding:0 14px 7px}.poro-form{display:flex;gap:8px;padding:10px;border-top:1px solid #779edc38;background:#040914bf}
            .poro-form input{flex:1;min-width:0;margin:0;padding:11px;font-size:13px}.poro-form button{min-width:76px;margin:0;padding:8px}
            @media(max-width:600px){.poro-botao{right:14px;bottom:14px;width:68px;height:68px}.poro-botao .poro-avatar-svg{width:61px;height:61px}.poro-painel{right:10px;bottom:92px;width:calc(100vw - 20px);height:min(70dvh,580px)}}
        
            :root{--fundo:#090511;--painel:rgba(22,10,37,.94);--painel-2:rgba(31,13,50,.96);--linha:rgba(199,76,255,.48);--roxo:#d52cff;--azul:#5b9cff;--texto:#faf5ff;--suave:#d5c3e6}
            body{background-color:#090511;background-image:radial-gradient(ellipse at 50% 12%,rgba(113,28,164,.22),transparent 45%),linear-gradient(180deg,rgba(8,4,16,.95),rgba(8,4,16,.98)),url("/static/hero-arena.svg");background-position:center top;background-size:cover;background-attachment:fixed}
            .site-header{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:clamp(10px,1.5vw,24px);min-height:92px;padding:8px clamp(12px,2vw,30px);background:rgba(9,5,17,.96);border-bottom:1px solid rgba(203,65,255,.7);box-shadow:0 5px 28px rgba(0,0,0,.4);backdrop-filter:blur(18px)}
            .site-header:after{content:"";position:absolute;left:0;right:0;bottom:-1px;height:2px;background:linear-gradient(90deg,transparent,#9e28ff,#ed59ff,transparent);box-shadow:0 0 15px #c52cff}
            .brand{display:flex;align-items:center;gap:10px;flex:0 0 auto;color:#fff;text-decoration:none;min-width:230px}
            .brand img{width:78px;height:78px;object-fit:contain;filter:drop-shadow(0 0 9px #bd36ff88)}
            .brand span{display:flex;flex-direction:column;line-height:.9;font-family:Georgia,serif;font-style:italic;font-weight:900;letter-spacing:-1px}
            .brand b{font-size:clamp(16px,1.8vw,25px);color:#fff}
            .brand strong{font-size:clamp(22px,2.5vw,34px);color:#d839ff;text-shadow:0 0 15px #b22cff66}
            .top-nav{display:flex;align-items:center;justify-content:center;gap:clamp(4px,.7vw,12px);flex:1;min-width:0;padding:0;background:transparent;border:0}
            .top-nav a{display:flex;align-items:center;gap:7px;padding:12px 8px;color:#f8efff;text-decoration:none;font-size:clamp(12px,1.15vw,16px);font-weight:800;white-space:nowrap;border:0;border-radius:0;background:transparent;letter-spacing:0}
            .top-nav a:hover,.top-nav a.ativo{color:#f08aff;background:transparent;box-shadow:inset 0 -3px #d83bff;transform:none}
            .header-search{display:flex;align-items:center;gap:7px;flex:0 1 260px;min-width:145px;margin:0;padding:5px 10px;border:1px solid #76608b;border-radius:24px;background:#120c1c}
            .header-search span{font-size:22px;color:#fff}
            .header-search input{min-width:0;margin:0;padding:6px 0;border:0;background:transparent;box-shadow:none;font-size:12px}
            .header-search button{min-width:28px;min-height:28px;margin:0;padding:2px;border:0;background:transparent;box-shadow:none;color:#f3b4ff!important}
            .header-account{width:44px;height:44px;display:grid;place-items:center;flex:0 0 44px;border:1px solid #8c78a4;border-radius:50%;color:#fff;text-decoration:none;font-size:25px;background:#171021}
            .menu-toggle{display:none}.legacy-nav{display:none}
            main{width:min(100% - 58px,1480px);margin:0 auto 48px;padding:0;min-height:52vh}
            .home-hero{position:relative;isolation:isolate;display:grid;grid-template-columns:minmax(280px,.9fr) minmax(0,1.3fr);align-items:center;gap:clamp(22px,4vw,70px);min-height:460px;padding:30px clamp(16px,3vw,48px);overflow:hidden;background:linear-gradient(90deg,rgba(10,5,22,.2),rgba(10,5,22,.66) 42%,rgba(10,5,22,.18)),url("/static/hero-arena.svg") center/cover;border-bottom:1px solid #a22cff66}
            .home-hero:before{content:"";position:absolute;inset:0;z-index:-1;background:linear-gradient(90deg,rgba(13,4,28,.12),rgba(11,5,23,.78) 43%,rgba(10,4,20,.25))}
            .hero-mascote{display:flex;align-items:center;justify-content:center;min-width:0}
            .hero-mascote img{width:min(100%,390px);aspect-ratio:1;object-fit:contain;filter:drop-shadow(0 0 20px #b72bff99)}
            .hero-copy{max-width:720px;padding:12px 0;text-shadow:0 3px 18px #000}
            .hero-coroa{display:block;text-align:center;margin:0 0 2px;color:#e34aff;font-size:64px;line-height:.9;text-shadow:0 0 22px #d02cff}
            .hero-overline{display:block;font-family:Georgia,serif;font-style:italic;font-size:clamp(30px,4vw,58px);font-weight:900;line-height:1;color:#fff}
            .hero-copy h1{margin:0;color:#d92cff;font-family:Georgia,serif;font-style:italic;font-size:clamp(48px,6vw,86px);line-height:.95;letter-spacing:-3px;text-shadow:0 0 22px #a72bff88}
            .hero-copy h2{margin:18px 0 8px;color:#fff;font-size:clamp(19px,2.3vw,30px);font-style:italic}
            .hero-copy h2 em{color:#e45aff}.hero-copy p{max-width:680px;margin:8px 0 18px;color:#f0e8f7;font-size:clamp(15px,1.6vw,21px);line-height:1.45}
            .hero-acoes{display:flex;flex-wrap:wrap;gap:12px}
            .hero-cta{display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:58px;padding:12px 24px;border:1px solid #ed69ff;border-radius:14px;background:linear-gradient(110deg,#a10ce0,#6415a8);box-shadow:0 0 18px #cf3bff88,inset 0 1px #fff8;color:#fff!important;text-decoration:none;font-size:17px;font-weight:900}
            .hero-cta span{font-size:23px}.hero-cta b{font-size:25px}.hero-cta-secundario{background:rgba(12,7,22,.82);box-shadow:none}
            .hero-cta:hover{transform:translateY(-2px);filter:brightness(1.15)}
            .inicio-atalhos{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:18px;margin:0;padding:24px 0 34px;border-bottom:1px solid #a62bff66}
            .atalho-jogo{min-width:0;min-height:112px;display:flex;align-items:center;gap:14px;padding:16px;border:1px solid #c44cff;border-radius:16px;background:linear-gradient(145deg,rgba(45,20,67,.88),rgba(18,10,30,.95));box-shadow:0 0 18px #6d1b9a22;color:#fff;text-decoration:none}
            .atalho-jogo:hover{border-color:#f18bff;box-shadow:0 0 22px #c13dff66;transform:translateY(-3px)}
            .atalho-icone{flex:0 0 58px;width:58px;height:58px;display:grid;place-items:center;border-radius:12px;background:linear-gradient(135deg,#ee79ff,#a328dc);color:#fff;font-size:34px;line-height:1}
            .atalho-texto b{font-size:17px}.atalho-texto small{font-size:13px;line-height:1.35;color:#ead7f7}
            .destaques-semana{padding:26px 0 42px}.secao-titulo{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
            .secao-titulo h2{display:flex;align-items:center;gap:14px;margin:0;color:#fff;font-size:clamp(24px,3vw,36px)}
            .secao-titulo h2 span{color:#e34aff;font-size:42px}.secao-titulo>a{color:#e77aff;text-decoration:none;font-size:16px;font-weight:900}.secao-titulo>a b{font-size:28px;margin-left:8px}
            .destaques-grade{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
            .destaque-campeao{position:relative;display:block;min-height:210px;aspect-ratio:1.45;overflow:hidden;border:1px solid #b640ef;border-radius:16px;background:#160d24;color:#fff;text-decoration:none;box-shadow:0 10px 28px #0007}
            .destaque-campeao img{width:100%;height:100%;position:absolute;inset:0;object-fit:cover;transition:transform .35s}.destaque-campeao:hover img{transform:scale(1.07)}
            .destaque-campeao:after{content:"";position:absolute;inset:35% 0 0;background:linear-gradient(transparent,rgba(7,3,14,.95))}
            .destaque-campeao span{position:absolute;z-index:1;left:16px;right:12px;bottom:13px;display:flex;flex-direction:column;text-shadow:0 2px 8px #000}
            .destaque-campeao b{font-size:20px}.destaque-campeao small{color:#e4d3ef}
            .meta-hero{padding:36px;border:1px solid #b23aff;border-radius:18px;background:linear-gradient(110deg,#1b0d2b,#0c0718);box-shadow:0 0 30px #9227bb22}
            .meta-hero h1{font-size:clamp(32px,5vw,54px);color:#fff;margin:10px 0}.meta-hero p,.meta-nota{color:#dfcbe9}
            .meta-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin:22px 0}
            .meta-nota{padding:14px 18px;border-left:3px solid #ce4cff;background:#1b1027}
            .resultados-busca{display:grid;gap:10px}.resultado-busca{display:flex;align-items:center;gap:12px;padding:14px;border:1px solid #8139a9;border-radius:10px;background:#1b1028;color:#fff;text-decoration:none}.resultado-busca span:last-child{margin-left:auto;color:#df78ff}
            @media(max-width:1100px){.brand{min-width:185px}.brand img{width:64px;height:64px}.top-nav{gap:2px}.top-nav a{padding:10px 5px}.header-search{flex-basis:190px}}
            @media(max-width:850px){.site-header{min-height:78px;flex-wrap:wrap;gap:8px}.brand{min-width:0;flex:1}.brand img{width:58px;height:58px}.top-nav{order:4;flex:1 0 100%;justify-content:flex-start;overflow-x:auto;scrollbar-width:none}.top-nav::-webkit-scrollbar{display:none}.top-nav a{padding:8px 11px}.header-search{flex:1 1 180px}.menu-toggle{display:flex;position:static;transform:none;order:5;width:38px;height:38px}.header-account{order:3;width:38px;height:38px;flex-basis:38px}.home-hero{grid-template-columns:minmax(180px,.8fr) minmax(0,1.2fr);min-height:360px}.hero-mascote img{width:min(100%,260px)}.inicio-atalhos{grid-template-columns:repeat(3,minmax(0,1fr))}.destaques-grade{grid-template-columns:repeat(2,minmax(0,1fr))}}
            @media(max-width:560px){main{width:calc(100% - 24px)}.site-header{padding:7px 10px}.brand img{width:48px;height:48px}.brand b{font-size:15px}.brand strong{font-size:21px}.header-search{order:2;flex-basis:100%;max-width:none}.header-account{order:3}.menu-toggle{order:4}.top-nav{order:5}.top-nav a{font-size:12px}.home-hero{grid-template-columns:1fr;gap:0;padding:18px 14px 28px;text-align:center;background-position:60% center}.hero-mascote img{width:min(72vw,250px)}.hero-copy{padding:0 4px}.hero-coroa{font-size:42px}.hero-overline{font-size:34px}.hero-copy h1{font-size:58px;letter-spacing:-2px}.hero-copy h2{font-size:19px}.hero-copy p{font-size:15px}.hero-acoes{justify-content:center}.hero-cta{min-height:48px;padding:10px 13px;font-size:13px;flex:1 1 145px}.inicio-atalhos{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;padding:18px 0 24px}.atalho-jogo{min-height:94px;padding:10px;gap:9px}.atalho-icone{flex-basis:42px;width:42px;height:42px;font-size:25px}.atalho-texto b{font-size:13px}.atalho-texto small{font-size:10px}.destaques-grade{gap:9px}.destaque-campeao{min-height:140px}.destaque-campeao span{left:10px;bottom:9px}.destaque-campeao b{font-size:16px}.secao-titulo h2{font-size:21px}.meta-grid{grid-template-columns:1fr}.meta-hero{padding:20px}}

        </style>
    </head>
    <body>
        <header class="site-header">
            <button class="menu-toggle" id="menuAbrir" type="button" aria-label="Abrir menu" aria-expanded="false"><span></span><span></span><span></span></button>
            <a class="brand" href="/"><img src="/static/poro-league-desgraca.webp" alt=""><span><b>LEAGUE OF</b><strong>DESGRAÇA</strong></span></a>
            <nav class="top-nav" aria-label="Navegação principal">
                <a href="/" class="{{ 'ativo' if request.path == '/' else '' }}">⌂ <span>Início</span></a><a href="/campeoes" class="{{ 'ativo' if request.path == '/campeoes' or request.path.startswith('/campeao/') else '' }}">♜ <span>Campeões</span></a><a href="/builds" class="{{ 'ativo' if request.path == '/builds' else '' }}">⚔ <span>Builds</span></a><a href="/itens" class="{{ 'ativo' if request.path == '/itens' else '' }}">▱ <span>Itens</span></a><a href="/jogadores" class="{{ 'ativo' if request.path == '/jogadores' else '' }}">🏆 <span>Jogadores</span></a><a href="/meta" class="{{ 'ativo' if request.path == '/meta' else '' }}">▥ <span>Meta</span></a>
            </nav>
            <form class="header-search" action="/buscar" method="get" role="search"><span>⌕</span><input type="search" name="q" placeholder="Buscar campeão, build, item..." aria-label="Buscar no site"><button type="submit">↗</button></form>
            <a class="header-account" href="{{ '/perfil' if logado else '/login' }}" aria-label="{{ 'Meu perfil' if logado else 'Entrar' }}">♙</a>
        </header>
        <div class="menu-overlay" id="menuOverlay"></div>
        <aside class="menu-drawer" id="menuDrawer" aria-label="Menu principal" aria-hidden="true">
            <div class="menu-topo">
                <div class="menu-banner" role="img" aria-label="Banner animado com Aatrox, Ahri, Akali, Jinx, Lee Sin e Lux">
                    <span class="menu-banner-slide" aria-hidden="true"></span><span class="menu-banner-slide" aria-hidden="true"></span>
                    <span class="menu-banner-slide" aria-hidden="true"></span><span class="menu-banner-slide" aria-hidden="true"></span>
                    <span class="menu-banner-slide" aria-hidden="true"></span><span class="menu-banner-slide" aria-hidden="true"></span>
                    <div><strong>LEAGUE OF DESGRAÇA</strong><small>CENTRAL DE BATALHA</small></div>
                </div>
                <button class="menu-fechar" id="menuFechar" type="button" aria-label="Fechar menu">✕</button>
            </div>
            <div class="menu-links">
                <a href="/">⌂ INÍCIO</a>
                <a href="/jogadores">♟ JOGADORES</a>
                <a href="/campeoes">⚔ CAMPEÕES</a>
                <a href="/itens">✦ ITENS</a>
                <a href="/builds">♜ BUILDS</a>
                <a 
                {% if logado %}
                    <a href="/perfil">◉ MEU PERFIL</a>
                    <a href="/vincular-email">✉ VINCULAR E-MAIL</a>
                    <a href="/sair">↪ SAIR DA CONTA</a>
                {% else %}
                    <a href="/login">ENTRAR</a>
                    <a href="/cadastro">CRIAR CONTA</a>
                {% endif %}
            </div>
        </aside>
        <nav class="legacy-nav" aria-label="Links adicionais">
            <a href="/">INÍCIO</a><a href="/jogadores">JOGADORES</a><a href="/campeoes">CAMPEÕES</a><a href="/itens">ITENS</a><a href="/builds">BUILDS</a><a href="/meta">META</a><a 
            {% if logado %}<a href="/perfil">MEU PERFIL</a><a href="/vincular-email">VINCULAR E-MAIL</a><a href="/sair">SAIR</a>{% else %}<a href="/login">LOGIN</a><a href="/cadastro">CADASTRO</a>{% endif %}
        </nav>
        <main>{{ conteudo|safe }}</main>
        <button class="poro-botao" id="poroAbrir" type="button" aria-label="Conversar com o PORO" aria-expanded="false">
            <img class="poro-avatar-svg" src="/static/poro-league-desgraca.webp" alt="Poro oficial do League Of Desgraça"><span class="poro-ponto"></span>
        </button>
        <section class="poro-painel" id="poroPainel" aria-label="Assistente PORO" aria-hidden="true">
            <div class="poro-topo"><span class="poro-mini"><img class="poro-avatar-svg" src="/static/poro-league-desgraca.webp" alt="Poro oficial do League Of Desgraça"></span>
                <div class="poro-titulo"><strong>PORO</strong><small>Seu companheiro no Rift</small></div><button class="poro-fechar" id="poroFechar" type="button" aria-label="Fechar PORO">✕</button>
            </div>
            <div class="poro-mensagens" id="poroMensagens" aria-live="polite"><div class="poro-msg bot">Oiii! 🐾 Eu sou o PORO. Posso ajudar com campeões, itens, runas e estratégias de Wild Rift!</div></div>
            <div class="poro-digitando" id="poroStatus" aria-live="polite"></div>
            <form class="poro-form" id="poroForm" method="post" action="/api/poro"><input id="poroTexto" maxlength="1200" autocomplete="off" placeholder="Converse com o PORO..." aria-label="Mensagem para o PORO" required><button type="submit">ENVIAR</button></form>
        </section>

        <script>
        (() => {
            const abrirMenu = document.getElementById("menuAbrir");
            const fecharMenu = document.getElementById("menuFechar");
            const overlayMenu = document.getElementById("menuOverlay");
            const painelMenu = document.getElementById("menuDrawer");
            function definirMenu(aberto) {
                document.body.classList.toggle("menu-aberto", aberto);
                abrirMenu.setAttribute("aria-expanded", String(aberto));
                painelMenu.setAttribute("aria-hidden", String(!aberto));
            }
            abrirMenu.addEventListener("click", () => definirMenu(true));
            fecharMenu.addEventListener("click", () => definirMenu(false));
            overlayMenu.addEventListener("click", () => definirMenu(false));
            painelMenu.querySelectorAll("a").forEach(link => link.addEventListener("click", () => definirMenu(false)));
            document.addEventListener("keydown", evento => {
                if (evento.key === "Escape") definirMenu(false);
            });

            const seletores = "button, .botao, .build-fonte-link, nav a, .menu-links a, .atalho-jogo, .campeao-card, .filtro-item";
            document.addEventListener("click", (evento) => {
                const alvo = evento.target.closest(seletores);
                if (!alvo) return;
                alvo.classList.remove("animando");
                void alvo.offsetWidth;
                alvo.classList.add("efeito-habilidade", "animando");
                window.setTimeout(() => alvo.classList.remove("animando"), 600);
            }, {passive: true});
        })();
        </script>
        <script>
        (() => {
            const abrir=document.getElementById("poroAbrir"), fechar=document.getElementById("poroFechar");
            const painel=document.getElementById("poroPainel"), mensagens=document.getElementById("poroMensagens");
            const formulario=document.getElementById("poroForm"), campo=document.getElementById("poroTexto"), status=document.getElementById("poroStatus");
            const historico=[];
            function alternar(aberto){painel.classList.toggle("aberto",aberto);painel.setAttribute("aria-hidden",String(!aberto));abrir.setAttribute("aria-expanded",String(aberto));if(aberto)campo.focus();}
            function adicionar(texto,tipo){const el=document.createElement("div");el.className="poro-msg "+tipo;el.textContent=texto;mensagens.appendChild(el);mensagens.scrollTop=mensagens.scrollHeight;}
            abrir.addEventListener("click",()=>alternar(!painel.classList.contains("aberto")));
            fechar.addEventListener("click",()=>alternar(false));
            document.addEventListener("keydown",e=>{if(e.key==="Escape")alternar(false);});
            formulario.addEventListener("submit",async e=>{
                e.preventDefault();const texto=campo.value.trim();if(!texto)return;
                adicionar(texto,"user");campo.value="";campo.disabled=true;formulario.querySelector("button").disabled=true;status.textContent="PORO está pensando...";
                try{
                    const meta=document.querySelector('meta[name="csrf-token"]');
                    const campoCsrf=formulario.querySelector('input[name="_csrf_token"]');
                    const tokenCsrf=(meta&&meta.content)||(campoCsrf&&campoCsrf.value)||"";
                    const resp=await fetch("/api/poro",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":tokenCsrf},body:JSON.stringify({mensagem:texto,historico:historico.slice(-8),_csrf_token:tokenCsrf})});
                    const dados=await resp.json();if(!resp.ok)throw new Error(dados.erro||"Não consegui responder agora.");
                    adicionar(dados.resposta||"Não consegui formar uma resposta.","bot");historico.push({role:"user",content:texto},{role:"assistant",content:dados.resposta||""});if(historico.length>10)historico.splice(0,historico.length-10);status.textContent="";
                }catch(err){adicionar(err.message,"bot");status.textContent="Tente novamente daqui a pouquinho.";}
                finally{campo.disabled=false;formulario.querySelector("button").disabled=false;campo.focus();}
            });
        })();
        </script>
        <footer>LEAGUE OF DESGRAÇA © 2026<br>Feito para quem nasceu para jogar!</footer>
    </body>
    </html>
    """, titulo=titulo, conteudo=conteudo, logado="usuario" in session)


# GALERIA DE CAMPEOES
@app.route("/campeoes")
def campeoes():

    lista_campeoes = """
Aatrox
Ahri
Akali
Akshan
Alistar
Ambessa
Amumu
Annie
Ashe
Aurelion Sol
Aurora
Bardo
Blitzcrank
Brand
Braum
Caitlyn
Camille
Cho'Gath
Corki
Darius
Diana
Dr. Mundo
Draven
Ekko
Evelynn
Ezreal
Fiddlesticks
Fiora
Fizz
Galio
Garen
Gnar
Gragas
Graves
Gwen
Hecarim
Heimerdinger
Hwei
Irelia
Janna
Jarvan IV
Jax
Jayce
Jhin
Jinx
K'Sante
Kai'Sa
Kalista
Karma
Kassadin
Katarina
Kayle
Kayn
Kennen
Kha'Zix
Kindred
Kog'Maw
Lee Sin
Leona
Lillia
Lissandra
Lucian
Lulu
Lux
Malphite
Maokai
Master Yi
Mel
Milio
Miss Fortune
Mordekaiser
Morgana
Nami
Nasus
Nautilus
Nidalee
Nilah
Nocturne
Norra
Nunu e Willump
Olaf
Orianna
Ornn
Pantheon
Poppy
Pyke
Rakan
Rammus
Rek'Sai
Rell
Renekton
Rengar
Riven
Rumble
Ryze
Samira
Senna
Seraphine
Sett
Shen
Shyvana
Singed
Sion
Sivir
Skarner
Smolder
Sona
Soraka
Swain
Sylas
Syndra
Taliyah
Talon
Teemo
Thresh
Tristana
Tryndamere
Twisted Fate
Twitch
Urgot
Varus
Vayne
Veigar
Vel'Koz
Vex
Vi
Viego
Viktor
Vladimir
Volibear
Warwick
Wukong
Xayah
Xin Zhao
Yasuo
Yone
Yunara
Yuumi
Zed
Zeri
Ziggs
Zilean
Zoe
Zyra
""".strip().splitlines()
    lista_campeoes = list(dict.fromkeys(nome.strip() for nome in lista_campeoes if nome.strip()))


    cards = ""

    chaves_imagem = {
        "Bardo": "Bard",
        "Cho'Gath": "Chogath",
        "Dr. Mundo": "DrMundo",
        "Kai'Sa": "Kaisa",
        "Kha'Zix": "Khazix",
        "Kog'Maw": "KogMaw",
        "K'Sante": "KSante",
        "Nunu e Willump": "Nunu",
        "Rek'Sai": "RekSai",
        "Vel'Koz": "Velkoz",
        "Wukong": "MonkeyKing"
    }

    for nome in lista_campeoes:
        nome_seguro = escape(nome)

        chave = chaves_imagem.get(
            nome,
            nome.replace(" ", "").replace(".", "")
        )

        if nome == "Norra":
            imagem = "/static/norra.svg"
        else:
            imagem = (
                "https://ddragon.leagueoflegends.com/"
                "cdn/16.23.1/img/champion/"
                + chave + ".png"
            )

        url_perfil = "/campeao/" + quote(nome, safe="")
        cards += f"""
        <a class="campeao-card"
             href="{url_perfil}"
             data-nome="{nome.lower()}">
            <img
                class="campeao-imagem"
                src="{imagem}"
                alt="{nome_seguro}"
                onerror="this.style.display='none'"
            >
            <h3>{nome_seguro}</h3>
            <small>VER PERFIL DO CAMPEÃO ›</small>
        </a>
        """

    conteudo = """
    <div class="card">
        <h2>⚔️ GALERIA DE CAMPEÕES</h2>
        <p>Todos os guerreiros do Wild Rift!</p>

        <h3>__TOTAL__ campeões cadastrados</h3>

        <input
            type="text"
            id="pesquisaCampeao"
            class="busca-campeao"
            placeholder="🔎 Pesquisar campeão..."
            oninput="filtrarCampeoes()"
        >

        <div class="grade-campeoes" id="gradeCampeoes">
            __CARDS__
        </div>

        <p id="semResultado" style="display:none;">
            Nenhum campeão encontrado!
        </p>
    </div>

    <script>
    function filtrarCampeoes() {
        let pesquisa = document
            .getElementById("pesquisaCampeao")
            .value.toLowerCase();

        let cards = document.querySelectorAll(".campeao-card");
        let encontrados = 0;

        cards.forEach(function(card) {
            let nome = card.dataset.nome;

            if (nome.includes(pesquisa)) {
                card.style.display = "block";
                encontrados++;
            } else {
                card.style.display = "none";
            }
        });

        document.getElementById("semResultado").style.display =
            encontrados === 0 ? "block" : "none";
    }
    </script>
    <style>
    .campeao-card { color:inherit; text-decoration:none; cursor:pointer; display:block; }
    .campeao-card small { display:block; margin:8px 0 12px; color:#d8b5ff; font-size:11px; font-weight:bold; }
    .campeao-card:hover { transform:translateY(-3px); filter:brightness(1.15); }
    </style>
    """

    conteudo = conteudo.replace(
        "__TOTAL__", str(len(lista_campeoes))
    )

    conteudo = conteudo.replace("__CARDS__", cards)

    return pagina("Campeões", conteudo)



# PERFIL INDIVIDUAL DO CAMPEÃO
_CACHE_ESTATISTICAS = {"dados": None, "atualizado_em": 0}
_CACHE_DADOS_WR = {}


def buscar_json_wr(url, chave, validade=21600):
    """Busca dados públicos do Wild Rift Stats e mantém cache em memória."""
    agora = time.time()
    item = _CACHE_DADOS_WR.get(chave)
    if item and agora - item["hora"] < validade:
        return item["dados"]
    requisicao = Request(url, headers={"User-Agent": "LeagueOfDesgraca/1.0"})
    with urlopen(requisicao, timeout=5) as resposta:
        dados = json.loads(resposta.read().decode("utf-8"))
    _CACHE_DADOS_WR[chave] = {"dados": dados, "hora": agora}
    return dados


def carregar_ficha_wr(hero_id):
    base = "https://timlindeijer.github.io/wildrift-stats/data/"
    habilidades = buscar_json_wr(
        base + "abilities/" + str(hero_id) + ".json",
        "habilidades_" + str(hero_id)
    )
    historico = buscar_json_wr(
        base + "history/" + str(hero_id) + ".json",
        "historico_" + str(hero_id),
        validade=1800
    )
    return habilidades, historico


def normalizar_nome_campeao(nome):
    texto = unicodedata.normalize("NFKD", str(nome))
    texto = "".join(letra for letra in texto if not unicodedata.combining(letra))
    return re.sub(r"[^a-z0-9]", "", texto.lower())


def slug_campeao(nome):
    especiais = {
        "Bardo": "bard",
        "Cho'Gath": "chogath",
        "Dr. Mundo": "dr-mundo",
        "Kai'Sa": "kaisa",
        "Kha'Zix": "khazix",
        "Kog'Maw": "kogmaw",
        "K'Sante": "ksante",
        "Nunu e Willump": "nunu-willump",
        "Rek'Sai": "reksai",
        "Vel'Koz": "velkoz",
        "Wukong": "wukong"
    }
    if nome in especiais:
        return especiais[nome]
    texto = unicodedata.normalize("NFKD", nome)
    texto = "".join(letra for letra in texto if not unicodedata.combining(letra))
    texto = re.sub(r"[^a-zA-Z0-9]+", "-", texto).strip("-").lower()
    return texto



def carregar_icones_habilidades_build(campeao):
    """Obtém os ícones Q/W/E/R da ficha pública de cada campeão."""
    try:
        base = "https://timlindeijer.github.io/wildrift-stats/data/"
        catalogo = buscar_json_wr(base + "champions.json", "catalogo_campeoes")
        alvo = normalizar_nome_campeao(campeao)
        registro = next(
            (item for item in catalogo.get("champions", [])
             if normalizar_nome_campeao(item.get("name", "")) == alvo),
            None
        )
        if not registro or not registro.get("heroId"):
            return {}
        dados = buscar_json_wr(
            base + "abilities/" + str(registro["heroId"]) + ".json",
            "habilidades_" + str(registro["heroId"])
        )
        slots = {"1": "Q", "2": "W", "3": "E", "ultimate": "R"}
        resultado = {}
        for habilidade in dados.get("abilities", []):
            tecla = slots.get(str(habilidade.get("slot", "")).lower())
            icone = habilidade.get("icon")
            if tecla and isinstance(icone, str) and icone.startswith("https://"):
                resultado[tecla] = icone
        return resultado
    except Exception:
        # A indisponibilidade da fonte não deve derrubar a página do campeão.
        return {}

def carregar_estatisticas_campeoes():
    """Lê o snapshot público diário do servidor chinês; mantém cache por 30 min."""
    agora = time.time()
    if (_CACHE_ESTATISTICAS["dados"] is not None
            and agora - _CACHE_ESTATISTICAS["atualizado_em"] < 1800):
        return _CACHE_ESTATISTICAS["dados"]

    url = "https://ry2x.github.io/WildRift-Merged-Stats-Data/heroStats.json"
    requisicao = Request(url, headers={"User-Agent": "LeagueOfDesgraca/1.0"})
    with urlopen(requisicao, timeout=3) as resposta:
        dados = json.loads(resposta.read().decode("utf-8"))

    if not isinstance(dados, dict) or not isinstance(dados.get("data"), dict):
        raise ValueError("Formato inesperado da fonte de estatísticas.")

    _CACHE_ESTATISTICAS["dados"] = dados
    _CACHE_ESTATISTICAS["atualizado_em"] = agora
    return dados


def renderizar_detalhes_build(runas, feiticos, ordem, campeao="", incluir=None):
    """Renderiza ícones reais de Wild Rift para runas, feitiços e habilidades."""
    def tokens(valor):
        # Observações editoriais não são nomes de runas ou feitiços.
        texto = str(valor or "").strip()
        texto_normalizado = texto.casefold()
        ignorar_frases = (
            "runas situacionais", "mantenha a página", "adapte contra",
            "composição adversária", "não informado", "dados não disponíveis"
        )
        if any(frase in texto_normalizado for frase in ignorar_frases):
            return []

        # A quebra correta é por separadores ou nova linha. A versão anterior
        # escapava a barra invertida e tratava a letra "n" como separador,
        # dividindo "Incendiar" e frases como "Runas situacionais".
        partes = [
            parte.strip(" \t\r\n•-–—")
            for parte in re.split(r"[|,;\n]+", texto)
        ]
        return [
            parte for parte in partes
            if parte and len(parte) <= 42
        ]

    def url_icone_arquivo(nome):
        arquivo = str(nome or "")
        # Runas: usar os arquivos WebP do catálogo visual do Wild Rift Core.
        # O redirect antigo da Wiki falhava em vários navegadores móveis.
        if "rune" in arquivo.casefold():
            nome_runa = re.sub(r"\s*\(Wild Rift\)\s*rune\.png$", "", arquivo, flags=re.I).strip()
            arquivos_runa = {
                "Conqueror": "Conqueror.webp",
                "Demolish": "Demolish.webp",
                "Overgrowth": "Overgrowth.webp",
                "Perseverance": "Perseverance.webp",
                "Electrocute": "Electrocute.webp",
                "Transcendence": "Transcendence.webp",
                "Scorch": "Scorch.webp",
                "Bone Plating": "bone_plating.webp",
                "Sudden Impact": "sudden_impact.webp",
                "Coup de Grace": "coup_de_grace.webp",
                "Giant Slayer": "giant_slayer.webp",
                "Second Wind": "second_wind.webp",
                "Fleet Footwork": "fleet_footwork.webp",
                "Phase Rush": "phase_rush.webp",
                "Grasp of the Undying": "grasp_of_the_undying.webp",
                "Lethal Tempo": "lethal_tempo.webp",
                "First Strike": "first_strike.webp",
                "Font of Life": "font_of_life.webp",
                "Courage of the Colossus": "courage_of_the_colossus.webp",
                "Nullifying Orb": "nullifying_orb.webp",
                "Shield Bash": "shield_bash.webp",
                "Sweet Tooth": "sweet_tooth.webp",
                "Nimbus Cloak": "nimbus_cloak.webp",
                "Manaflow Band": "manaflow_band.webp",
                "Ingenious Hunter": "ingenious_hunter.webp",
                "Eyeball Collector": "eyeball_collector.webp",
                "Absolute Focus": "absolute_focus.webp",
                "Unshakeable": "unshakeable.webp",
                "Last Stand": "last_stand.webp",
                "Battle Zeal": "battle_zeal.webp",
                "Hubris": "hubris.webp",
                "Chain Assault": "chain_assault.webp",
                "Zombie Ward": "zombie_ward.webp",
                "Ice Overlord": "ice_overlord.webp",
                "Legend- Haste": "legend_haste.webp",
                "Legend- Alacrity": "legend_alacrity.webp",
            }
            arquivo_runa = arquivos_runa.get(nome_runa, nome_runa.lower().replace(" ", "_") + ".webp")
            return "https://wildriftcore.com/assets/images/runes-local/" + quote(arquivo_runa)
        # Feitiços de invocador: ícones estáveis de Data Dragon como fallback.
        feitiços = {
            "flash": "SummonerFlash",
            "ignite": "SummonerDot",
            "incendiar": "SummonerDot",
            "ghost": "SummonerHaste",
            "fantasma": "SummonerHaste",
            "heal": "SummonerHeal",
            "cura": "SummonerHeal",
            "exhaust": "SummonerExhaust",
            "exaustão": "SummonerExhaust",
            "exaustao": "SummonerExhaust",
            "barrier": "SummonerBarrier",
            "barreira": "SummonerBarrier",
            "cleanse": "SummonerBoost",
            "purificar": "SummonerBoost",
            "smite": "SummonerSmite",
        }
        nome_base = re.sub(r"\s*\(Wild Rift\).*?$", "", arquivo, flags=re.I).strip().casefold()
        nome_base = re.sub(r"\.png$", "", nome_base, flags=re.I).strip()
        spell = feitiços.get(nome_base)
        if spell:
            return "https://ddragon.leagueoflegends.com/cdn/16.23.1/img/spell/" + spell + ".png"
        return "https://wiki.leagueoflegends.com/en-us/Special:Redirect/file/" + quote(arquivo)

    runas_wildrift = {
        "conquistador": "Conqueror (Wild Rift) rune.png",
        "demolir": "Demolish (Wild Rift) rune.png",
        "osso revestido": "Bone Plating (Wild Rift) rune.png",
        "crescimento excessivo": "Overgrowth (Wild Rift) rune.png",
        "impacto repentino": "Sudden Impact (Wild Rift) rune.png",
        "triunfo": "Triumph (Wild Rift) rune.png",
        "brutal": "Brutal (Wild Rift) rune.png",
        "fraqueza": "Weakness (Wild Rift) rune.png",
        "segunda chance": "Second Wind (Wild Rift) rune.png",
        "ventos revigorantes": "Second Wind (Wild Rift) rune.png",
        "perseverança": "Perseverance (Wild Rift) rune.png",
        "aery": "Aery (Wild Rift) rune.png",
        "eletrocutar": "Electrocute (Wild Rift) rune.png",
        "ímpeto gradual": "Phase Rush (Wild Rift) rune.png",
        "agilidade nos pés": "Fleet Footwork (Wild Rift) rune.png",
        "aperto dos mortos-vivos": "Grasp of the Undying (Wild Rift) rune.png",
        "pós-choque": "Aftershock (Wild Rift) rune.png",
        "ritmo fatal": "Lethal Tempo (Wild Rift) rune.png",
        "primeiro ataque": "First Strike (Wild Rift) rune.png",
        "fonte da vida": "Font of Life (Wild Rift) rune.png",
        "coragem do colosso": "Courage of the Colossus (Wild Rift) rune.png",
        "orbe anulador": "Nullifying Orb (Wild Rift) rune.png",
        "ventos revigorantes": "Second Wind (Wild Rift) rune.png",
        "lealdade": "Loyalty (Wild Rift) rune.png",
        "revitalizar": "Revitalize (Wild Rift) rune.png",
        "chamuscar": "Scorch (Wild Rift) rune.png",
        "golpe de escudo": "Shield Bash (Wild Rift) rune.png",
        "guloseima": "Sweet Tooth (Wild Rift) rune.png",
        "transcendência": "Transcendence (Wild Rift) rune.png",
        "manto de nimbus": "Nimbus Cloak (Wild Rift) rune.png",
        "faixa de fluxo de mana": "Manaflow Band (Wild Rift) rune.png",
        "cria-trilhas": "Pathfinder (Wild Rift) rune.png",
        "caça ardilosa": "Ingenious Hunter (Wild Rift) rune.png",
        "coragem do colosso": "Courage of the Colossus (Wild Rift) rune.png",
        "ice overlord": "Ice Overlord (Wild Rift) rune.png",
        "unshakeable": "Unshakeable (Wild Rift) rune.png",
        "inabalável": "Unshakeable (Wild Rift) rune.png",
        "coup de grace": "Coup de Grace (Wild Rift) rune.png",
        "golpe de misericórdia": "Coup de Grace (Wild Rift) rune.png",
        "giant slayer": "Giant Slayer (Wild Rift) rune.png",
        "exterminador de gigantes": "Giant Slayer (Wild Rift) rune.png",
        "cut down": "Cut Down (Wild Rift) rune.png",
        "last stand": "Last Stand (Wild Rift) rune.png",
        "battle zeal": "Battle Zeal (Wild Rift) rune.png",
        "legend: alacrity": "Legend- Alacrity (Wild Rift) rune.png",
        "legend: tenacity": "Legend- Tenacity (Wild Rift) rune.png",
        "legend: haste": "Legend- Haste (Wild Rift) rune.png",
        "hubris": "Hubris (Wild Rift) rune.png",
        "eyeball collection": "Eyeball Collector (Wild Rift) rune.png",
        "coleção de globos oculares": "Eyeball Collector (Wild Rift) rune.png",
        "absolute focus": "Absolute Focus (Wild Rift) rune.png",
        "chain assault": "Chain Assault (Wild Rift) rune.png",
        "zombie ward": "Zombie Ward (Wild Rift) rune.png",
    }
    feiticos_wildrift = {
        "flash": "Flash (Wild Rift).png",
        "incendiar": "Ignite (Wild Rift).png",
        "ignite": "Ignite (Wild Rift).png",
        "fantasma": "Ghost (Wild Rift).png",
        "ghost": "Ghost (Wild Rift).png",
        "cura": "Heal (Wild Rift).png",
        "heal": "Heal (Wild Rift).png",
        "exaustão": "Exhaust (Wild Rift).png",
        "exaustao": "Exhaust (Wild Rift).png",
        "barreira": "Barrier (Wild Rift).png",
        "purificar": "Cleanse (Wild Rift).png",
        "smite": "Smite (Wild Rift).png",
    }
    habilidades_wildrift = {
        "aatrox": {
            "Q": "Aatrox The Darkin Blade WR.png",
            "W": "Aatrox Infernal Chains WR.png",
            "E": "Aatrox Umbral Dash WR.png",
            "R": "Aatrox World Ender WR.png",
        }
    }
    campeao_chave = unicodedata.normalize("NFKD", str(campeao or "")).encode("ascii", "ignore").decode().casefold().replace(" ", "")
    habilidades = carregar_icones_habilidades_build(campeao) if campeao else {}
    if not habilidades:
        habilidades = habilidades_wildrift.get(campeao_chave, {})
    secoes = []
    tipos_incluir = set(incluir) if incluir is not None else {"runa", "feitico", "habilidade"}
    for tipo, titulo, valor in (("runa", "RUNAS", runas), ("feitico", "FEITIÇOS", feiticos), ("habilidade", "HABILIDADES", ordem)):
        if tipo not in tipos_incluir:
            continue
        partes = tokens(valor) if tipo != "habilidade" else re.findall(r"(?<![A-Za-z])[QWER](?![A-Za-z])", str(valor or "").upper())
        # Se a fonte não entregou runas/feitiços válidos, mostrar um aviso
        # compacto em vez de criar um cartão com a frase inteira.
        if not partes:
            if tipo == "habilidade":
                partes = []
            else:
                secoes.append(
                    '<div class="campeao-build-detalhe-grupo"><small>' + titulo +
                    '</small><div class="campeao-build-detalhe-lista">'
                    '<span class="campeao-build-detalhe-indisponivel">Dados não identificados na fonte</span>'
                    '</div></div>'
                )
                continue
        blocos = ""
        for nome in partes:
            nome_chave = unicodedata.normalize("NFKD", nome).encode("ascii", "ignore").decode().casefold()
            arquivo = None
            def normalizar_chave(valor):
                return unicodedata.normalize("NFKD", str(valor)).encode("ascii", "ignore").decode().casefold().strip()

            if tipo == "runa":
                arquivo = next((imagem for chave, imagem in runas_wildrift.items()
                                if normalizar_chave(chave) == nome_chave), None)
                # Nomes não catalogados continuam visíveis como texto, sem
                # fabricar URLs de ícones nem desaparecer silenciosamente.
            elif tipo == "feitico":
                arquivo = next((imagem for chave, imagem in feiticos_wildrift.items()
                                if normalizar_chave(chave) == nome_chave), None)
                # O rótulo do feitiço permanece visível mesmo quando a fonte
                # usa uma nomenclatura ainda não mapeada para um ícone.
            elif tipo == "habilidade":
                arquivo = habilidades.get(nome.upper())
            if arquivo:
                url_imagem = (
                    arquivo if str(arquivo).startswith("https://")
                    else url_icone_arquivo(arquivo)
                )
                imagem = (
                    '<img class="campeao-build-detalhe-imagem" src="' +
                    str(escape(url_imagem)) + '" alt="' +
                    str(escape(nome)) + '" loading="lazy" decoding="async" '
                    + '>'
                )
                fallback = '<span class="campeao-build-detalhe-fallback" style="display:none" aria-label="' + str(escape(nome)) + '">✦</span>'
            else:
                # Para nomes desconhecidos, não inventar uma imagem nem ampliar
                # o cartão com texto longo. O nome continua legível abaixo.
                imagem = ""
                fallback = '<span class="campeao-build-detalhe-fallback campeao-build-detalhe-sem-imagem">—</span>'
            blocos += (
                '<div class="campeao-build-detalhe-item">' + imagem + fallback +
                '<b>' + str(escape(nome)) + '</b></div>'
            )
        if blocos:
            secoes.append('<div class="campeao-build-detalhe-grupo"><small>' + titulo +
                          '</small><div class="campeao-build-detalhe-lista">' + blocos + '</div></div>')
        elif tipo != "habilidade":
            secoes.append(
                '<div class="campeao-build-detalhe-grupo"><small>' + titulo +
                '</small><div class="campeao-build-detalhe-lista">'
                '<span class="campeao-build-detalhe-indisponivel">Dados não identificados na fonte</span>'
                '</div></div>'
            )
    return '<div class="campeao-build-detalhes-visuais">' + ''.join(secoes) + '</div>'


def renderizar_builds_externas(campeao):
    """Exibe guias editoriais externos sem inventar estatísticas por build."""
    banco = conectar()
    try:
        registros = banco.execute("""
            SELECT rota, titulo, itens, runas, feiticos, ordem_habilidades,
                   observacao, fonte_nome, fonte_url, patch, data_fonte,
                   CASE WHEN atualizado_em < datetime('now', '-12 hours', 'localtime')
                        THEN 1 ELSE 0 END AS precisa_atualizar
            FROM builds_externas
            WHERE campeao = ?
            ORDER BY CASE WHEN fonte_nome = 'League Of Desgraça' THEN 0 ELSE 1 END,
                     data_fonte DESC, titulo COLLATE NOCASE
        """, (campeao,)).fetchall()
    finally:
        banco.close()

    # Atualiza a cópia externa quando ainda não existe ou está vencida.
    # As builds internas MASTER continuam preservadas e têm prioridade.
    fontes_externas = [r for r in registros if r[7] == "Wild Rift Core"]
    fonte_vencida = (
        not fontes_externas
        or any(bool(r[11]) for r in fontes_externas)
    )
    if fonte_vencida:
        try:
            importadas = buscar_builds_campeao(campeao, slug_campeao(campeao))
            if importadas:
                banco = conectar()
                try:
                    for build in importadas:
                        banco.execute("""
                            INSERT INTO builds_externas
                            (campeao, rota, titulo, itens, runas, feiticos,
                             ordem_habilidades, observacao, fonte_nome,
                             fonte_url, patch, data_fonte)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(campeao, rota, titulo, fonte_url) DO UPDATE SET
                                itens = excluded.itens,
                                runas = excluded.runas,
                                feiticos = excluded.feiticos,
                                ordem_habilidades = excluded.ordem_habilidades,
                                observacao = excluded.observacao,
                                patch = excluded.patch,
                                data_fonte = excluded.data_fonte,
                                atualizado_em = datetime('now', 'localtime')
                        """, (
                            build["campeao"], build["rota"], build["titulo"],
                            build["itens"], build["runas"], build["feiticos"],
                            build["ordem_habilidades"], build["observacao"],
                            build["fonte_nome"], build["fonte_url"],
                            build["patch"], build["data_fonte"]
                        ))
                    banco.commit()
                finally:
                    banco.close()
                banco = conectar()
                try:
                    registros = banco.execute("""
                        SELECT rota, titulo, itens, runas, feiticos, ordem_habilidades,
                               observacao, fonte_nome, fonte_url, patch, data_fonte,
                               CASE WHEN atualizado_em < datetime('now', '-12 hours', 'localtime')
                                    THEN 1 ELSE 0 END AS precisa_atualizar
                        FROM builds_externas
                        WHERE campeao = ?
                        ORDER BY CASE WHEN fonte_nome = 'League Of Desgraça' THEN 0 ELSE 1 END,
                                 data_fonte DESC, titulo COLLATE NOCASE
                    """, (campeao,)).fetchall()
                finally:
                    banco.close()
        except Exception:
            # A indisponibilidade da fonte externa não derruba a página do campeão.
            pass
    if not registros:
        return ""

    # Até três variantes por rota, para não esconder a rota secundária.
    selecionados = []
    contagem_rotas = {}
    for registro in registros:
        rota_registro = registro[0]
        if contagem_rotas.get(rota_registro, 0) >= 3:
            continue
        selecionados.append(registro)
        contagem_rotas[rota_registro] = contagem_rotas.get(rota_registro, 0) + 1

    cards = ""
    for posicao, registro in enumerate(selecionados, 1):
        (rota, titulo, itens, runas, feiticos, ordem, observacao,
         fonte_nome, fonte_url, patch, data_fonte, _precisa_atualizar) = registro
        blocos_itens = ""
        nomes_itens = [x.strip() for x in itens.split("|") if x.strip()]
        for indice, nome_item in enumerate(nomes_itens[:6], 1):
            icone = ITEM_ICONES.get(nome_item)
            url_icone = (
                icone if isinstance(icone, str) and icone.startswith("https://")
                else ("https://assets.riftgg.app/items/" + icone + ".webp" if icone else "")
            )
            imagem = (
                '<img src="' + str(escape(url_icone)) + '" alt="' +
                str(escape(nome_item)) + '" loading="lazy" onerror="this.style.display=\'none\';this.nextElementSibling.style.display=\'grid\';">'
                if url_icone else ""
            )
            blocos_itens += (
                '<div class="campeao-build-item"><span class="campeao-build-item-numero">' +
                str(indice) + '</span><div class="campeao-build-item-imagem">' + imagem +
                '<span class="campeao-build-item-fallback" style="display:' +
                ('none' if url_icone else 'grid') + '">⚔️</span></div><b>' +
                str(escape(nome_item)) + '</b></div>'
            )
        cards += (
            '<article class="campeao-build-card">'
            '<div class="campeao-build-card-topo"><span>BUILD #' + str(posicao) +
            ' · ' + str(escape(rota)) + '</span><span>PATCH ' +
            str(escape(patch or "não informado")) + '</span></div>'
            '<h3>' + str(escape(titulo)) + '</h3>'
            '<p class="campeao-build-legenda">Itens na sequência sugerida · 5 itens + botas</p>'
            '<div class="campeao-build-itens">' + blocos_itens + '</div>' +
            renderizar_detalhes_build(
                runas, feiticos, ordem, campeao,
                incluir=[tipo for tipo, valor in (
                    ("runa", runas), ("feitico", feiticos),
                    ("habilidade", ordem)
                ) if str(valor or "").strip()]
            ) +
            '<p class="campeao-build-observacao">' + str(escape(observacao)) + '</p>'
            '<p class="campeao-nota">Fonte: ' + str(escape(fonte_nome)) +
            ' · Dados cadastrados em: ' + str(escape(data_fonte)) +
            ' · Guia editorial; não representa taxa de vitória individual desta build.</p>'
            + (('<a class="campeao-build-fonte" href="' + str(escape(fonte_url)) +
                '">ABRIR PERFIL DO CAMPEÃO ↗</a>') if fonte_nome == "League Of Desgraça" else
               ('<a class="campeao-build-fonte" href="' + str(escape(fonte_url)) +
                '" target="_blank" rel="noopener noreferrer">CONFERIR GUIA ORIGINAL ↗</a>'
                '<a class="campeao-build-fonte" href="https://wildriftcore.com/en/champions/' + str(escape(slug_campeao(campeao))) + '/builds/" target="_blank" rel="noopener noreferrer">VER GUIA ATUALIZADO DO CAMPEÃO ↗</a>'))
            + '</article>'
        )
    return (
        '<section class="campeao-detalhe-secao campeao-builds">'
        '<div class="campeao-builds-cabecalho"><div>'
        '<span class="campeao-builds-selo">' + ('BUILDS DO LEAGUE OF DESGRAÇA' if all(registro[7] == "League Of Desgraça" for registro in registros) else 'BUILDS E GUIAS CADASTRADOS') + '</span>'
        '<h2>⚔️ BUILDS RECOMENDADAS</h2>'
        '<p>Montagens ilustrativas com itens, runas, feitiços e habilidades.</p>'
        '</div></div>' + cards +
        '<p class="campeao-nota">As montagens editoriais são identificadas separadamente das estatísticas de partidas. A recomendação deve ser adaptada à composição inimiga e à versão do jogo.</p>'
        '</section>'
    )


def renderizar_jogadores_referencia_americas(campeao):
    """Mostra jogadores vistos na ladder Américas, sem rotulá-los como BR ou inventar builds."""
    jogadores = [
        {
            "nick": "Execution#01",
            "posicao": 1,
            "marcas": 443,
            "taxa": "71%",
            "partidas": 798,
            "campeoes": ["Yasuo", "Lee Sin", "Nidalee"],
            "fonte": "https://wrstats.app/en/players?region=americas",
        },
        {
            "nick": "corrupttwr TTV#222",
            "posicao": 2,
            "marcas": 416,
            "taxa": "72%",
            "partidas": 590,
            "campeoes": ["Nilah", "Riven", "Yone"],
            "fonte": "https://wrstats.app/en/players?region=americas",
        },
        {
            "nick": "TTK BokWR#Clara",
            "posicao": 4,
            "marcas": 312,
            "taxa": "65%",
            "partidas": 599,
            "campeoes": ["Lee Sin", "Kindred", "Nidalee"],
            "fonte": "https://wrstats.app/en/players/americas/TTK%20BokWR-Clara",
        },
    ]
    alvo = str(campeao or "").strip().casefold()
    encontrados = [j for j in jogadores if any(nome.casefold() == alvo for nome in j["campeoes"])]
    if not encontrados:
        return (
            '<div class="campeao-build-card campeao-build-card-externo">'
            '<div class="campeao-build-card-topo"><span>🌎 LADDER AMÉRICAS</span><span>SEM CORRESPONDÊNCIA</span></div>'
            '<p>Os jogadores pesquisados não têm ' + str(escape(campeao)) +
            ' entre os três campeões mais jogados exibidos pela fonte.</p></div>'
        )
    cards = ""
    for jogador in encontrados:
        cards += (
            '<article class="campeao-build-card campeao-build-card-externo">'
            '<div class="campeao-build-card-topo"><span>🌎 AMÉRICAS · POSIÇÃO #' +
            str(jogador["posicao"]) + '</span><span>' + str(jogador["marcas"]) + ' marcas</span></div>'
            '<h3>' + str(escape(jogador["nick"])) + '</h3>'
            '<p class="campeao-build-legenda">Ladder regional · ' +
            str(escape(", ".join(jogador["campeoes"]))) + '</p>'
            '<div class="campeao-build-estatisticas"><span><b>' + jogador["taxa"] +
            '</b><small>taxa geral publicada</small></span><span><b>' +
            str(jogador["partidas"]) + '</b><small>partidas na ladder</small></span></div>'
            '<p class="campeao-build-observacao">A fonte lista este campeão entre os mais jogados do perfil. A fonte não comprova que o jogador seja do servidor brasileiro e não fornece nesta classificação a build específica deste campeão.</p>'
            '<a class="campeao-build-fonte" href="' + str(escape(jogador["fonte"])) +
            '" target="_blank" rel="noopener noreferrer">CONSULTAR PERFIL / LADDER ↗</a>'
            '</article>'
        )
    return (
        '<div class="campeao-builds-cabecalho"><div>'
        '<span class="campeao-builds-selo">REFERÊNCIAS PÚBLICAS · REGIÃO AMÉRICAS</span>'
        '<h2>JOGADORES ENCONTRADOS NA PESQUISA</h2>'
        '<p>Perfis em que este campeão aparece entre os três mais jogados. Isto não é um ranking BR nem uma build individual.</p>'
        '</div></div>' + cards
    )


def renderizar_builds_jogadores_br(campeao):
    """Exibe até três jogadores BR distintos, com amostra verificável dos últimos 20 dias."""
    hoje = datetime.now().date()
    limite = (hoje - timedelta(days=20)).isoformat()
    banco = conectar()
    try:
        registros = banco.execute("""
            SELECT player_key, player_nick, player_tag, elo, rota, titulo,
                   itens, runas, feiticos, ordem_habilidades, observacao,
                   patch, amostra_inicio, amostra_fim, partidas, vitorias,
                   fonte_url
            FROM builds_jogadores_br
            WHERE campeao = ?
              AND servidor = 'BR'
              AND amostra_inicio >= ?
              AND amostra_fim >= ?
              AND amostra_fim <= date('now', 'localtime')
              AND partidas >= 10
              AND vitorias BETWEEN 0 AND partidas
              AND fonte_url LIKE 'http%'
            ORDER BY amostra_fim DESC, partidas DESC
        """, (campeao, limite, limite)).fetchall()
    finally:
        banco.close()

    # Mantém apenas o registro mais recente de cada jogador para este campeão.
    por_jogador = {}
    for registro in registros:
        chave = str(registro[0] or "").strip().casefold()
        if not chave:
            continue
        anterior = por_jogador.get(chave)
        if anterior is None or (registro[13], registro[14]) > (anterior[13], anterior[14]):
            por_jogador[chave] = registro

    classificados = []
    for registro in por_jogador.values():
        partidas, vitorias = int(registro[14] or 0), int(registro[15] or 0)
        if partidas < 10 or vitorias > partidas:
            continue
        score = pontuacao_confiavel_build(vitorias, partidas)
        classificados.append((score, partidas, (vitorias / partidas) * 100, registro))
    classificados.sort(key=lambda item: (item[0], item[1]), reverse=True)

    if not classificados:
        return (
            '<section class="campeao-detalhe-secao campeao-builds">'
            '<div class="campeao-builds-cabecalho"><div>'
            '<span class="campeao-builds-selo">DADOS REGIONAIS · FONTES IDENTIFICADAS</span>'
            '<h2>⚔️ JOGADORES E BUILDS</h2>'
            '<p>Referências públicas disponíveis para este campeão. Os perfis abaixo são da região Américas; não os apresentamos como brasileiros.</p>'
            '</div></div>'
            '<article class="campeao-build-card campeao-build-card-externo">'
            '<div class="campeao-build-card-topo"><span>🇧🇷 SERVIDOR BR</span><span>BUILD NÃO CONFIRMADA</span></div>'
            '<h3>Sem três builds BR verificadas nos últimos 20 dias</h3>'
            '<p class="campeao-build-observacao">A classificação regional consultada identifica jogadores e campeões mais jogados, mas não comprova por si só as builds individuais no servidor BR. Não vamos inventar itens, runas ou estatísticas específicas.</p>'
            '</article>' +
            renderizar_jogadores_referencia_americas(campeao) +
            '<p class="campeao-nota">Fonte regional: WRstats, ladder Américas. Dados de perfil e taxa geral não equivalem a desempenho com este campeão nos últimos 20 dias.</p>'
            '</section>'
        )

    catalogo = {}
    for linha in CATALOGO_ITENS:
        partes = linha.split("|")
        if len(partes) == 3:
            catalogo[partes[0].strip().casefold()] = partes[2].strip()

    cards = ""
    for posicao, (_, partidas, taxa, registro) in enumerate(classificados[:3], 1):
        (player_key, player_nick, player_tag, elo, rota, titulo, itens,
         runas, feiticos, ordem, observacao, patch, inicio, fim,
         total_partidas, total_vitorias, fonte_url) = registro
        visuais_itens = ""
        nomes_itens = [parte.strip() for parte in str(itens or "").split("|") if parte.strip()]
        for indice, nome_item in enumerate(nomes_itens[:6], 1):
            id_icone = ITEM_ICONES.get(nome_item)
            url_icone = (
                id_icone if isinstance(id_icone, str) and id_icone.startswith("https://")
                else ("https://assets.riftgg.app/items/" + id_icone + ".webp" if id_icone else "")
            )
            categoria = catalogo.get(nome_item.casefold(), "")
            fallback = "👢" if categoria == "Botas" else ("🛡️" if categoria == "Defesa" else ("🔮" if categoria == "Magia" else "⚔️"))
            imagem = (
                '<img src="' + str(escape(url_icone)) + '" alt="' + str(escape(nome_item)) + '" loading="lazy" onerror="this.style.display=\'none\';this.nextElementSibling.style.display=\'grid\';">'
                if url_icone else ""
            )
            visuais_itens += (
                '<div class="campeao-build-item"><span class="campeao-build-item-numero">' +
                str(indice) + '</span><div class="campeao-build-item-imagem">' + imagem +
                '<span class="campeao-build-item-fallback" style="display:' +
                ('none' if url_icone else 'grid') + '">' + fallback + '</span></div><b>' +
                str(escape(nome_item)) + '</b></div>'
            )

        identificador = str(player_nick) + (("#" + str(player_tag)) if player_tag else "")
        cards += (
            '<article class="campeao-build-card">'
            '<div class="campeao-build-card-topo"><span>🏆 JOGADOR #' + str(posicao) +
            ' · ' + str(escape(rota)) + '</span><span>' + str(escape(patch or "Patch não informado")) + '</span></div>'
            '<h3>' + str(escape(identificador)) + '</h3>'
            '<p class="campeao-build-legenda">' + str(escape(elo or "Elo não informado")) +
            ' · ' + str(escape(titulo)) + '</p>'
            '<div class="campeao-build-itens">' + visuais_itens + '</div>' +
            renderizar_detalhes_build(runas, feiticos, ordem, campeao) +
            '<div class="campeao-build-estatisticas"><span><b>' + f"{taxa:.1f}%" +
            '</b><small>vitórias</small></span><span><b>' + str(partidas) +
            '</b><small>partidas</small></span><span><b>' + str(escape(inicio)) +
            ' — ' + str(escape(fim)) + '</b><small>amostra · últimos 20 dias</small></span></div>' +
            ('<p class="campeao-build-observacao">' + str(escape(observacao)) + '</p>' if observacao else '') +
            '<p class="campeao-nota">Servidor BR · ' + str(int(total_vitorias)) + '/' +
            str(partidas) + ' vitórias · fonte identificada</p>' +
            '<a class="campeao-build-fonte" href="' + str(escape(fonte_url)) +
            '" target="_blank" rel="noopener noreferrer">VER REGISTRO DA FONTE ↗</a>'
            '</article>'
        )

    return (
        '<section class="campeao-detalhe-secao campeao-builds">'
        '<div class="campeao-builds-cabecalho"><div>'
        '<span class="campeao-builds-selo">SERVIDOR BR · ÚLTIMOS 20 DIAS</span>'
        '<h2>⚔️ BUILDS DOS 3 MELHORES JOGADORES</h2>'
        '<p>Três jogadores distintos, classificados pelo desempenho comprovado com este campeão.</p>'
        '</div></div>' + cards +
        '<p class="campeao-nota">A classificação considera a amostra registrada de cada jogador. Os dados são separados por campeão e não são misturados com estatísticas de outras regiões.</p>'
        '</section>'
    )


def renderizar_builds_recomendadas(campeao):
    """Prioriza três builds meta públicas do servidor CN; não inventa estatísticas."""
    try:
        builds_cn = buscar_builds_campeao(campeao, slug_campeao(campeao))
    except Exception:
        builds_cn = []

    # A fonte pode publicar mais de três configurações ao somar várias rotas.
    # Mantemos exatamente três recomendações, sem repetir a mesma sequência.
    selecionadas = []
    assinaturas = set()
    for build in builds_cn or []:
        itens = [p.strip() for p in str(build.get("itens") or "").split("|") if p.strip()]
        if len(itens) < 3:
            continue
        assinatura = (str(build.get("rota") or "").casefold(), tuple(x.casefold() for x in itens))
        if assinatura in assinaturas:
            continue
        assinaturas.add(assinatura)
        selecionadas.append((build, itens))
        if len(selecionadas) == 3:
            break

    if len(selecionadas) < 3:
        # Não rotula uma ou duas recomendações como se fossem três builds.
        # Mantém a página funcional quando a fonte não oferece três variantes válidas.
        return renderizar_builds_jogadores_br(campeao)

    catalogo = {}
    for linha in CATALOGO_ITENS:
        partes = linha.split("|")
        if len(partes) == 3:
            catalogo[partes[0].strip().casefold()] = partes[2].strip()

    cards = ""
    for posicao, (build, nomes_itens) in enumerate(selecionadas, 1):
        visuais_itens = ""
        for indice, nome_item in enumerate(nomes_itens[:6], 1):
            id_icone = ITEM_ICONES.get(nome_item)
            url_icone = (
                id_icone if isinstance(id_icone, str) and id_icone.startswith("https://")
                else ("https://assets.riftgg.app/items/" + id_icone + ".webp" if id_icone else "")
            )
            categoria = catalogo.get(nome_item.casefold(), "")
            fallback = "👢" if categoria == "Botas" else ("🛡️" if categoria == "Defesa" else ("🔮" if categoria == "Magia" else "⚔️"))
            imagem = (
                '<img src="' + str(escape(url_icone)) + '" alt="' + str(escape(nome_item)) + '" loading="lazy" onerror="this.style.display=\'none\';this.nextElementSibling.style.display=\'grid\';">'
                if url_icone else ""
            )
            visuais_itens += (
                '<div class="campeao-build-item"><span class="campeao-build-item-numero">' +
                str(indice) + '</span><div class="campeao-build-item-imagem">' + imagem +
                '<span class="campeao-build-item-fallback" style="display:' +
                ("none" if url_icone else "grid") + '">' + fallback +
                '</span></div><b>' + str(escape(nome_item)) + '</b></div>'
            )

        titulo = str(build.get("titulo") or ("Build meta " + str(posicao)))
        rota = str(build.get("rota") or "Rota não informada")
        patch = str(build.get("patch") or "Patch não informado")
        data_fonte = str(build.get("data_fonte") or "Data não informada")
        fonte_url = str(build.get("fonte_url") or "https://wildriftcore.com/")
        observacao = str(build.get("observacao") or
                         "Recomendação editorial da fonte. Adapte os itens à composição adversária.")
        cards += (
            '<article class="campeao-build-card campeao-build-card-externo">'
            '<div class="campeao-build-card-topo"><span>🌏 BUILD META #' + str(posicao) +
            ' · ' + str(escape(rota)) + '</span><span>' + str(escape(patch)) + '</span></div>'
            '<h3>' + str(escape(titulo)) + '</h3>'
            '<p class="campeao-build-legenda">Recomendação do servidor chinês · dados CN</p>'
            '<div class="campeao-build-itens">' + visuais_itens + '</div>' +
            renderizar_detalhes_build(
                build.get("runas", ""), build.get("feiticos", ""),
                build.get("ordem_habilidades", ""), campeao
            ) +
            '<p class="campeao-build-observacao">' + str(escape(observacao)) + '</p>'
            '<p class="campeao-nota">Servidor CN · calculado em ' + str(escape(data_fonte)) +
            ' · sem taxa de vitória individual publicada para esta configuração.</p>'
            '<a class="campeao-build-fonte" href="' + str(escape(fonte_url)) +
            '" target="_blank" rel="noopener noreferrer">CONSULTAR BUILD NA FONTE ↗</a>'
            '</article>'
        )

    return (
        '<section class="campeao-detalhe-secao campeao-builds">'
        '<div class="campeao-builds-cabecalho"><div>'
        '<span class="campeao-builds-selo">META WILD RIFT · SERVIDOR CN</span>'
        '<h2>⚔️ 3 BUILDS META DE ' + str(escape(campeao)).upper() + '</h2>'
        '<p>Três configurações recomendadas pela fonte para este campeão. A região CN está identificada; os dados não representam o servidor BR.</p>'
        '</div></div>' + cards +
        '<p class="campeao-nota">Fonte: Wild Rift Core. Patch e data de cálculo são exibidos em cada build. Itens, runas e rotas podem diferir do servidor global.</p>'
        '</section>'
    )


@app.route("/campeao/<nome>")
def perfil_campeao(nome):
    nome = nome.strip()
    if not nome or len(nome) > 50:
        return pagina("Campeão não encontrado", '<div class="card"><h2>Campeão inválido.</h2><a href="/campeoes">Voltar à galeria</a></div>')

    nomes_oficiais = {
        "Bardo": "Bard",
        "Cho'Gath": "Chogath",
        "Dr. Mundo": "DrMundo",
        "Kai'Sa": "Kaisa",
        "Kha'Zix": "Khazix",
        "Kog'Maw": "KogMaw",
        "K'Sante": "KSante",
        "Nunu e Willump": "Nunu",
        "Rek'Sai": "RekSai",
        "Vel'Koz": "Velkoz",
        "Wukong": "MonkeyKing"
    }
    chave = nomes_oficiais.get(nome, nome.replace(" ", "").replace(".", ""))
    nome_html = escape(nome)
    imagem = ("/static/norra.svg" if nome == "Norra" else
              "https://ddragon.leagueoflegends.com/cdn/16.23.1/img/champion/" + chave + ".png")
    alvo = normalizar_nome_campeao(nome)
    slug = slug_campeao(nome)

    papeis = {
        "top": "Barão", "jungle": "Selva", "mid": "Meio",
        "ad": "Atirador", "support": "Suporte"
    }
    linhas_stats = []
    data_stats = "Não disponível"
    erro_stats = False
    bloco_skills = ""
    titulo_campeao = ""
    papeis_campeao = []
    classificacoes_campeao = {}

    try:
        base_wr = "https://timlindeijer.github.io/wildrift-stats/data/"
        catalogo = buscar_json_wr(base_wr + "champions.json", "catalogo_campeoes")
        campeao_wr = next((c for c in catalogo.get("champions", [])
                           if normalizar_nome_campeao(c.get("name", "")) == alvo
                           or normalizar_nome_campeao(c.get("slug", "")) == normalizar_nome_campeao(slug)), None)
        if campeao_wr:
            titulo_campeao = str(campeao_wr.get("title") or "")
            papeis_campeao = campeao_wr.get("roles") or campeao_wr.get("lanes") or []
            classificacoes_campeao = campeao_wr.get("ratings") or {}
            habilidades_wr, historico_wr = carregar_ficha_wr(campeao_wr["heroId"])

            nomes_slots = {
                "passive": "PASSIVA",
                "1": "HABILIDADE 1",
                "2": "HABILIDADE 2",
                "3": "HABILIDADE 3",
                "ultimate": "ULTIMATE"
            }
            cards_skills = ""
            for habilidade in habilidades_wr.get("abilities", []):
                nome_skill = str(escape(str(habilidade.get("name") or nomes_slots.get(habilidade.get("slot"), "HABILIDADE"))))
                descricao_skill = " ".join(habilidade.get("description") or [])
                descricao_skill = str(escape(descricao_skill or "Descrição ainda não disponível."))
                icone = habilidade.get("icon")
                imagem_skill = (
                    '<img class="campeao-skill-icone" src="' + str(escape(icone)) +
                    '" alt="" loading="lazy" onerror="this.style.display=\'none\'">'
                    if icone else ""
                )
                video = habilidade.get("video")
                link_video = (
                    '<a class="campeao-skill-video" href="' + str(escape(video)) +
                    '" target="_blank" rel="noopener noreferrer">▶ Ver demonstração</a>'
                    if video else ""
                )
                cards_skills += (
                    '<article class="campeao-skill-card">' + imagem_skill +
                    '<div><small>' + nomes_slots.get(habilidade.get("slot"), "HABILIDADE") +
                    '</small><h3>' + nome_skill + '</h3><p>' + descricao_skill +
                    '</p>' + link_video + '</div></article>'
                )

            bloco_skills = (
                '<section class="campeao-detalhe-secao"><h2>✨ HABILIDADES DO CAMPEÃO</h2>' +
                (cards_skills or '<p>As habilidades ainda não estão disponíveis para este campeão.</p>') +
                '<p class="campeao-nota">Nomes e descrições oficiais em inglês, conforme a fonte pública. Valores podem variar conforme a versão do jogo.</p></section>'
            )

            series = historico_wr.get("series", {}).get("diamond", {})
            papeis_historico = {
                "baron": "Barão", "jungle": "Selva", "mid": "Meio",
                "duo": "Atirador", "support": "Suporte"
            }
            hoje_utc = datetime.utcnow().date()
            inicio_periodo = hoje_utc - timedelta(days=14)
            datas_usadas = set()
            for rota, pontos in series.items():
                valores = []
                for ponto in pontos:
                    try:
                        data_ponto = datetime.strptime(ponto[0], "%Y-%m-%d").date()
                        if inicio_periodo <= data_ponto <= hoje_utc:
                            valores.append(ponto)
                            datas_usadas.add(ponto[0])
                    except (ValueError, TypeError, IndexError):
                        continue
                if valores:
                    media_win = sum(float(p[1]) for p in valores) / len(valores)
                    media_pick = sum(float(p[2]) for p in valores) / len(valores)
                    media_ban = sum(float(p[3]) for p in valores) / len(valores)
                    linhas_stats.append({
                        "rota": papeis_historico.get(rota, rota.title()),
                        "vitoria": media_win,
                        "escolha": media_pick,
                        "banimento": media_ban,
                        "dias": len(valores)
                    })
            data_stats = (min(datas_usadas) + " a " + max(datas_usadas)) if datas_usadas else "Sem histórico no período"
    except Exception:
        erro_stats = True

    if linhas_stats:
        cards_stats = ""
        for item in linhas_stats:
            cards_stats += f"""
            <div class="campeao-stat-linha">
                <b>{escape(item['rota'])}</b>
                <span>Vitória <strong>{item['vitoria']:.2f}%</strong></span>
                <span>Escolha <strong>{item['escolha']:.2f}%</strong></span>
                <span>Banimento <strong>{item['banimento']:.2f}%</strong></span>
                <span>Amostras <strong>{item['dias']} dias</strong></span>
            </div>
            """
        bloco_stats = f"""
        <section class="campeao-detalhe-secao">
            <h2>📊 ESTATÍSTICAS — ÚLTIMOS 15 DIAS</h2>
            {cards_stats}
            <p class="campeao-nota">Médias dos registros diários disponíveis no ranque Diamante+ do servidor chinês. Período registrado: {escape(data_stats)}. Dias sem dados não são estimados.</p>
        </section>
        """
    elif erro_stats:
        bloco_stats = """
        <section class="campeao-detalhe-secao">
            <h2>📊 ESTATÍSTICAS — ÚLTIMOS 15 DIAS</h2>
            <p>Não foi possível carregar o histórico agora. Tente novamente mais tarde.</p>
            <p class="campeao-nota">A fonte histórica é externa e pode ficar temporariamente indisponível.</p>
        </section>
        """
    else:
        bloco_stats = f"""
        <section class="campeao-detalhe-secao">
            <h2>📊 ESTATÍSTICAS — ÚLTIMOS 15 DIAS</h2>
            <p>Não há registros deste campeão no período consultado.</p>
            <p class="campeao-nota">Referência: {escape(data_stats)}.</p>
        </section>
        """

    mapa_papeis = {
        "baron": "Barão", "top": "Barão", "jungle": "Selva",
        "mid": "Meio", "duo": "Atirador", "adc": "Atirador",
        "dragon": "Atirador", "support": "Suporte"
    }
    papeis_visuais = []
    if isinstance(papeis_campeao, (list, tuple)):
        for papel in papeis_campeao:
            rotulo = mapa_papeis.get(str(papel).lower(), str(papel).title())
            if rotulo and rotulo not in papeis_visuais:
                papeis_visuais.append(rotulo)
    nomes_classificacoes = {
        "difficulty": "Dificuldade", "damage": "Dano",
        "toughness": "Resistência", "utility": "Utilidade"
    }
    cards_classificacoes = []
    if isinstance(classificacoes_campeao, dict):
        for chave_rating, rotulo in nomes_classificacoes.items():
            valor = classificacoes_campeao.get(chave_rating)
            if isinstance(valor, (int, float)) and 1 <= valor <= 3:
                cards_classificacoes.append(
                    '<span class="campeao-rating"><b>' + rotulo +
                    '</b><strong>' + str(int(valor)) + '/3</strong></span>'
                )
    papeis_html = "".join(
        '<span class="campeao-papel">' + str(escape(papel)) + '</span>'
        for papel in papeis_visuais
    ) or '<span class="campeao-papel">Papel não informado pela fonte</span>'
    ratings_html = "".join(cards_classificacoes)
    bloco_identidade = (
        '<section class="campeao-painel campeao-identidade-dados">'
        '<span class="campeao-selo">IDENTIDADE E ESTILO</span>'
        '<h2>' + (str(escape(titulo_campeao)) if titulo_campeao else 'Sobre o campeão') + '</h2>'
        '<div class="campeao-papeis">' + papeis_html + '</div>'
        + ('<div class="campeao-ratings">' + ratings_html + '</div>' if ratings_html else '')
        + '<p class="campeao-nota">Papéis e classificações exibidos conforme o catálogo público de referência. A escala de classificação vai de 1 a 3.</p>'
        '</section>'
    )

    bloco_stats_br = """
        <section class="campeao-detalhe-secao campeao-brasil">
            <h2>🇧🇷 ESTATÍSTICAS — SERVIDOR BRASILEIRO</h2>
            <p><b>Dados regionais: ainda não disponíveis em uma fonte pública verificável.</b></p>
            <div class="campeao-stat-linha">
                <span>Taxa de vitória<strong>—</strong></span>
                <span>Taxa de escolha<strong>—</strong></span>
                <span>Taxa de banimento<strong>—</strong></span>
            </div>
            <p class="campeao-nota">Não exibimos números do servidor chinês como se fossem brasileiros. Assim que houver uma fonte regional confiável ou dados comunitários verificáveis, esta área poderá ser preenchida.</p>
        </section>
    """

    # A mesma estrutura visual é reutilizada automaticamente por todos os perfis.
    # O banner usa a arte individual do campeão; builds e estatísticas continuam vindo das fontes cadastradas.
    splash = "https://ddragon.leagueoflegends.com/cdn/img/champion/splash/" + quote(chave, safe="") + "_0.jpg"

    resumo_runas = ""
    resumo_feiticos = ""
    try:
        banco_resumo = conectar()
        try:
            linha_resumo = banco_resumo.execute("""
                SELECT runas, feiticos
                FROM builds_jogadores_br
                WHERE campeao = ? AND servidor = 'BR'
                  AND amostra_inicio >= date('now', '-20 days', 'localtime')
                  AND amostra_fim >= date('now', '-20 days', 'localtime')
                  AND amostra_fim <= date('now', 'localtime')
                  AND partidas >= 10
                  AND vitorias BETWEEN 0 AND partidas
                ORDER BY (1.0 * vitorias / partidas) DESC, partidas DESC
                LIMIT 1
            """, (nome,)).fetchone()
        finally:
            banco_resumo.close()
        if linha_resumo:
            resumo_runas = renderizar_detalhes_build(
                linha_resumo[0], "", "", nome, incluir={"runa"}
            )
            resumo_feiticos = renderizar_detalhes_build(
                "", linha_resumo[1], "", nome, incluir={"feitico"}
            )
    except Exception:
        resumo_runas = ""
        resumo_feiticos = ""

    aviso_configuracao = (
        '<p class="campeao-nota">Ainda não há configuração verificada cadastrada para este campeão.</p>'
    )
    if not resumo_runas:
        resumo_runas = aviso_configuracao
    if not resumo_feiticos:
        resumo_feiticos = aviso_configuracao

    conteudo = f"""
    <div class="campeao-pagina">
        <a class="campeao-voltar-novo" href="/campeoes">‹ VOLTAR À GALERIA</a>

        <section class="campeao-banner" style="--champion-art: url('{escape(splash)}')">
            <div class="campeao-banner-conteudo">
                <img class="campeao-retrato" src="{escape(imagem)}" alt="{nome_html}" loading="eager" onerror="this.style.display='none'">
                <div class="campeao-identidade">
                    <p class="campeao-etiqueta">ENCICLOPÉDIA DE CAMPEÕES</p>
                    <h1>{nome_html}</h1>
                    <div class="campeao-tags"><span>⚔️ CAMPEÃO</span><span>◈ WILD RIFT</span></div>
                    <p>Consulte habilidades ilustradas, funções, builds, runas, feitiços e estatísticas disponíveis para este campeão.</p>
                </div>
            </div>
        </section>

        <nav class="campeao-abas" aria-label="Seções do campeão">
            <a class="ativa" href="#campeao-builds">⚔ Builds</a>
            <a href="#campeao-configuracao">✥ Runas</a>
            <a href="#campeao-habilidades">♨ Habilidades</a>
            <a href="#campeao-itens">▱ Itens</a>
            <a href="#campeao-dicas">♧ Dicas</a>
        </nav>
        <section class="campeao-filtros" aria-label="Filtros do campeão">
            <span class="campeao-selo">FERRAMENTAS DO CAMPEÃO</span>
            <h2>⌕ FILTRAR BUILDS E INFORMAÇÕES</h2>
            <p>Encontre montagens, rotas, itens, runas e habilidades.</p>
            <div class="campeao-filtros-controles">
                <label>Buscar<input id="campeaoFiltroTexto" type="search" placeholder="Ex.: anti-tanque, Rabadon, runas..." autocomplete="off"></label>
                <label>Tipo de informação<select id="campeaoFiltroTipo">
                    <option value="todos">Todas as informações</option><option value="builds">Builds</option>
                    <option value="runas">Runas e feitiços</option><option value="habilidades">Habilidades</option>
                    <option value="itens">Itens</option><option value="estatisticas">Estatísticas</option>
                    <option value="dicas">Dicas</option><option value="fontes">Fontes</option>
                </select></label>
                <label>Rota da build<select id="campeaoFiltroRota">
                    <option value="todas">Todas as rotas</option><option value="barão">Barão</option>
                    <option value="selva">Selva</option><option value="meio">Meio</option>
                    <option value="atirador">Atirador</option><option value="suporte">Suporte</option>
                </select></label>
                <button type="button" id="campeaoFiltroLimpar">Limpar filtros</button>
            </div>
            <p id="campeaoFiltroResultado" class="campeao-filtro-resultado" aria-live="polite">Mostrando todas as informações.</p>
        </section>
        <div class="campeao-grade">
            <main class="campeao-coluna-principal">
                <div data-filter-section="todos" class="campeao-filtro-secao">{bloco_identidade}</div>
                <div id="campeao-builds" class="campeao-ancora campeao-filtro-secao" data-filter-section="builds">
                    {renderizar_builds_recomendadas(nome)}
                </div>

                <section id="campeao-itens" class="campeao-painel campeao-ancora campeao-filtro-secao" data-filter-section="itens">
                    <span class="campeao-selo">GUIA DE EQUIPAMENTOS</span>
                    <h2>▱ ITENS DAS BUILDS</h2>
                    <p>Os itens aparecem na sequência de compra em cada montagem recomendada. Compare as opções e adapte a escolha à composição adversária.</p>
                    <a class="campeao-link-acao" href="#campeao-builds">VER ITENS NAS BUILDS ↑</a>
                </section>

                <section id="campeao-habilidades" class="campeao-ancora campeao-filtro-secao" data-filter-section="habilidades">
                    {bloco_skills or '<section class="campeao-painel"><h2>HABILIDADES</h2><p>As informações de habilidades ainda não estão disponíveis para este campeão.</p></section>'}
                </section>

                <section id="campeao-dicas" class="campeao-painel campeao-ancora campeao-filtro-secao" data-filter-section="dicas">
                    <span class="campeao-selo">GUIA DE PARTIDA</span>
                    <h2>♧ DICAS E LEITURA DE JOGO</h2>
                    <p>Use as builds como ponto de partida. Ajuste itens defensivos, penetração, resistência e feitiços conforme os adversários e o andamento da partida.</p>
                    <p class="campeao-nota">Não exibimos recomendações ou estatísticas sem uma fonte identificável. As configurações podem mudar conforme o patch.</p>
                </section>
            </main>

            <aside class="campeao-coluna-lateral">
                <section class="campeao-painel campeao-estatisticas campeao-filtro-secao" data-filter-section="estatisticas">
                    <span class="campeao-selo">DESEMPENHO DISPONÍVEL</span>
                    <h2>📊 ESTATÍSTICAS</h2>
                    {bloco_stats_br}
                </section>

                <section id="campeao-configuracao" class="campeao-painel campeao-ancora campeao-filtro-secao" data-filter-section="runas">
                    <span class="campeao-selo">FEITIÇOS DE INVOCAÇÃO</span>
                    <h2>🔥 FEITIÇOS RECOMENDADOS</h2>
                    {resumo_feiticos}
                </section>

                <section class="campeao-painel campeao-ancora campeao-filtro-secao" data-filter-section="runas">
                    <span class="campeao-selo">CONFIGURAÇÃO DE RUNAS</span>
                    <h2>✥ RUNAS PRINCIPAIS</h2>
                    {resumo_runas}
                </section>

                <section class="campeao-painel campeao-fontes-painel campeao-filtro-secao" data-filter-section="fontes">
                    <span class="campeao-selo">TRANSPARÊNCIA</span>
                    <h2>FONTES E ATUALIZAÇÃO</h2>
                    <p>As builds exibem a origem dos dados e a data da amostra quando disponíveis. Guias editoriais externos são identificados separadamente de estatísticas de partidas.</p>
                    <p class="campeao-nota">O League Of Desgraça não é afiliado à Riot Games.</p>
                </section>
            </aside>
        </div>
    </div>

    <script>
    (() => {{
        const root = document.querySelector(".campeao-pagina");
        if (!root || root.dataset.filtrosAtivos === "1") return;
        root.dataset.filtrosAtivos = "1";
        const busca=root.querySelector("#campeaoFiltroTexto"), tipo=root.querySelector("#campeaoFiltroTipo");
        const rota=root.querySelector("#campeaoFiltroRota"), limpar=root.querySelector("#campeaoFiltroLimpar");
        const resultado=root.querySelector("#campeaoFiltroResultado"), area=root.querySelector("#campeao-builds");
        if(!busca||!tipo||!rota||!limpar||!resultado||!area)return;
        const secoes=[...root.querySelectorAll("[data-filter-section]")];
        const cards=[...area.querySelectorAll(".campeao-build-card")];
        const aviso=document.createElement("p");
        aviso.className="campeao-filtro-sem-resultados";
        aviso.textContent="Nenhuma build corresponde aos filtros escolhidos.";
        aviso.hidden=true; area.appendChild(aviso);
        const norm=v=>String(v||"").normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLocaleLowerCase("pt-BR").trim();
        const aplicar=()=>{{
            const termo=norm(busca.value), grupo=tipo.value, rotaVal=norm(rota.value);
            let visiveis=0, builds=0;
            secoes.forEach(sec=>{{
                const g=sec.dataset.filterSection;
                const ok=(grupo==="todos"||grupo===g)&&(!termo||g==="builds"||norm(sec.innerText).includes(termo));
                sec.hidden=!ok; if(ok)visiveis++;
            }});
            cards.forEach(card=>{{
                const ok=(!termo||norm(card.innerText).includes(termo))&&(rotaVal==="todas"||norm(card.innerText).includes(rotaVal));
                card.hidden=!ok; if(ok)builds++;
            }});
            const mostrarBuilds=grupo==="todos"||grupo==="builds";
            aviso.hidden=!mostrarBuilds||builds>0;
            resultado.textContent=mostrarBuilds?builds+" de "+cards.length+" builds encontradas.":visiveis+" seção(ões) exibida(s).";
        }};
        busca.addEventListener("input",aplicar); tipo.addEventListener("change",aplicar); rota.addEventListener("change",aplicar);
        limpar.addEventListener("click",()=>{{busca.value="";tipo.value="todos";rota.value="todas";aplicar();busca.focus();}});
        aplicar();
    }})();
    </script>

    <style>
    .campeao-filtros {{ margin:12px 0 18px; padding:16px; border:1px solid #8436a5; border-radius:16px; background:linear-gradient(135deg,rgba(39,14,57,.98),rgba(15,8,23,.98)); box-shadow:0 8px 24px #0006; }}
    .campeao-filtros h2 {{ margin:5px 0; color:#e5a0ff; font-size:clamp(17px,2vw,23px); }}
    .campeao-filtros>p {{ color:#cbb7d8; font-size:13px; }}
    .campeao-filtros-controles {{ display:grid; grid-template-columns:minmax(180px,2fr) repeat(2,minmax(150px,1fr)) auto; gap:10px; align-items:end; }}
    .campeao-filtros-controles label {{ display:flex; min-width:0; flex-direction:column; gap:6px; color:#e8cafa; font-size:12px; font-weight:800; }}
    .campeao-filtros-controles input,.campeao-filtros-controles select {{ width:100%; min-width:0; min-height:42px; padding:10px 12px; border:1px solid #74408b; border-radius:10px; background:#100a19; color:#fff; color-scheme:dark; }}
    #campeaoFiltroLimpar {{ min-height:42px; padding:9px 13px; border:1px solid #a84bd0; border-radius:10px; background:#41145c; color:#fff; font-weight:800; cursor:pointer; }}
    .campeao-filtro-resultado {{ margin:10px 0 0; color:#c9afd9; font-size:12px; }}
    .campeao-filtro-secao[hidden],.campeao-build-card[hidden] {{ display:none !important; }}
    .campeao-pagina .campeao-filtro-sem-resultados {{ padding:14px; border:1px dashed #8142a0; border-radius:12px; color:#d9c5e8; text-align:center; }}
    .campeao-pagina {{ width:100%; max-width:1440px; margin:0 auto; color:#f8efff; }}
    .campeao-voltar-novo {{ display:inline-flex; align-items:center; margin:8px 0 14px; padding:9px 15px; border:1px solid #8738aa; border-radius:24px; color:#fff; text-decoration:none; font-weight:800; background:#180b24; }}
    .campeao-banner {{ position:relative; isolation:isolate; min-height:270px; display:flex; align-items:center; overflow:hidden; border:1px solid #71338e; border-radius:20px; background:linear-gradient(90deg,#100817 0%,rgba(16,8,23,.94) 34%,rgba(16,8,23,.25) 100%),var(--champion-art) center 28%/cover no-repeat,#160b20; box-shadow:0 12px 35px #0008; }}
    .campeao-banner:after {{ content:""; position:absolute; inset:0; z-index:-1; background:linear-gradient(0deg,rgba(9,4,14,.45),transparent 55%),linear-gradient(90deg,transparent 50%,rgba(192,42,255,.12)); }}
    .campeao-banner-conteudo {{ display:flex; align-items:center; gap:22px; width:min(680px,68%); padding:26px; }}
    .campeao-retrato {{ flex:0 0 132px; width:132px; height:132px; object-fit:cover; border:2px solid #bd5be8; border-radius:18px; box-shadow:0 0 22px #b12cff55; }}
    .campeao-identidade h1 {{ margin:4px 0 8px; color:#fff; font-size:clamp(30px,4vw,44px); line-height:1.05; }}
    .campeao-identidade p:last-child {{ max-width:520px; margin:10px 0 0; color:#eee0f7; line-height:1.5; }}
    .campeao-etiqueta {{ margin:0; color:#e8a4ff; font-size:12px; font-weight:900; letter-spacing:1.3px; }}
    .campeao-tags {{ display:flex; flex-wrap:wrap; gap:8px; }}
    .campeao-tags span {{ padding:6px 10px; border:1px solid #8041a0; border-radius:18px; background:#2a1040d9; color:#f4dfff; font-size:12px; font-weight:800; }}
    .campeao-abas {{ position:sticky; top:0; z-index:5; display:flex; gap:6px; overflow-x:auto; margin:12px 0 18px; padding:7px; border-bottom:1px solid #793b96; background:rgba(12,7,18,.96); backdrop-filter:blur(12px); }}
    .campeao-abas a {{ flex:0 0 auto; padding:11px 15px; border-radius:10px 10px 0 0; color:#f4e9ff; text-decoration:none; font-weight:800; white-space:nowrap; }}
    .campeao-abas a:hover,.campeao-abas a:focus {{ background:#3a1552; color:#f0a8ff; outline:1px solid #a94bd0; }}
    .campeao-grade {{ display:grid; grid-template-columns:minmax(0,1.7fr) minmax(280px,.95fr); align-items:start; gap:18px; }}
    .campeao-coluna-principal,.campeao-coluna-lateral {{ min-width:0; }}
    .campeao-painel {{ margin:0 0 16px; padding:18px; border:1px solid #652b83; border-radius:17px; background:linear-gradient(145deg,rgba(31,12,46,.98),rgba(13,8,20,.98)); box-shadow:0 8px 24px #0006; }}
    .campeao-painel h2 {{ margin:5px 0 12px; color:#e5a0ff; font-size:clamp(19px,2vw,27px); }}
    .campeao-selo {{ color:#d994f5; font-size:11px; font-weight:900; letter-spacing:1.5px; }}
    .campeao-ancora {{ scroll-margin-top:78px; }}
    .campeao-pagina .campeao-detalhe-secao {{ margin:0 0 16px; padding:18px; border:1px solid #652b83; border-radius:17px; background:linear-gradient(145deg,rgba(31,12,46,.98),rgba(13,8,20,.98)); }}
    .campeao-pagina .campeao-builds-cabecalho h2 {{ color:#e5a0ff; font-size:clamp(20px,2.3vw,28px); }}
    .campeao-pagina .campeao-build-card {{ border:1px solid #8540a8; border-radius:14px; background:linear-gradient(145deg,#281039,#100a19); }}
    .campeao-pagina .campeao-build-card-topo span:last-child {{ padding:5px 9px; border-radius:12px; background:#501276; }}
    .campeao-pagina .campeao-build-item-imagem {{ width:58px; height:58px; }}
    .campeao-pagina .campeao-stat-linha {{ grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; border:1px solid #56306b; background:#160d20; }}
    .campeao-pagina .campeao-stat-linha>b {{ grid-column:1/-1; color:#e8b4ff; }}
    .campeao-pagina .campeao-stat-linha span {{ min-width:0; color:#cdb9da; }}
    .campeao-pagina .campeao-stat-linha strong {{ color:#fff; font-size:16px; }}
    .campeao-pagina .campeao-brasil {{ border-color:#652b83; }}
    .campeao-pagina .campeao-estatisticas .campeao-detalhe-secao {{ padding:0; border:0; background:transparent; box-shadow:none; }}
    .campeao-link-acao {{ display:inline-block; margin-top:8px; padding:9px 13px; border:1px solid #9a4dc0; border-radius:9px; color:#fff; background:#301044; text-decoration:none; font-size:12px; font-weight:900; }}
    .campeao-pagina .campeao-skill-card {{ background:#150d20; border-color:#63317b; }}
    .campeao-papeis,.campeao-ratings {{ display:flex; flex-wrap:wrap; gap:8px; margin:10px 0; }}
    .campeao-papel,.campeao-rating {{ display:inline-flex; align-items:center; gap:7px; padding:8px 11px; border:1px solid #8242a0; border-radius:10px; background:#21102f; color:#f7eaff; }}
    .campeao-rating strong {{ color:#f3bdff; font-size:16px; }}
    .campeao-rating b {{ font-size:12px; }}
    .campeao-pagina .campeao-skill-icone {{ width:68px; height:68px; object-fit:contain; padding:5px; border:1px solid #754092; border-radius:13px; background:#21102f; }}
    .campeao-pagina .campeao-build-detalhe-imagem {{ object-fit:contain; padding:3px; border:1px solid #754092; border-radius:10px; background:#21102f; }}
    .campeao-pagina .campeao-fontes,.campeao-pagina .campeao-nota {{ color:#cbb9d8; line-height:1.5; }}
    @media(max-width:900px) {{
        .campeao-grade {{ grid-template-columns:minmax(0,1fr); }}
        .campeao-coluna-lateral {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }}
        .campeao-coluna-lateral .campeao-painel {{ margin:0; }}
        .campeao-fontes-painel {{ grid-column:1/-1; }}
    }}
    @media(max-width:850px) {{
        .site-header {{ flex-wrap:wrap; gap:8px; padding:7px 12px; }}
        .site-header .brand {{ order:1; flex:1 1 210px; min-width:0; }}
        .site-header .brand img {{ width:54px; height:54px; }}
        .site-header .header-search {{ order:2; flex:1 1 190px; min-width:0; }}
        .site-header .header-account {{ order:3; width:38px; height:38px; flex:0 0 38px; }}
        .site-header .menu-toggle {{ display:flex; position:static; order:4; transform:none; width:38px; height:38px; flex:0 0 38px; }}
        .site-header .top-nav {{ order:5; flex:1 0 100%; flex-wrap:nowrap; justify-content:flex-start; overflow-x:auto; white-space:nowrap; scrollbar-width:none; }}
        .site-header .top-nav::-webkit-scrollbar {{ display:none; }}
        .site-header .top-nav a {{ flex:0 0 auto; white-space:nowrap; }}
    }}
    @media(max-width:560px) {{
        .site-header {{ padding:7px 10px; gap:7px; }}
        .site-header .brand {{ order:1; flex:1 1 auto; }}
        .site-header .brand img {{ width:46px; height:46px; }}
        .site-header .brand b {{ font-size:14px; }}
        .site-header .brand strong {{ font-size:20px; }}
        .site-header .header-account {{ order:2; }}
        .site-header .menu-toggle {{ order:3; }}
        .site-header .header-search {{ order:4; flex:1 0 100%; max-width:none; }}
        .site-header .top-nav {{ order:5; gap:5px; padding:5px 0; }}
        .site-header .top-nav a {{ padding:9px 10px; font-size:12px; }}
        .campeao-abas {{ position:static; }}
        .campeao-pagina {{ overflow-wrap:anywhere; }}
        .campeao-banner {{ min-height:220px; }}
        .campeao-banner-conteudo {{ width:100%; padding:13px; }}
        .campeao-retrato {{ flex:0 0 76px; width:76px; height:76px; }}
        .campeao-identidade h1 {{ font-size:25px; }}
        .campeao-identidade p:last-child {{ font-size:12px; line-height:1.35; }}
        .campeao-pagina .campeao-build-itens {{ grid-template-columns:repeat(6,minmax(0,1fr)); gap:4px; }}
        .campeao-pagina .campeao-build-item {{ padding:5px 2px; gap:4px; }}
        .campeao-pagina .campeao-build-item-imagem {{ width:clamp(32px,10vw,42px); height:clamp(32px,10vw,42px); }}
        .campeao-pagina .campeao-build-item-numero {{ width:15px; height:15px; top:2px; left:2px; font-size:9px; }}
        .campeao-pagina .campeao-build-item b {{ font-size:8px; line-height:1.15; }}
        .campeao-pagina .campeao-build-detalhe-lista {{ gap:5px; }}
        .campeao-pagina .campeao-build-detalhe-item {{ flex:0 1 70px; width:70px; max-width:70px; padding:5px 3px; }}
        .campeao-pagina .campeao-build-detalhe-imagem,.campeao-pagina .campeao-build-detalhe-fallback {{ width:36px; height:36px; }}
        .campeao-pagina .campeao-build-detalhe-item b {{ font-size:9px; }}
        .campeao-pagina .campeao-build-estatisticas {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; }}
        .campeao-pagina .campeao-build-estatisticas span {{ min-width:0; overflow-wrap:anywhere; }}
    }}
    @media(max-width:380px) {{
        .campeao-pagina .campeao-build-itens {{ grid-template-columns:repeat(3,minmax(0,1fr)); }}
        .campeao-pagina .campeao-build-item-imagem {{ width:42px; height:42px; }}
        .campeao-pagina .campeao-build-item b {{ font-size:9px; }}
    }}
    @media(max-width:900px) {{
        .campeao-filtros-controles {{ grid-template-columns:repeat(2,minmax(0,1fr)); }}
        .campeao-filtros-controles label:first-child {{ grid-column:1/-1; }}
    }}
    @media(max-width:600px) {{
        .campeao-banner {{ min-height:240px; background-position:58% center; }}
        .campeao-banner-conteudo {{ width:100%; gap:12px; padding:16px; background:linear-gradient(90deg,rgba(12,6,18,.96),rgba(12,6,18,.72)); }}
        .campeao-retrato {{ flex-basis:88px; width:88px; height:88px; border-radius:13px; }}
        .campeao-identidade h1 {{ font-size:27px; }}
        .campeao-identidade p:last-child {{ font-size:13px; }}
        .campeao-abas {{ margin-left:-8px; margin-right:-8px; }}
        .campeao-abas a {{ padding:10px 12px; font-size:13px; }}
        .campeao-coluna-lateral {{ grid-template-columns:minmax(0,1fr); }}
        .campeao-fontes-painel {{ grid-column:auto; }}
        .campeao-painel,.campeao-pagina .campeao-detalhe-secao {{ padding:13px; }}
        .campeao-pagina .campeao-build-item-imagem {{ width:42px; height:42px; }}
        .campeao-pagina .campeao-build-item b {{ font-size:9px; }}
    }}
    </style>
    """
    return pagina(nome + " — Campeão", conteudo)



# ENCICLOPÉDIA DE ITENS — catálogo de referência patch 7.3g
CATALOGO_ITENS = """
Capuz da Morte de Rabadon|3400|Magia
Gume do Infinito|3400|Ataque
Força da Trindade|3333|Ataque
Ampulheta de Zhonya|3300|Magia
Dança da Morte|3300|Ataque
Lembranças do Lorde Dominik|3300|Ataque
Ruptor Divino|3300|Ataque
Anjo Guardião|3200|Defesa
Armadura Sangrenta do Suserano|3200|Ataque
Duplaguarda de Amaranto|3200|Defesa
Sedenta por Sangue|3200|Ataque
Sinal de Sterak|3200|Defesa
Aurora e Crepúsculo|3100|Magia
Cimitarra Mercurial|3100|Ataque
Criafendas|3100|Magia
Espada do Rei Destruído|3100|Ataque
Força do Vendaval|3100|Ataque
Hemodrenário|3100|Ataque
Lança de Shojin|3100|Ataque
Orbe do Infinito|3100|Magia
Quebracascos|3100|Ataque
Quebrapassos|3100|Ataque
Rancor de Serylda|3100|Ataque
A Coletora|3000|Ataque
Abraço de Seraph|3000|Magia
Arco-escudo Imortal|3000|Ataque
Cajado do Arcanjo|3000|Magia
Cajado do Vazio|3000|Magia
Chuva de Canivete|3000|Ataque
Colhedor de Essência|3000|Ataque
Crepúsculo de Draktharr|3000|Ataque
Criptoflora|3000|Magia
Cutelo Negro|3000|Ataque
Desespero Eterno|3000|Defesa
Flechatroz de Yun Tal|3000|Ataque
Hexoplaca Experimental|3000|Defesa
Hidra Titânica|3000|Ataque
Ímpeto Cósmico|3000|Magia
Lâmina da Fúria de Guinsoo|3000|Ataque
Lembrete Mortal|3000|Ataque
Limiar da Noite|3000|Ataque
Mandíbula de Malmortius|3000|Defesa
Manopla dos Glacinatas|3000|Defesa
Terminus|3000|Ataque
Tormento de Liandry|3000|Magia
Véu da Banshee|3000|Magia
Céu Dividido|2900|Ataque
Dente de Na'Shor|2900|Magia
Eclipse|2900|Ataque
Égide de Fogo Solar|2900|Defesa
Faca de Statikk|2900|Ataque
Hexótica C44|2900|Ataque
Lâmina Fantasma de Youmuu|2900|Ataque
Maldição Sanguessuga|2900|Ataque
Manamune|2900|Ataque
Mata-Cráquens|2900|Ataque
Muramana|2900|Ataque
Placa Gargolítica|2900|Defesa
Armadura de Espinhos|2850|Defesa
Armadura de Warmog|2850|Defesa
Ápice da Tempestade|2800|Magia
Coração de Aço|2800|Defesa
Couraça do Defunto|2800|Defesa
Eco de Luden|2800|Magia
Força da Natureza|2800|Defesa
Limite da Razão|2800|Defesa
Perdição de Lich|2800|Magia
Presa da Serpente|2800|Ataque
Presságio de Randuin|2800|Defesa
Resplendor Vazio|2800|Defesa
Rookern Lamúrico|2800|Defesa
Serrespada Quimiopunk|2800|Ataque
Tocha de Chamas Negras|2800|Magia
Cetro de Cristal de Rylai|2700|Magia
Foco do Horizonte|2700|Magia
Malevolência|2700|Magia
Manto da Aurora|2700|Defesa
Adagas Rápidas Navori|2650|Ataque
Canhão Fumegante|2650|Ataque
Dançarina Fantasma|2650|Ataque
Dardos de Caça-Demônios|2650|Ataque
Explocinturão Hextec|2650|Magia
Furacão de Runaan|2650|Ataque
Virtude Radiante|2650|Suporte
Aproximação Invernal|2600|Defesa
Bastão das Eras|2600|Magia
Fimbulwinter|2600|Defesa
Mandato Imperial|2600|Suporte
Redenção|2600|Suporte
Tridente da Oceânide|2600|Magia
Coração Congelado|2550|Defesa
Manto da Meia-noite|2550|Defesa
Morellonomicon|2550|Magia
Bênção de Mikael|2500|Suporte
Eco Harmônico|2500|Suporte
Hino Bélico de Shurelya|2500|Suporte
Medalhão dos Solari de Ferro|2500|Suporte
Juramento do Cavaleiro|2450|Suporte
Redenção|2450|Suporte
Armadilha de Yordle|2400|Suporte
Cajado Aquafluxo|2400|Suporte
Convergência de Zeke|2400|Suporte
Diadema de Canções|2400|Suporte
Ecos de Helia|2400|Suporte
Máscara Abissal|2400|Defesa
Tiara Sussurrante|2400|Suporte
Turíbulo Ardente|2400|Suporte
Armorcrusher Boots|2200|Botas
Esmagadores Acorrentados|2200|Botas
Grevas Bélicas|2200|Botas
Mobilização Blindada|2200|Botas
Sapatos Enfeitiçados|2200|Botas
Immortal Treads|2000|Botas
Lucidez Escarlate|2000|Botas
Bastião da Montanha|500|Suporte
Foice da Névoa Negra|500|Suporte
Ladrão de Almas de Mejai|1800|Magia
Barreira Verdejante|1600|Magia
Espada G. p. C.|1500|Ataque
Armaguarda da Caçadora|1400|Defesa
Bastão Desnecessariamente Grande|1400|Magia
Zelo|1400|Ataque
Aljava Vespertina|1300|Ataque
Máscara Assustadora|1300|Magia
Boots of Dynamism|1200|Botas
Botas de Mana|1200|Botas
Botas Galvanizadas de Aço|1200|Botas
Brasa de Bami|1200|Defesa
Capítulo Perdido|1200|Magia
Cetro Vampírico|1200|Ataque
Grevas do Berserker|1200|Botas
Hexdrinker|1200|Defesa
Machado Termestre|1200|Ataque
Martelo de Guerra de Caulfield|1200|Ataque
Passos de Mercúrio|1200|Botas
Punho de Jaurim|1200|Defesa
Último Sussurro|1200|Ataque
Alternador Hextec|1100|Magia
Bandana de Mercúrio|1100|Defesa
Capuz do Espectro|1100|Defesa
Catalisador das Eras|1100|Defesa
Carapaça do Vigia|1050|Defesa
Ametista do Vazio|1000|Magia
Botas Ionianas da Lucidez|1000|Botas
Cinto do Gigante|1000|Defesa
Colete Espinhoso|1000|Defesa
Fago|1000|Ataque
Gema Ardente|1000|Defesa
Gluttonous Greaves|1000|Botas
Proteção Glacial|1000|Defesa
Punhal Serrilhado|1000|Ataque
Cintilação Etérea|950|Magia
Arco Recurvo|900|Ataque
Capa Negatron|900|Defesa
Cinzas do Destino|900|Magia
Códex Demoníaco|900|Magia
Cota de Malha|900|Defesa
Couraça Lunar Alada|900|Defesa
Espelho de Bandópolis|900|Suporte
Orbe do Oblívio|900|Magia
Chamado do Carrasco|800|Ataque
Estilhaço de Kircheis|800|Ataque
Fulgor|800|Ataque
Picareta|800|Ataque
Varinha Explosiva|800|Magia
Ídolo Proibido|700|Suporte
Couraça de Pano|500|Defesa
Cristal de Rubi|500|Defesa
Escudo Relicário|500|Suporte
Espada Longa|500|Ataque
Foice Espectral|500|Suporte
Luvas da Pancadaria|500|Ataque
Manto Anula-Magia|500|Defesa
Tomo Amplificador|500|Magia
Adaga|400|Ataque
Botas da Velocidade|400|Botas
Lágrima da Deusa|400|Magia
Anel da Revelação|300|Magia
""".strip().splitlines()

# IDs dos ícones oficiais do Data Dragon para itens com correspondência conhecida.
# Itens sem correspondência mantêm o fallback visual da categoria.
# Imagens individuais de itens de Wild Rift (RiftGG).
# Quando a fonte não possui um item, a página mantém o ícone da categoria.
ITEM_ICONES = {
    "Capuz da Morte de Rabadon": "rabadons-deathcap",
    "Gume do Infinito": "infinity-edge",
    "Força da Trindade": "trinity-force",
    "Ampulheta de Zhonya": "stasis-enchant",
    "Dança da Morte": "deaths-dance",
    "Botas Galvanizadas de Aço": "plated-steelcaps",
    "Lembranças do Lorde Dominik": "lord-dominiks-regards",
    "Ruptor Divino": "divine-sunderer",
    "Anjo Guardião": "guardian-angel",
    "Armadura Sangrenta do Suserano": "overlords-bloodmail",
    "Duplaguarda de Amaranto": "amaranths-twinguard",
    "Sedenta por Sangue": "bloodthirster",
    "Sinal de Sterak": "steraks-gage",
    "Aurora e Crepúsculo": "dawnshroud",
    "Criafendas": "riftmaker",
    "Espada do Rei Destruído": "blade-of-the-ruined-king",
    "Força do Vendaval": "galeforce",
    "Hemodrenário": "goredrinker",
    "Lança de Shojin": "spear-of-shojin",
    "Orbe do Infinito": "infinity-orb",
    "Quebracascos": "hullbreaker",
    "Quebrapassos": "stridebreaker",
    "Rancor de Serylda": "seryldas-grudge",
    "A Coletora": "the-collector",
    "Abraço de Seraph": "seraphs-embrace",
    "Arco-escudo Imortal": "immortal-shieldbow",
    "Cajado do Arcanjo": "archangels-staff",
    "Colhedor de Essência": "essence-reaver",
    "Crepúsculo de Draktharr": "duskblade-of-draktharr",
    "Cutelo Negro": "black-cleaver",
    "Desespero Eterno": "unending-despair",
    "Flechatroz de Yun Tal": "https://cdn-guide.wildlegends.net/production/item/vp44I77iK6S1z9TyHD0h5q-ebMxsECKS.webp",
    "Hexoplaca Experimental": "experimental-hexplate",
    "Hidra Titânica": "titanic-hydra",
    "Ímpeto Cósmico": "cosmic-drive",
    "Lâmina da Fúria de Guinsoo": "guinsoos-rageblade",
    "Lembrete Mortal": "mortal-reminder",
    "Limiar da Noite": "edge-of-night",
    "Mandíbula de Malmortius": "maw-of-malmortius",
    "Manopla dos Glacinatas": "iceborn-gauntlet",
    "Terminus": "terminus",
    "Tormento de Liandry": "liandrys-torment",
    "Céu Dividido": "sundered-sky",
    "Dente de Na'Shor": "nashors-tooth",
    "Eclipse": "eclipse",
    "Égide de Fogo Solar": "sunfire-aegis",
    "Faca de Statikk": "https://cdn-guide.wildlegends.net/production/item/q1um3HyMBBnrqo6CzPNtYvf-FOY4bLKj.webp",
    "Hexótica C44": "https://cdn-guide.wildlegends.net/production/item/SCDEyQ7sTQJWaqmYvrEbBR0l2aX256Ps.webp",
    "Lâmina Fantasma de Youmuu": "https://wildlegends.net/_ipx/w_160&q_80/items/3142.png",
    "Manamune": "manamune",
    "Mata-Cráquens": "kraken-slayer",
    "Muramana": "muramana",
    "Placa Gargolítica": "gargoyle-stoneplate",
    "Armadura de Espinhos": "thornmail",
    "Armadura de Warmog": "warmogs-armor",
    "Ápice da Tempestade": "stormsurge",
    "Coração de Aço": "heartsteel",
    "Couraça do Defunto": "dead-mans-plate",
    "Eco de Luden": "ludens-echo",
    "Força da Natureza": "force-of-nature",
    "Limite da Razão": "wits-end",
    "Perdição de Lich": "lich-bane",
    "Presa da Serpente": "serpents-fang",
    "Presságio de Randuin": "randuins-omen",
    "Resplendor Vazio": "hollow-radiance",
    "Rookern Lamúrico": "kaenic-rookern",
    "Serrespada Quimiopunk": "chempunk-chainsword",
    "Cetro de Cristal de Rylai": "rylai-crystal-scepter",
    "Foco do Horizonte": "horizon-focus",
    "Malevolência": "malignance",
    "Adagas Rápidas Navori": "navori-quickblades",
    "Canhão Fumegante": "https://cdn-guide.wildlegends.net/production/item/DSX8SrExKumqg8PA6e-Y0El0FXTcLJhH.webp",
    "Dançarina Fantasma": "phantom-dancer",
    "Dardos de Caça-Demônios": "https://cdn-guide.wildlegends.net/production/item/tLL2xT1_b-fknppJ0i8uDy9l_9Zqowvy.webp",
    "Explocinturão Hextec": "hextech-rocketbelt",
    "Furacão de Runaan": "runaans-hurricane",
    "Virtude Radiante": "radiant-virtue",
    "Aproximação Invernal": "winters-approach",
    "Bastão das Eras": "rod-of-ages",
    "Fimbulwinter": "fimbulwinter",
    "Mandato Imperial": "imperial-mandate",
    "Redenção": "redemption",
    "Tridente da Oceânide": "oceanids-trident",
    "Coração Congelado": "frozen-heart",
    "Morellonomicon": "morellonomicon",
    "Bênção de Mikael": "https://cdn-guide.wildlegends.net/production/item/ZBsAtdv0Y-wJkTzZdJ23WY2pgbd4nMey.webp",
    "Eco Harmônico": "harmonic-echo",
    "Hino Bélico de Shurelya": "https://wildlegends.net/_ipx/w_160&q_80/items/2065.png",
    "Medalhão dos Solari de Ferro": "locket-enchant",
    "Juramento do Cavaleiro": "knights-vow",
    "Armadilha de Yordle": "yordle-trap",
    "Cajado Aquafluxo": "staff-of-flowing-waters",
    "Convergência de Zeke": "zekes-convergence",
    "Diadema de Canções": "dream-maker",
    "Ecos de Helia": "https://cdn-guide.wildlegends.net/production/item/GbWXnn6yIAt1lgax0x_MLu8Dq2WX7VRn.webp",
    "Máscara Abissal": "abyssal-mask",
    "Tiara Sussurrante": "https://cdn-guide.wildlegends.net/production/item/t5auve-9uBYaT4UYxXm3GCtgZVJme9Ho.webp",
    "Turíbulo Ardente": "ardent-censer",
    "Grevas Bélicas": "berserkers-greaves",
    "Mobilização Blindada": "https://cdn-guide.wildlegends.net/production/item/QvbuDW5pfNNVHR1VZQrpt6izcpNfXhAY.png",
    "Sapatos Enfeitiçados": "https://cdn-guide.wildlegends.net/production/item/N8jdIeeSoaxGyVn_zZMBKvBIgvIhYkjr.webp",
    "Botas de Mana": "boots-of-mana",
    "Botas Galvanizadas de Aço": "plated-steelcaps",
    "Grevas do Berserker": "https://wildlegends.net/_ipx/w_160&q_80/items/3047.png",
    "Passos de Mercúrio": "mercurys-treads",
    "Boots of Dynamism": "boots-of-dynamism",
    "Gluttonous Greaves": "gluttonous-greaves",
    "Botas Ionianas da Lucidez": "ionian-boots-of-lucidity",
    "Ladrão de Almas de Mejai": "mejais-soulstealer",
    "Espada G. p. C.": "b-f-sword",
    "Armaguarda da Caçadora": "seekers-armguard",
    "Bastão Desnecessariamente Grande": "needlessly-large-rod",
    "Zelo": "zeal",
    "Aljava Vespertina": "noonquiver",
    "Máscara Assustadora": "haunting-guise",
    "Brasa de Bami": "bamis-cinder",
    "Capítulo Perdido": "lost-chapter",
    "Cetro Vampírico": "vampiric-scepter",
    "Hexdrinker": "hexdrinker",
    "Machado Termestre": "phage",
    "Martelo de Guerra de Caulfield": "caulfields-warhammer",
    "Punho de Jaurim": "jaurims-fist",
    "Último Sussurro": "last-whisper",
    "Alternador Hextec": "hextech-alternator",
    "Bandana de Mercúrio": "quicksilver-enchant",
    "Capuz do Espectro": "spectres-cowl",
    "Catalisador das Eras": "catalyst-of-aeons",
    "Carapaça do Vigia": "wardens-mail",
    "Cinto do Gigante": "giants-belt",
    "Colete Espinhoso": "bramble-vest",
    "Fago": "phage",
    "Gema Ardente": "kindlegem",
    "Proteção Glacial": "glacial-shroud",
    "Punhal Serrilhado": "serrated-dirk",
    "Cintilação Etérea": "aether-wisp",
    "Arco Recurvo": "recurve-bow",
    "Capa Negatron": "negatron-cloak",
    "Códex Demoníaco": "fiendish-codex",
    "Cota de Malha": "chain-vest",
    "Orbe do Oblívio": "oblivion-orb",
    "Chamado do Carrasco": "executioners-calling",
    "Estilhaço de Kircheis": "kircheis-shard",
    "Fulgor": "sheen",
    "Picareta": "https://cdn-guide.wildlegends.net/production/item/AG2AEQ1NhW9H7hwiwdKMM2k3CcXobIw8.webp",
    "Varinha Explosiva": "blasting-wand",
    "Ídolo Proibido": "forbidden-idol",
    "Couraça de Pano": "cloth-armor",
    "Cristal de Rubi": "ruby-crystal",
    "Escudo Relicário": "relic-shield",
    "Espada Longa": "long-sword",
    "Foice Espectral": "spectral-sickle",
    "Luvas da Pancadaria": "brawlers-gloves",
    "Manto Anula-Magia": "null-magic-mantle",
    "Tomo Amplificador": "amplifying-tome",
    "Adaga": "dagger",
    "Botas da Velocidade": "boots-of-speed",
    "Lágrima da Deusa": "tear-of-the-goddess",
    "Anel da Revelação": "ring-of-revelation",
    "Cimitarra Mercurial": "https://cdn-guide.wildlegends.net/production/item/ZHEIu-XNytygpnrVVKlO1zDZxxbf8bhu.webp",
    "Cajado do Vazio": "https://wildlegends.net/_ipx/w_160&q_80/items/3135.png",
    "Chuva de Canivete": "https://wildlegends.net/_ipx/w_160&q_80/items/3095.png",
    "Criptoflora": "https://wildlegends.net/_ipx/w_160&q_80/items/3137.png",
    "Véu da Banshee": "https://wildlegends.net/_ipx/w_160&q_80/items/3102.png",
    "Maldição Sanguessuga": "https://wildlegends.net/_ipx/w_160&q_80/items/4010.png",
    "Tocha de Chamas Negras": "https://wildlegends.net/_ipx/w_160&q_80/items/2503.png",
    "Manto da Aurora": "https://cdn-guide.wildlegends.net/production/item/u7Hphh_znMVXXZxG-3w36Y2LnkZDotqL.png",
    "Manto da Meia-noite": "https://cdn-guide.wildlegends.net/production/item/IHio0EBM-p_lpQ_iIRzYVrWWdB7tMxcF.png",
    "Armorcrusher Boots": "https://cdn-guide.wildlegends.net/production/item/LReBaPgnIO3Hn1ewgvt12ZkXB7hL8sd8.webp",
    "Esmagadores Acorrentados": "https://cdn-guide.wildlegends.net/production/item/mHFmOwSaHbkCu1Qfzb3YdKJ0hWN3ln5-.webp",
    "Immortal Treads": "https://cdn-guide.wildlegends.net/production/item/YODvryAH7TYoxKHEuImpRw-s3mufypJZ.webp",
    "Lucidez Escarlate": "https://cdn-guide.wildlegends.net/production/item/4Vnkie2ZPdZ4nYR9F4wyg_5jOV3C0p0c.webp",
    "Bastião da Montanha": "https://cdn-guide.wildlegends.net/production/item/49BkUT_u_aJMBr6pjSmin80B6HgJKIFH.webp",
    "Foice da Névoa Negra": "https://cdn-guide.wildlegends.net/production/item/k85MDd_Y5K85gqayJ2gLzI0NwfhGmXTG.webp",
    "Barreira Verdejante": "https://cdn-guide.wildlegends.net/production/item/_MyjhAKYTz8Zz38DnCtnqWF500WVAMrY.webp",
    "Ametista do Vazio": "https://cdn-guide.wildlegends.net/production/item/Nf14HISQZNBFFK_Vy0oK_gmac2wOS5WA.webp",
    "Cinzas do Destino": "https://cdn-guide.wildlegends.net/production/item/bgZxyEcWTwM5322dcdvwspts86Aph1Wd.webp",
    "Couraça Lunar Alada": "https://wildlegends.net/_ipx/w_160&q_80/items/3066.png",
    "Espelho de Bandópolis": "https://cdn-guide.wildlegends.net/production/item/fkOv6pt32JCqhASTo3XW06TQXu7Qpoq7.webp"
}
# Ícones externos removidos: usamos fallback local para não depender de fontes de terceiros.
def descricao_item(nome, categoria):
    nome_lower = nome.lower()

    if categoria == "Botas":
        return "Melhora a mobilidade ou concede um bônus especializado. A escolha depende da necessidade de velocidade, resistência ou utilidade."
    if categoria == "Suporte":
        return "Item voltado a proteger, fortalecer ou ajudar aliados. É especialmente útil para campeões de suporte e composições em equipe."
    if categoria == "Defesa":
        return "Item defensivo. Ajuda a sobreviver a dano inimigo; escolha conforme a ameaça principal, como dano físico, mágico ou lutas prolongadas."
    if categoria == "Magia":
        if any(p in nome_lower for p in ("void", "vazio", "morello", "orbe", "liandry", "banshee", "abissal")):
            return "Item de poder mágico ou utilidade contra inimigos. Pode oferecer penetração, dano contínuo ou resposta a determinadas ameaças."
        return "Item voltado a campeões que causam dano com habilidades. Pode aumentar poder de habilidade, mana, aceleração ou efeitos mágicos."
    if any(p in nome_lower for p in ("crítico", "infinito", "canhão", "runaan", "navori", "statikk", "berserker", "furacão")):
        return "Item ofensivo indicado para ataques básicos, velocidade de ataque ou acertos críticos."
    if any(p in nome_lower for p in ("rei destruído", "sedenta", "vamp", "sangu", "hemo", "dren", "céu dividido")):
        return "Item ofensivo com foco em sustentação, cura ou dano durante trocas e combates prolongados."
    if any(p in nome_lower for p in ("serylda", "domin ik", "domin ik", "último sussurro", "lembrete", "serpente", "cutelo", "coletora")):
        return "Item ofensivo útil para pressionar alvos, atravessar defesas ou reduzir a eficácia de determinadas proteções."
    return "Item ofensivo para aumentar a pressão em combate. A utilidade exata depende dos atributos e do efeito único descritos na ficha do jogo."


@app.route("/itens")
def itens():
    categoria_filtro = request.args.get("categoria", "Todos")
    busca = request.args.get("busca", "").strip().lower()

    # Organização visual por função. A categoria original do catálogo
    # continua preservada para pesquisa e filtros.
    grupos = {
        "Magos": {"categoria": "Magia", "icone": "🔮"},
        "Tanques": {"categoria": "Defesa", "icone": "🛡️"},
        "Dano físico": {"categoria": "Ataque", "icone": "⚔️"},
        "Suporte": {"categoria": "Suporte", "icone": "🤝"},
        "Botas": {"categoria": "Botas", "icone": "👢"}
    }
    itens_por_grupo = {nome: [] for nome in grupos}

    for linha in CATALOGO_ITENS:
        partes = linha.split("|")
        if len(partes) != 3:
            continue
        nome, preco, categoria = partes
        if categoria_filtro != "Todos" and categoria != categoria_filtro:
            continue
        if busca and busca not in nome.lower() and busca not in categoria.lower():
            continue

        # A caixa de Botas recebe exclusivamente itens marcados como Botas
        # no catálogo. Nenhuma outra categoria pode cair nesse grupo.
        if categoria == "Botas":
            grupo = "Botas"
        else:
            grupo = next(
                (nome_grupo for nome_grupo, dados in grupos.items()
                 if nome_grupo != "Botas" and dados["categoria"] == categoria),
                "Dano físico"
            )
        itens_por_grupo[grupo].append((nome, int(preco), categoria))

    secoes = ""
    total_itens = 0
    for nome_grupo, dados in grupos.items():
        lista = itens_por_grupo[nome_grupo]
        if not lista:
            continue

        cards = ""
        for nome, preco, categoria in lista:
            total_itens += 1
            nome_html = escape(nome)
            categoria_html = escape(categoria)
            descricao = escape(descricao_item(nome, categoria))
            id_icone = ITEM_ICONES.get(nome)
            url_icone = (
                id_icone if isinstance(id_icone, str) and id_icone.startswith("https://")
                else ("https://assets.riftgg.app/items/" + id_icone + ".webp" if id_icone else "")
            )
            imagem_item = (
                f'<img class="item-imagem" src="{url_icone}" '
                f'alt="Ícone de {nome_html}" loading="lazy" '
                f"onerror=\"this.style.display='none'; this.nextElementSibling.style.display='inline';\">"
                if id_icone else ''
            )
            cards += f"""
            <article class="item-card">
                <div class="item-topo">
                    <div class="item-visual">{imagem_item}<span class="item-icone-fallback" style="display:{'none' if id_icone else 'inline'}">{dados["icone"]}</span></div>
                    <span class="item-preco">{preco:,} ouro</span>
                </div>
                <h3>{nome_html}</h3>
                <span class="item-categoria">{categoria_html}</span>
                <p>{descricao}</p>
            </article>
            """

        secoes += f"""
        <section class="grupo-itens">
            <div class="grupo-cabecalho">
                <h3>{dados["icone"]} ITENS DE {nome_grupo.upper()}</h3>
                <span>{len(lista)} itens</span>
            </div>
            <div class="grade-itens">{cards}</div>
        </section>
        """

    opcoes = ["Todos", "Ataque", "Magia", "Defesa", "Botas", "Suporte"]
    botoes = ""
    for cat in opcoes:
        ativo = "ativo" if cat == categoria_filtro else ""
        botoes += (
            f'<a class="filtro-item {ativo}" '
            f'href="/itens?categoria={cat}&busca={escape(busca)}">{cat}</a>'
        )

    conteudo = f"""
    <div class="itens-container">
        <h2>🎒 ENCICLOPÉDIA DE ITENS</h2>
        <p>Itens separados por função para facilitar a montagem da sua build.</p>
        <div class="itens-aviso">
            Os itens estão organizados em grupos: Magos, Tanques, Dano físico,
            Suporte e Botas. Preços e ícones são referências do catálogo comunitário;
            confira os efeitos exatos dentro do jogo.
        </div>

        <form method="GET" action="/itens">
            <input type="hidden" name="categoria" value="{escape(categoria_filtro)}">
            <input name="busca" value="{escape(busca)}"
                   placeholder="🔎 Pesquisar item ou categoria...">
            <button type="submit">PESQUISAR</button>
        </form>

        <div class="filtros-itens">{botoes}</div>
        <p><b>{total_itens}</b> itens encontrados nesta seleção.</p>
        {secoes if secoes else '<p class="itens-vazio">Nenhum item encontrado. Tente outra pesquisa ou categoria.</p>'}

        <div class="itens-fonte">
            Catálogo interno de referência. Confira preços e efeitos no cliente do jogo
            e consulte as notas oficiais do patch antes de usar uma configuração.
        </div>
    </div>

    <style>
        .itens-container {{ max-width:1000px; margin:auto; }}
        .itens-aviso, .itens-fonte {{
            border:2px solid black; border-radius:10px;
            padding:13px; margin:15px 0; background:rgba(45,12,75,.78);
            color:white; font-size:13px; line-height:1.5;
        }}
        .itens-fonte a {{ color:#d7b2ff; }}
        .filtros-itens {{ display:flex; flex-wrap:wrap; gap:8px; margin:15px 0; }}
        .filtro-item {{
            display:inline-block; color:white; text-decoration:none;
            background:#050505; border:2px solid black; border-radius:8px;
            padding:9px 12px;
        }}
        .filtro-item.ativo {{ background:#333; border-color:#a879d6; }}
        .grupo-itens {{
            border:2px solid #080808; border-radius:14px;
            padding:16px; margin:22px 0;
            background:rgba(20,12,28,.88);
        }}
        .grupo-cabecalho {{
            display:flex; justify-content:space-between; align-items:center;
            gap:10px; flex-wrap:wrap; margin-bottom:14px;
            border-bottom:2px solid #6d4690; padding-bottom:10px;
        }}
        .grupo-cabecalho h3 {{ color:#e2c7ff; margin:0; }}
        .grupo-cabecalho span {{ color:#ddd; font-size:12px; }}
        .grade-itens {{
            display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
            gap:12px;
        }}
        .item-card {{
            border:2px solid black; border-radius:11px; padding:14px;
            background:rgba(45,25,58,.92); color:white;
        }}
        .item-card h3 {{ color:#d4a8ff; margin:10px 0 6px; }}
        .item-card p {{ line-height:1.45; font-size:14px; }}
        .item-topo {{ display:flex; justify-content:space-between; align-items:center; }}
        .item-visual {{ width:58px; height:58px; display:flex; align-items:center; justify-content:center; }}
        .item-imagem {{ width:58px; height:58px; object-fit:contain; border-radius:9px; border:1px solid #7e42b7; background:#160923; }}
        .item-icone-fallback {{ font-size:27px; }}
        .item-preco {{ color:#e0c7ff; font-weight:bold; }}
        .item-categoria {{
            display:inline-block; padding:4px 8px; border-radius:6px;
            background:#30213b; border:1px solid #111; font-size:12px;
        }}
        .itens-vazio {{ padding:20px; text-align:center; }}
        @media(max-width:480px) {{
            .grupo-itens {{ padding:11px; }}
            .grade-itens {{ grid-template-columns:repeat(2,minmax(0,1fr)); gap:8px; }}
            .item-card {{ padding:10px; }}
            .item-card h3 {{ font-size:14px; }}
            .item-card p {{ font-size:12px; }}
        }}
    </style>
    """

    return pagina("Itens", conteudo)



# BUILDS DOS CAMPEOES
def pontuacao_confiavel_build(vitorias, partidas):
    """Limite inferior de Wilson: reduz a vantagem de builds com amostras pequenas."""
    if partidas <= 0:
        return 0.0
    z = 1.96
    proporcao = vitorias / partidas
    denominador = 1 + (z * z / partidas)
    centro = proporcao + (z * z / (2 * partidas))
    margem = z * (
        (proporcao * (1 - proporcao) / partidas) +
        (z * z / (4 * partidas * partidas))
    ) ** 0.5
    return (centro - margem) / denominador


def renderizar_builds_internas_publicas(campeao=None, rota=None):
    """Lista builds editoriais próprias, sem misturá-las com ranking estatístico."""
    banco = conectar()
    try:
        consulta = """
            SELECT campeao, rota, titulo, itens, runas, feiticos,
                   ordem_habilidades, observacao, patch, data_fonte, atualizado_em, id
            FROM builds_externas
            WHERE fonte_nome = 'League Of Desgraça'
        """
        parametros = []
        if campeao:
            consulta += " AND campeao = ?"
            parametros.append(campeao)
        if rota:
            consulta += " AND rota = ?"
            parametros.append(rota)
        consulta += " ORDER BY campeao COLLATE NOCASE, rota, atualizado_em DESC, id DESC"
        registros = banco.execute(consulta, parametros).fetchall()
    finally:
        banco.close()
    unicas = {}
    for registro in registros:
        chave = tuple(str(valor or "").strip().casefold() for valor in registro[:8])
        if chave not in unicas:
            unicas[chave] = registro
    if not unicas:
        return ""
    cards = []
    for registro in unicas.values():
        nome, funcao, titulo, itens, runas, feiticos, ordem, observacao, patch, data, atualizado, _id = registro
        lista_itens = [parte.strip() for parte in str(itens or "").split("|") if parte.strip()]
        itens_html = "".join("<li>" + str(escape(item)) + "</li>" for item in lista_itens)
        cards.append(
            '<article class="build-card build-card-interna">'
            '<div class="build-card-topo"><b>LEAGUE OF DESGRAÇA · ' + str(escape(funcao)) +
            '</b><span>' + str(escape(patch or "Patch não informado")) + '</span></div>'
            '<h4>' + str(escape(titulo)) + ' — ' + str(escape(nome)) + '</h4>'
            '<p><b>Itens na ordem sugerida:</b></p><ol>' + (itens_html or "<li>Não informado</li>") + '</ol>'
            '<p><b>Runas:</b> ' + str(escape(runas or "Não informadas")) + '</p>'
            '<p><b>Feitiços:</b> ' + str(escape(feiticos or "Não informados")) + '</p>'
            '<p><b>Ordem de habilidades:</b> ' + str(escape(ordem or "Não informada")) + '</p>'
            + ('<p>' + str(escape(observacao)) + '</p>' if observacao else '') +
            '<p class="build-nota">Conteúdo editorial próprio · Atualizado: ' +
            str(escape(atualizado or data or "Data não informada")) +
            ' · Não representa estatística de partidas.</p>'
            '<a class="build-fonte-link" href="/campeao/' + quote(str(nome), safe="") +
            '">ABRIR PERFIL DO CAMPEÃO ↗</a></article>'
        )
    return (
        '<section class="build-grupo build-grupo-interno"><h3>BUILDS DO LEAGUE OF DESGRAÇA</h3>'
        '<p>Configurações cadastradas e mantidas pela conta MASTER. Separadas do ranking estatístico.</p>'
        + "".join(cards) + '</section>'
    )


@app.route("/desenvolvedor/builds-jogadores", methods=["GET", "POST"])
def desenvolvedor_builds_jogadores():
    if not desenvolvedor_logado():
        return redirect("/acesso-master")

    mensagem = ""
    if request.method == "POST":
        campeao = request.form.get("campeao", "").strip()[:50]
        rota = request.form.get("rota", "").strip()[:20]
        nick = request.form.get("player_nick", "").strip()[:60]
        tag = request.form.get("player_tag", "").strip()[:20]
        elo = request.form.get("elo", "").strip()[:30]
        titulo = request.form.get("titulo", "").strip()[:100]
        itens = request.form.get("itens", "").strip()[:500]
        runas = request.form.get("runas", "").strip()[:300]
        feiticos = request.form.get("feiticos", "").strip()[:120]
        ordem = request.form.get("ordem_habilidades", "").strip()[:120]
        observacao = request.form.get("observacao", "").strip()[:500]
        patch = request.form.get("patch", "").strip()[:30]
        fonte_url = request.form.get("fonte_url", "").strip()[:500]
        try:
            partidas = int(request.form.get("partidas", "0"))
            vitorias = int(request.form.get("vitorias", "0"))
            inicio = datetime.strptime(request.form.get("amostra_inicio", ""), "%Y-%m-%d").date()
            fim = datetime.strptime(request.form.get("amostra_fim", ""), "%Y-%m-%d").date()
            hoje = datetime.now().date()
            valido_periodo = hoje - timedelta(days=20) <= inicio <= fim <= hoje
        except (TypeError, ValueError):
            partidas, vitorias, valido_periodo = 0, 0, False
        rotas_validas = ["Barão", "Selva", "Meio", "Atirador", "Suporte"]
        if (campeao not in CAMPEOES_PESQUISA or rota not in rotas_validas
                or not nick or not titulo or not itens or not fonte_url.startswith(("https://", "http://"))
                or partidas < 10 or vitorias < 0 or vitorias > partidas or not valido_periodo):
            mensagem = "Confira os dados. A amostra deve estar nos últimos 20 dias, ter ao menos 10 partidas e uma fonte verificável."
        else:
            player_key = (nick + "#" + tag).casefold()
            banco = conectar()
            banco.execute("""
                INSERT INTO builds_jogadores_br
                (campeao, rota, player_key, player_nick, player_tag, elo, titulo,
                 itens, runas, feiticos, ordem_habilidades, observacao, patch,
                 servidor, amostra_inicio, amostra_fim, partidas, vitorias, fonte_url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'BR', ?, ?, ?, ?, ?)
            """, (campeao, rota, player_key, nick, tag, elo, titulo, itens,
                  runas, feiticos, ordem, observacao, patch, inicio.isoformat(),
                  fim.isoformat(), partidas, vitorias, fonte_url))
            banco.commit()
            banco.close()
            mensagem = "Registro BR salvo. Ele só aparece no perfil do campeão se continuar dentro da janela de 20 dias."

    conteudo = f"""
    <section class="card">
      <h1>🏆 REGISTRO DE BUILDS — JOGADORES BR</h1>
      <p>Cadastro MASTER de uma build de jogador com fonte, elo, partidas e período comprováveis. O site seleciona os três melhores registros distintos por campeão.</p>
      <p>{escape(mensagem)}</p>
      <form method="POST">
        <label>Campeão</label><input name="campeao" required>
        <label>Rota</label><select name="rota" required><option>Barão</option><option>Selva</option><option>Meio</option><option>Atirador</option><option>Suporte</option></select>
        <label>Nick do jogador</label><input name="player_nick" required>
        <label>Tag do jogador (se houver)</label><input name="player_tag">
        <label>Elo</label><input name="elo">
        <label>Título da build</label><input name="titulo" required>
        <label>Itens na ordem (separe com |)</label><textarea name="itens" required></textarea>
        <label>Runas</label><input name="runas">
        <label>Feitiços</label><input name="feiticos">
        <label>Ordem das habilidades</label><input name="ordem_habilidades">
        <label>Partidas na amostra</label><input name="partidas" type="number" min="10" required>
        <label>Vitórias na amostra</label><input name="vitorias" type="number" min="0" required>
        <label>Início da amostra</label><input name="amostra_inicio" type="date" required>
        <label>Fim da amostra</label><input name="amostra_fim" type="date" required>
        <label>Patch</label><input name="patch">
        <label>Fonte pública verificável</label><input name="fonte_url" type="url" required>
        <label>Observação</label><textarea name="observacao"></textarea>
        <button type="submit">SALVAR REGISTRO BR</button>
      </form>
      <p><a href="/desenvolvedor">Voltar ao painel MASTER</a></p>
    </section>
    """
    return pagina("Builds dos melhores jogadores BR", conteudo)


@app.route("/builds")
def builds():
    campeao_solicitado = request.args.get("campeao", "").strip()[:50]
    rota_solicitada = request.args.get("rota", "").strip().lower()[:20]
    rotas_validas = {
        "barão": "Barão", "selva": "Selva", "meio": "Meio",
        "atirador": "Atirador", "suporte": "Suporte"
    }
    rota = rotas_validas.get(rota_solicitada, "")
    banco = conectar()
    consulta = """
        SELECT campeao, rota, titulo, itens, runas, feiticos,
               ordem_habilidades, observacao, fonte_nome, fonte_url,
               patch, prioridade, atualizado_em, amostra_inicio, amostra_fim,
               partidas, vitorias_amostra, presenca
        FROM builds_curadas
        WHERE ativo = 1
          AND amostra_inicio <> ''
          AND amostra_fim >= date('now', '-20 days', 'localtime')
          AND amostra_fim <= date('now', 'localtime')
          AND partidas >= 30
          AND vitorias_amostra >= 0
          AND vitorias_amostra <= partidas
    """
    parametros = []
    if campeao_solicitado:
        consulta += " AND campeao = ?"
        parametros.append(campeao_solicitado)
    if rota:
        consulta += " AND rota = ?"
        parametros.append(rota)
    consulta += " ORDER BY campeao COLLATE NOCASE, rota, amostra_fim DESC"
    registros = banco.execute(consulta, parametros).fetchall()
    banco.close()

    grupos = {}
    for registro in registros:
        chave = (registro[0], registro[1])
        grupos.setdefault(chave, [])
        grupos[chave].append(registro)

    cards = ""
    for (campeao, rota_grupo), builds_grupo in grupos.items():
        # Uma configuração pode ter mais de um registro histórico; usa o registro
        # mais recente por configuração para não contar a mesma amostra duas vezes.
        unicas = {}
        for registro in builds_grupo:
            chave_build = (
                registro[2].strip().casefold(),
                registro[3].strip().casefold(),
                registro[4].strip().casefold(),
                registro[5].strip().casefold()
            )
            if chave_build not in unicas or registro[14] > unicas[chave_build][14]:
                unicas[chave_build] = registro

        classificadas = []
        for registro in unicas.values():
            partidas = int(registro[15] or 0)
            vitorias = int(registro[16] or 0)
            if partidas < 30 or vitorias > partidas:
                continue
            taxa = (vitorias / partidas) * 100
            confianca = pontuacao_confiavel_build(vitorias, partidas)
            classificadas.append((confianca, partidas, taxa, registro))
        classificadas.sort(key=lambda item: (item[0], item[1]), reverse=True)
        if not classificadas:
            continue

        cards += '<section class="build-grupo"><h3>' + escape(campeao) + ' — ' + escape(rota_grupo) + '</h3>'
        for posicao, (_, partidas, taxa, registro) in enumerate(classificadas[:3], 1):
            (nome, funcao, titulo, itens, runas, feiticos, ordem, observacao,
             fonte_nome, fonte_url, patch, prioridade, atualizado, inicio_amostra,
             fim_amostra, total_partidas, total_vitorias, presenca) = registro
            lista_itens = [x.strip() for x in itens.split("|") if x.strip()]
            itens_html = "".join('<li>' + escape(item) + '</li>' for item in lista_itens)
            cards += f"""
            <article class="build-card">
                <div class="build-card-topo"><b>#{posicao} · BUILD MAIS CONSISTENTE</b><span>{escape(patch or 'Patch não informado')}</span></div>
                <h4>{escape(titulo)}</h4>
                <p><b>Itens:</b></p><ul>{itens_html or '<li>Não informado</li>'}</ul>
                <p><b>Runas:</b> {escape(runas or 'Não informado')}</p>
                <p><b>Feitiços:</b> {escape(feiticos or 'Não informado')}</p>
                <p><b>Ordem de habilidades:</b> {escape(ordem or 'Não informado')}</p>
                <p><b>Taxa de vitória:</b> {taxa:.1f}% · <b>Partidas:</b> {partidas}</p>
                <p><b>Vitórias:</b> {int(total_vitorias)} · <b>Presença:</b> {float(presenca or 0):.1f}%</p>
                <p><b>Amostra:</b> {escape(inicio_amostra)} a {escape(fim_amostra)}</p>
                <p>{escape(observacao or '')}</p>
                <p class="build-nota">Fonte: {escape(fonte_nome)} · Registro cadastrado: {escape(atualizado)}</p>
                <a class="build-fonte-link" href="{escape(fonte_url)}" target="_blank" rel="noopener noreferrer">CONFERIR FONTE ↗</a>
            </article>
            """
        cards += '</section>'

    conteudo = f"""
    <div class="build-container">
        <h2>BUILDS WILD RIFT 😈</h2>
        <p>Ranking calculado com amostras encerradas nos últimos 20 dias. Mostramos até três builds por campeão e rota.</p>
        <form method="GET" action="/builds" class="build-filtros">
            <input name="campeao" value="{escape(campeao_solicitado)}" placeholder="Nome do campeão">
            <select name="rota">
                <option value="">Todas as rotas</option>
                <option value="barão" {'selected' if rota_solicitada == 'barão' else ''}>Barão</option>
                <option value="selva" {'selected' if rota_solicitada == 'selva' else ''}>Selva</option>
                <option value="meio" {'selected' if rota_solicitada == 'meio' else ''}>Meio</option>
                <option value="atirador" {'selected' if rota_solicitada == 'atirador' else ''}>Atirador</option>
                <option value="suporte" {'selected' if rota_solicitada == 'suporte' else ''}>Suporte</option>
            </select>
            <button type="submit">FILTRAR BUILDS</button>
        </form>
        {renderizar_builds_internas_publicas(campeao_solicitado or None, rota or None)}
        <section class="build-ranking-estatistico">
            <h3>RANKING ESTATÍSTICO</h3>
            <p>Somente configurações com amostras reais verificadas entram neste ranking. Builds editoriais próprias aparecem separadas acima.</p>
            {cards if cards else '<div class="build-aviso">Ainda não há amostras válidas para formar o ranking. Cada build precisa de pelo menos 30 partidas, vitórias e datas reais dentro dos últimos 20 dias. Não inventamos dados.</div>'}
        </section>
        <section class="build-fontes">
            <h3>FONTES PARA PESQUISA E CONFERÊNCIA</h3>
            <p>As fontes são consultadas e registradas manualmente. Não fazemos raspagem automática nem republicamos conteúdo protegido. Dados de campeão sem detalhamento por build não entram neste ranking.</p>
            <div class="build-fontes-links">
                <a class="build-fonte-link" href="https://wildrifttools.com/guides/" target="_blank" rel="noopener noreferrer">Wild Rift Tools ↗</a>
                <a class="build-fonte-link" href="https://riftnexusbrasil.com.br/builds" target="_blank" rel="noopener noreferrer">Rift Nexus Brasil ↗</a>
                <a class="build-fonte-link" href="https://www.wildriftfire.com/" target="_blank" rel="noopener noreferrer">WildRiftFire ↗</a>
                <a class="build-fonte-link" href="https://www.riftgg.app/en/champions" target="_blank" rel="noopener noreferrer">RiftGG ↗</a>
                <a class="build-fonte-link" href="https://wildriftguides.gg/" target="_blank" rel="noopener noreferrer">Wild Rift Guides ↗</a>
            </div>
        </section>
        <p class="build-nota">Metodologia: janela móvel de 20 dias; mínimo de 30 partidas por configuração; ordenação por limite inferior de Wilson (95%), que reduz o efeito de amostras pequenas. A taxa de vitória e o volume de partidas também são exibidos. Não é ranking oficial da Riot.</p>
        <a class="botao" href="/campeoes">VER CAMPEÕES</a>
    </div>
    <style>
        .build-container {{color:white;max-width:950px;margin:auto}}
        .build-filtros {{display:flex;gap:9px;flex-wrap:wrap;margin:16px 0}}
        .build-filtros input,.build-filtros select {{flex:1 1 180px;min-width:0;padding:12px;border:2px solid #000;border-radius:8px;background:#170d20;color:white}}
        .build-filtros button {{padding:12px 16px;background:#050505;color:white;border:2px solid #000;border-radius:8px;font-weight:bold}}
        .build-grupo {{margin:20px 0;padding:16px;background:rgba(35,10,55,.78);border:2px solid #000;border-radius:14px}}
        .build-grupo h3 {{margin-top:0}}
        .build-card {{margin:12px 0;padding:15px;background:#24152f;border:1px solid #000;border-radius:10px}}
        .build-grupo-interno {{border-color:#7e56d8;background:linear-gradient(145deg,rgba(35,18,58,.95),rgba(12,18,35,.96))}}
        .build-grupo-interno>p {{color:#d7c8ef}}
        .build-card-interna {{border-color:#8d68dc;background:linear-gradient(145deg,#26183d,#111a30)}}
        .build-ranking-estatistico {{margin-top:24px;padding-top:10px;border-top:1px solid #72519a}}
        .build-ranking-estatistico>h3 {{color:#d7b4ff}}
        .build-card-topo {{display:flex;justify-content:space-between;gap:8px;color:#e7c8ff;font-size:12px}}
        .build-card h4 {{margin:10px 0}}
        .build-card li {{margin:4px 0}}
        .build-nota {{color:#d9c4eb;font-size:12px;line-height:1.5}}
        .build-aviso,.build-fontes {{padding:15px;margin:16px 0;background:rgba(45,12,75,.8);border:2px solid #000;border-radius:12px;line-height:1.5}}
        .build-fontes-links {{display:flex;gap:8px;flex-wrap:wrap}}
        .build-fonte-link {{display:inline-block;color:white;background:#050505;border:2px solid #000;border-radius:8px;padding:10px 12px;text-decoration:none;font-weight:bold}}
    </style>
    """
    return pagina("Builds", conteudo)


@app.route("/desenvolvedor/builds", methods=["GET", "POST"])
def desenvolvedor_builds():
    # Curadoria de builds é exclusiva da conta MASTER.
    if not master_logado():
        if desenvolvedor_logado():
            return pagina("Acesso restrito", '<div class="card"><h2>Área exclusiva MASTER</h2><p>Somente a conta MASTER pode cadastrar builds oficiais do League Of Desgraça.</p><a href="/desenvolvedor">Voltar ao painel</a></div>'), 403
        return redirect("/acesso-master")

    mensagem = ""
    if request.method == "POST":
        campeao = request.form.get("campeao", "").strip()[:50]
        rota = request.form.get("rota", "").strip()
        titulo = request.form.get("titulo", "").strip()[:100]
        itens = request.form.get("itens", "").strip()[:500]
        runas = request.form.get("runas", "").strip()[:300]
        feiticos = request.form.get("feiticos", "").strip()[:120]
        ordem = request.form.get("ordem_habilidades", "").strip()[:120]
        observacao = request.form.get("observacao", "").strip()[:500]
        patch = request.form.get("patch", "").strip()[:30]
        rotas_validas = ["Barão", "Selva", "Meio", "Atirador", "Suporte"]
        if (campeao not in CAMPEOES_PESQUISA or rota not in rotas_validas
                or not titulo or not itens):
            mensagem = "Confira o campeão, a rota, o título e a sequência de itens."
        else:
            fonte_url = "https://leagueofdesgraca.com.br/campeao/" + quote(campeao, safe="")
            banco = conectar()
            banco.execute("""
                INSERT INTO builds_externas
                (campeao, rota, titulo, itens, runas, feiticos, ordem_habilidades,
                 observacao, fonte_nome, fonte_url, patch, data_fonte)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'League Of Desgraça', ?, ?, date('now', 'localtime'))
                ON CONFLICT(campeao, rota, titulo, fonte_url) DO UPDATE SET
                    itens = excluded.itens,
                    runas = excluded.runas,
                    feiticos = excluded.feiticos,
                    ordem_habilidades = excluded.ordem_habilidades,
                    observacao = excluded.observacao,
                    patch = excluded.patch,
                    data_fonte = excluded.data_fonte,
                    atualizado_em = datetime('now', 'localtime')
            """, (campeao, rota, titulo, itens, runas, feiticos, ordem,
                  observacao, fonte_url, patch))
            banco.commit()
            banco.close()
            mensagem = "Build interna salva! Ela será exibida como conteúdo oficial do League Of Desgraça, sem estatísticas inventadas."

    banco = conectar()
    registros = banco.execute("""
        SELECT id, campeao, rota, titulo, patch, data_fonte
        FROM builds_externas
        WHERE fonte_nome = 'League Of Desgraça'
        ORDER BY campeao COLLATE NOCASE, rota, data_fonte DESC, id DESC
    """).fetchall()
    banco.close()
    linhas = "".join(
        '<p><b>' + escape(str(c)) + ' — ' + escape(str(r)) + '</b>: ' +
        escape(str(t)) + ' · ' + escape(str(patch or 'patch não informado')) +
        ' · ' + escape(str(data or 'sem data')) + '</p>'
        for _id, c, r, t, patch, data in registros
    ) or "<p>Nenhuma build interna cadastrada ainda.</p>"
    conteudo = f"""
    <div class="card">
        <h2>👑 BUILDS OFICIAIS — MASTER</h2>
        <p>Somente a conta MASTER pode cadastrar e atualizar configurações. O conteúdo é armazenado no banco do próprio League Of Desgraça.</p>
        <p>{escape(mensagem)}</p>
        <form method="POST" action="/desenvolvedor/builds">
            <input name="campeao" required placeholder="Campeão (nome oficial)">
            <select name="rota" required>
                <option value="">Selecione a rota</option>
                <option>Barão</option><option>Selva</option><option>Meio</option><option>Atirador</option><option>Suporte</option>
            </select>
            <input name="titulo" required placeholder="Nome da build">
            <textarea name="itens" required placeholder="Itens separados por | (Item 1 | Item 2 | Item 3)"></textarea>
            <input name="runas" placeholder="Runas">
            <input name="feiticos" placeholder="Feitiços">
            <input name="ordem_habilidades" placeholder="Ordem de habilidades (Q > E > W)">
            <textarea name="observacao" placeholder="Quando usar, pontos fortes e observações"></textarea>
            <input name="patch" placeholder="Patch de referência">
            <button type="submit">SALVAR BUILD NO SITE</button>
        </form>
        <h3>Builds internas cadastradas</h3>
        {linhas}
        <a class="botao" href="/desenvolvedor">VOLTAR AO PAINEL</a>
        <a class="botao" href="/builds">VER PÁGINA PÚBLICA</a>
    </div>
    """
    return pagina("Builds oficiais — MASTER", conteudo)


# O endereço antigo do chat global leva à página inicial, onde o PORO fica disponível.
@app.route("/chat")
def chat_substituido():
    return redirect("/")


# PORO — ASSISTENTE INTELIGENTE
@app.route("/api/poro", methods=["POST"])
def api_poro():
    dados = request.get_json(silent=True) or {}
    mensagem = str(dados.get("mensagem", "")).strip()
    if not mensagem:
        return jsonify({"erro": "Escreva uma mensagem para o PORO."}), 400
    if len(mensagem) > 1200:
        return jsonify({"erro": "Sua mensagem passou do limite de 1.200 caracteres."}), 400
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return jsonify({"erro": "O PORO já está na página, mas falta configurar OPENAI_API_KEY nas variáveis de ambiente do servidor."}), 503

    mensagens = [{"role":"system","content":(
        "Você é PORO, mascote assistente do League Of Desgraça, comunidade de League of Legends: Wild Rift. "
        "Responda em português brasileiro, de forma simpática, clara e objetiva. Ajude com campeões, funções, "
        "itens, runas, feitiços, builds e estratégias. Não invente estatísticas, patches ou dados atuais; "
        "avise quando não tiver certeza. Não diga que consultou dados ao vivo se não consultou. "
        "Você não tem acesso a contas nem dados privados dos jogadores."
    )}]
    historico = dados.get("historico", [])
    if isinstance(historico, list):
        for item in historico[-8:]:
            if isinstance(item, dict) and item.get("role") in ("user","assistant") and isinstance(item.get("content"),str):
                texto = item["content"].strip()[:1200]
                if texto:
                    mensagens.append({"role":item["role"],"content":texto})
    mensagens.append({"role":"user","content":mensagem})
    corpo = json.dumps({"model":os.environ.get("OPENAI_MODEL","gpt-4o-mini"),"messages":mensagens,"temperature":0.7,"max_tokens":500}).encode("utf-8")
    req = Request("https://api.openai.com/v1/chat/completions",data=corpo,headers={"Authorization":"Bearer "+api_key,"Content-Type":"application/json"},method="POST")
    try:
        with urlopen(req,timeout=30) as resposta_http:
            retorno=json.loads(resposta_http.read().decode("utf-8"))
        resposta_poro=retorno["choices"][0]["message"]["content"].strip()
        if not resposta_poro:
            raise ValueError("Resposta vazia")
        return jsonify({"resposta":resposta_poro})
    except HTTPError as erro:
        # A API pode devolver HTTP 429 tanto por excesso de requisições
        # quanto por falta de créditos/limite de faturamento. Diferenciamos
        # os casos para o usuário saber como resolver.
        try:
            corpo_erro = erro.read().decode("utf-8", errors="replace")
            detalhe_erro = json.loads(corpo_erro).get("error", {})
            if not isinstance(detalhe_erro, dict):
                detalhe_erro = {}
        except (ValueError, TypeError, json.JSONDecodeError):
            detalhe_erro = {}

        codigo_erro = str(detalhe_erro.get("code") or detalhe_erro.get("type") or "").lower()
        mensagem_erro = str(detalhe_erro.get("message") or "").lower()

        if erro.code == 401:
            return jsonify({"erro":"A chave da inteligência do PORO foi recusada. Confira a variável OPENAI_API_KEY no Render."}),503
        if erro.code == 403:
            return jsonify({"erro":"A chave do PORO não tem permissão para usar o modelo configurado. Confira o projeto e o modelo na plataforma da OpenAI."}),503
        if erro.code == 429:
            if codigo_erro in ("insufficient_quota", "billing_hard_limit_reached", "usage_limit_reached") or "quota" in mensagem_erro or "billing" in mensagem_erro:
                return jsonify({"erro":"A API do PORO está sem créditos disponíveis ou atingiu o limite de gastos. É necessário conferir faturamento e limites da API na plataforma da OpenAI; esperar alguns minutos não resolve esse tipo de bloqueio."}),503
            espera = erro.headers.get("Retry-After", "").strip() if erro.headers else ""
            complemento = (" Aguarde " + espera + " segundos antes de tentar novamente.") if espera.isdigit() else " Aguarde um pouco antes de tentar novamente."
            return jsonify({"erro":"A API limitou temporariamente a velocidade de mensagens do PORO." + complemento}),429
        if erro.code >= 500:
            return jsonify({"erro":"A inteligência do PORO está temporariamente indisponível. Tente novamente em instantes."}),502
        return jsonify({"erro":"A conexão com a inteligência do PORO falhou (HTTP " + str(erro.code) + "). Confira a configuração da API no servidor."}),502
    except (URLError, TimeoutError):
        return jsonify({"erro":"Não consegui alcançar a inteligência do PORO agora. Tente novamente."}),502
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        return jsonify({"erro":"Recebi uma resposta inesperada da inteligência do PORO. Tente novamente."}),502


# ==========================================================
# ÁREA EXCLUSIVA DO DESENVOLVEDOR
# ==========================================================

def desenvolvedor_logado():
    """Apenas a sessão autenticada pela chave MASTER pode usar o painel."""
    usuario_sessao = session.get("desenvolvedor")
    if not usuario_sessao or not session.get("master_key_authenticated"):
        return False
    banco = conectar()
    try:
        conta = banco.execute(
            "SELECT 1 FROM desenvolvedores WHERE usuario = ? AND nivel = 'MASTER'",
            (usuario_sessao,)
        ).fetchone()
        return bool(conta)
    finally:
        banco.close()


def master_logado():
    """Todas as ferramentas administrativas pertencem exclusivamente ao MASTER."""
    return desenvolvedor_logado()


def chave_master_configurada():
    return len(os.environ.get("MASTER_ACCESS_KEY", "")) >= 32


def identificador_cliente_master():
    endereco = request.remote_addr or "cliente-desconhecido"
    segredo = os.environ.get("MASTER_ACCESS_KEY") or app.secret_key
    return hmac.new(segredo.encode("utf-8"), endereco.encode("utf-8"), hashlib.sha256).hexdigest()


def consultar_bloqueio_master():
    cliente = identificador_cliente_master()
    agora = time.time()
    banco = conectar()
    try:
        linha = banco.execute(
            "SELECT bloqueado_ate FROM tentativas_acesso_master WHERE cliente_hash = ?",
            (cliente,)
        ).fetchone()
        if not linha or linha[0] <= 0:
            return 0
        restante = int(linha[0] - agora + 0.999)
        if restante <= 0:
            banco.execute("DELETE FROM tentativas_acesso_master WHERE cliente_hash = ?", (cliente,))
            banco.commit()
            return 0
        return restante
    finally:
        banco.close()


def registrar_falha_master():
    cliente = identificador_cliente_master()
    agora = time.time()
    banco = conectar()
    try:
        banco.execute("BEGIN IMMEDIATE")
        linha = banco.execute(
            "SELECT tentativas, bloqueado_ate FROM tentativas_acesso_master WHERE cliente_hash = ?",
            (cliente,)
        ).fetchone()
        if linha and linha[1] > agora:
            restante = int(linha[1] - agora + 0.999)
            banco.commit()
            return restante
        tentativas = (linha[0] if linha else 0) + 1
        bloqueado_ate = agora + 900 if tentativas >= 5 else 0
        banco.execute(
            """
            INSERT INTO tentativas_acesso_master
                (cliente_hash, tentativas, bloqueado_ate, atualizado_em)
            VALUES (?, ?, ?, datetime('now', 'localtime'))
            ON CONFLICT(cliente_hash) DO UPDATE SET
                tentativas = excluded.tentativas,
                bloqueado_ate = excluded.bloqueado_ate,
                atualizado_em = excluded.atualizado_em
            """,
            (cliente, tentativas, bloqueado_ate)
        )
        banco.commit()
        return max(0, int(bloqueado_ate - agora + 0.999))
    finally:
        banco.close()


def limpar_falhas_master():
    banco = conectar()
    try:
        banco.execute("DELETE FROM tentativas_acesso_master WHERE cliente_hash = ?", (identificador_cliente_master(),))
        banco.commit()
    finally:
        banco.close()


@app.route("/acesso-master", methods=["GET", "POST"])
def acesso_master():
    if desenvolvedor_logado():
        return redirect("/desenvolvedor")
    if not chave_master_configurada():
        return pagina("Acesso MASTER indisponível", """
        <div class="card">
            <h2>ACESSO MASTER AINDA NÃO CONFIGURADO</h2>
            <p>Cadastre MASTER_ACCESS_KEY nas variáveis secretas do servidor. A chave precisa ter pelo menos 32 caracteres.</p>
        </div>
        """), 503

    bloqueio = consultar_bloqueio_master()
    if bloqueio:
        return pagina("Acesso temporariamente bloqueado", f"""
        <div class="card">
            <h2>ACESSO TEMPORARIAMENTE BLOQUEADO</h2>
            <p>Muitas tentativas incorretas. Tente novamente em {bloqueio} segundos.</p>
        </div>
        """), 429

    if request.method == "POST":
        chave_enviada = request.form.get("chave", "")
        chave_correta = os.environ.get("MASTER_ACCESS_KEY", "")
        if chave_enviada and secrets.compare_digest(chave_enviada, chave_correta):
            usuario_master = os.environ.get("MASTER_USER", "master").strip() or "master"
            banco = conectar()
            try:
                conta = banco.execute(
                    "SELECT 1 FROM desenvolvedores WHERE usuario = ? AND nivel = 'MASTER'",
                    (usuario_master,)
                ).fetchone()
            finally:
                banco.close()
            if conta:
                limpar_falhas_master()
                session.clear()
                session.permanent = True
                session["desenvolvedor"] = usuario_master
                session["master_key_authenticated"] = True
                return redirect("/desenvolvedor")
            return pagina("Acesso MASTER indisponível", """
            <div class="card"><h2>CONTA MASTER NÃO INICIALIZADA</h2>
            <p>Confira a configuração do servidor e reinicie a aplicação.</p></div>
            """), 503

        restante = registrar_falha_master()
        if restante:
            return pagina("Acesso temporariamente bloqueado", """
            <div class="card"><h2>ACESSO BLOQUEADO POR 15 MINUTOS</h2>
            <p>O limite de cinco tentativas incorretas foi atingido.</p></div>
            """), 429
        return pagina("Chave inválida", """
        <div class="card"><h2>CHAVE INCORRETA</h2>
        <p>Confira sua chave. Após cinco erros, o acesso será bloqueado por 15 minutos.</p>
        <a class="botao" href="/acesso-master">TENTAR NOVAMENTE</a></div>
        """), 401

    conteudo = """
    <section class="card">
        <h2>👑 ACESSO PRIVADO MASTER</h2>
        <p>Área administrativa restrita.</p>
        <form method="POST" autocomplete="off">
            <label for="chave-master">Chave secreta de acesso</label>
            <input id="chave-master" type="password" name="chave"
                   minlength="32" maxlength="512" required
                   autocomplete="current-password" placeholder="Digite sua chave secreta">
            <button type="submit">ENTRAR NO PAINEL</button>
        </form>
    </section>
    """
    return pagina("Acesso privado", conteudo)


@app.route("/desenvolvedor/login", methods=["GET", "POST"])
def desenvolvedor_login_legado():
    return redirect("/acesso-master")


@app.route("/desenvolvedor")
def painel_desenvolvedor():
    if not desenvolvedor_logado():
        return redirect("/acesso-master")

    banco = conectar()
    lista = banco.execute("""
        SELECT id, usuario, nick, elo, vitorias, derrotas
        FROM jogadores ORDER BY id DESC
    """).fetchall()
    total_visitas = banco.execute("""
        SELECT COUNT(*) FROM eventos_site
        WHERE criado_em >= datetime('now', '-7 days', 'localtime')
    """).fetchone()[0]
    rotas_visitadas = banco.execute("""
        SELECT COUNT(DISTINCT rota) FROM eventos_site
        WHERE criado_em >= datetime('now', '-7 days', 'localtime')
    """).fetchone()[0]
    total_erros = banco.execute("""
        SELECT COUNT(*) FROM eventos_site
        WHERE status >= 400
          AND criado_em >= datetime('now', '-7 days', 'localtime')
    """).fetchone()[0]
    paginas_populares = banco.execute("""
        SELECT rota, COUNT(*) AS visitas
        FROM eventos_site
        WHERE criado_em >= datetime('now', '-7 days', 'localtime')
        GROUP BY rota ORDER BY visitas DESC LIMIT 5
    """).fetchall()
    erros_recentes = banco.execute("""
        SELECT rota, status, criado_em FROM eventos_site
        WHERE status >= 400
        ORDER BY id DESC LIMIT 8
    """).fetchall()
    banco.close()

    conteudo = f"""
    <div class="card">
        <h2>👑 PAINEL MASTER — LEAGUE OF DESGRAÇA</h2>
        <p>Bem-vindo, {escape(session.get("desenvolvedor", "MASTER"))}.</p>
        <p>🟢 Aplicação respondeu ao abrir este painel.</p>
        <p>Visitas registradas nos últimos 7 dias: <b>{total_visitas}</b></p>
        <p>Páginas diferentes acessadas: <b>{rotas_visitadas}</b></p>
        <p>Respostas com erro (HTTP 4xx/5xx): <b>{total_erros}</b></p>
        <p>Contas cadastradas: <b>{len(lista)}</b></p>
        <p>Assistente PORO: <b>integrado ao site</b></p>
        <a class="botao" href="/">ABRIR SITE COM O PORO</a>
        <a class="botao" href="/desenvolvedor/builds">GERENCIAR BUILDS</a>
        <a class="botao" href="/desenvolvedor/builds-jogadores">CADASTRAR BUILDS DOS JOGADORES BR</a>
        <a class="botao" href="/desenvolvedor/sair">SAIR DO PAINEL</a>
    </div>
    <div class="card">
        <h2>📊 PÁGINAS MAIS ACESSADAS — 7 DIAS</h2>
    <div class="card">
        <h2>👥 GERENCIAR JOGADORES</h2>
    """

    if paginas_populares:
        for rota, visitas in paginas_populares:
            conteudo += f"<p><b>{escape(rota)}</b> — {visitas} acessos</p>"
    else:
        conteudo += "<p>Ainda não há visitas registradas.</p>"
    conteudo += "</div><div class='card'><h2>🚨 ERROS RECENTES</h2>"
    if erros_recentes:
        for rota, status, quando in erros_recentes:
            conteudo += f"<p>HTTP {status} — <b>{escape(rota)}</b> — {escape(quando)}</p>"
    else:
        conteudo += "<p>Nenhuma resposta com erro registrada.</p>"
    conteudo += "</div><div class='card'><h2>👥 GERENCIAR JOGADORES</h2>"

    if not lista:
        conteudo += "<p>Nenhum jogador cadastrado.</p>"

    for jogador in lista:
        jogador_id, usuario, nick, elo, vitorias, derrotas = jogador
        usuario_html = escape(usuario)
        nick_html = escape(nick or "")
        elo_html = escape(elo or "Sem elo")
        conteudo += f"""
        <div class="jogador">
            <h3>{usuario_html} (ID {jogador_id})</h3>
            <form method="POST" action="/desenvolvedor/editar/{jogador_id}">
                <label>Nick:</label>
                <input name="nick" maxlength="40" value="{nick_html}">
                <label>Elo:</label>
                <input name="elo" maxlength="40" value="{elo_html}">
                <label>Vitórias:</label>
                <input type="number" name="vitorias" min="0"
                       value="{max(0, vitorias or 0)}">
                <label>Derrotas:</label>
                <input type="number" name="derrotas" min="0"
                       value="{max(0, derrotas or 0)}">
                <button type="submit">SALVAR ALTERAÇÕES</button>
            </form>
            <form method="POST" action="/desenvolvedor/excluir/{jogador_id}"
                  onsubmit="return confirm('Excluir a conta {usuario_html}? Esta ação não pode ser desfeita.');">
                <button type="submit"
                        style="background:#9e2020;">EXCLUIR CONTA</button>
            </form>
        </div>
        """
    conteudo += "</div>"
    return pagina("Painel do Desenvolvedor", conteudo)


@app.route("/desenvolvedor/editar/<int:jogador_id>", methods=["POST"])
def desenvolvedor_editar(jogador_id):
    if not desenvolvedor_logado():
        return redirect("/acesso-master")

    nick = request.form.get("nick", "").strip()[:40]
    elo = request.form.get("elo", "").strip()[:40]
    try:
        vitorias = max(0, min(1000000, int(request.form.get("vitorias", 0))))
        derrotas = max(0, min(1000000, int(request.form.get("derrotas", 0))))
    except (TypeError, ValueError):
        return redirect("/desenvolvedor")

    banco = conectar()
    banco.execute("""
        UPDATE jogadores
        SET nick=?, elo=?, vitorias=?, derrotas=?
        WHERE id=?
    """, (nick, elo or "Sem elo", vitorias, derrotas, jogador_id))
    banco.commit()
    banco.close()
    return redirect("/desenvolvedor")


@app.route("/desenvolvedor/excluir/<int:jogador_id>", methods=["POST"])
def desenvolvedor_excluir(jogador_id):
    if not desenvolvedor_logado():
        return redirect("/acesso-master")

    banco = conectar()
    banco.execute("DELETE FROM jogadores WHERE id=?", (jogador_id,))
    banco.commit()
    banco.close()
    return redirect("/desenvolvedor")


@app.route("/desenvolvedor/limpar-chat", methods=["POST"])
def desenvolvedor_limpar_chat():
    if not desenvolvedor_logado():
        return redirect("/acesso-master")

    banco = conectar()
    banco.execute("DELETE FROM mensagens_chat")
    banco.commit()
    banco.close()
    return redirect("/desenvolvedor")


@app.route("/desenvolvedor/sair")
def desenvolvedor_sair():
    session.pop("desenvolvedor", None)
    session.pop("master_key_authenticated", None)
    return redirect("/acesso-master")


# SAIR
@app.route("/sair")
def sair():
    session.clear()
    return redirect("/")

# PERFIL DO JOGADOR
@app.route("/perfil", methods=["GET", "POST"])
def perfil():
    if "usuario" not in session:
        return redirect("/login")

    usuario = session["usuario"]
    banco = conectar()

    if request.method == "POST":
        nick = request.form.get("nick", "").strip()[:40]
        elo = request.form.get("elo", "").strip()[:30]
        id_wildrift = request.form.get("id_wildrift", "").strip()[:50]
        campeao = request.form.get("campeao", "").strip()[:50]

        banco.execute("""
            UPDATE jogadores
            SET nick=?, elo=?, id_wildrift=?, campeao=?
            WHERE usuario=?
        """, (
            nick,
            elo or "Sem elo",
            id_wildrift,
            campeao,
            usuario
        ))

        banco.commit()
        banco.close()
        return redirect("/perfil")

    jogador = banco.execute("""
        SELECT usuario, nick, elo, vitorias, derrotas,
               id_wildrift, campeao
        FROM jogadores
        WHERE usuario=?
    """, (usuario,)).fetchone()

    banco.close()

    if not jogador:
        session.clear()
        return redirect("/login")

    usuario_db, nick, elo, vitorias, derrotas, id_wildrift, campeao = jogador

    vitorias = vitorias or 0
    derrotas = derrotas or 0
    total = vitorias + derrotas
    taxa = round(vitorias / total * 100, 1) if total else 0

    conteudo = f"""
    <div style="background:#210d35;color:white;padding:22px;
                border:2px solid black;border-radius:15px;">
        <h1>MEU PERFIL 😈</h1>

        <p><b>Usuário:</b> {escape(usuario_db)}</p>
        <p><b>Vitórias:</b> {vitorias}</p>
        <p><b>Derrotas:</b> {derrotas}</p>
        <p><b>Taxa de vitória:</b> {taxa}%</p>

        <hr>

        <h2>Editar informações</h2>

        <form method="POST">
            <label>Nick no jogo</label><br>
            <input name="nick" maxlength="40"
                   value="{escape(nick or '')}"
                   style="width:100%;padding:10px;margin:8px 0;">

            <label>Elo</label><br>
            <input name="elo" maxlength="30"
                   value="{escape(elo or '')}"
                   style="width:100%;padding:10px;margin:8px 0;">

            <label>ID do Wild Rift</label><br>
            <input name="id_wildrift" maxlength="50"
                   value="{escape(id_wildrift or '')}"
                   style="width:100%;padding:10px;margin:8px 0;">

            <label>Campeão favorito</label><br>
            <input name="campeao" maxlength="50"
                   value="{escape(campeao or '')}"
                   style="width:100%;padding:10px;margin:8px 0;">

            <button type="submit"
                    style="background:#8b35d1;color:white;
                           padding:12px 20px;border:2px solid black;
                           border-radius:8px;margin-top:12px;">
                SALVAR PERFIL
            </button>
        </form>

        <p><a href="/" style="color:white;">Voltar ao início</a></p>
    </div>
    """

    return pagina("Meu Perfil", conteudo)



# SEO: robots.txt e sitemap.xml para indexação pública do Google.
@app.route("/robots.txt")
def robots_txt():
    conteudo = """User-agent: *
Allow: /
Disallow: /desenvolvedor
Disallow: /login
Disallow: /cadastro
Disallow: /perfil
Disallow: /sair
Disallow: /recuperar-senha
Disallow: /redefinir-senha
Disallow: /api/

Sitemap: https://www.leagueofdesgraca.com.br/sitemap.xml
"""
    return conteudo, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/sitemap.xml")
def sitemap_xml():
    base = "https://www.leagueofdesgraca.com.br"
    paginas_publicas = [
        ("", "1.0"),
        ("/campeoes", "0.9"),
        ("/jogadores", "0.8"),
        ("/itens", "0.8"),
        ("/builds", "0.9"),
    ]
    urls = [
        f"<url><loc>{base}{caminho}</loc><changefreq>weekly</changefreq><priority>{prioridade}</priority></url>"
        for caminho, prioridade in paginas_publicas
    ]

    campeoes_sitemap = [
    "Aatrox",
    "Ahri",
    "Akali",
    "Akshan",
    "Alistar",
    "Ambessa",
    "Amumu",
    "Annie",
    "Ashe",
    "Aurelion Sol",
    "Aurora",
    "Bardo",
    "Blitzcrank",
    "Brand",
    "Braum",
    "Caitlyn",
    "Camille",
    "Cho'Gath",
    "Corki",
    "Darius",
    "Diana",
    "Dr. Mundo",
    "Draven",
    "Ekko",
    "Evelynn",
    "Ezreal",
    "Fiddlesticks",
    "Fiora",
    "Fizz",
    "Galio",
    "Garen",
    "Gnar",
    "Gragas",
    "Graves",
    "Gwen",
    "Hecarim",
    "Heimerdinger",
    "Hwei",
    "Irelia",
    "Janna",
    "Jarvan IV",
    "Jax",
    "Jayce",
    "Jhin",
    "Jinx",
    "K'Sante",
    "Kai'Sa",
    "Kalista",
    "Karma",
    "Kassadin",
    "Katarina",
    "Kayle",
    "Kayn",
    "Kennen",
    "Kha'Zix",
    "Kindred",
    "Kog'Maw",
    "Lee Sin",
    "Leona",
    "Lillia",
    "Lissandra",
    "Lucian",
    "Lulu",
    "Lux",
    "Malphite",
    "Maokai",
    "Master Yi",
    "Mel",
    "Milio",
    "Miss Fortune",
    "Mordekaiser",
    "Morgana",
    "Nami",
    "Nasus",
    "Nautilus",
    "Nidalee",
    "Nilah",
    "Nocturne",
    "Norra",
    "Nunu e Willump",
    "Olaf",
    "Orianna",
    "Ornn",
    "Pantheon",
    "Poppy",
    "Pyke",
    "Rakan",
    "Rammus",
    "Rek'Sai",
    "Rell",
    "Renekton",
    "Rengar",
    "Riven",
    "Rumble",
    "Ryze",
    "Samira",
    "Senna",
    "Seraphine",
    "Sett",
    "Shen",
    "Shyvana",
    "Singed",
    "Sion",
    "Sivir",
    "Skarner",
    "Smolder",
    "Sona",
    "Soraka",
    "Swain",
    "Sylas",
    "Syndra",
    "Taliyah",
    "Talon",
    "Teemo",
    "Thresh",
    "Tristana",
    "Tryndamere",
    "Twisted Fate",
    "Twitch",
    "Urgot",
    "Varus",
    "Vayne",
    "Veigar",
    "Vel'Koz",
    "Vex",
    "Vi",
    "Viego",
    "Viktor",
    "Vladimir",
    "Volibear",
    "Warwick",
    "Wukong",
    "Xayah",
    "Xin Zhao",
    "Yasuo",
    "Yone",
    "Yunara",
    "Yuumi",
    "Zed",
    "Zeri",
    "Ziggs",
    "Zilean",
    "Zoe",
    "Zyra"
]
    for nome in campeoes_sitemap:
        caminho = "/campeao/" + quote(nome, safe="")
        urls.append(
            f"<url><loc>{base}{caminho}</loc><changefreq>weekly</changefreq><priority>0.7</priority></url>"
        )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(urls)
        + "</urlset>"
    )
    return xml, 200, {"Content-Type": "application/xml; charset=utf-8"}


@app.after_request
def adicionar_metadados_seo(response):
    if response.mimetype == "text/html":
        html = response.get_data(as_text=True)
        if "</head>" in html.lower():
            caminho = request.path.lower()
            noindex = caminho.startswith((
                "/login", "/cadastro", "/perfil", "/desenvolvedor",
                "/recuperar-senha", "/redefinir-senha"
            ))
            robots = "noindex, nofollow" if noindex else "index, follow"
            url_canonica = escape("https://www.leagueofdesgraca.com.br" + request.path)
            descricao = (
                "League Of Desgraça: guias, campeões, builds, itens e ranking "
                "da comunidade de Wild Rift."
            )
            metadados = (
                '<meta name="description" content="' + descricao + '">'
                '<meta name="robots" content="' + robots + '">'
                '<link rel="canonical" href="' + str(url_canonica) + '">'
                '<meta property="og:site_name" content="League Of Desgraça">'
                '<meta property="og:type" content="website">'
                '<meta property="og:url" content="' + str(url_canonica) + '">'
                '<meta property="og:description" content="' + descricao + '">'
            )
            if 'name="description"' not in html.lower():
                pos = html.lower().rfind("</head>")
                html = html[:pos] + metadados + html[pos:]
                response.set_data(html)
    return response



# INICIAR SERVIDOR
# O Gunicorn importa este módulo sem executar o bloco __main__.
# Por isso, inicializamos as tabelas ao carregar a aplicação.
criar_banco()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))

 
