"""Importação conservadora de builds públicas do Wild Rift Core.

Não cria estatísticas. Só grava itens e recomendações que estejam presentes
na página pública do próprio campeão. Campos ausentes permanecem vazios.
"""
from datetime import datetime
from html.parser import HTMLParser
from urllib.request import Request, urlopen
import re
import time


_CACHE = {}
_CACHE_TTL = 6 * 60 * 60
_BASE = "https://wildriftcore.com/en/champions/{slug}/builds/"


class _BuildPageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sections = []
        self.links = []
        self.current = None
        self.anchor = None
        self.parent_lane = ""
        self.parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = int(tag[1])
            self.current = {
                "level": level, "heading": "", "text": [],
                "links": [], "parent_lane": self.parent_lane
            }
            self.sections.append(self.current)
            if level == 3:
                self.parent_lane = ""
        elif tag == "a":
            self.anchor = {
                "text": [], "href": attrs.get("href", ""),
                "start": len(re.sub(r"\s+", " ", " ".join(self.parts)).strip())
            }

    def handle_data(self, data):
        if not data:
            return
        self.parts.append(data)
        if self.current is not None:
            self.current["text"].append(data)
            if not self.current["heading"]:
                self.current["heading"] = " ".join(data.split())
        if self.anchor is not None:
            self.anchor["text"].append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.anchor is not None:
            link = {
                "text": " ".join("".join(self.anchor["text"]).split()),
                "href": self.anchor["href"],
                "start": self.anchor["start"]
            }
            if link["text"]:
                self.links.append(link)
                if (
                    self.current is not None
                    and self.current["level"] == 4
                    and len(self.current["links"]) < 5
                ):
                    # The page places boots and rune anchors after the item
                    # variants; keep only the five item links for each build.
                    self.current["links"].append(link)
            self.anchor = None
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            if self.current is not None:
                heading = " ".join("".join(self.current["text"]).split())
                self.current["heading"] = heading
                if tag == "h3":
                    self.parent_lane = heading
            # Keep the active h4 section after its heading closes so that
            # item links in the following content belong to that build.
            if tag in ("h1", "h2", "h3"):
                self.current = None

    @property
    def text(self):
        return re.sub(r"\s+", " ", " ".join(self.parts)).strip()


def _rota_do_titulo(titulo):
    t = titulo.casefold()
    if "baron lane" in t or "top lane" in t:
        return "Barão"
    if "jungle" in t:
        return "Selva"
    if "mid lane" in t:
        return "Meio"
    if "dragon lane" in t or "adc" in t:
        return "Atirador"
    if "support" in t:
        return "Suporte"
    return ""


def _rota_unica_do_cabecalho(texto):
    """Usa a função declarada no cabeçalho somente quando ela é inequívoca."""
    cabecalho = str(texto or "")[:900].casefold()
    papeis = []
    for termos, rota in (
        (("baron lane", "top lane", "· top", "top ·"), "Barão"),
        (("jungle",), "Selva"),
        (("mid lane", "· mid", "mid ·"), "Meio"),
        (("dragon lane", "· adc", "adc ·"), "Atirador"),
        (("support",), "Suporte"),
    ):
        if any(termo in cabecalho for termo in termos):
            papeis.append(rota)
    return papeis[0] if len(papeis) == 1 else ""


def _extrair_detalhes(parser):
    texto = parser.text
    botas = ""
    runas = ""
    feiticos = ""
    ordem = ""

    pos_boots = texto.casefold().find("recommended boots")
    pos_runes = texto.casefold().find("recommended runes")
    pos_power = texto.casefold().find("power vs the roster")
    if pos_boots >= 0:
        limite = pos_runes if pos_runes > pos_boots else pos_boots + 900
        links = [x["text"] for x in parser.links
                 if pos_boots <= x["start"] <= limite and x["text"]]
        if links:
            botas = links[0]

    if pos_runes >= 0:
        limite = pos_power if pos_power > pos_runes else pos_runes + 1400
        links = [x["text"] for x in parser.links
                 if pos_runes <= x["start"] <= limite and x["text"]]
        # A primeira âncora é a runa principal; limita para evitar links de rodapé.
        runas = " | ".join(links[:5])

    pos_skill = texto.casefold().find("skill order")
    if pos_skill >= 0:
        limite = texto.casefold().find("passive", pos_skill)
        if limite < 0:
            limite = pos_skill + 500
        links = [x["text"] for x in parser.links
                 if pos_skill <= x["start"] <= limite and x["text"]]
        habilidades = [x.upper() for x in links if x.upper() in ("Q", "W", "E", "R")]
        if habilidades:
            ordem = " > ".join(habilidades[:4])

    # A página de builds consultada não publica feitiços de invocador de forma
    # consistente. Não inferimos Flash/Ignite a partir de outros campeões.
    return botas, runas, feiticos, ordem


def buscar_builds_campeao(campeao, slug):
    """Retorna builds por rota a partir do HTML público, sem criar taxas de vitória."""
    agora = time.time()
    chave = str(slug or "").strip().lower()
    cache = _CACHE.get(chave)
    if cache and agora - cache["hora"] < _CACHE_TTL:
        return cache["dados"]

    url = _BASE.format(slug=chave)
    req = Request(url, headers={
        "User-Agent": "LeagueOfDesgraca/1.0 (+https://leagueofdesgraca.com.br)",
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en"
    })
    with urlopen(req, timeout=7) as response:
        html = response.read().decode("utf-8", errors="replace")

    parser = _BuildPageParser()
    parser.feed(html)
    texto = parser.text
    patch_match = re.search(r"Patch\s+([0-9]+(?:\.[0-9]+)?[a-z]?)", texto, re.I)
    patch = patch_match.group(1) if patch_match else ""
    data_match = re.search(
        r"Data computed on\s+([A-Za-z]+\s+\d{1,2},\s+\d{4})", texto, re.I
    )
    if data_match:
        try:
            data_fonte = datetime.strptime(data_match.group(1), "%B %d, %Y").date().isoformat()
        except ValueError:
            data_fonte = datetime.utcnow().date().isoformat()
    else:
        data_fonte = datetime.utcnow().date().isoformat()

    botas, runas, feiticos, ordem = _extrair_detalhes(parser)
    rota_cabecalho = _rota_unica_do_cabecalho(texto)
    builds = []
    for section in parser.sections:
        if section["level"] != 4:
            continue
        titulo = " ".join(section["heading"].split()).strip()
        if not titulo or "recommended build" in titulo.casefold():
            continue
        rota = _rota_do_titulo(section.get("parent_lane", "")) or rota_cabecalho
        if not rota:
            continue
        nomes_itens = []
        for link in section["links"]:
            nome = link["text"].strip()
            if not nome or nome.casefold().startswith(("test ", "open ", "load ")):
                continue
            if nome not in nomes_itens:
                nomes_itens.append(nome)
            if len(nomes_itens) == 5:
                break
        if len(nomes_itens) < 3:
            continue
        itens = nomes_itens + ([botas] if botas else [])
        builds.append({
            "campeao": campeao,
            "rota": rota,
            "titulo": titulo[:100],
            "itens": " | ".join(itens),
            "runas": runas,
            "feiticos": feiticos,
            "ordem_habilidades": ordem,
            "observacao": (
                "Guia externo por rota. Adapte os itens à composição adversária. "
                "A fonte não fornece uma taxa de vitória individual para esta configuração."
            ),
            "fonte_nome": "Wild Rift Core",
            "fonte_url": url,
            "patch": patch,
            "data_fonte": data_fonte
        })

    # Não memoriza páginas vazias/erro de estrutura: permite nova tentativa depois.
    if builds:
        _CACHE[chave] = {"hora": agora, "dados": builds}
    return builds
