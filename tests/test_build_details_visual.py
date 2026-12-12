import unittest
from unittest.mock import patch

import main


class BuildDetailsOriginalIconTests(unittest.TestCase):
    def test_wild_rift_rune_assets_are_used(self):
        html = main.renderizar_detalhes_build(
            "Conquistador|Demolir|Osso Revestido|Crescimento Excessivo|Impacto Repentino",
            "",
            "",
            "Aatrox",
        )
        self.assertIn("runes-local/Conqueror.webp", html)
        self.assertIn("runes-local/Demolish.webp", html)
        self.assertIn("runes-local/bone_plating.webp", html)
        self.assertIn("runes-local/Overgrowth.webp", html)
        self.assertIn("runes-local/sudden_impact.webp", html)

    def test_summoner_spell_assets_are_used(self):
        html = main.renderizar_detalhes_build("", "Flash|Incendiar", "", "Aatrox")
        self.assertIn("/img/spell/SummonerFlash.png", html)
        self.assertIn("/img/spell/SummonerDot.png", html)

    def test_spell_names_are_not_split_on_the_letter_n(self):
        html = main.renderizar_detalhes_build("", "Flash|Incendiar", "", "Aatrox")
        self.assertIn('alt="Flash"', html)
        self.assertIn('alt="Incendiar"', html)
        self.assertNotIn(">ce</b>", html)
        self.assertNotIn(">dia</b>", html)
        self.assertEqual(html.count('alt="Flash"'), 1)
        self.assertEqual(html.count('alt="Incendiar"'), 1)

    def test_aatrox_skill_icons_follow_the_requested_order(self):
        with patch.object(main, "carregar_icones_habilidades_build", return_value={}):
            html = main.renderizar_detalhes_build("", "", "Q > E > W", "Aatrox")
        self.assertIn("Aatrox%20The%20Darkin%20Blade%20WR.png", html)
        self.assertIn("Aatrox%20Umbral%20Dash%20WR.png", html)
        self.assertIn("Aatrox%20Infernal%20Chains%20WR.png", html)
        self.assertLess(html.index("Darkin%20Blade"), html.index("Umbral%20Dash"))
        self.assertLess(html.index("Umbral%20Dash"), html.index("Infernal%20Chains"))

    def test_official_remote_skill_icons_are_not_wrapped_as_wiki_filenames(self):
        with patch.object(
            main, "carregar_icones_habilidades_build",
            return_value={"Q": "https://cdn.example/ahri-q.png"}
        ):
            html = main.renderizar_detalhes_build("", "", "Q", "Ahri")
        self.assertIn('src="https://cdn.example/ahri-q.png"', html)
        self.assertNotIn("Special:Redirect/file/https", html)

    def test_editorial_rune_note_does_not_become_a_huge_icon_tile(self):
        html = main.renderizar_detalhes_build(
            "Runas situacionais: mantenha a página recomendada do campeão e adapte contra a composição adversária.",
            "Flash|Incendiar",
            "Q > E > W",
            "Aatrox",
        )
        self.assertIn("Dados não identificados na fonte", html)
        self.assertNotIn("Runas situacionais:", html)
        self.assertNotIn("mantenha a página recomendada", html)
        self.assertIn("Flash", html)
        self.assertIn("Incendiar", html)

    def test_unknown_names_are_escaped_without_fake_asset_urls(self):
        html = main.renderizar_detalhes_build("<script>alert(1)</script>", "", "", "Unknown")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("Special:Redirect/file", html)
        self.assertIn("campeao-build-detalhe-sem-imagem", html)


if __name__ == "__main__":
    unittest.main()
