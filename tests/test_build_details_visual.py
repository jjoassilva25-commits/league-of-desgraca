import unittest

import main


class BuildDetailsOriginalIconTests(unittest.TestCase):
    def test_wild_rift_rune_assets_are_used(self):
        html = main.renderizar_detalhes_build(
            "Conquistador|Demolir|Osso Revestido|Crescimento Excessivo|Impacto Repentino",
            "",
            "",
            "Aatrox",
        )
        self.assertIn("Conqueror%20%28Wild%20Rift%29%20rune.png", html)
        self.assertIn("Demolish%20%28Wild%20Rift%29%20rune.png", html)
        self.assertIn("Bone%20Plating%20%28Wild%20Rift%29%20rune.png", html)
        self.assertIn("Overgrowth%20%28Wild%20Rift%29%20rune.png", html)
        self.assertIn("Sudden%20Impact%20%28Wild%20Rift%29%20rune.png", html)

    def test_wild_rift_summoner_spell_assets_are_used(self):
        html = main.renderizar_detalhes_build("", "Flash|Incendiar", "", "Aatrox")
        self.assertIn("Flash%20%28Wild%20Rift%29.png", html)
        self.assertIn("Ignite%20%28Wild%20Rift%29.png", html)

    def test_spell_names_are_not_split_on_the_letter_n(self):
        html = main.renderizar_detalhes_build("", "Flash|Incendiar", "", "Aatrox")
        self.assertEqual(html.count('class="campeao-build-detalhe-item"'), 2)
        self.assertIn("Ignite%20%28Wild%20Rift%29.png", html)
        self.assertNotIn(">ce</b>", html)
        self.assertNotIn(">dia</b>", html)

    def test_aatrox_skill_icons_follow_the_requested_order(self):
        html = main.renderizar_detalhes_build("", "", "Q > E > W", "Aatrox")
        self.assertIn("Aatrox%20The%20Darkin%20Blade%20WR.png", html)
        self.assertIn("Aatrox%20Umbral%20Dash%20WR.png", html)
        self.assertIn("Aatrox%20Infernal%20Chains%20WR.png", html)
        self.assertLess(html.index("Darkin%20Blade"), html.index("Umbral%20Dash"))
        self.assertLess(html.index("Umbral%20Dash"), html.index("Infernal%20Chains"))

    def test_editorial_runas_note_does_not_become_a_huge_icon_tile(self):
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

    def test_unknown_names_are_escaped_and_do_not_create_fake_asset_urls(self):
        html = main.renderizar_detalhes_build("<script>alert(1)</script>", "", "", "Unknown")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("Special:Redirect/file", html)


if __name__ == "__main__":
    unittest.main()
