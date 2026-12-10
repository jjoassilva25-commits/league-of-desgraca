import unittest

import main


class BuildDetailsVisualTests(unittest.TestCase):
    def test_runes_are_rendered_as_individual_visual_tiles(self):
        html = main.renderizar_detalhes_build(
            "Conquistador|Demolir|Osso Revestido|Crescimento Excessivo|Impacto Repentino",
            "Flash|Incendiar",
            "Q > E > W",
        )
        self.assertEqual(html.count('class="campeao-build-detalhe-item"'), 10)
        self.assertIn("Conquistador", html)
        self.assertIn("Osso Revestido", html)
        self.assertIn("campeao-build-detalhe-runa", html)

    def test_spells_have_distinct_visual_tiles(self):
        html = main.renderizar_detalhes_build("", "Flash|Incendiar", "Q > E > W")
        self.assertIn("⚡", html)
        self.assertIn("🔥", html)
        self.assertIn("Flash", html)
        self.assertIn("Incendiar", html)

    def test_skill_order_is_split_into_sequence_tiles(self):
        html = main.renderizar_detalhes_build("", "", "Q > E > W")
        self.assertIn(">Q</span>", html)
        self.assertIn(">E</span>", html)
        self.assertIn(">W</span>", html)
        self.assertEqual(html.count('campeao-build-detalhe-habilidade'), 3)

    def test_untrusted_names_are_html_escaped(self):
        html = main.renderizar_detalhes_build("<script>alert(1)</script>", "", "")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
