import unittest

import main


class ExternalBuildsTests(unittest.TestCase):
    def test_aatrox_has_three_source_linked_builds(self):
        html = main.renderizar_builds_externas("Aatrox")
        self.assertTrue(html)
        self.assertEqual(html.count('class="campeao-build-card"'), 3)
        self.assertIn("WildRiftCore", html)
        self.assertIn("2026-12-07", html)
        self.assertIn("CONFERIR GUIA ORIGINAL", html)

    def test_build_cards_show_six_ordered_items(self):
        html = main.renderizar_builds_externas("Aatrox")
        self.assertEqual(html.count('class="campeao-build-item"'), 18)
        self.assertIn("Eclipse", html)
        self.assertIn("Botas Galvanizadas de Aço", html)

    def test_unknown_champion_does_not_receive_fabricated_build(self):
        self.assertEqual(main.renderizar_builds_externas("CampeaoSemDados"), "")


if __name__ == "__main__":
    unittest.main()
