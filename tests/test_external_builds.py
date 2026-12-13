import unittest
from unittest.mock import patch

import main


class ExternalBuildsTests(unittest.TestCase):
    def test_new_installation_does_not_seed_only_aatrox(self):
        # Builds editoriais devem vir de fontes cadastradas, não de exemplos
        # estáticos que deixam um campeão com vantagem sobre os demais.
        with patch.object(main, "buscar_builds_campeao", return_value=[]):
            self.assertEqual(main.renderizar_builds_externas("Aatrox"), "")

    def test_unknown_champion_does_not_receive_fabricated_build(self):
        self.assertEqual(main.renderizar_builds_externas("CampeaoSemDados"), "")


if __name__ == "__main__":
    unittest.main()
