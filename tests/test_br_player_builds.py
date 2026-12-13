import sqlite3
import unittest
from unittest.mock import patch

import main


class BRPlayerBuildsTests(unittest.TestCase):
    def test_champion_page_uses_the_new_br_build_section(self):
        client = main.app.test_client()
        with patch.object(main, "buscar_json_wr", return_value={"champions": []}):
            response = client.get("/campeao/Aatrox")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("BUILDS DOS 3 MELHORES JOGADORES", html)
        self.assertIn("ESTATÍSTICAS — SERVIDOR BRASILEIRO", html)
        self.assertNotIn("ABRIR BUILDS ATUALIZADAS DE AATROX", html)

    def test_americas_ladder_players_are_added_with_region_disclaimer(self):
        html = main.renderizar_jogadores_referencia_americas("Lee Sin")
        self.assertIn("Execution#01", html)
        self.assertIn("TTK BokWR#Clara", html)
        self.assertIn("AMÉRICAS", html)
        self.assertIn("não comprova", html)
        self.assertNotIn("SERVIDOR BR · POSIÇÃO", html)

    def test_americas_players_only_appear_for_champions_listed_as_mains(self):
        html = main.renderizar_jogadores_referencia_americas("Aatrox")
        self.assertIn("SEM CORRESPONDÊNCIA", html)
        self.assertNotIn("Execution#01", html)

    def test_missing_br_sample_does_not_link_external_guide_or_fake_players(self):
        banco = sqlite3.connect(":memory:")
        banco.execute("""
            CREATE TABLE builds_jogadores_br (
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
                atualizado_em TEXT NOT NULL DEFAULT ''
            )
        """)
        try:
            with patch.object(main, "conectar", return_value=banco):
                html = main.renderizar_builds_recomendadas("Aatrox")
            self.assertIn("BUILDS DOS 3 MELHORES JOGADORES", html)
            self.assertIn("DADOS BRASILEIROS", html)
            self.assertIn("Ainda não há três jogadores", html)
            self.assertNotIn("wildriftcore.com", html)
            self.assertNotIn("GUIA DO CAMPEÃO", html)
        finally:
            banco.close()


if __name__ == "__main__":
    unittest.main()
