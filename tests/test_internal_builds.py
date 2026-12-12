import unittest
from unittest.mock import MagicMock, patch

import main


class InternalBuildsPublicTests(unittest.TestCase):
    def _mock_db(self, rows):
        banco = MagicMock()
        banco.execute.return_value.fetchall.return_value = rows
        return banco

    def test_internal_builds_are_separate_from_statistical_ranking(self):
        row = (
            "Ahri", "Meio", "Controle e explosão",
            "Orbe do Infinito|Capuz da Morte de Rabadon",
            "Eletrocutar", "Flash|Incendiar", "Q > W > E",
            "Use para testar a renderização.", "Patch atual",
            "2026-12-12", "2026-12-12 10:00:00", 1,
        )
        banco = self._mock_db([row])
        with patch.object(main, "conectar", return_value=banco):
            html = main.renderizar_builds_internas_publicas()
        self.assertIn("BUILDS DO LEAGUE OF DESGRAÇA", html)
        self.assertIn("Conteúdo editorial próprio", html)
        self.assertIn("Controle e explosão", html)
        self.assertNotIn("taxa de vitória", html.lower())
        self.assertNotIn("RANKING ESTATÍSTICO", html)

    def test_duplicate_internal_records_are_rendered_once(self):
        row = (
            "Ahri", "Meio", "Controle e explosão", "Orbe do Infinito",
            "Eletrocutar", "Flash", "Q > W > E", "Observação",
            "Patch atual", "2026-12-12", "2026-12-12 10:00:00", 1,
        )
        newer = row[:-2] + ("2026-12-12 11:00:00", 2)
        banco = self._mock_db([row, newer])
        with patch.object(main, "conectar", return_value=banco):
            html = main.renderizar_builds_internas_publicas()
        self.assertEqual(html.count("Controle e explosão"), 1)

    def test_internal_build_filter_uses_champion_and_lane(self):
        banco = self._mock_db([])
        with patch.object(main, "conectar", return_value=banco):
            self.assertEqual(
                main.renderizar_builds_internas_publicas("Ahri", "Meio"), ""
            )
        sql, params = banco.execute.call_args.args
        self.assertIn("fonte_nome = 'League Of Desgraça'", sql)
        self.assertIn("campeao = ?", sql)
        self.assertIn("rota = ?", sql)
        self.assertEqual(params, ["Ahri", "Meio"])


class MasterBuildAccessTests(unittest.TestCase):
    def test_anonymous_user_is_redirected_from_master_builds(self):
        client = main.app.test_client()
        with patch.object(main, "master_logado", return_value=False), \
             patch.object(main, "desenvolvedor_logado", return_value=False):
            response = client.get("/desenvolvedor/builds")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/desenvolvedor/login", response.location)

    def test_regular_developer_is_forbidden_from_master_builds(self):
        client = main.app.test_client()
        with patch.object(main, "master_logado", return_value=False), \
             patch.object(main, "desenvolvedor_logado", return_value=True):
            response = client.get("/desenvolvedor/builds")
        self.assertEqual(response.status_code, 403)
        self.assertIn("Área exclusiva MASTER", response.get_data(as_text=True))

    def test_master_can_open_build_management(self):
        client = main.app.test_client()
        with patch.object(main, "master_logado", return_value=True):
            response = client.get("/desenvolvedor/builds")
        self.assertEqual(response.status_code, 200)
        self.assertIn("BUILDS OFICIAIS — MASTER", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
