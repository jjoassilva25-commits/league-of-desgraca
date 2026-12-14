import unittest
from unittest.mock import MagicMock, patch

import main


class VisitorAnalyticsTests(unittest.TestCase):
    def _home_database(self):
        banco = MagicMock()
        valores = [5, 8, 2, 1, 5, 9, 2, 1]
        banco.execute.return_value.fetchone.side_effect = [
            (valor,) for valor in valores
        ]
        return banco

    def test_first_page_view_creates_anonymous_visitor_cookie(self):
        client = main.app.test_client()
        banco_home = self._home_database()
        banco_metricas = MagicMock()

        with patch.object(main, "conectar", return_value=banco_home), \
             patch.object(main.sqlite3, "connect", return_value=banco_metricas):
            response = client.get("/")

        self.assertEqual(response.status_code, 200)
        cookies = response.headers.getlist("Set-Cookie")
        visitor_cookie = next(
            (cookie for cookie in cookies if cookie.startswith("lod_visitor=")),
            None,
        )
        self.assertIsNotNone(visitor_cookie)
        self.assertIn("HttpOnly", visitor_cookie)
        self.assertIn("SameSite=Lax", visitor_cookie)

    def test_repeat_visit_reuses_cookie_and_records_same_visitor_id(self):
        client = main.app.test_client()
        banco_home = self._home_database()
        banco_metricas = MagicMock()

        with patch.object(main, "conectar", return_value=banco_home), \
             patch.object(main.sqlite3, "connect", return_value=banco_metricas):
            primeira = client.get("/")
            self.assertEqual(primeira.status_code, 200)
            cookie_header = next(
                cookie for cookie in primeira.headers.getlist("Set-Cookie")
                if cookie.startswith("lod_visitor=")
            )
            visitor_id = cookie_header.split(";", 1)[0].split("=", 1)[1]

            segunda = client.get("/")
            self.assertEqual(segunda.status_code, 200)

        inserts = [
            chamada for chamada in banco_metricas.execute.call_args_list
            if "INSERT INTO eventos_site" in chamada.args[0]
        ]
        self.assertEqual(len(inserts), 2)
        self.assertEqual(inserts[0].args[1][3], visitor_id)
        self.assertEqual(inserts[1].args[1][3], visitor_id)

    def test_static_asset_request_does_not_create_visitor_cookie(self):
        client = main.app.test_client()
        banco_metricas = MagicMock()

        with patch.object(main.sqlite3, "connect", return_value=banco_metricas):
            response = client.get("/static/arquivo-inexistente-contador.png")

        self.assertNotIn(
            "lod_visitor=",
            ";".join(response.headers.getlist("Set-Cookie")),
        )
        banco_metricas.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
