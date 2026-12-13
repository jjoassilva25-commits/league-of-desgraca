import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import main


class MasterKeyAccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp.name, "auth-test.db")

        def conectar_teste():
            return sqlite3.connect(self.db_path, timeout=5)

        self.conectar_original = main.conectar
        main.conectar = conectar_teste
        banco = conectar_teste()
        banco.execute("""
            CREATE TABLE desenvolvedores (
                id INTEGER PRIMARY KEY,
                usuario TEXT UNIQUE NOT NULL,
                senha_hash TEXT NOT NULL,
                nome TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                nivel TEXT NOT NULL DEFAULT 'DESENVOLVEDOR'
            )
        """)
        banco.execute("""
            CREATE TABLE tentativas_acesso_master (
                cliente_hash TEXT PRIMARY KEY,
                tentativas INTEGER NOT NULL DEFAULT 0,
                bloqueado_ate REAL NOT NULL DEFAULT 0,
                atualizado_em TEXT NOT NULL DEFAULT ''
            )
        """)
        banco.execute(
            "INSERT INTO desenvolvedores (usuario, senha_hash, nivel) VALUES (?, ?, 'MASTER')",
            ("master", "CHAVE_EXCLUSIVA_POR_CHAVE")
        )
        banco.commit()
        banco.close()
        self.env = patch.dict(os.environ, {
            "MASTER_ACCESS_KEY": "K" * 48,
            "MASTER_USER": "master",
            "SECRET_KEY": "test-secret-key"
        })
        self.env.start()
        self.client = main.app.test_client()
        with self.client.session_transaction() as sess:
            sess["_csrf_token"] = "csrf-test"

    def tearDown(self):
        self.env.stop()
        main.conectar = self.conectar_original
        self.temp.cleanup()

    def post_key(self, value):
        return self.client.post("/acesso-master", data={
            "chave": value, "_csrf_token": "csrf-test"
        })

    def test_login_page_has_only_secret_key_field(self):
        response = self.client.get("/acesso-master")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('name="chave"', html)
        self.assertNotIn('name="usuario"', html)
        self.assertNotIn('name="senha"', html)

    def test_valid_key_opens_master_panel(self):
        response = self.post_key("K" * 48)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/desenvolvedor")
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("desenvolvedor"), "master")
            self.assertTrue(sess.get("master_key_authenticated"))

    def test_five_wrong_attempts_block_for_fifteen_minutes(self):
        for _ in range(4):
            self.assertEqual(self.post_key("wrong-key").status_code, 401)
        fifth = self.post_key("wrong-key")
        self.assertEqual(fifth.status_code, 429)
        self.assertIn("15 MINUTOS", fifth.get_data(as_text=True))
        self.assertEqual(self.post_key("K" * 48).status_code, 429)

    def test_legacy_developer_session_is_not_authorized(self):
        with self.client.session_transaction() as sess:
            sess["desenvolvedor"] = "master"
            sess.pop("master_key_authenticated", None)
        response = self.client.get("/desenvolvedor")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/acesso-master")

    def test_legacy_login_url_redirects_to_key_login(self):
        response = self.client.get("/desenvolvedor/login")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/acesso-master")


if __name__ == "__main__":
    unittest.main()
