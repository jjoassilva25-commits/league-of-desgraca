import unittest
from unittest.mock import patch

import main


class ChampionProfileStandardizationTests(unittest.TestCase):
    def test_build_skill_icons_are_loaded_for_any_champion(self):
        catalogo = {
            "champions": [{"name": "Ahri", "heroId": 103}]
        }
        habilidades = {
            "abilities": [
                {"slot": "1", "icon": "https://cdn.example/q.png"},
                {"slot": "2", "icon": "https://cdn.example/w.png"},
                {"slot": "3", "icon": "https://cdn.example/e.png"},
                {"slot": "ultimate", "icon": "https://cdn.example/r.png"},
            ]
        }

        def fake_buscar(url, chave, validade=21600):
            if chave == "catalogo_campeoes":
                return catalogo
            if chave == "habilidades_103":
                return habilidades
            raise AssertionError("Fonte inesperada: " + chave)

        with patch.object(main, "buscar_json_wr", side_effect=fake_buscar):
            icones = main.carregar_icones_habilidades_build("Ahri")

        self.assertEqual(icones, {
            "Q": "https://cdn.example/q.png",
            "W": "https://cdn.example/w.png",
            "E": "https://cdn.example/e.png",
            "R": "https://cdn.example/r.png",
        })

    def test_unknown_champion_does_not_crash_when_source_is_unavailable(self):
        with patch.object(main, "buscar_json_wr", side_effect=TimeoutError):
            self.assertEqual(main.carregar_icones_habilidades_build("Campeão novo"), {})

    def test_champion_profile_shows_roles_ratings_and_illustrated_skills(self):
        catalogo = {
            "champions": [{
                "name": "Ahri",
                "slug": "ahri",
                "heroId": 103,
                "title": "A Raposa de Nove Caudas",
                "roles": ["mid", "support"],
                "ratings": {
                    "difficulty": 2,
                    "damage": 3,
                    "toughness": 1,
                    "utility": 2,
                },
            }]
        }
        habilidades = {
            "abilities": [{
                "slot": "passive",
                "name": "Essence Theft",
                "description": ["Descrição de teste."],
                "icon": "https://cdn.example/passive.png",
            }]
        }

        with patch.object(main, "buscar_json_wr", return_value=catalogo), \
             patch.object(main, "carregar_ficha_wr", return_value=(
                 habilidades, {"series": {"diamond": {}}}
             )):
            resposta = main.app.test_client().get("/campeao/Ahri")

        html = resposta.get_data(as_text=True)
        self.assertEqual(resposta.status_code, 200)
        self.assertIn("A Raposa de Nove Caudas", html)
        self.assertIn("Meio", html)
        self.assertIn("Suporte", html)
        self.assertIn("Dificuldade", html)
        self.assertIn("3/3", html)
        self.assertIn("https://cdn.example/passive.png", html)
        self.assertIn("Essence Theft", html)


if __name__ == "__main__":
    unittest.main()
