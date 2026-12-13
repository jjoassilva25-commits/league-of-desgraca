import io
import unittest
from unittest.mock import patch

import builds_sync


SAMPLE_PAGE = """
<h3>Aatrox Baron Lane — recommended build</h3>
<h4>Standard — bruiser</h4>
<a href="/items/eclipse">Eclipse</a>
<a href="/items/sundered-sky">Sundered Sky</a>
<a href="/items/deaths-dance">Death's Dance</a>
<a href="/items/black-cleaver">Black Cleaver</a>
<a href="/items/steraks">Sterak's Gage</a>
<h4>Anti-tank — shred</h4>
<a href="/items/eclipse">Eclipse</a>
<a href="/items/black-cleaver">Black Cleaver</a>
<a href="/items/divine-sunderer">Divine Sunderer</a>
<a href="/items/deaths-dance">Death's Dance</a>
<a href="/items/guardian-angel">Guardian Angel</a>
<p>Recommended boots</p>
<a href="/items/plated-steelcaps">Plated Steelcaps</a>
<p>Recommended runes: Conqueror</p>
<a href="/runes/conqueror">Conqueror</a>
<a href="/runes/demolish">Demolish</a>
<a href="/runes/bone-plating">Bone Plating</a>
<a href="/runes/overgrowth">Overgrowth</a>
<a href="/runes/sudden-impact">Sudden Impact</a>
<p>Power vs the roster</p>
"""


class BuildSourceParserTests(unittest.TestCase):
    def test_build_heading_keeps_following_item_links(self):
        parser = builds_sync._BuildPageParser()
        parser.feed(SAMPLE_PAGE)

        builds = [
            section for section in parser.sections
            if section["level"] == 4
            and builds_sync._rota_do_titulo(section["parent_lane"])
        ]

        self.assertEqual(len(builds), 2)
        self.assertEqual(builds[0]["heading"], "Standard — bruiser")
        self.assertEqual(
            [link["text"] for link in builds[0]["links"]],
            ["Eclipse", "Sundered Sky", "Death's Dance", "Black Cleaver", "Sterak's Gage"],
        )
        self.assertEqual(builds[1]["heading"], "Anti-tank — shred")
        self.assertEqual(
            [link["text"] for link in builds[1]["links"]],
            ["Eclipse", "Black Cleaver", "Divine Sunderer", "Death's Dance", "Guardian Angel"],
        )

    def test_build_import_returns_role_variants_and_source_metadata(self):
        response = io.BytesIO(SAMPLE_PAGE.encode("utf-8"))
        response.__enter__ = lambda: response
        response.__exit__ = lambda *args: None

        with patch.object(builds_sync, "urlopen", return_value=response):
            builds = builds_sync.buscar_builds_campeao("Aatrox", "aatrox")

        self.assertEqual(len(builds), 2)
        self.assertTrue(all(build["rota"] == "Barão" for build in builds))
        self.assertEqual(builds[0]["itens"].split(" | ")[:5], [
            "Eclipse", "Sundered Sky", "Death's Dance", "Black Cleaver", "Sterak's Gage"
        ])
        self.assertIn("Plated Steelcaps", builds[0]["itens"])
        self.assertEqual(builds[0]["fonte_nome"], "Wild Rift Core")
        self.assertTrue(builds[0]["fonte_url"].endswith("/aatrox/builds/"))
        self.assertEqual(builds[0]["feiticos"], "")

    def test_unrecognized_lane_is_not_guessed(self):
        self.assertEqual(builds_sync._rota_do_titulo("Unknown position"), "")

    def test_single_role_header_supports_pages_without_lane_subheadings(self):
        self.assertEqual(
            builds_sync._rota_unica_do_cabecalho(
                "Ahri Wild Rift Best Build Guide Assassin · MID"
            ),
            "Meio",
        )
        self.assertEqual(
            builds_sync._rota_unica_do_cabecalho(
                "Lux Wild Rift Best Build Guide Mage · MID · SUPPORT"
            ),
            "",
        )


if __name__ == "__main__":
    unittest.main()
