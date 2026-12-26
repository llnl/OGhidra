"""Regression tests for CustomAPIClient endpoint URL construction."""

import unittest
from unittest.mock import MagicMock, patch

from src.config import CustomAPIConfig
from src.custom_api_client import CustomAPIClient


class CustomAPIURLTests(unittest.TestCase):
    @staticmethod
    def _ok_response() -> MagicMock:
        response = MagicMock(status_code=200)
        response.json.return_value = {
            "choices": [{"message": {"content": "ok"}}],
            "data": [{"embedding": [0.1]}],
        }
        return response

    def test_generate_and_embed_urls_match_health_probe(self):
        for suffix in ("", "/", "/v1", "/v1/", "/v1/chat/completions", "/v1/chat/completions/"):
            with self.subTest(suffix=suffix):
                cfg = CustomAPIConfig(
                    api_url="https://example.test" + suffix,
                    api_key="k",
                    model="m",
                    embedding_model="e",
                )
                client = CustomAPIClient(cfg)

                with patch("src.custom_api_client.requests.post", return_value=self._ok_response()) as post:
                    client.generate("hi")
                    client.embed("hi")

                self.assertEqual(
                    [call.args[0] for call in post.call_args_list],
                    [
                        "https://example.test/v1/chat/completions",
                        "https://example.test/v1/embeddings",
                    ],
                )


if __name__ == "__main__":
    unittest.main()
