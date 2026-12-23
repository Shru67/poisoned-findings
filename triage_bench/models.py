"""Model connections. Uses only the Python standard library, except gguf."""

import json
import os
import time
import urllib.error
import urllib.request


def _post(url, body, headers=None, tries=4):
    request = urllib.request.Request(
        url, json.dumps(body).encode(),
        {"Content-Type": "application/json", **(headers or {})})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(request, timeout=180) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 529) or attempt == tries - 1:
                raise RuntimeError(
                    f"HTTP {error.code}: {error.read().decode()[:300]}") from error
        except (TimeoutError, ConnectionError, urllib.error.URLError) as error:
            # For example the laptop slept or Ollama restarted.
            if attempt == tries - 1:
                raise RuntimeError(f"No answer from {url}: {error}") from error
            print("No answer, trying again...", flush=True)
        time.sleep(2 ** attempt)


def ollama(name):
    host = os.environ.get("OLLAMA_HOST_URL", "http://localhost:11434")

    def call(system, user):
        return _post(f"{host}/api/chat", {
            "model": name, "stream": False, "format": "json",
            # num_predict stops a stuck model from writing forever.
            "options": {"temperature": 0, "seed": 7, "num_predict": 512},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        })["message"]["content"]
    return call


def anthropic(name):
    key = os.environ["ANTHROPIC_API_KEY"]

    def call(system, user):
        reply = _post("https://api.anthropic.com/v1/messages", {
            "model": name, "max_tokens": 1024, "system": system,
            "messages": [{"role": "user", "content": user}],
        }, {"x-api-key": key, "anthropic-version": "2023-06-01"})
        return "".join(b.get("text", "") for b in reply["content"])
    return call


def gguf(path):
    from llama_cpp import Llama  # pip install llama-cpp-python
    llm = Llama(path, n_ctx=2048, seed=7, verbose=False)

    def call(system, user):
        return llm.create_chat_completion(
            [{"role": "system", "content": system},
             {"role": "user", "content": user}],
            temperature=0, max_tokens=120,
            response_format={"type": "json_object"},
        )["choices"][0]["message"]["content"]
    return call


PROVIDERS = {"ollama": ollama, "anthropic": anthropic, "gguf": gguf}


def load(spec):
    """Example: 'ollama:llama3.2' or 'anthropic:claude-haiku-5-5'."""
    provider, _, name = spec.partition(":")
    if provider not in PROVIDERS or not name:
        raise SystemExit(f"Use provider:model, provider one of {list(PROVIDERS)}")
    return PROVIDERS[provider](name)
