import json
import os
import sys
import time


CACHE_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "cache.json"
)
CACHE_TTL = 3600
MAX_CONCURRENCY = 5
UNAVAILABLE = {"error": "Unavailable"}
VERBOSE = False


def set_verbose(enabled: bool) -> None:
    global VERBOSE
    VERBOSE = enabled


def log(message: str) -> None:
    if VERBOSE:
        print(message, flush=True)


def load_cache() -> dict:
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as file:
            cache = json.load(file)
    except (OSError, json.JSONDecodeError):
        return {}
    return cache if isinstance(cache, dict) else {}


def get_cached(service: str, ip: str):
    entry = load_cache().get(f"{service}:{ip}")
    try:
        if time.time() - entry["timestamp"] < CACHE_TTL:
            return entry["data"]
    except (KeyError, TypeError):
        pass
    return None


def save_to_cache(service: str, ip: str, data: dict) -> None:
    cache = load_cache()
    cache[f"{service}:{ip}"] = {"timestamp": time.time(), "data": data}
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as file:
            json.dump(cache, file, indent=2)
    except OSError as error:
        print(f"Warning: cannot write cache: {error}", file=sys.stderr)


def is_error(data: dict) -> bool:
    return not isinstance(data, dict) or "error" in data
